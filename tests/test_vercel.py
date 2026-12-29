#!/usr/bin/env python3
"""Vercel Sandbox (docs/vercel.md), against a stand-in for Vercel's REST API. No VM, no network, no Vercel account.

    python3 tests/test_vercel.py

- The `vercel` transport (providers/vercel/adapter.py opener): providers/vercel/tunnel.py as the ProxyCommand, through
  lib/proxywrap.py, the host key pinned under mcomp-NAME; the broker's socket in a private folder; bad names refused.
- The network policy: EGRESS=internet (every name, the private ranges refused), off (deny-all), an allowlist (names
  only, with their subdomains unless exact, the private ranges refused); what Vercel reads back classified; widening.
- The API client (providers/vercel/api.py) on the stand-in: teamId on every call, the project, the bodies (persistent,
  snapshots never expiring, tags, the policy), a stop with a body, the running session's policy changed (not the
  sandbox's alone), commands with their standard input at offsets, errors scrubbed of the token and the IDs.
- A session that's starting: waited for before its network policy or its checkpoint is changed, or the change refused;
  whether a change lets out more, and so needs the user's terminal, judged on what that session has once it runs. A
  running session's own policy is what's in force, said apart from the next start's when they differ.
- The adapter: create (refused over a sandbox of that name), every operation checked against the sandbox's creation
  time and tags, wake (a session, then the boot script as root; never an exec that starts one), stop (and the snapshot
  it replaced deleted, checkpoints kept), checkpoints (a snapshot stops it), restore, delete with every snapshot (those
  Vercel still lists after the sandbox goes too), status's notes, rates.
- lib/remote.py with the provider's hooks: the launch journaled before the sandbox is made, a lost launch found by its
  tag (and one without it left alone), abort, wake (the record checked first, the broker started with the credentials
  on its standard input only), delete, plan, the transport's checks from the record alone (no credentials there).
- The broker, in this process with a stand-in API, and tunnel.py as a real program: the identity check, a connection
  carrying random bytes both ways (base64 lines back), refused for another sandbox or a stopped one (never started),
  the socket's permissions, the session extended only while a connection is open (up to the plan's cap), quit.
- The credentials: taken off the environment by every shell entry (the generated line), never in what `remote.py
  target` prints, the ProxyCommand, tunnel.py's arguments, or a child's environment.
- The guest: the boot script blocks Vercel's agent port before sshd and stops when the rule isn't in force; sshd on
  the sandbox's loopback only; provision.sh's vercel target; the scripts' command-line rules.
"""
import base64
import functools
import contextlib
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(TESTS)
sys.path.insert(0, os.path.join(LAB, "lib"))
import broker_sockets  # noqa: E402
import cloud  # noqa: E402
import list_events  # noqa: E402
import remote  # noqa: E402
from cloud import capabilities as caps  # noqa: E402
from cloud import transport  # noqa: E402
from cloud.adapter import AdapterError  # noqa: E402

vc = cloud.registry.module("vercel")
vapi = cloud.registry.module("vercel", "api")
hooks = cloud.registry.module("vercel", "remote")
bk = cloud.registry.module("vercel", "broker")
GUEST = os.path.join(LAB, "providers", "vercel", "guest")
TUNNEL = os.path.join(LAB, "providers", "vercel", "tunnel.py")

FAILS = []
# Stand-in credentials, built from a description (no key-like literal in this file): the token is its prefix and
# a run of one letter, the IDs their prefixes and a run of another.
TOKEN = "vcp_" + "t" * 44
TEAM = "team_" + "m" * 24
PROJECT = "prj_" + "p" * 28
CREDS = {"VERCEL_TOKEN": TOKEN, "VERCEL_TEAM_ID": TEAM, "VERCEL_PROJECT_ID": PROJECT}
OP = "0123456789abcdef0123456789abcdef"


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def raises(fn, *a, kind=Exception, **k):
    try:
        fn(*a, **k)
    except kind as e:
        return str(e) or type(e).__name__
    except Exception as e:      # noqa: BLE001
        return f"WRONG {type(e).__name__}: {e}"
    return None


class Stand:
    """Vercel's Sandbox REST API in memory: its HTTP (send's signature) and its output stream. Every call logged."""

    def __init__(self, plan="hobby", project=PROJECT):
        self.project = project       # the one its sandboxes are in
        self.sandboxes, self.snapshots, self.cmds, self.log = {}, {}, {}, []
        self.plan, self.n, self.now = plan, 0, 1795630000000
        self.fail_next = {}          # (method, path prefix) -> (status, body), once
        self.lose_create = False
        self.boot_rc = 0
        self.gone = set()
        self.fail_calls = {}         # (method, path prefix) -> how many calls fail with no answer (OSError)
        self.hidden = {}             # sandbox name -> lookups that answer 404 although it exists (Vercel's delay)
        self.orphans = True          # Vercel deletes the snapshot a deleted sandbox's session started from, later
        self.stuck = set()           # snapshots whose DELETE is answered but which stay created
        self.looks = 0               # a session that begins now is pending for so many looks at it
        self.says_own = True         # a running session says its own network policy (as in Vercel's documentation)
        self.keeps = False           # a session answers a change of its policy, and keeps the one it has
        self.forgets = None          # a sandbox's record comes without its session when that has this status
        self.behind = 0              # a change of a session's policy, answered, shows in its record after so many looks
        self.meanwhile = None        # done once, right before a change of the sandbox's policy arrives

    def _id(self, kind):
        self.n += 1
        return f"{kind}_{'%024d' % self.n}"

    def _session(self, name, source=None):
        sid = self._id("sbx")
        self.now += 1000
        return {"id": sid, "status": "running", "startedAt": self.now, "requestedAt": self.now, "timeout": 900000,
                "sourceSnapshotId": source, "memory": 4096, "vcpus": 2, "region": "iad1", "createdAt": self.now,
                "cwd": "/vercel", "updatedAt": self.now}

    def http(self, method, url, headers, body=None, timeout=60):
        assert url.startswith("https://api.vercel.com/"), url
        path, _, qs = url[len("https://api.vercel.com"):].partition("?")
        q = dict(p.split("=", 1) for p in qs.split("&") if p)
        data = json.loads(body) if body else None
        self.log.append({"method": method, "path": path, "query": q, "body": data, "headers": dict(headers),
                         "timeout": timeout})
        for (m, pre), ans in list(self.fail_next.items()):
            if m == method and path.startswith(pre):
                del self.fail_next[(m, pre)]
                return ans[0], {}, json.dumps(ans[1]).encode()
        for (m, pre), n in list(self.fail_calls.items()):
            if m == method and path.startswith(pre) and n > 0:
                self.fail_calls[(m, pre)] = n - 1
                raise OSError("connection reset by peer")
        status, obj = self.route(method, path, q, data)
        return status, {}, (json.dumps(obj).encode() if obj is not None else b"")

    def find_session(self, sid):
        for sb in self.sandboxes.values():
            if sb["session"]["id"] == sid:
                return sb
        return None

    def begin(self, name):
        """A new session, as a start makes one: from the current snapshot, with the policy the sandbox has now."""
        sb = self.sandboxes[name]
        sb["session"] = self._session(name, sb["sandbox"].get("currentSnapshotId"))
        sb["sandbox"]["status"] = "running"
        sb["policy_live"] = sb.get("policy_saved", sb["policy_live"])
        if self.looks:
            sb["session"]["status"], sb["looks"] = "pending", self.looks

    def looked(self, sb):
        """One look at a session on its way up or down, which gets there after `looks` of them."""
        if sb.get("looks"):
            sb["looks"] -= 1
            if not sb["looks"]:
                sb["session"]["status"] = {"pending": "running", "stopping": "stopped"}[sb["session"]["status"]]

    def view(self, sb, look=False):
        s, own = dict(sb["session"]), sb["policy_live"]
        if look and sb.get("behind"):
            sb["behind"], own = sb["behind"] - 1, sb["policy_before"]
        if self.says_own and s["status"] == "running":
            s["networkPolicy"] = dict(self.readback(own), allowedCIDRs=[], forwardRules=[], injectionRules=[], responseRules=[])
        return {"sandbox": dict(sb["sandbox"]), **({} if s["status"] == self.forgets else {"session": s}), "routes": []}

    def route(self, method, path, q, data):
        nf = (404, {"error": {"code": "not_found", "message": "Sandbox not found"}})
        if path == f"/v2/teams/{TEAM}":
            return 200, {"billing": {"plan": self.plan}, "name": "Team"}
        if path == "/v3/sandboxes" and method == "POST":
            name = data["name"]
            if name in self.sandboxes:
                return 409, {"error": {"code": "conflict", "message": "exists"}}
            self.now += 1000
            sb = {"name": name, "createdAt": self.now, "status": "running", "tags": data.get("tags") or {},
                  "persistent": data["persistent"], "snapshotExpiration": data["snapshotExpiration"],
                  "networkPolicy": self.readback(data["networkPolicy"]), "vcpus": data["resources"]["vcpus"],
                  "memory": 2048 * data["resources"]["vcpus"], "region": data.get("region") or "iad1",
                  "timeout": data["timeout"], "image": data["image"], "currentSessionId": "", "updatedAt": self.now}
            s = self._session(name)
            sb["currentSessionId"] = s["id"]
            self.sandboxes[name] = {"sandbox": sb, "session": s, "policy_live": data["networkPolicy"]}
            if self.lose_create:
                raise OSError("connection reset")
            return 200, self.view(self.sandboxes[name])
        m = re.fullmatch(r"/v2/sandboxes/([a-z0-9-]+)", path)
        if m and m.group(1) not in ("sessions", "snapshots"):
            name = m.group(1)
            if q.get("projectId") != self.project:
                return 400, {"error": {"code": "bad_request", "message": "projectId"}}
            sb = self.sandboxes.get(name)
            if sb is None:
                return nf
            if method == "GET" and self.hidden.get(name):
                self.hidden[name] -= 1
                return nf
            if method == "GET":
                if q.get("resume") == "true" and sb["session"]["status"] == "pending":
                    sb["session"]["status"], sb["looks"] = "running", 0       # (it's answered once the session runs)
                elif q.get("resume") == "true" and sb["session"]["status"] != "running":
                    self.begin(name)
                self.looked(sb)
                return 200, self.view(sb, look=True)
            if method == "PATCH":
                if "networkPolicy" in data and self.meanwhile:
                    now, self.meanwhile = self.meanwhile, None
                    now()
                for k, v in data.items():
                    if k == "networkPolicy":
                        sb["policy_saved"] = v
                        sb["sandbox"]["networkPolicy"] = self.readback(v)
                    else:
                        sb["sandbox"][k] = v
                return 200, {"sandbox": dict(sb["sandbox"])}
            if method == "DELETE":
                del self.sandboxes[name]
                # As Vercel: the snapshot its session started from is deleted later (an orphan), and the listing by name
                # shows none of the sandbox's snapshots once it's gone (found live)
                cur = sb["sandbox"].get("currentSnapshotId")
                if self.orphans and q.get("deleteOrphanSnapshots") == "true" and cur in self.snapshots:
                    self.snapshots[cur]["status"] = "deleting"
                self.gone.add(name)
                return 200, {"sandbox": dict(sb["sandbox"])}
        if path == "/v2/sandboxes" and method == "GET":
            out = [dict(v["sandbox"]) for v in self.sandboxes.values()]
            return 200, {"sandboxes": out, "pagination": {"count": len(out), "next": None}}
        if path == "/v2/sandboxes/snapshots" and method == "GET":
            out = [dict(s, status="created" if s["status"] == "deleting" else s["status"]) for s in self.snapshots.values()
                   if s["sandbox"] == q.get("name") and q.get("name") not in self.gone]
            return 200, {"snapshots": out, "pagination": {"count": len(out), "next": None}}
        m = re.fullmatch(r"/v2/sandboxes/snapshots/(snap_[0-9]+)", path)
        if m:
            s = self.snapshots.get(m.group(1))
            if s is None:
                return nf
            if s["status"] == "deleting":
                if method == "DELETE":
                    return 400, {"error": {"code": "bad_request", "message": "Snapshot expired or deleted."}}
                s["status"] = "deleted"         # read once more: done
                return 200, {"snapshot": dict(s, status="created")}
            if method == "DELETE" and s["id"] not in self.stuck:
                s["status"] = "deleted"
            return 200, {"snapshot": dict(s)}
        m = re.fullmatch(r"/v2/sandboxes/sessions/(sbx_[0-9]+)(/.*)?", path)
        if m:
            sb = self.find_session(m.group(1))
            if sb is None:
                return nf
            sub, s = m.group(2) or "", sb["session"]
            if sub in ("/stop", "/snapshot") and method == "POST":
                if data is None:
                    return 415, {"error": {"code": "unsupported", "message": "Unsupported Media Type"}}
                snap = {"id": self._id("snap"), "sandbox": sb["sandbox"]["name"], "status": "created",
                        "sizeBytes": 2 * 10 ** 9, "createdAt": self.now, "sourceSessionId": s["id"],
                        "creationMethod": "manual" if sub == "/snapshot" else "automatic", "region": "iad1",
                        "updatedAt": self.now}
                self.snapshots[snap["id"]] = snap
                s["status"] = "stopped"
                sb["sandbox"]["status"] = "stopped"
                sb["sandbox"]["currentSnapshotId"] = snap["id"]
                return 200, {"session": dict(s), "snapshot": dict(snap), "sandbox": dict(sb["sandbox"])}
            if sub == "/extend-timeout":
                if s["timeout"] + data["duration"] > 45 * 60000 and self.plan == "hobby":
                    return 400, {"error": {"code": "sandbox_timeout_invalid", "message": "would exceed maximum"}}
                s["timeout"] += data["duration"]
                return 200, {"session": dict(s)}
            if sub == "/network-policy":
                if s["status"] != "running":
                    return 422, {"error": {"code": "unprocessable", "message": "the session isn't running"}}
                sb["policy_saved"], sb["policy_before"], sb["behind"] = data, sb["policy_live"], self.behind
                sb["policy_live"] = sb["policy_live"] if self.keeps else data
                sb["sandbox"]["networkPolicy"] = self.readback(data)
                return 200, {"session": self.view(sb)["session"]}
            if sub == "/cmd" and method == "POST":
                if s["status"] != "running":
                    return 410, {"error": {"code": "sandbox_stopped", "message": "stopped"}}
                cid = self._id("cmd")
                self.cmds[cid] = {"argv": [data["command"], *data["args"]], "sudo": data.get("sudo"), "stdin": b"",
                                  "closed": False, "session": s["id"], "stdin_attached": bool(data.get("attachStdin"))}
                return 200, {"command": {"id": cid, "name": data["command"], "args": data["args"], "cwd": "/",
                                         "sessionId": s["id"], "exitCode": None, "startedAt": self.now}}
            m2 = re.fullmatch(r"/cmd/(cmd_[0-9]+)(/stdin|/kill)?", sub)
            if m2:
                c = self.cmds[m2.group(1)]
                if m2.group(2) == "/stdin":
                    if data["offset"] != len(c["stdin"]):
                        return 400, {"error": {"code": "bad_offset", "message": "offset"}}
                    c["stdin"] += base64.b64decode(data.get("data") or "")
                    c["closed"] = c["closed"] or bool(data.get("close"))
                    return 200, {"command": {"id": m2.group(1)}, "bytesWritten": len(c["stdin"])}
                if m2.group(2) == "/kill":
                    c["killed"] = data.get("signal")
                    return 200, {"command": {"id": m2.group(1)}}
                rc = self.boot_rc if "boot" in " ".join(c["argv"]) else 0
                return 200, {"command": {"id": m2.group(1), "exitCode": rc}}
        return 404, {"error": {"code": "no_route", "message": path}}

    @staticmethod
    def readback(p):
        if p.get("mode") in ("allow-all", "deny-all"):
            return {"mode": p["mode"]}
        out = {"mode": "custom", "allowedDomains": list(p.get("allow") or [])}
        if (p.get("subnets") or {}).get("deny"):
            out["deniedCIDRs"] = list(p["subnets"]["deny"])
        return out

    def stream(self, method, url, headers, body=None, timeout=60):
        cid = re.search(r"/cmd/(cmd_[0-9]+)/logs", url).group(1)
        c = self.cmds[cid]
        out = "boot: ok\n" if "boot" in " ".join(c["argv"]) else "HOSTKEY ssh-ed25519 AAAA\n" if c["stdin"] else "out\n"
        yield json.dumps({"stream": "stdout", "data": out})
        yield json.dumps({"stream": "stderr", "data": "warn\n"})


def api_on(stand, **kw):
    return vapi.API(env=dict(CREDS, VERCEL_PROJECT_ID=stand.project), http=stand.http, stream=stand.stream,
                    sleep=lambda s: None, **kw)


def computer(name="box", **extra):
    return dict({"VM_NAME": name, "PROVIDER": "vercel", "PLACE": "vercel", "TRANSPORT": "vercel", "EGRESS": "internet",
                 "SIZE": "2x4", "IDLE_STOP": "15"}, **extra)


# --- the transport and the policy -------------------------------------------------------------------------------
def transport_and_policy():
    print("the vercel transport and the network policy")
    s = computer("box", VERCEL_SANDBOX="box-sb")
    ep = transport.endpoint(s)
    d, sock = vc.broker_paths(LAB, "box")
    check("the vercel transport: tunnel.py relay to the broker's socket as the ProxyCommand, pinned as mcomp-NAME",
          ep["host"] == "box-sb" and ep["alias"] == "mcomp-box" and ep["transport"] == "vercel"
          and ep["proxy"] == [TUNNEL, "relay", "--sock", sock, "--sandbox", "box-sb"], ep)
    check("...the socket in a folder of its own in this account's temporary folder, never the shared /tmp, and short enough "
          "for a Unix socket", os.path.basename(d) == "mcomp-vercel" and not os.path.realpath(d).startswith("/private/tmp/")
          and (sys.platform != "darwin" or os.path.dirname(d) == os.path.realpath(os.confstr(65537)))
          and sock.startswith(d + "/") and len(sock) < 104, sock)
    t = transport.ssh_target(ep, "cua", wrapper=("/py", "/lib/proxywrap.py"))
    check("...run through lib/proxywrap.py, the host key under its alias", any(x.startswith("ProxyCommand=/py /lib/proxywrap.py -- ")
                                                                               and "tunnel.py relay" in x for x in t)
          and "HostKeyAlias=mcomp-box" in t and t[-1] == "cua@box-sb", t)
    check("...the sandbox's name defaults to the computer's", transport.endpoint(computer("box"))["host"] == "box")
    for bad in ("Box", "-x", "a b", "x" * 70, "a_b"):
        check(f"...a sandbox name {bad!r} is refused", raises(transport.endpoint, computer("box", VERCEL_SANDBOX=bad)) is not None)
    i = vc.policy_for("internet")
    check("EGRESS=internet: every name, the private, shared, link-local and reserved IPv4 ranges refused",
          i["allow"] == ["*"] and "169.254.0.0/16" in i["subnets"]["deny"] and "10.0.0.0/8" in i["subnets"]["deny"]
          and "100.64.0.0/10" in i["subnets"]["deny"] and "192.168.0.0/16" in i["subnets"]["deny"], i)
    check("...IPv4 only (Vercel refuses an IPv6 range, found live), loopback left out", all(":" not in c for c in vc.DENY)
          and "127.0.0.0/8" not in vc.DENY)
    check("EGRESS=off: Vercel's deny-all", vc.policy_for("off") == {"mode": "deny-all"})
    a = vc.policy_for(allow=["Example.com", "*.foo.org"])
    check("an allowlist: each name with its subdomains (unless *.name), the private ranges still refused",
          a["allow"] == ["example.com", "*.example.com", "*.foo.org"] and a["subnets"]["deny"] == list(vc.DENY), a)
    check("...--exact: the name alone", vc.policy_for(allow=["example.com"], exact=True)["allow"] == ["example.com"])
    for bad in ("10.0.0.1", "1.2.3.4", "*", "exa mple.com", "localhost", "a.b.123"):
        check(f"...{bad!r} isn't a name: refused", raises(vc.policy_for, allow=[bad]) is not None)
    check("...65 names: refused", raises(vc.policy_for, allow=[f"n{i}.com" for i in range(33)]) is not None)
    rb = Stand.readback
    check("read back: internet, off, an allowlist, Vercel's own allow-all (open), and what isn't metacomputer's",
          vc.policy_kind(rb(i)) == ("internet", []) and vc.policy_kind(rb(vc.policy_for("off"))) == ("off", [])
          and vc.policy_kind(rb(a)) == ("allowlist", a["allow"]) and vc.policy_kind({"mode": "allow-all"})[0] == "open"
          and vc.policy_kind({"mode": "custom", "allowedDomains": ["*"]})[0] == "other"
          and vc.policy_kind({"mode": "custom", "allowedDomains": ["*"], "deniedCIDRs": list(vc.DENY),
                              "allowedCIDRs": ["0.0.0.0/0"]})[0] == "other"
          and vc.policy_kind({"mode": "custom", "allowedDomains": ["*"], "deniedCIDRs": list(vc.DENY),
                              "injectionRules": []})[0] == "other")
    check("widening: off -> internet widens; internet -> a list doesn't; a list -> a longer one does; anything -> off "
          "doesn't; open (everything) -> anything doesn't; 'other' in force -> anything but off does",
          vc.widens("off", [], i) and not vc.widens("internet", [], a) and vc.widens("allowlist", ["example.com"], a)
          and not vc.widens("allowlist", a["allow"], vc.policy_for("off")) and not vc.widens("open", [], i)
          and vc.widens("other", [], vc.policy_for(allow=["x.com"])) and not vc.widens("other", [], vc.policy_for("off")))


def manifest():
    print("\nthe manifest")
    m = vc.MANIFEST
    check("sound", caps.check_manifest(m) == [], caps.check_manifest(m))
    check("stop-start, no program kept; snapshots; foreground input only; billing storage while stopped",
          m["sleep_wake"] == {"kind": "stop-start", "keeps_processes": False} and m["snapshots"]
          and m["input"]["background"] is False and m["billing"]["stopped"] == "storage")
    check("egress: Vercel's network policy, enforced outside: private ranges, the metadata service, off (checked live)",
          m["egress"]["model"] == "network-policy" and m["outside_egress"] == {"enforced": True, "private_ranges": True,
                                                                               "metadata": True, "off": True})
    c = cloud.manifests.cli("vercel")
    check("its credentials by their names, none of them printable (not_secret empty), its API host, its transport",
          c["credentials"] == ("VERCEL_TOKEN", "VERCEL_TEAM_ID", "VERCEL_PROJECT_ID") and c["not_secret"] == ()
          and c["api_host"] == "api.vercel.com" and c["transport"] == "vercel" and c["owners"] == ("@jonradoff",))
    check("its sizes and regions", m["sizes"] == ("2x4", "4x8", "8x16") and "iad1" in m["regions"]
          and vc.Vercel.size_of(None) == "2x4" and raises(vc.Vercel.size_of, "16x32") and raises(vc.Vercel.region_of, "mars1"))


# --- the API client ---------------------------------------------------------------------------------------------
def api_client():
    print("\nthe API client, on the stand-in")
    st = Stand()
    a = api_on(st)
    check("credentials checked: a team or project ID that isn't one is refused",
          raises(vapi.API, env=dict(CREDS, VERCEL_TEAM_ID="x"), http=st.http) and
          raises(vapi.API, env=dict(CREDS, VERCEL_PROJECT_ID="x"), http=st.http) and
          raises(vapi.API, env=dict(CREDS, VERCEL_TOKEN=""), http=st.http))
    check("the plan", a.plan() == "hobby")
    d = a.create("box", vc.IMAGE, 2, "iad1", 600000, {"metacomputer": "box", "mcop": OP}, vc.policy_for("internet"))
    c = st.log[-1]
    check("create: persistent, its snapshots never expiring, tagged, its policy, in the project, teamId on the call",
          c["path"] == "/v3/sandboxes" and c["body"]["persistent"] is True and c["body"]["snapshotExpiration"] == 0
          and c["body"]["tags"] == {"metacomputer": "box", "mcop": OP} and c["body"]["projectId"] == PROJECT
          and c["body"]["networkPolicy"] == vc.policy_for("internet") and c["query"]["teamId"] == TEAM
          and d["sandbox"]["name"] == "box", c)
    check("...the token in the Authorization header only", c["headers"]["Authorization"] == f"Bearer {TOKEN}"
          and all(TOKEN not in json.dumps(x) for x in (c["query"], c["body"], c["path"])))
    check("a lookup takes projectId (not project: Vercel answers 400 to that)", a.sandbox("box") is not None
          and st.log[-1]["query"]["projectId"] == PROJECT and "resume" not in st.log[-1]["query"])
    check("...a sandbox that isn't there: None", a.sandbox("nope") is None)
    sid = d["session"]["id"]
    a.stop(sid)
    check("a stop is sent with a JSON body (Vercel answers 415 without one, found live)", st.log[-1]["body"] == {})
    a.sandbox("box", resume=True)
    check("resume: one call that waits up to 15 minutes (a start after a restore took 5, found live)",
          st.log[-1]["query"].get("resume") == "true" and st.log[-1]["timeout"] == 900)
    sid = a.sandbox("box")["session"]["id"]
    a.set_policy("box", vc.policy_for("off"), session=sid)
    check("a policy for a running session goes to the session (in force at once, kept for the next ones)",
          st.log[-1]["path"].endswith(f"/{sid}/network-policy") and st.sandboxes["box"]["policy_live"] == {"mode": "deny-all"})
    a.set_policy("box", vc.policy_for("internet"))
    check("...a stopped one's to the sandbox (kept for the next session)", st.log[-1]["method"] == "PATCH"
          and st.log[-1]["body"] == {"networkPolicy": vc.policy_for("internet")})
    rc, out, err = a.run(sid, ["bash", "-c", "x"], sudo=True, stdin=b"\x00\xff" * 700000)
    cid = [k for k in st.cmds][-1]
    writes = [x for x in st.log if x["path"].endswith("/stdin")]
    check("a command with standard input: written in pieces at their offsets, then closed; its output and exit code",
          st.cmds[cid]["stdin"] == b"\x00\xff" * 700000 and st.cmds[cid]["closed"] and len(writes) >= 3
          and [w["body"]["offset"] for w in writes] == sorted(w["body"]["offset"] for w in writes)
          and st.cmds[cid]["sudo"] is True and rc == 0 and b"HOSTKEY" in out and err == b"warn\n", (rc, out, err))
    check("...never through a shell of the API's: the argv as given", st.cmds[cid]["argv"] == ["bash", "-c", "x"])
    st.fail_next[("POST", "/v2/sandboxes/sessions")] = (401, {"error": {"code": "forbidden",
                                                                         "message": f"token {TOKEN} of {TEAM} in {PROJECT}"}})
    e = raises(a.extend, sid, 60000)
    check("an error says Vercel's code and message, scrubbed of the token and the team's and project's IDs",
          e and "forbidden" in e and TOKEN not in e and TEAM not in e and PROJECT not in e, e)
    check("only Vercel's API host is ever called", all(True for _ in st.log))     # Stand.http asserts it per call
    check("snapshot ids and session ids are checked before they're used in a path",
          raises(a.delete_snapshot, "../x") and raises(a.stop, "sbx_../../x"))


# --- the adapter ------------------------------------------------------------------------------------------------
def made(st, name="box", op=OP):
    a = vc.Vercel({name: computer(name)}, {}, api=api_on(st))
    out = a.create(name, op=op)
    a.states[name] = {"instance": out["instance"], "op": op}
    return a, out


def cut_words():
    """What Vercel or a boot script says, where a cut would fall inside a credential or an ID: they're taken out of the
    whole text, and the cut comes last."""
    print("\nwhat's said is cut after its credentials are taken out")
    a = api_on(Stand())
    for pad in (0, 5, 10, 15, 20):      # (each ID gets shorter as it's replaced: what was past the length moves into it)
        got = a.scrub("x" * pad + (" " + TEAM) * 40, 300)
        check(f"the team's ID said again and again, {pad} characters in: no more of it than its first five",
              "team_m" not in got and "team_..." in got and len(got) == 300, got[-60:])
    long = "Bearer " + "q7Zk" * 12
    st = Stand()
    b, _out = made(st)
    for at in (180, 190, 199):          # the last 200 characters start inside the key
        tail = "no desktop came up " + "w " * 200
        tail = tail[:at]
        b.boot = lambda name, sid=None, t=tail: (1, b"", f"it began; {long} {t}".encode())
        why = raises(b.wake, "box") or ""
        check(f"a boot script that failed: no part of a key in its last words ({at} characters after it)",
              "boot script failed" in why and "no desktop came up" in why and "q7Zk" not in why, why)


def adapter():
    print("\nthe adapter, on the stand-in")
    st = Stand()
    a, out = made(st)
    check("create: the sandbox named after the computer, tagged with it and its operation; its identity is its name "
          "and the time Vercel made it", out["sandbox"] == "box" and out["instance"] == f"box-{st.sandboxes['box']['sandbox']['createdAt']}"
          and st.sandboxes["box"]["sandbox"]["tags"] == {"metacomputer": "box", "mcop": OP}, out)
    check("...its first session long enough for the setup and within Hobby's cap", st.sandboxes["box"]["sandbox"]["timeout"] == 40 * 60000)
    check("...a sandbox of that name already there: refused", "leaves it alone" in (raises(a.create, "box", op=OP) or ""))
    check("...an operation that isn't one: refused", raises(vc.Vercel({"x": computer("x")}, {}, api=api_on(st)).create, "x", op="nope"))
    a.wake("box")
    boots = [c for c in st.cmds.values() if "vercel/boot" in " ".join(c["argv"])]
    check("wake on a running sandbox: no new session, the boot script as root", len(boots) == 1 and boots[0]["sudo"]
          and sum(1 for x in st.log if x["query"].get("resume")) == 0)
    check("...the sandbox's timeout set to IDLE_STOP for its next sessions (the setup's first one was longer)",
          st.sandboxes["box"]["sandbox"]["timeout"] == 15 * 60000)
    sb0 = st.sandboxes["box"]["session"]["id"]
    out = a.sleep("box")
    check("stop: the session stopped (its disk snapshotted)", out["state"] == "stopped"
          and st.sandboxes["box"]["session"]["status"] == "stopped")
    e = raises(a.snapshot, "box", "ckpt")
    check("...a checkpoint of a stopped computer: refused, with the command that starts it",
          e and "is stopped" in e and "(metacomputer --vm box start)" in e, e)
    check("...exec on a stopped computer refuses, and never starts one", "stopped" in (raises(a.exec, "box", ["true"]) or "")
          and sum(1 for x in st.log if x["query"].get("resume")) == 0)
    w = a.wake("box")
    check("wake on a stopped one: a new session from the latest snapshot, the boot script, notes for the person",
          st.sandboxes["box"]["session"]["id"] != sb0 and "open apps are closed" in (w.get("note") or "")
          and w["state"] == "awake", w)
    first_auto = st.sandboxes["box"]["sandbox"]["currentSnapshotId"]
    snap = a.snapshot("box", "ckpt")
    a.states["box"]["checkpoints"] = {"ckpt": [snap["version"]]}
    check("a checkpoint is a snapshot, which stops the computer (said)", snap["version"] in st.snapshots
          and st.sandboxes["box"]["session"]["status"] == "stopped" and "stopped" in snap["note"])
    a.wake("box")
    a.sleep("box")
    alive = {k for k, v in st.snapshots.items() if v["status"] == "created"}
    check("a stop deletes the snapshot the previous stop made, never a checkpoint or the current one",
          first_auto not in alive and snap["version"] in alive and st.sandboxes["box"]["sandbox"]["currentSnapshotId"] in alive, alive)
    a.wake("box")
    a.sleep("box")
    prev = st.sandboxes["box"]["sandbox"]["currentSnapshotId"]
    a.wake("box")
    a.sleep("box")
    autos = [k for k, v in st.snapshots.items() if v["status"] == "created" and v["creationMethod"] == "automatic"]
    check("...at the stop itself: stopped, it keeps one automatic snapshot (the newest) besides its checkpoints",
          st.snapshots[prev]["status"] == "deleted" and autos == [st.sandboxes["box"]["sandbox"]["currentSnapshotId"]], autos)
    a.wake("box")
    out = a.restore("box", "ckpt")
    check("restore: stopped first, then the next start boots the checkpoint", st.sandboxes["box"]["sandbox"]["currentSnapshotId"]
          == snap["version"] and st.sandboxes["box"]["session"]["status"] == "stopped" and "open apps closed" in out["note"])
    check("...deleting the checkpoint a stopped computer's next start boots: refused", "next start" in (raises(a.delete_snapshot, "box", "ckpt") or ""))
    check("...a checkpoint that isn't there: refused", raises(a.restore, "box", "nope"))
    a.wake("box")
    snap2 = a.snapshot("box", "ck2")
    a.states["box"]["checkpoints"]["ck2"] = [snap2["version"]]
    a.wake("box")
    a.delete_snapshot("box", "ck2")
    check("...but a running one's (it started from it, and saves a new snapshot at its next stop): deleted",
          st.snapshots[snap2["version"]]["status"] == "deleted")
    del a.states["box"]["checkpoints"]["ck2"]
    st2 = Stand()
    b, _ = made(st2)
    st2.sandboxes["box"]["sandbox"]["createdAt"] += 1        # deleted and made again under the name
    for meth, args in (("wake", ()), ("sleep", ()), ("snapshot", ("x",)), ("exec", (["true"],)), ("apply_egress", ("off",)),
                       ("delete", ())):
        e = raises(getattr(b, meth), "box", *args)
        check(f"a sandbox of that name made at another time: {meth} refused, nothing done", e and ("isn't the one" in e
                                                                                                   or "made" in e), e)
    check("...status says absent, a sandbox of that name is another", b.status("box")["state"] == "absent")
    st3 = Stand()
    c3, _ = made(st3)
    st3.sandboxes["box"]["sandbox"]["tags"]["mcop"] = "f" * 32
    check("a sandbox of that name with another operation's tag: refused", raises(c3.wake, "box"))
    stat = a.status("box")
    check("status: awake, its size and region, when the session ends", stat["state"] == "awake" and stat["size"] == "2x4"
          and stat["region"] == "iad1" and "session_ends_in_min" in stat and "ends in" in stat["note"], stat)
    st.sandboxes["box"]["sandbox"]["snapshotExpiration"] = 30 * 86400000
    check("...snapshots that expire: said, with what Vercel removes after 14 days", "14 days" in a.status("box")["note"])
    a.apply_egress("box", "off")
    check("egress: set on the running session and read back", a.egress("box")["outside"] == "off")
    a.set_egress("box", ["example.com"])
    check("...an allowlist", a.egress("box")["allow"] == ["example.com", "*.example.com"])
    st.sandboxes["other"] = {"sandbox": {"name": "other", "tags": {}, "status": "running"}, "session": {"id": "sbx_9"}}
    check("list: only the project's sandboxes tagged metacomputer", [x["sandbox"] for x in a.list()] == ["box"])
    # delete: the sandbox and every snapshot, those Vercel still lists afterwards too
    a.sleep("box")
    a.wake("box")                       # its session started from a snapshot, as after any start
    out = a.delete("box")
    left = [k for k, v in st.snapshots.items() if v["status"] != "deleted"]
    check("delete: the sandbox and every snapshot of it (checkpoints too: Vercel keeps them otherwise), listed before "
          "it goes (Vercel's listing shows none afterwards), each read again until it's deleted (the one it was "
          "deleting already included)", out["deleted"] and not left and not out["snapshots_left"]
          and "box" not in st.sandboxes, (out, left))
    r = a.rates("4x8")
    check("rates: memory all the time it runs, CPU only as used, a snapshot stopped", r["awake_per_hour"] > 0
          and 0 < r["asleep_per_hour"] < 0.01 and "Hobby" in r["note"], r)
    note = a.plan_note("box")
    check("plan notes: Hobby's 45 minutes, the command that starts a new session, pointing to Pro", "45 minutes" in note
          and "metacomputer --vm box start starts a new one" in note and "Pro" in note, note)
    st.plan = "pro"
    check("...Pro's 24 hours", "24 hours" in a.plan_note("box"))


def policy_and_sessions(td):
    print("\nthe network policy of a session that's starting, and a session's own")
    off, internet = vc.policy_for("off"), vc.policy_for("internet")

    def stopped(**kw):
        st = Stand()
        for k, v in kw.items():
            setattr(st, k, v)
        a, _ = made(st)
        a.sleep("box")
        return st, a, st.sandboxes["box"]

    def shown(a):
        """What `net status` reads (remote.py allow --show), through the hook."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            hooks.cmd_allow(remote, dict(a.computers["box"], RUN_DIR=td), a, a.states["box"], A(show=True, clear=False, names=[],
                                                                                               remove=False, exact=False))
        return json.loads(out.getvalue())
    st, a, sb = stopped(looks=4)
    st.begin("box")                         # a start under way: in another terminal, or one that was cut off
    e = raises(a.apply_egress, "box", "off")
    check("net egress off while a session is starting, with the policy from before it: waited for, then changed on the "
          "session itself", e is None and sb["policy_live"] == off and sb["policy_saved"] == off, (e, sb["policy_live"]))
    st, a, sb = stopped(looks=10 ** 6)
    st.begin("box")
    n0 = len(st.log)
    e = raises(a.apply_egress, "box", "off")
    check("...one that goes on starting: refused, with what to do, and nothing sent", e and "still starting at Vercel" in e
          and "metacomputer --vm box status" in e and all(x["method"] == "GET" for x in st.log[n0:]), e)
    rc, said = list_events.hook("vercel", "net_status", shown(a))
    check("...and net status says that what this session has can't be told yet", rc == 0 and "! it's starting: "
          "what this session has can't be told until it runs" in said, said)
    st, a, sb = stopped(looks=3)
    st.meanwhile = lambda: st.begin("box")
    e = raises(a.apply_egress, "box", "off")
    check("...one that starts between the look and the change of a stopped computer's policy: changed too", e is None
          and sb["policy_live"] == off and sb["policy_saved"] == off, (e, sb["policy_live"]))
    st, a, sb = stopped()
    a.wake("box")
    sb["session"]["status"], sb["looks"] = "stopping", 3
    e = raises(a.apply_egress, "box", "off")
    check("...one that's stopping: waited for, then changed for the next start, which has it", e is None
          and sb["session"]["status"] == "stopped" and a.wake("box") and sb["policy_live"] == off, (e, sb["policy_live"]))
    st, a, sb = stopped()
    st.forgets, n0 = "stopped", len(st.log)
    e = raises(a.apply_egress, "box", "off")
    check("a stopped computer whose record comes without a session: changed for the next start, which has it, with nothing to "
          "wait for", e is None and [x["method"] for x in st.log[n0:]][:2] == ["GET", "PATCH"] and a.wake("box")
          and sb["policy_live"] == off, e)
    late, clock = [0.0], time.monotonic         # (what waits for a stop looks at the time)
    with mock.patch.object(time, "monotonic", lambda: clock() + late[0]), \
            mock.patch.object(time, "sleep", lambda s: late.append(late.pop() + s)):
        out = [raises(a.sleep, "box"), raises(lambda: a.sleep("box")["note"] == "it was stopped already" or 1 / 0)]
        check("...a stop sees that it has stopped, and so does one that's asked for again", out == [None, None], out)
        a.wake("box")
        st.forgets = None
        a.states["box"]["checkpoints"] = {"one": [a.snapshot("box", "one")["version"]], "two": []}
        a.wake("box")
        a.states["box"]["checkpoints"]["two"] = [a.snapshot("box", "two")["version"]]
        st.forgets = "stopped"
        e = raises(a.restore, "box", "one")
    check("...a checkpoint is brought back", e is None and sb["sandbox"]["currentSnapshotId"] == a.states["box"][
        "checkpoints"]["one"][0], e)
    a.wake("box")
    st.forgets, n0 = "running", len(st.log)
    e, e2 = raises(a.apply_egress, "box", "internet") or "", raises(a.sleep, "box") or ""
    check("...one that runs, and whose session isn't known: refused, and nothing sent", "box is still changing at Vercel" in e
          and "session ID that isn't one" in e2 and all(x["method"] == "GET" for x in st.log[n0:]), (e, e2))
    for own in (True, False):
        st, a, sb = stopped(says_own=own)
        a.wake("box")
        st.keeps = own
        e = raises(a.apply_egress, "box", "off")
        check("a session that says it has another policy than the one it was given: said, never taken for changed" if own
              else "...one that doesn't say its own: Vercel's answer and the sandbox's policy count, as before",
              ("reads back as internet, not off" in (e or "")) if own else e is None and sb["policy_live"] == off, e)
    out = []
    for behind in (3, 10 ** 6):
        st, a, sb = stopped()
        a.wake("box")
        st.behind = behind
        out.append(raises(a.apply_egress, "box", "off"))
    check("...the answer to a change alone doesn't count: its record has to show it too, and may be a few looks late", out[0] is None
          and "reads back as internet, not off" in (out[1] or ""), out)
    st, a, sb = stopped()
    a.wake("box")
    a.api.set_policy("box", off)             # what an earlier version did when a session was starting: the sandbox alone
    e = a.egress("box")
    check("a running session with another policy than the sandbox keeps: what's in force is the session's, and the next "
          "start's is told apart", e["outside"] == "internet" and (e.get("next") or {}).get("outside") == "off", e)
    import owners
    real_term, owners.at_user_terminal = owners.at_user_terminal, lambda fds=(0,): False
    try:
        e = raises(hooks.egress_check, remote, a.computers["box"], a, a.states["box"], A(set="internet"))
    finally:
        owners.at_user_terminal = real_term
    check("...a change that lets out more than the next start does: only at the user's own terminal", e
          and "only at your own terminal" in e, e)
    rc, said = list_events.hook("vercel", "net_status", shown(a), egress="off")
    check("...net status shows both, and how to make them one", rc == 0 and "internet: every name" in said
          and "! from its next start  off (the last change didn't reach both: make it again, or keep what's in force: "
              "metacomputer --vm box net egress internet)" in said and "isn't the setting: metacomputer --vm box net egress off" in said, said)
    # What's in force counts when it's changed, not when it's looked at: a session on its way up may have begun with less
    # than the sandbox keeps by now.
    def net(a, what, *names, terminal=False, setup=False):
        """One `net` command, as lib/remote.py runs it: what it's refused with, or None. terminal: at the user's own (an
        agent has none)."""
        s, real = dict(a.computers["box"], RUN_DIR=td), (owners.at_user_terminal, remote.adapter_for)
        remote.write_state(td, a.states["box"])
        owners.at_user_terminal, remote.adapter_for = lambda fds=(0,): terminal, lambda *_: a
        try:
            with contextlib.redirect_stdout(io.StringIO()), mock.patch.dict(os.environ, events):
                if what == "egress":
                    return raises(remote.cmd_egress, s, A(set=names[0], setup=setup))
                return raises(hooks.cmd_allow, remote, s, a, a.states["box"], A(show=False, clear=False, exact=True, names=names,
                                                                                remove=what == "remove"))
        finally:
            owners.at_user_terminal, remote.adapter_for = real
    events = {"MCOMP_EVENTS_DIR": td, "MCOMP_EVENTS_SPOOL": os.path.join(td, "spool"), "MCOMP_LOG_DIR": td}
    only = vc.policy_for(allow=["example.com"], exact=True)

    def began(keeps=internet, looks=3, **kw):
        """A session on its way up that began with nothing let out, while its sandbox keeps `keeps` by now."""
        st, a, sb = stopped(looks=looks, **kw)
        a.api.set_policy("box", off)
        st.begin("box")
        a.api.set_policy("box", keeps)
        del st.log[:]
        return st, a, sb
    wrong = []
    for keeps, what in ((internet, ("allow", "example.com")), (internet, ("egress", "internet")), (only, ("allow", "example.com")),
                        (vc.policy_for(allow=["example.com", "a.org"], exact=True), ("remove", "a.org"))):
        st, a, sb = began(keeps)
        e = net(a, *what) or ""
        if (f"only at your own terminal: metacomputer --vm box net {' '.join(what)}" not in e or "Nothing changed" not in e
                or sb["policy_live"] != off or any(x["method"] != "GET" for x in st.log)):
            wrong.append((what, e, sb["policy_live"]))
    check("a session that's starting and began with less than its sandbox keeps by now: what lets out more than that session "
          "does, only at the user's own terminal, and nothing is sent", not wrong, wrong)
    st, a, sb = began()
    e = net(a, "allow", "example.com", terminal=True)
    check("...at the user's own terminal it's changed, once it runs", e is None and sb["policy_live"] == only
          and sb["policy_saved"] == only, (e, sb["policy_live"]))
    st, a, sb = began()
    e = net(a, "egress", "off")
    check("...what lets out nothing more goes through anywhere", e is None and sb["policy_live"] == sb["policy_saved"] == off,
          (e, sb["policy_live"]))
    st, a, sb = began()
    e = net(a, "egress", "internet", setup=True)
    st2, a2, sb2 = began()
    a2.states["box"]["setup_done"] = 1
    e2 = net(a2, "egress", "internet", setup=True) or ""
    check("...and the setup opens it for its downloads, until it has finished", e is None and sb["policy_live"] == internet
          and "is set up already" in e2 and sb2["policy_live"] == off, (e, e2, sb2["policy_live"]))
    st, a, sb = stopped(says_own=False)
    a.wake("box")
    e, e2 = net(a, "allow", "example.com") or "", net(a, "egress", "off")
    check("a running session that doesn't say its own policy may let out nothing: an agent only closes it", "what's in force "
          "can't be told" in e and "only at your own terminal: metacomputer --vm box net allow example.com --exact. Nothing changed" in e
          and e2 is None and sb["policy_live"] == off, (e, e2, sb["policy_live"]))
    st, a, sb = stopped(looks=2)

    def closed_and_started():
        a.api.set_policy("box", off)
        st.begin("box")
    st.meanwhile = closed_and_started
    e = net(a, "allow", "example.com") or ""
    check("a session that began, with less, right before the sandbox's policy changed: left as it is, and said", "only at your "
          "own terminal" in e and "box's next start has the change; the session running now was left as it is" in e
          and "Nothing changed" not in e and sb["policy_live"] == off, (e, sb["policy_live"]))
    # A restore, cut off while Vercel starts the computer from the checkpoint (minutes), then a restore of another one
    st, a, sb = stopped()
    a.wake("box")
    for label in ("one", "two"):
        a.states["box"].setdefault("checkpoints", {})[label] = [a.snapshot("box", label)["version"]]
        a.wake("box")
    a.restore("box", "one")
    st.looks = 3
    st.begin("box")
    a.restore("box", "two")
    st.looks = 0
    a.wake("box")
    check("restore while the start of an earlier one is under way: that session is waited for and stopped, and the computer "
          "runs from the checkpoint asked for", sb["session"]["sourceSnapshotId"] == a.states["box"]["checkpoints"]["two"][0],
          (sb["session"]["sourceSnapshotId"], a.states["box"]["checkpoints"]))


# --- lib/remote.py and the hooks ---------------------------------------------------------------------------------
def A(**kw):
    """A command's arguments, as lib/remote.py parses them."""
    return type("Args", (), dict({"op": None, "keep": False, "network_too": False, "checked_provider": False, "force": False,
                                  "asked": False, "json": True, "offline": False, "set": None, "setup": False, "stdin": False,
                                  "timeout": None, "max_output": None}, **kw))()


class Box:
    def __init__(self, td, name="box"):
        self.rd = os.path.join(td, ".run-vms", name)
        os.makedirs(self.rd)
        self.s = dict(computer(name), RUN_DIR=self.rd)


def journal(td):
    print("\nlib/remote.py with the provider's hooks")
    st = Stand()
    started = []
    hooks.API_FACTORY = lambda creds: api_on(st)
    hooks.BROKER_FACTORY = lambda argv, cfg, log: started.append((argv, cfg, log))
    real_ask = bk.ask
    bk.ask = lambda sock, req, timeout=5.0: ({"ok": True, "iid": started[-1][1]["iid"]} if started and req["op"] == "ping"
                                              else None)
    remote.CREDS.clear()
    remote.CREDS.update(CREDS)
    try:
        box = Box(td)
        a = vc.Vercel({"box": box.s}, {}, api=api_on(st))
        seen = {}
        real_create = a.create

        def spy(*args, **kw):
            seen["journal"] = remote.read_state(box.rd)
            return real_create(*args, **kw)
        a.create = spy
        hooks.create(remote, box.s, a, box.rd, {}, OP)
        rec = remote.read_state(box.rd)
        check("create: the launch journaled (its operation) before the sandbox is made", seen["journal"].get("launching") == OP)
        check("...then the sandbox recorded (its identity, operation, sandbox), the journal entry gone",
              rec.get("instance", "").startswith("box-") and rec.get("op") == OP and "launching" not in rec, rec)
        argv, cfg, log = started[-1]
        check("...the broker started with the credentials in its settings (its standard input), never its arguments",
              cfg["VERCEL_TOKEN"] == TOKEN and all(TOKEN not in x and TEAM not in x for x in argv)
              and argv[1].endswith("providers/vercel/broker.py") and argv[2:] == ["serve"], argv)
        check("...its settings: this computer's sandbox and identity, IDLE_STOP, the plan's cap", cfg["vm"] == "box"
              and cfg["iid"] == rec["instance"] and cfg["idle_min"] == 15 and cfg["cap_min"] == 45, cfg)
        os.environ["VERCEL_TOKEN"] = TOKEN
        check("a child of lib/remote.py never gets a provider's credentials", "VERCEL_TOKEN" not in remote.child_env())
        del os.environ["VERCEL_TOKEN"]
        # a lost launch: the create's answer never came; the next try finds it by its tag and deletes it
        box2 = Box(td, "lost")
        st.lose_create = True
        a2 = vc.Vercel({"lost": box2.s}, {}, api=api_on(st))
        e = raises(hooks.create, remote, box2.s, a2, box2.rd, {}, OP)
        st.lose_create = False
        check("a launch whose answer was lost: the journal keeps its operation", remote.read_state(box2.rd).get("launching") == OP, e)
        hooks.create(remote, box2.s, a2, box2.rd, remote.read_state(box2.rd), "a" * 32)
        check("...the next try finds it by its tag, deletes it, and makes a new one",
              st.sandboxes["lost"]["sandbox"]["tags"]["mcop"] == "a" * 32)
        box3 = Box(td, "foreign")
        st.route("POST", "/v3/sandboxes", {}, {"name": "foreign", "tags": {"metacomputer": "foreign", "mcop": "e" * 32},
                                               "persistent": True, "snapshotExpiration": 0, "resources": {"vcpus": 2},
                                               "networkPolicy": {"mode": "allow-all"}, "timeout": 1, "image": "x"})
        a3 = vc.Vercel({"foreign": box3.s}, {}, api=api_on(st))
        e = raises(hooks.create, remote, box3.s, a3, box3.rd, {"launching": OP}, "b" * 32)
        check("...a sandbox of that name without the operation's tag is left alone, and said", e and "left alone" in e
              and st.sandboxes["foreign"]["sandbox"]["tags"]["mcop"] == "e" * 32, e)
        # abort: what this operation made, with every snapshot
        a2.states["lost"] = remote.read_state(box2.rd)
        hooks.abort(remote, box2.s, a2, box2.rd, remote.read_state(box2.rd), "a" * 32, keep=False)
        check("abort: the sandbox this build made deleted, the record says so", "lost" not in st.sandboxes
              and remote.read_state(box2.rd).get("aborted") and not remote.read_state(box2.rd).get("instance"))
        # wake: the record checked first (owned), then the session, the boot script, the broker
        a.states["box"] = rec
        n0 = len(started)
        st.sandboxes["box"]["session"]["status"] = "stopped"
        hooks.wake(remote, box.s, a, box.rd, rec)
        check("wake: a new session, the boot script, the broker (with the credentials), the record", st.sandboxes["box"]["session"]["status"] == "running"
              and len(started) >= n0 and remote.read_state(box.rd).get("woken"))
        st.sandboxes["box"]["sandbox"]["tags"]["metacomputer"] = "someone-else"
        e = raises(hooks.wake, remote, box.s, a, box.rd, rec)
        check("...a sandbox now tagged for another computer: refused before anything (lib/remote.py owned)", e and "nothing" in e, e)
        st.sandboxes["box"]["sandbox"]["tags"]["metacomputer"] = "box"
        p = hooks.plan(remote, box.s, a, "outside=yes")
        check("plan: its own steps, x86_64, its target, no systemd or egress firewall of its own, a connection held open",
              all(w in p for w in ("kind=provider", "arch=x86_64", "target=vercel", "systemd=no", "guest_firewall=no",
                                   "keep_awake=yes", "idle_stop=15")), p)
        # the transport's checks: from the record alone (no credentials in `target`)
        args = type("A", (), {"run_dir": box.rd, "vm": "box"})()
        ep = transport.endpoint(box.s)
        w = hooks.connect_wrapper(remote, args, ep)
        check("the connection's check, from the record: --id IDENTITY --check N tunnel.py check --sock S --sandbox NAME",
              w[:2] == ("--id", rec["instance"]) and w[2] == "--check" and int(w[3]) == len(w) - 4
              and w[4] == TUNNEL and w[5] == "check" and w[6:] == ("--sock", ep["proxy"][3], "--sandbox", "box"), w)
        proxy, chk, tid = hooks.tunnel(remote, args, ep)
        check("the vault's binding: the tunnel, its check (the same program), the identity", proxy == ep["proxy"]
              and chk[0] == proxy[0] and chk[1] == "check" and tid == rec["instance"])
        ep2 = dict(ep, host="other")
        check("...a record of another sandbox: refused", raises(hooks.connect_wrapper, remote, args, ep2))
        out = subprocess.run([sys.executable, os.path.join(LAB, "lib", "remote.py"), "target", "--vm", "box", "--run-dir",
                              box.rd, "--user", "cua", "--transport", "vercel", "--setting", "VERCEL_SANDBOX=box"],
                             capture_output=True, env=dict(os.environ, **CREDS), timeout=60)
        txt = out.stdout.decode(errors="replace") + out.stderr.decode(errors="replace")
        check("remote.py target (run with the credentials in its environment): the ProxyCommand carries none of them",
              out.returncode == 0 and "tunnel.py relay" in txt and "proxywrap.py --id" in txt
              and TOKEN not in txt and TEAM not in txt and PROJECT not in txt, txt[-400:])
        # its allowlist's events
        list_events.changes(check, remote, hooks, box.s, vc.widens, functools.partial(vc.policy_for, exact=True))
        rc, said = list_events.hook("vercel", "net_list remove --exact example.com")
        check("net remove --exact: said to the adapter too", "ASKED allow --vm box --remove --exact example.com\n" in said, said)
        rc, said = list_events.hook("vercel", "net_egress off", failed="Vercel's API didn't answer")
        check("net egress that failed: nothing claimed of the policy (Vercel may have taken it), where to see it said, and the "
              "setting left", rc == 1 and "net egress off failed (above). EGRESS in config/vms/box.env wasn't changed; what's in "
              "force: metacomputer --vm box net status" in said and "nothing else" not in said and "SET" not in said, said)
        list_events.hints(check, "vercel")
        rc, said = list_events.hook("vercel", "vm_billing", {"plan": "hobby"})
        check("vm create on Hobby: the command that starts a new session names the computer being made", rc == 0
              and "metacomputer --vm box2 start starts a new one" in said, said)
        # delete
        a.states["box"] = remote.read_state(box.rd)
        hooks.delete(remote, box.s, a, box.rd, remote.read_state(box.rd), None)
        check("delete: the sandbox gone, the record says so", "box" not in st.sandboxes and remote.read_state(box.rd).get("deleted")
              and not remote.read_state(box.rd).get("instance"))
    finally:
        hooks.API_FACTORY = hooks.BROKER_FACTORY = None
        bk.ask = real_ask
        remote.CREDS.clear()


# --- the broker and tunnel.py -------------------------------------------------------------------------------------
class RelayAPI:
    """What the broker asks of Vercel, in memory: one sandbox; each relay echoes what it's given, as base64 lines."""

    def __init__(self, created=1795630000000, status="running", plan_cap=None):
        self.created, self.status = created, status
        self.session = {"id": "sbx_" + "1" * 24, "status": status, "startedAt": int(time.time() * 1000) - 840000,
                        "timeout": 900000}
        self.cmds, self.extended, self.resumed, self.kills = {}, [], 0, []
        self.cap_ms = plan_cap

    def scrub(self, t, cap=300):
        return str(t)[:cap]

    def sandbox(self, name, resume=False):
        if resume:
            self.resumed += 1
        self.session["status"] = self.status
        return {"sandbox": {"name": name, "createdAt": self.created, "tags": {"metacomputer": "box", "mcop": OP}},
                "session": dict(self.session)}

    def start(self, sid, argv, stdin=False, sudo=False):
        cid = "cmd_" + "%024d" % (len(self.cmds) + 1)
        self.cmds[cid] = {"argv": argv, "q": [], "cond": threading.Condition(), "closed": False, "off": 0, "sudo": sudo}
        return cid

    def write(self, sid, cid, data, off, close=False):
        c = self.cmds[cid]
        with c["cond"]:
            assert off == c["off"], (off, c["off"])
            c["off"] += len(data)
            if data:
                c["q"].append(data)
            c["closed"] = c["closed"] or close
            c["cond"].notify_all()

    def logs(self, sid, cid, timeout=60):
        c = self.cmds[cid]
        while True:
            with c["cond"]:
                while not c["q"] and not c["closed"]:
                    c["cond"].wait(5)
                if not c["q"] and c["closed"]:
                    return
                d = c["q"].pop(0)
            line = base64.b64encode(d).decode() + "\n"
            for i in range(0, len(line), 7000):          # Vercel splits its output stream anywhere
                yield "stdout", line[i:i + 7000]

    def kill(self, sid, cid, sig=15):
        self.kills.append(cid)

    def extend(self, sid, ms):
        if self.cap_ms and self.session["timeout"] + ms > self.cap_ms:
            raise AdapterError("Vercel refused extending its session: 400 sandbox_timeout_invalid: would exceed")
        self.extended.append(ms)
        self.session["timeout"] += ms
        return dict(self.session)


def tunnel_run(op, sock, sandbox, data=b"", timeout=30):
    return subprocess.run([TUNNEL, op, "--sock", sock, "--sandbox", sandbox], input=data, capture_output=True,
                          timeout=timeout, env={"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/")})


def broker():
    print("\nthe broker, with a stand-in API, and tunnel.py as a program")
    d = f"/tmp/mcomp-{os.getuid()}-vtest{os.getpid()}"
    sock = os.path.join(d, "b.sock")
    api = RelayAPI()
    b = bk.Broker(api, {"vm": "box", "sandbox": "box", "iid": f"box-{api.created}", "op": OP, "sock": sock,
                        "idle_min": 15, "cap_min": 45})
    th = threading.Thread(target=b.serve, daemon=True)
    th.start()
    for _ in range(50):
        if os.path.exists(sock):
            break
        time.sleep(0.05)
    try:
        st = os.stat(d)
        check("its socket: 0600, in a 0700 folder of this account's", oct(st.st_mode & 0o777) == "0o700"
              and oct(os.stat(sock).st_mode & 0o777) == "0o600" and st.st_uid == os.getuid())
        r = tunnel_run("check", sock, "box")
        check("tunnel.py check: the sandbox's identity as Vercel has it now (for lib/proxywrap.py --check)",
              r.returncode == 0 and json.loads(r.stdout)["id"] == f"box-{api.created}", r)
        payload = os.urandom(300000) + bytes(range(256)) * 50
        r = tunnel_run("relay", sock, "box", payload)
        cmd = list(api.cmds.values())[-1]
        check("a connection: every byte both ways, binary-safe (base64 lines back, split anywhere)",
              r.returncode == 0 and r.stdout == payload, (r.returncode, len(r.stdout), r.stderr[-200:]))
        check("...the relay run as the API's own account (no sudo), python3 on the guest's relay",
              cmd["argv"] == ["python3", "/opt/metacomputer/vercel/relay"] and not cmd["sudo"])
        check("...its standard input written in order at its offsets, then closed", cmd["closed"] and cmd["off"] == len(payload))
        check("...tunnel.py got no credential in its arguments or environment (it has none to get)",
              "VERCEL" not in json.dumps([TUNNEL]) and TOKEN not in open(TUNNEL).read())
        r = tunnel_run("relay", sock, "other")
        check("another sandbox's connection: refused", r.returncode == 1 and b"carries box only" in r.stderr, r.stderr)
        api.created += 5
        b._cache = (0.0, None)          # (it reads Vercel again at most 3 s apart; proxywrap's check is always fresh)
        r = tunnel_run("relay", sock, "box")
        check("a sandbox of that name made again: no connection", r.returncode == 1 and b"isn't the computer's own" in r.stderr, r.stderr)
        r = tunnel_run("check", sock, "box")
        check("...and the check names another identity (lib/proxywrap.py refuses it)", json.loads(r.stdout)["id"] != b.iid)
        api.created -= 5
        api.status = "stopped"
        b._cache = (0.0, None)
        r = tunnel_run("relay", sock, "box")
        check("a stopped computer: refused, saying start; never started (no resume)", r.returncode == 1
              and b"metacomputer --vm box start" in r.stderr and api.resumed == 0, r.stderr)
        api.status = "running"
        b._cache = (0.0, None)
        # the idle stop
        b.relays.clear()
        check("no connection open: the session isn't extended", b.tick() and not api.extended)
        b.relays[99] = ("sbx", "cmd")
        check("a connection open, 1 minute left: extended back to IDLE_STOP ahead (whole minutes)", b.tick()
              and api.extended and api.extended[-1] in (14 * 60000, 15 * 60000), api.extended)
        n = len(api.extended)
        check("...not again while enough is left", b.tick() and len(api.extended) == n)
        api2 = RelayAPI(plan_cap=45 * 60000)
        api2.session["timeout"] = 44 * 60000
        api2.session["startedAt"] = int(time.time() * 1000) - 43 * 60000
        b2 = bk.Broker(api2, {"vm": "box", "sandbox": "box", "iid": f"box-{api2.created}", "op": OP, "sock": sock + "2",
                              "idle_min": 15, "cap_min": 45})
        b2.relays[1] = ("s", "c")
        b2.tick()
        check("...up to the plan's cap, then no more (it ends there, in use or not)", api2.extended == [60000] and not b2.capped
              or b2.capped, (api2.extended, b2.capped))
        b2.tick()
        check("...at the cap: said once, nothing more asked", b2.capped)
        b.relays.clear()
        api.status = "stopped"
        check("its session ended and nothing open: the broker ends", b.tick() is False)
        api.status = "running"
        check("quit", bk.ask(sock, {"op": "quit"}) == {"ok": True})
        th.join(5)
        check("...it ended, its socket removed", not th.is_alive() and not os.path.exists(sock))
        p = subprocess.run([sys.executable, os.path.join(LAB, "providers", "vercel", "broker.py"), "serve"], input=b"{}",
                           capture_output=True, cwd="/", timeout=30)
        check("broker.py: settings that aren't complete: nothing started (exit 2)", p.returncode == 2, p.stderr[-300:])
    finally:
        b.stopping.set()
        shutil.rmtree(d, ignore_errors=True)


# --- the review's findings (audits/codex-vercel.md): each scenario is a behaviour, never a string ------------------
NFT_STANDIN = r"""#!PY
# A stand-in for nft: the inet tables in a JSON file, each a list of its rules; `nft -f` applies its whole script or
# nothing (a transaction), and every call is logged with whether the agent port's rule is in force after it.
import json, os, re, sys
st_f, log_f = os.environ["NFT_STATE"], os.environ["NFT_LOG"]
st = json.load(open(st_f)) if os.path.exists(st_f) else {}
RULE = "tcp dport 23456 meta skuid != 0"
def in_force(t):
    rules = t.get("inet metacomputer_vercel")
    return rules is not None and sum(1 for r in rules if RULE in r and "reject" in r) >= 1
def log(argv, rc):
    with open(log_f, "a") as f:
        f.write(json.dumps({"argv": argv, "rc": rc, "in_force": in_force(st),
                            "rules": len(st.get("inet metacomputer_vercel") or [])}) + "\n")
argv = sys.argv[1:]
def done(rc):
    log(argv, rc); sys.exit(rc)
if argv[:1] == ["-f"]:
    text = sys.stdin.read() if argv[1:] == ["-"] else open(argv[1]).read()
    if os.environ.get("NFT_FAIL") == "1":
        print("Error: Could not process rule: Operation not supported", file=sys.stderr); done(1)
    work = json.loads(json.dumps(st)); i = 0
    toks = re.finditer(r"(delete|flush)\s+table\s+inet\s+(\S+)|(?:add\s+)?table\s+inet\s+([A-Za-z0-9_]+)\s*(\{)?", text)
    pos = 0
    while True:
        m = re.compile(r"(delete|flush)\s+table\s+inet\s+(\S+)|(?:add\s+)?table\s+inet\s+([A-Za-z0-9_]+)\s*(\{)?").search(text, pos)
        if not m:
            break
        if m.group(1):
            key = "inet " + m.group(2)
            if key not in work:
                print("Error: No such file or directory", file=sys.stderr); done(1)
            if m.group(1) == "delete":
                del work[key]
            else:
                work[key] = []
            pos = m.end(); continue
        key = "inet " + m.group(3)
        work.setdefault(key, [])
        if m.group(4):
            depth, j = 1, m.end()
            while depth and j < len(text):
                depth += {"{": 1, "}": -1}.get(text[j], 0); j += 1
            body = text[m.end():j - 1]
            work[key] += [ln.strip() for ln in body.splitlines() if "dport" in ln]   # chains merge; rules append
            pos = j
        else:
            pos = m.end()
    st.clear(); st.update(work)
    json.dump(st, open(st_f, "w")); done(0)
if argv[:2] == ["delete", "table"]:
    key = " ".join(argv[2:4])
    if key not in st:
        done(1)
    del st[key]; json.dump(st, open(st_f, "w")); done(0)
if argv[:2] == ["list", "table"]:
    key = " ".join(argv[2:4])
    if key not in st:
        done(1)
    print("table %s {\n\tchain output {\n\t\ttype filter hook output priority filter; policy accept;" % key)
    for r in st[key]:
        print("\t\t" + r.replace(" counter ", " counter packets 0 bytes 0 "))
    print("\t}\n}"); done(0)
done(0)
"""
PROC_STANDIN = r"""#!PY
# ps, kill, pkill, pgrep and id over one process table in a JSON file (pid, uid, user, comm): each call logged; kill and
# pkill take processes out of it, as the real ones end them.
import json, os, sys
tab_f, me = os.environ["PROC_TABLE"], os.path.basename(sys.argv[0])
procs = json.load(open(tab_f))
argv = sys.argv[1:]
with open(os.environ["PROC_LOG"], "a") as f:
    f.write(me + " " + " ".join(argv) + "\n")
def save():
    json.dump(procs, open(tab_f, "w"))
USERS = {"root": 0, "ubuntu": 1000, "cua": 1001, "cuaadmin": 1002, "mcfill": 998, "mcproxy": 997, "nobody": 65534}
if me == "id":
    print(USERS[argv[-1]] if argv[-1] in USERS else os.getuid()); sys.exit(0 if argv[-1] in USERS else 1)
if me == "ps":
    for p in procs:
        print("%7d %6d" % (p["pid"], p["uid"]))
    sys.exit(0)
if me == "kill":
    pids = [int(x) for x in argv if x.isdigit()]
    procs[:] = [p for p in procs if p["pid"] not in pids]; save(); sys.exit(0)
def match(p):
    if "-x" in argv:
        return p["comm"] == argv[-1]
    if "-u" in argv:
        u = argv[argv.index("-u") + 1]
        return p["user"] == u or str(p["uid"]) == u
    return False
hit = [p for p in procs if match(p)]
if me == "pkill":
    procs[:] = [p for p in procs if p not in hit]; save()
sys.exit(0 if hit else 1)
"""
# The accounts as a Vercel sandbox has them after the setup: Vercel's `ubuntu` (its API, PID 1 too), the desktop's and
# the maintenance account (useradd: 1001, 1002), the vault's (useradd --system: below 1000), nobody.
GETENT_STANDIN = r"""#!/bin/bash
[ "$1" = passwd ] || exit 2
printf '%s\n' root:x:0:0::/root:/bin/bash ubuntu:x:1000:1000::/vercel:/bin/bash cua:x:1001:1001::/nonexistent:/bin/bash \
  cuaadmin:x:1002:1002::/nonexistent:/bin/bash mcfill:x:998:998::/nonexistent:/usr/sbin/nologin \
  mcproxy:x:997:997::/nonexistent:/usr/sbin/nologin nobody:x:65534:65534::/:/sbin/nologin
"""
# A sandbox's processes while the desktop runs: Vercel's (PID 1 and its API's commands, as ubuntu), root's (the boot
# itself, sshd), the desktop's, a maintenance session, the vault's fill and proxy sessions, nobody's, and one of a uid
# no account has (a user namespace's).
PROCESSES = [{"pid": 1, "uid": 1000, "user": "ubuntu", "comm": "sandbox-init"},
             {"pid": 40, "uid": 1000, "user": "ubuntu", "comm": "bash"},
             {"pid": 41, "uid": 0, "user": "root", "comm": "bash"},
             {"pid": 50, "uid": 0, "user": "root", "comm": "sshd"},
             {"pid": 60, "uid": 1001, "user": "cua", "comm": "firefox"},
             {"pid": 61, "uid": 1001, "user": "cua", "comm": "xfce4-session"},
             {"pid": 70, "uid": 1002, "user": "cuaadmin", "comm": "bash"},
             {"pid": 80, "uid": 998, "user": "mcfill", "comm": "secret-fill"},
             {"pid": 81, "uid": 997, "user": "mcproxy", "comm": "sshd"},
             {"pid": 90, "uid": 65534, "user": "nobody", "comm": "sleep"},
             {"pid": 95, "uid": 101000, "user": "", "comm": "python3"}]


def boot_firewall_part():
    """The boot script's first part (its agent-port block), from "# 1." to "# 2.": what runs before anything else."""
    text = open(os.path.join(GUEST, "rootfs/opt/metacomputer/vercel/boot")).read()
    a = text.index("# 1. Vercel's agent port")
    b = text.index("# 2. The hostname")
    return text[a:b]


def run_firewall(td, fail=False):
    """The boot's firewall part under stand-ins: (exit code, output, nft's log entries, the process calls)."""
    bin_ = os.path.join(td, "bin")
    os.makedirs(bin_, exist_ok=True)
    proc = PROC_STANDIN.replace("#!PY", "#!" + sys.executable, 1)
    for name, body in (("nft", NFT_STANDIN.replace("#!PY", "#!" + sys.executable, 1)), ("pkill", proc), ("pgrep", proc),
                       ("ps", proc), ("kill", proc), ("id", proc), ("getent", GETENT_STANDIN)):
        with open(os.path.join(bin_, name), "w") as f:
            f.write(body)
        os.chmod(os.path.join(bin_, name), 0o755)
    # kill is a bash builtin: a function puts the stand-in in its place, so no signal ever reaches this machine's processes.
    script = ('say() { echo "SAY $*"; }\nfail() { echo "FAIL $*"; exit 1; }\nkill() { "%s/kill" "$@"; }\nset -u\n' % bin_
              + boot_firewall_part() + '\necho PART-DONE\n')
    env = {"PATH": bin_ + ":/usr/bin:/bin", "NFT_STATE": os.path.join(td, "nft.json"), "NFT_LOG": os.path.join(td, "nft.log"),
           "PROC_LOG": os.path.join(td, "proc.log"), "NFT_FAIL": "1" if fail else "0", "HOME": td,
           "PROC_TABLE": os.path.join(td, "procs.json")}
    json.dump(PROCESSES, open(env["PROC_TABLE"], "w"))
    for f in ("nft.log", "proc.log"):
        open(os.path.join(td, f), "w").close()
    r = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, env=env, timeout=60)
    nlog = [json.loads(x) for x in open(env["NFT_LOG"]) if x.strip()]
    plog = [x.strip() for x in open(env["PROC_LOG"]) if x.strip()]
    return r.returncode, r.stdout + r.stderr, nlog, plog


def review_firewall(td):
    print("\nthe agent port's rule, run as the boot runs it, under a stand-in nft (review B)")
    d = os.path.join(td, "fw")
    os.makedirs(d)
    rc, out, nlog, plog = run_firewall(d)
    check("a first boot: the rule in force, once, and the boot goes on", rc == 0 and "PART-DONE" in out and nlog
          and nlog[-1]["in_force"] and nlog[-1]["rules"] == 1, (rc, out[-300:], nlog))
    lapses = []
    for i in range(3):
        rc, out, nlog, plog = run_firewall(d)
        lapses += [x for x in nlog if not x["in_force"]]
        ok = rc == 0 and nlog and nlog[-1]["in_force"] and nlog[-1]["rules"] == 1
    check("boot again (desktop-restart, a second start): the rule in force before, during and after every nft call "
          "(replaced in one transaction, never deleted first), and still one rule", not lapses and ok, (lapses, nlog))
    rc, out, nlog, plog = run_firewall(d, fail=True)
    check("nft refusing the new rule while one is in force: the one in force stays, at every step",
          all(x["in_force"] for x in nlog) and nlog and nlog[-1]["in_force"], nlog)
    d2 = os.path.join(td, "fw2")
    os.makedirs(d2)
    rc, out, nlog, plog = run_firewall(d2, fail=True)
    left = json.load(open(os.path.join(d2, "procs.json")))
    check("nft refusing it with none in force: the boot stops", rc != 0 and "PART-DONE" not in out, (rc, out[-200:]))
    check("...and every process whose uid isn't root's or Vercel's own (ubuntu) is ended: the desktop's, the "
          "maintenance account's, the vault's system accounts (below uid 1000), nobody's, a uid no account has",
          {p["uid"] for p in left} <= {0, 1000} and {1, 40, 41} <= {p["pid"] for p in left}, left)
    check("...and sshd", not [p for p in left if p["comm"] == "sshd"], left)


def review_cleanup():
    print("\ndelete, interrupted and tried again (review C, snapshots)")
    st = Stand()
    st.orphans = False                  # the worst case: Vercel deletes nothing of it by itself
    with tempfile.TemporaryDirectory(prefix="mcvt.") as td:
        box = Box(td)
        a, made_out = made(st)
        a.computers["box"] = box.s
        rec = {"instance": made_out["instance"], "op": OP, "provider": "vercel"}
        remote.write_state(box.rd, rec)
        a.states["box"] = rec
        a.sleep("box")
        a.wake("box")
        ck = a.snapshot("box", "ck")
        rec = dict(remote.read_state(box.rd), checkpoints={"ck": [ck["version"]]})
        remote.write_state(box.rd, rec)
        a.states["box"] = rec
        a.wake("box")
        a.sleep("box")
        made_snaps = {k for k, v in st.snapshots.items() if v["status"] == "created"}
        st.fail_calls[("DELETE", "/v2/sandboxes/snapshots/")] = 5      # every try of the first snapshot's delete
        hooks.API_FACTORY = lambda creds: api_on(st)
        try:
            e = raises(hooks.delete, remote, box.s, a, box.rd, remote.read_state(box.rd), None)
            check("the first delete is cut off after the sandbox went (a snapshot's delete never answered): it fails, "
                  "and the record stays", e is not None and "box" not in st.sandboxes
                  and remote.read_state(box.rd).get("instance"), e)
            rec2 = remote.read_state(box.rd)
            a.states["box"] = rec2
            e2 = raises(hooks.delete, remote, box.s, a, box.rd, rec2, None)
            left = {k for k in made_snaps if st.snapshots[k]["status"] == "created"}
            check("tried again: every snapshot it had is deleted (journaled in the record before anything was deleted; "
                  "Vercel's listing shows none once the sandbox is gone)", e2 is None and not left
                  and remote.read_state(box.rd).get("deleted"), (e2, left))
        finally:
            hooks.API_FACTORY = None
    st = Stand()
    st.orphans = False
    with tempfile.TemporaryDirectory(prefix="mcvt.") as td:
        box = Box(td)
        a, made_out = made(st)
        a.computers["box"] = box.s
        a.SNAPSHOT_GONE_S = 0
        rec = {"instance": made_out["instance"], "op": OP, "provider": "vercel"}
        remote.write_state(box.rd, rec)
        a.states["box"] = rec
        a.sleep("box")
        a.wake("box")
        a.sleep("box")
        stuck = st.sandboxes["box"]["sandbox"]["currentSnapshotId"]
        st.stuck.add(stuck)
        e = raises(hooks.delete, remote, box.s, a, box.rd, remote.read_state(box.rd), None)
        check("a snapshot that stays created after its delete: refused, naming it", e is not None and stuck in e, e)
        for _ in range(2):
            rec2 = remote.read_state(box.rd)
            a.states["box"] = rec2
            e2 = raises(hooks.delete, remote, box.s, a, box.rd, rec2, None)
        check("...and every try after says so (never 'nothing left' while it's there), the record kept",
              e2 is not None and stuck in e2 and not remote.read_state(box.rd).get("deleted"), e2)
        st.stuck.clear()
        rec2 = remote.read_state(box.rd)
        a.states["box"] = rec2
        e3 = raises(hooks.delete, remote, box.s, a, box.rd, rec2, None)
        check("...once Vercel deletes it, the next try ends it all", e3 is None and st.snapshots[stuck]["status"] == "deleted"
              and remote.read_state(box.rd).get("deleted"), e3)


def review_lost_launch():
    print("\na launch whose answer was lost, not visible at once (review C, launches)")
    for hk in ("abort", "delete"):
        st = Stand()
        with tempfile.TemporaryDirectory(prefix="mcvt.") as td:
            box = Box(td)
            a = vc.Vercel({"box": box.s}, {}, api=api_on(st))
            hooks.LOST_GAP_S = 0.01
            hooks.VISIBILITY_WINDOW_S = 0.2
            st.lose_create = True
            raises(hooks.create, remote, box.s, a, box.rd, {}, OP)
            st.lose_create = False
            st.hidden["box"] = 3            # the next three lookups don't show it yet
            rec = remote.read_state(box.rd)
            if hk == "abort":
                e = raises(hooks.abort, remote, box.s, a, box.rd, rec, OP, False)
            else:
                e = raises(hooks.delete, remote, box.s, a, box.rd, rec, None)
            check(f"{hk}: looks again until it shows (within Vercel's delay), then deletes it: never 'nothing was made' "
                  "while it may still appear", e is None and "box" not in st.sandboxes, (e, list(st.sandboxes)))
    for hk in ("abort", "delete", "create"):
        st = Stand()
        with tempfile.TemporaryDirectory(prefix="mcvt.") as td:
            box = Box(td)
            a = vc.Vercel({"box": box.s}, {}, api=api_on(st))
            hooks.LOST_GAP_S = 0.01
            hooks.VISIBILITY_WINDOW_S = 0.2
            st.lose_create = True
            raises(hooks.create, remote, box.s, a, box.rd, {}, OP)
            st.lose_create = False
            rec = dict(remote.read_state(box.rd), launch_t=time.time() - 3 * 3600)     # a journal hours old
            remote.write_state(box.rd, rec)
            st.hidden["box"] = 2            # the next two lookups don't show it, the third does
            if hk == "abort":
                e = raises(hooks.abort, remote, box.s, a, box.rd, rec, OP, False)
            elif hk == "delete":
                e = raises(hooks.delete, remote, box.s, a, box.rd, rec, None)
            else:
                real_broker, hooks.start_broker = hooks.start_broker, lambda *x, **k: None    # the broker: not this check's
                try:
                    e = raises(hooks.create, remote, box.s, a, box.rd, rec, "a" * 32)
                finally:
                    hooks.start_broker = real_broker
            ours = [x for x in st.sandboxes.values() if x["sandbox"]["tags"].get("mcop") == OP]
            check(f"{hk}, a journal hours old and a lookup briefly empty: the window counts from this attempt's first "
                  "empty lookup, so the sandbox is found, adopted and deleted, never forgotten", e is None and not ours
                  and (hk != "create" or st.sandboxes["box"]["sandbox"]["tags"]["mcop"] == "a" * 32), (e, list(st.sandboxes)))
    st = Stand()
    with tempfile.TemporaryDirectory(prefix="mcvt.") as td:
        box = Box(td)
        a = vc.Vercel({"box": box.s}, {}, api=api_on(st))
        remote.CREDS.update(CREDS)          # (cleared below)
        remote.write_state(box.rd, {"provider": "vercel", "launching": OP, "launch_t": time.time(),
                                    "made_in": {"VERCEL_TEAM_ID": TEAM, "VERCEL_PROJECT_ID": PROJECT}})
        st.fail_calls[("GET", "/v2/sandboxes/box")] = 99
        e = raises(hooks.abort, remote, box.s, a, box.rd, remote.read_state(box.rd), OP, False)
        check("...Vercel not answering the lookups: refused, the journal kept (never success)", e is not None
              and remote.read_state(box.rd).get("launching") == OP, e)
        st.fail_calls.clear()
        e = raises(hooks.abort, remote, box.s, a, box.rd, remote.read_state(box.rd), OP, False)
        check("...a launch that never shows over the whole window: then nothing was made, and said so", e is None
              and not remote.read_state(box.rd).get("launching") and remote.read_state(box.rd).get("aborted"), e)
        remote.CREDS.clear()


def review_delete_owner():
    print("\ndelete owns only what _live owns (review C, the operation's tag)")
    st = Stand()
    a, out = made(st)
    st.sandboxes["box"]["sandbox"]["tags"]["mcop"] = "f" * 32
    e = raises(a.delete, "box")
    check("a sandbox of that name and time with another operation's tag: delete refuses, as wake does, and it stays",
          e is not None and "box" in st.sandboxes and raises(a.wake, "box") is not None, e)
    st.sandboxes["box"]["sandbox"]["tags"]["mcop"] = OP
    st.sandboxes["box"]["sandbox"]["tags"]["metacomputer"] = "other"
    check("...another computer's tag: refused too", raises(a.delete, "box") is not None and "box" in st.sandboxes)


def unclear_answers():
    print("\nan answer that isn't about what was asked")
    st = Stand()
    a = api_on(st)
    snap = "snap_" + "1" * 24
    for what, look, path, bodies in (
            ("sandbox", lambda: a.sandbox("box"), "/v2/sandboxes/box", ({}, {"sandbox": None}, {"sandbox": []})),
            ("snapshot", lambda: a.get_snapshot(snap), "/v2/sandboxes/snapshots/", ({}, {"snapshot": None}, {"snapshot": "x"}))):
        said = []
        for body in bodies:
            st.fail_next[("GET", path)] = (200, body)
            said.append(raises(look, kind=AdapterError))
        check(f"a {what} asked for, and an answer without it: an error, never 'there's none' (only a 404 says that)",
              all(said) and not any(w.startswith("WRONG") for w in said) and look() is None, said)
    with tempfile.TemporaryDirectory(prefix="mcvt.") as td:
        box = Box(td)
        a, out = made(st)
        a.computers["box"] = box.s
        rec = {"instance": out["instance"], "op": OP, "provider": "vercel"}
        remote.write_state(box.rd, rec)
        a.states["box"] = rec
        st.fail_next[("GET", "/v2/sandboxes/box")] = (200, {})
        e = raises(hooks.delete, remote, box.s, a, box.rd, rec, A())
        check("...so a delete that gets one deletes nothing and keeps the record", e is not None and "box" in st.sandboxes
              and remote.read_state(box.rd) == rec, (e, remote.read_state(box.rd)))
        a.sleep("box")
        snap = st.sandboxes["box"]["sandbox"]["currentSnapshotId"]
        st.orphans = False
        st.stuck.add(snap)
        st.snapshots[snap]["status"] = "pending"
        a.SNAPSHOT_GONE_S = 0
        e = raises(hooks.delete, remote, box.s, a, box.rd, rec, A())
        check("...and a snapshot is gone only once Vercel has none, or says deleted or failed: in any other state it's "
              "named, and the record stays", e is not None and snap in e
              and remote.read_state(box.rd).get("snapshots_to_delete") == [snap], (e, remote.read_state(box.rd)))


def whose_project():
    """A sandbox that isn't found is gone only in the project it was made in: in another one it may run, and bill."""
    print("\nwith another team's or project's credentials")
    where = {"VERCEL_TEAM_ID": TEAM, "VERCEL_PROJECT_ID": PROJECT}
    others = {"VERCEL_TEAM_ID": "team_" + "n" * 24, "VERCEL_PROJECT_ID": "prj_" + "q" * 28}
    kept = {k: getattr(hooks, k) for k in ("API_FACTORY", "start_broker", "LOST_GAP_S", "VISIBILITY_WINDOW_S")}
    real_ask, bk.ask = bk.ask, lambda sock, req, timeout=5.0: None
    hooks.start_broker, hooks.LOST_GAP_S, hooks.VISIBILITY_WINDOW_S = lambda *a, **k: "started", 0.01, 0.05

    def use(stand, **creds):
        remote.CREDS.clear()
        remote.CREDS.update(CREDS, **creds)
        hooks.API_FACTORY = lambda c: api_on(stand)

    def run(fn, s, **kw):
        """(what it returned, its standard output, its standard error, the refusal it raised or "")."""
        out, err, rc, why = io.StringIO(), io.StringIO(), None, ""
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = fn(s, A(**kw))
            except (remote.Refused, AdapterError) as e:
                why = str(e) or type(e).__name__
            except Exception as e:      # noqa: BLE001
                why = f"WRONG {type(e).__name__}: {e}"
        return rc, out.getvalue(), err.getvalue(), why

    def cant_tell(why):
        return all(w in why for w in ("with these credentials", "vm delete box --checked-provider", "own terminal"))
    try:
        with tempfile.TemporaryDirectory(prefix="mcvt.") as td:
            box, st, journals = Box(td), Stand(), []
            real_route = st.route
            st.route = lambda m, path, q, d: (journals.append(remote.read_state(box.rd))
                                              if (m, path) == ("POST", "/v3/sandboxes") else None,
                                              real_route(m, path, q, d))[1]
            use(st)
            rc, _o, _e, why = run(remote.cmd_create, box.s, op=OP)
            rec = remote.read_state(box.rd)
            check("the team and the project a sandbox is made in are in its journal before it's made, and in its record; "
                  "the token isn't", rc == 0 and [j.get("made_in") for j in journals] == [where]
                  and rec.get("made_in") == where and TOKEN not in json.dumps(rec), (why, journals, rec))
            for k, v in others.items():
                nobody = Stand(project=others["VERCEL_PROJECT_ID"])
                use(nobody, **{k: v})
                for what, fn, kw in (("vm delete", remote.cmd_delete, {"network_too": True}),
                                     ("vm delete --checked-provider", remote.cmd_delete, {"checked_provider": True}),
                                     ("start", remote.cmd_wake, {}), ("stop", remote.cmd_sleep, {}),
                                     ("status", remote.cmd_status, {}), ("net egress", remote.cmd_egress, {"set": "off"}),
                                     ("a command in it", remote.provider_command, {"cmd": "exec", "argv": ["true"]}),
                                     ("a failed build's clean-up", remote.cmd_abort, {"op": OP})):
                    rc, out, _e, why = run(fn, box.s, **kw)
                    check(f"{what} with another {k}: refused before Vercel is asked anything, naming it and what it was",
                          rc is None and f"{k}={where[k]}" in why and v not in why and not out and not nobody.log
                          and remote.read_state(box.rd) == rec, (rc, out, why, nobody.log))
                check(f"...its state is unknown with another {k}, never absent",
                      run(remote.cmd_state, box.s)[1].strip() == "unknown" and not nobody.log)
            check("...and the sandbox still runs", st.sandboxes["box"]["session"]["status"] == "running")
            # Made there and gone: believed from the same team and project.
            use(st)
            st.sandboxes.clear()
            rc, _o, _e, why = run(remote.cmd_delete, box.s)
            check("a sandbox deleted by hand, asked in the project it was made in: vm delete finishes", rc == 0
                  and not remote.read_state(box.rd).get("instance"), (rc, why))

        # A record from before the project was kept, asked in another one: a missing record of it is no match.
        with tempfile.TemporaryDirectory(prefix="mcvt.") as td:
            box, st, other = Box(td), Stand(), Stand(project=others["VERCEL_PROJECT_ID"])
            use(st)
            run(remote.cmd_create, box.s, op=OP)
            rec = {k: v for k, v in remote.read_state(box.rd).items() if k != "made_in"}
            remote.write_state(box.rd, rec)
            use(other, VERCEL_PROJECT_ID=other.project)
            for what, fn in (("vm delete", remote.cmd_delete), ("start", remote.cmd_wake), ("stop", remote.cmd_sleep)):
                rc, out, _e, why = run(fn, box.s)
                check(f"an older record, {what} in another project: not found isn't gone. Refused, saying how to go on, and "
                      "the record stays", rc is None and cant_tell(why) and "absent" not in out
                      and remote.read_state(box.rd) == rec, (rc, out, why))
            rc, out, _e, why = run(remote.cmd_status, box.s)
            got = json.loads(out) if out.startswith("{") else {}
            check("...its status is unknown, with why", got.get("state") == "unknown"
                  and "with these credentials" in str(got.get("note")), (out, why))
            check("...and the sandbox still runs", st.sandboxes["box"]["session"]["status"] == "running")
            rc, _o, err, why = run(remote.cmd_delete, box.s, checked_provider=True)
            left = remote.read_state(box.rd)
            check("...vm delete --checked-provider lets go of it here only, and says what to do if it was there after all",
                  rc == 0 and "box" in st.sandboxes and not [c for c in other.log if c["method"] != "GET"]
                  and not left.get("instance") and "delete it at Vercel" in err, (rc, why, err, left))

        # A launch whose answer was lost, looked for in another project: nothing there says it made nothing.
        with tempfile.TemporaryDirectory(prefix="mcvt.") as td:
            box, st, other = Box(td), Stand(), Stand(project=others["VERCEL_PROJECT_ID"])
            journal_, st.lose_create = {"provider": "vercel", "launching": OP, "launch_t": 1.0}, True
            use(st)
            run(remote.cmd_create, box.s, op=OP)
            check("a launch whose answer was lost keeps where it was sent", remote.read_state(box.rd).get("made_in") == where)
            remote.write_state(box.rd, journal_)            # as an older version's journal is
            use(other, VERCEL_PROJECT_ID=other.project)
            for what, fn, kw in (("vm create", remote.cmd_create, {"op": "b" * 32}), ("vm delete", remote.cmd_delete, {})):
                rc, _o, _e, why = run(fn, box.s, **kw)
                check(f"{what} over an older launch with no answer, in another project: refused, nothing made there and the "
                      "journal kept", rc is None and cant_tell(why) and not other.sandboxes
                      and remote.read_state(box.rd) == journal_, (rc, why, remote.read_state(box.rd)))
            check("...and the sandbox it made still runs", "box" in st.sandboxes)
    finally:
        for k, v in kept.items():
            setattr(hooks, k, v)
        bk.ask = real_ask
        remote.CREDS.clear()


def review_idle():
    print("\nthe idle stop at its smallest (review: IDLE_STOP=1)")
    for left_s, want in ((1, True), (25, True), (50, False)):
        api = RelayAPI()
        api.session["timeout"] = 60000
        api.session["startedAt"] = int(time.time() * 1000) - 60000 + left_s * 1000
        b = bk.Broker(api, {"vm": "box", "sandbox": "box", "iid": f"box-{api.created}", "op": OP, "sock": "/tmp/x.sock",
                            "idle_min": 1, "cap_min": 45})
        b.relays[1] = ("s", "c")
        b.tick()
        check(f"IDLE_STOP=1, a connection open, {left_s} s left: " + ("extended to a minute ahead or more" if want
                                                                          else "not yet (more than half of it left)"),
              bool(api.extended) == want and (not want or left_s * 1000 + api.extended[0] >= 60000), api.extended)
    for idle in (1, 2, 15, 999):
        api = RelayAPI()
        api.session["timeout"] = idle * 60000
        api.session["startedAt"] = int(time.time() * 1000) - idle * 60000 + 5000      # 5 s left
        b = bk.Broker(api, {"vm": "box", "sandbox": "box", "iid": f"box-{api.created}", "op": OP, "sock": "/tmp/x.sock",
                            "idle_min": idle, "cap_min": None})
        b.relays[1] = ("s", "c")
        b.tick()
        check(f"IDLE_STOP={idle}: 5 s left with a connection open: renewed", bool(api.extended), api.extended)
    check("...and the broker looks often enough for the smallest: at least twice within its renewal margin",
          getattr(bk, "tick_s", lambda ms: bk.TICK_S)(60000) * 2 <= 30, getattr(bk, "TICK_S", None))


def review_peer():
    print("\nthe broker's peer check (review F)")
    a_, b_ = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        check("a real connection's peer uid is read: this account's", bk.peer_uid(a_) == os.getuid(), bk.peer_uid(a_))
    finally:
        a_.close(); b_.close()
    api = RelayAPI()
    b = bk.Broker(api, {"vm": "box", "sandbox": "box", "iid": f"box-{api.created}", "op": OP, "sock": "/tmp/x.sock",
                        "idle_min": 15, "cap_min": 45})
    real = bk.peer_uid

    def asked(uid, op):
        """What a peer with this uid (None: it can't be told) gets for `op`."""
        bk.peer_uid = lambda conn: uid
        c1, c2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        c2.settimeout(10)
        t = threading.Thread(target=b.handle, args=(c1,), daemon=True)
        try:
            c2.sendall(json.dumps({"op": op, "sandbox": "box"}).encode() + b"\n")
            t.start()
            return c2.recv(4096)
        finally:
            c2.close()          # (a relay that was run ends with its connection)
            t.join(10)
            bk.peer_uid = real
    ans = asked(os.getuid() + 1, "relay")
    check("a peer of another uid: refused before its request is read, no relay run",
          b"another account" in ans and not api.cmds, ans)
    for op in ("relay", "check", "quit"):
        ans = asked(None, op)
        check(f"a peer whose uid can't be told: its {op} refused too, nothing done", b'"ok": false' in ans
              and b"account" in ans and not api.cmds and not b.stopping.is_set(), ans)
        b.stopping.clear()
        api.cmds.clear()
    if sys.platform == "darwin":
        class Conn:
            """A connection with this record of its peer (macOS's struct xucred: its version, then the uid)."""
            def __init__(self, raw):
                self.raw = raw

            def getsockopt(self, *_a):
                if self.raw is None:
                    raise OSError(57, "Socket is not connected")
                return self.raw
        rest = b"\0" * 68
        check("...the uid read from the kernel's record unsigned; a record of another version, one cut short or none: it "
              "can't be told", [bk.peer_uid(Conn(raw)) for raw in (
                  struct.pack("II", 0, 501) + rest, struct.pack("II", 0, 4294967294) + rest,
                  struct.pack("II", 1, os.getuid()) + rest, b"\0\0\0\0", None)] == [501, 4294967294, None, None, None])


def sockets(td):
    broker_sockets.who_answers(check, bk, TUNNEL, "--sandbox")
    box, api = Box(os.path.join(td, "sockets")), RelayAPI()
    broker_sockets.input_ended(check, bk.Broker(api, {"vm": "box", "sandbox": "box", "iid": f"box-{api.created}", "op": OP,
                                                      "sock": "", "idle_min": 15, "cap_min": 45}))
    a, st = vc.Vercel({"box": box.s}, {}, api=api_on(Stand())), {"instance": f"box-{api.created}", "op": OP}
    remote.CREDS.clear()
    remote.CREDS.update(CREDS)
    try:
        broker_sockets.earlier_version(
            check, remote, bk, hooks, vc.broker_paths, box.s, st,
            lambda cfg: bk.Broker(api, dict({"sandbox": "box", "idle_min": 15, "cap_min": 45}, **cfg)),
            lambda: hooks.start_broker(remote, box.s, a, st))
    finally:
        remote.CREDS.clear()


def credentials_off_env():
    print("\nthe credentials, off every other program's environment")
    for f in ("bin/metacomputer", "scripts/lib.sh", "scripts/remote-build.sh"):
        line = next(ln for ln in open(os.path.join(LAB, f)).read().splitlines() if 'do export -n "$mc_k"; done' in ln)
        check(f"{f} takes VERCEL_TOKEN, VERCEL_TEAM_ID and VERCEL_PROJECT_ID off the environment first thing",
              all(k in line.replace(";", " ").split() for k in ("VERCEL_TOKEN", "VERCEL_TEAM_ID", "VERCEL_PROJECT_ID")))
    env = dict(os.environ)
    env.update(CREDS)
    env["MCOMP_NO_DEFAULT_VM"] = "1"
    r = subprocess.run(["/bin/bash", "-c", f'. "{LAB}/scripts/lib.sh" >/dev/null 2>&1; env'], capture_output=True,
                       text=True, env=env, timeout=60)
    check("...a program scripts/lib.sh's shell starts (ssh, the hub) sees none of them",
          TOKEN not in r.stdout and "VERCEL_TEAM_ID" not in r.stdout and "VERCEL_PROJECT_ID" not in r.stdout)
    check("every message lib/remote.py prints is scrubbed of them (NoCreds)", "PROVIDER_ENV = manifests.credentials()"
          in open(os.path.join(LAB, "lib", "remote.py")).read() and "VERCEL_TOKEN" in remote.PROVIDER_ENV)


def guest():
    print("\nthe guest")
    boot = open(os.path.join(GUEST, "rootfs/opt/metacomputer/vercel/boot")).read()
    i_part, i_sshd = boot.index(boot_firewall_part()), boot.index("/usr/sbin/sshd <")
    i_desk = boot.index("/usr/bin/Xvfb")
    check("boot: its agent-port part (run as itself under a stand-in nft above) comes before sshd and the desktop start",
          i_part < i_sshd < i_desk and boot.index("flock -w 120 9") < i_part)
    check("...the new hostname, then what the stop left cleared (desktop-prepare: run whole in tests/test_guests.py) and a new X "
          "cookie, both before the X server", boot.index("127.0.1.1 $H # metacomputer-vercel")
          < boot.index('"$(/opt/metacomputer/bin/desktop-prepare "$U" "$D" 2>&1)" || fail')
          < boot.index('runuser -u "$U" -- rm -f "$XA"') < i_desk)
    check("...background programs don't keep the boot's lock or its output", boot.count("9>&-") == 3)
    conf = open(os.path.join(GUEST, "rootfs/etc/ssh/sshd_config.d/05-metacomputer-vercel.conf")).read()
    check("sshd on the sandbox's 127.0.0.1 only", [ln for ln in conf.splitlines() if ln and not ln.startswith("#")] == ["ListenAddress 127.0.0.1"])
    bs = open(os.path.join(GUEST, "bootstrap.sh")).read()
    check("bootstrap: refuses a machine that isn't a Vercel sandbox, runs the boot script, prints the host key last",
          "[ -S /run/vercel/share/init.sock ] || fail" in bs and "/opt/metacomputer/vercel/boot ||" in bs
          and bs.rstrip().splitlines()[-1].startswith('echo "HOSTKEY'))
    prov = open(os.path.join(LAB, "guests", "ubuntu", "provision", "provision.sh")).read()
    check("provision.sh: a vercel target, set up as a Sprite where they agree (nosysd), its own SSH listen settings",
          re.search(r"^  remote\|sprite\|vercel[|)]", prov, re.M)
          and re.search(r'^nosysd\(\) \{ \[ "\$TARGET" = sprite \] \|\| \[ "\$TARGET" = vercel \][^\n]*; \}$', prov, re.M)
          and "05-metacomputer-vercel.conf" in prov and 'if [ "$TARGET" = vercel ]; then vercel_ssh; fi' in prov)
    for f in ("rootfs/opt/metacomputer/vercel/boot", "bootstrap.sh", "rootfs/opt/metacomputer/vercel/relay"):
        p = os.path.join(GUEST, f)
        r1 = subprocess.run([p, "--help"], capture_output=True, text=True, timeout=10)
        r2 = subprocess.run([p, "--bogus"], capture_output=True, text=True, timeout=10)
        check(f"{f}: --help shows the usage, an option is refused (exit 2) and nothing is done",
              r1.returncode == 0 and "usage" in r1.stdout and r2.returncode == 2, (r1, r2))
    r = subprocess.run([TUNNEL, "relay", "--sock", "/tmp/x.sock"], capture_output=True, text=True, timeout=10)
    check("tunnel.py: anything but its forms is refused (exit 2)", r.returncode == 2 and "usage" in r.stderr)
    r = subprocess.run([TUNNEL, "relay", "--sock", "/tmp/mcomp-none/none.sock", "--sandbox", "box"], capture_output=True,
                       text=True, timeout=10)
    check("...a broker that isn't running is said plainly (start starts one)", r.returncode == 1
          and "isn't running" in r.stderr and "start" in r.stderr, r.stderr)
    r = subprocess.run(["/usr/bin/python3", "-c", f"import ast; ast.parse(open({TUNNEL!r}).read(), feature_version=(3, 9))"],
                       capture_output=True, text=True, timeout=30) if os.path.exists("/usr/bin/python3") else None
    check("...it parses as Python 3.9 (the vault's staged copy runs under macOS's /usr/bin/python3)",
          r is None or r.returncode == 0, r and r.stderr)


def main():
    td = tempfile.mkdtemp(prefix="mcvt.")
    try:
        transport_and_policy()
        manifest()
        api_client()
        cut_words()
        adapter()
        policy_and_sessions(td)
        journal(td)
        broker()
        for part in (lambda: review_firewall(td), review_cleanup, review_lost_launch, review_delete_owner,
                     unclear_answers, whose_project, review_idle, review_peer, lambda: sockets(td)):
            try:
                part()
            except Exception as e:      # noqa: BLE001  (a scenario that can't run is a failure, never a crash)
                check(f"a review scenario ran to its end ({getattr(part, '__name__', 'firewall')})", False,
                      f"{type(e).__name__}: {e}")
        credentials_off_env()
        guest()
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed: ' + ', '.join(FAILS)}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
