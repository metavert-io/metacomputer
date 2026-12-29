#!/usr/bin/env python3
"""Offline checks for keys made on the Mac (`metacomputer secrets mint`; SECURITY.md, "Keys made on the Mac (mint)").

No VM, no network beyond this Mac's loopback, no real account, no real key and no Keychain: a TEST build of mcomp-vault
(scripts/build-vault.sh --test) in a folder of its own, every passphrase and credential typed into a pseudo-terminal;
the vendors are a stand-in HTTP server on 127.0.0.1 that speaks IAM's Query API (checking each request's Signature
Version 4 with providers/aws/ec2.py, an implementation of its own), Cloudflare's token API and Fly's GraphQL token
mutations, and the destinations are stand-in programs that write what they get into this run's folder. Every value is
made at run time (no file in the repository holds one). Covered:
  - each adapter against its vendor's documented shape: IAM's request (POST, form-encoded, Version 2010-05-08,
    Signature Version 4: AWS's published example and agreement with ec2.py), its XML (no document type or entity),
    ListAccessKeys before CreateAccessKey, NoSuchEntity as gone; Cloudflare's body (the owner's template, a name, an
    expiry, nothing else), user and account paths, 404 as gone; Fly's app query, createLimitedAccessToken with the
    deploy profile for that one app and a Go duration, the FlyV1/Bearer header, revocation; no redirect, no endpoint
    but the vendor's (or a test build's loopback);
  - the kinds this checkout's providers make (lib/mint.py), and nothing shared naming a vendor;
  - setup, rules and revoke only at the owner's terminal (refused without one, and under an agent session); the
    adapter pinned (a changed one refused); what the vault runs it with (argv, environment, working folder);
  - rule matching and refusals: no rule, a target, a name or a destination outside it, a project, a kind not set up,
    a template that isn't the owner's; an agent widening scope (a template, a lifetime, permissions or a credential in
    its request change nothing);
  - new names only; a rotation that delivers everywhere, then deletes the old key; one that reaches only some
    destinations (the old key kept, `mint retry` finishing it); a first destination that fails (the new key deleted
    again); a vendor that can't delete the old key (said, and retried); revoke (the destinations named);
  - asking once outside the rules (capture-policy --outside-rules ask), never for a rotation; a locked vault;
  - a program that opens the socket itself: at your terminal it may ask for a rule, unless it's an agent;
  - the Python an adapter runs with: every folder and link on the way to it root's, as it's named, and the program they
    lead to the one that's stored and run (a setup stored by an earlier version too);
  - a key the vendor may have made is never forgotten: a mint cut off before its answer and then revoked, an earlier
    version's records, an answer naming another target, a kind set up again or removed while a key is being made, a revoke
    that stops halfway;
  - the admin credential and the minted values in no output, no log, no audit record, no event and no file the run
    made (but the owner's stores, which hold the minted values by design).

Run: python3 tests/test_secret_mint.py
     MCOMP_VAULT_TEST_BIN=/path/to/test-build python3 tests/test_secret_mint.py   (skip building)
"""
import datetime
import fcntl
import glob
import hashlib
import http.server
import importlib.util
import json
import os
import random
import re
import shutil
import signal
import string
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

TESTS = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(TESTS)
sys.path.insert(0, TESTS)
sys.path.insert(0, os.path.join(LAB, "lib"))
import test_secrets as ts  # noqa: E402
import userterm  # noqa: E402

TD = tempfile.mkdtemp(prefix="mmint-", dir="/tmp")       # short: Unix socket paths are limited to 104 bytes
VDIR = os.path.join(TD, "v")
PY = sys.executable
PASS = "dummy passphrase for mint 3"
results = []
UNLOCK_TEXT = []      # the unlock terminal's transcript (the owner's), scanned too
outputs = []          # every agent-visible output (scanned for values at the end)


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({str(detail)[:500]})" if detail and not cond else ""), flush=True)


def safe(name, fn):
    """A group of checks whose code may raise on a vault without what it checks: a raise counts as a failure of its own,
    never a stop (the rest still run)."""
    try:
        fn()
    except Exception as e:
        check(f"{name}: ran to its end", False, f"{type(e).__name__}: {str(e)[-300:]}")


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(LAB, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AWS = load("aws_mint", "providers/aws/mint.py")
CF = load("cf_mint", "providers/cloudflare/mint.py")
FLY = load("fly_mint", "providers/sprites/mint.py")
EC2 = load("aws_ec2", "providers/aws/ec2.py")


def rand(n, alphabet=string.ascii_letters + string.digits):
    return "".join(random.SystemRandom().choice(alphabet) for _ in range(n))


# Made here at run time: no file in the repository holds one.
AWS_ADMIN = {"access_key_id": "AK" + "IA" + rand(16, string.ascii_uppercase + string.digits),
             "secret_access_key": rand(40, string.ascii_letters + string.digits + "/+")}
CF_ADMIN = rand(40, string.ascii_letters + string.digits + "_-")
CF_ADMIN2 = rand(40, string.ascii_letters + string.digits + "_-")      # a later setup's (account-owned tokens)
# Longer than a terminal's canonical line (MAX_CANON, 1024 bytes on macOS): typed whole into the hidden prompt.
FLY_ADMIN = "FlyV1 fm2_" + rand(1490, string.ascii_letters + string.digits + "_-")
ADMIN_VALUES = [AWS_ADMIN["secret_access_key"], CF_ADMIN, CF_ADMIN2, FLY_ADMIN.split(" ", 1)[1]]
CLT_PY = "/Library/Developer/CommandLineTools/usr/bin/python3"
ACCOUNT = "".join(random.SystemRandom().choice("0123456789abcdef") for _ in range(32))
PERM = "".join(random.SystemRandom().choice("0123456789abcdef") for _ in range(32))


# --- the stand-in vendors --------------------------------------------------------------------------------------------
class Vendor:
    """IAM, Cloudflare's tokens and Fly's GraphQL, as far as the adapters use them. It keeps what it made in memory (the
    minted values among it, which the checks compare with what the destinations got); its log holds no secret."""

    def __init__(self):
        self.lock = threading.Lock()
        self.users = {"ci-deploy": [], "ci-other": [], "ci-f1": [], "ci-late": [],
                      "ci-full": ["AKIA" + "FULLKEYONE000001", "AKIA" + "FULLKEYTWO000002"]}
        self.aws = {}           # key id -> (user, secret)
        self.cf = {}            # id -> {"value", "body", "path"}
        self.fly = {}           # id -> {"value", "input"}
        self.apps = {"web-app": "myorg", "other-app": "otherorg", "prod-app": "myorg", "dev-app": "myorg"}
        self.log = []           # (vendor, action, detail): never a secret
        self.fail = set()       # "aws-delete", "cf-create", ... : the next such request fails (once)
        self.bad_sig = 0
        self.cf_echo = ""       # a value a refusal's words echo (cf-create-words)

    def take_fail(self, what):
        with self.lock:
            if what in self.fail:
                self.fail.discard(what)
                return True
        return False


V = Vendor()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_POST(self):
        b = self.body()
        if self.path == "/":
            return self.iam(b)
        if self.path == "/graphql":
            return self.flyql(b)
        if self.path in ("/user/tokens", f"/accounts/{ACCOUNT}/tokens"):
            return self.cf_create(b)
        self.reply(404, {"success": False, "errors": [{"code": 7003, "message": "no route"}]})

    def do_DELETE(self):
        m = re.match(r"^(/user/tokens|/accounts/[0-9a-f]{32}/tokens)/([A-Za-z0-9]+)$", self.path)
        if not m:
            return self.reply(404, {"success": False, "errors": [{"code": 7003, "message": "no route"}]})
        # A user's tokens with its own token; the account's with the account's (a later setup): each scope its own.
        want = CF_ADMIN if m.group(1) == "/user/tokens" else CF_ADMIN2
        if self.headers.get("Authorization") != "Bearer " + want:
            return self.reply(403, {"success": False, "errors": [{"code": 9109, "message": "Unauthorized"}]})
        if V.take_fail("cf-delete"):
            return self.reply(500, {"success": False, "errors": [{"code": 1000, "message": "internal"}]})
        with V.lock:
            t = V.cf.get(m.group(2))
            gone = V.cf.pop(m.group(2)) if t and t["path"] == m.group(1) else None     # another scope's: not found here
            V.log.append(("cf", "delete", m.group(2)))
        if gone is None:
            return self.reply(404, {"success": False, "errors": [{"code": 1003, "message": "Invalid token id"}]})
        self.reply(200, {"success": True, "errors": [], "messages": [], "result": {"id": m.group(2)}})

    # IAM: the Query API, each request's signature checked by ec2.py's own Signature Version 4
    def iam_error(self, status, code, message):
        x = (f'<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type><Code>{code}</Code>'
             f'<Message>{message}</Message></Error><RequestId>r1</RequestId></ErrorResponse>')
        self.reply(status, x.encode(), "text/xml")

    def iam(self, b):
        auth = self.headers.get("Authorization") or ""
        when = datetime.datetime.strptime(self.headers.get("X-Amz-Date") or "19700101T000000Z", "%Y%m%dT%H%M%SZ").replace(
            tzinfo=datetime.timezone.utc)
        want = EC2.sign("POST", self.headers.get("Host"), "/", "", {"Content-Type": self.headers.get("Content-Type")}, b,
                        AWS_ADMIN["access_key_id"], AWS_ADMIN["secret_access_key"], "us-east-1", "iam", when=when)
        if auth != want["authorization"]:
            V.bad_sig += 1
            return self.iam_error(403, "SignatureDoesNotMatch", "The request signature we calculated does not match")
        q = dict(urllib.parse.parse_qsl(b.decode()))
        act, user = q.get("Action"), q.get("UserName")
        ok_ct = self.headers.get("Content-Type") == "application/x-www-form-urlencoded; charset=utf-8"
        if q.get("Version") != "2010-05-08" or not ok_ct:
            return self.iam_error(400, "InvalidAction", "bad version or content type")
        with V.lock:
            V.log.append(("aws", act, user))
        if user not in V.users:
            return self.iam_error(404, "NoSuchEntity", f"The user with name {user} cannot be found.")
        ns = 'xmlns="https://iam.amazonaws.com/doc/2010-05-08/"'
        if act == "ListAccessKeys":
            members = "".join(f"<member><UserName>{user}</UserName><AccessKeyId>{k}</AccessKeyId><Status>Active</Status>"
                              f"<CreateDate>2026-01-01T00:00:00Z</CreateDate></member>" for k in V.users[user])
            return self.reply(200, f"<ListAccessKeysResponse {ns}><ListAccessKeysResult><UserName>{user}</UserName>"
                                   f"<AccessKeyMetadata>{members}</AccessKeyMetadata><IsTruncated>false</IsTruncated>"
                                   f"</ListAccessKeysResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata>"
                                   f"</ListAccessKeysResponse>".encode(), "text/xml")
        if act == "CreateAccessKey":
            if V.take_fail("aws-create"):
                return self.iam_error(500, "ServiceFailure", "failure")
            if len(V.users[user]) >= 2:
                return self.iam_error(409, "LimitExceeded", "Cannot exceed quota for AccessKeysPerUser: 2")
            kid = "AK" + "IA" + rand(16, string.ascii_uppercase + string.digits)
            sec = rand(40, string.ascii_letters + string.digits + "/+")
            with V.lock:
                V.users[user].append(kid)
                V.aws[kid] = (user, sec)
            return self.reply(200, f"<CreateAccessKeyResponse {ns}><CreateAccessKeyResult><AccessKey><UserName>{user}</UserName>"
                                   f"<AccessKeyId>{kid}</AccessKeyId><Status>Active</Status><SecretAccessKey>{sec}"
                                   f"</SecretAccessKey></AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>".encode(),
                              "text/xml")
        if act == "DeleteAccessKey":
            if V.take_fail("aws-delete"):
                return self.iam_error(500, "ServiceFailure", "failure")
            kid = q.get("AccessKeyId")
            with V.lock:
                if kid not in V.users[user]:
                    return self.iam_error(404, "NoSuchEntity", f"The Access Key with id {kid} cannot be found.")
                V.users[user].remove(kid)
                V.aws.pop(kid, None)
            return self.reply(200, f"<DeleteAccessKeyResponse {ns}><ResponseMetadata><RequestId>r</RequestId>"
                                   f"</ResponseMetadata></DeleteAccessKeyResponse>".encode(), "text/xml")
        return self.iam_error(400, "InvalidAction", "no such action")

    def cf_create(self, b):
        want = CF_ADMIN if self.path == "/user/tokens" else CF_ADMIN2
        if self.headers.get("Authorization") != "Bearer " + want:
            return self.reply(403, {"success": False, "errors": [{"code": 9109, "message": "Unauthorized"}]})
        if V.take_fail("cf-create"):
            return self.reply(500, {"success": False, "errors": [{"code": 1000, "message": "internal"}]})
        if V.take_fail("cf-create-words"):
            # A refusal whose words hold the admin token and a value: none of it may pass the adapter.
            return self.reply(400, {"success": False, "errors": [{"code": 1001, "message": "VENDORWORDS " + want + " " + V.cf_echo}]})
        body = json.loads(b)
        path = "/user/tokens" if self.path == "/user/tokens" else "/accounts"
        tid = "".join(random.SystemRandom().choice("0123456789abcdef") for _ in range(32))
        val = rand(40, string.ascii_letters + string.digits + "_-")
        if V.take_fail("cf-id-is-value"):
            tid = val = rand(32)
        bad_value = V.take_fail("cf-bad-value")
        with V.lock:
            V.cf[tid] = {"value": val, "body": body, "path": "/user/tokens" if path == "/user/tokens" else self.path}
            V.log.append(("cf", "create", self.path, body.get("name")))
        if V.take_fail("cf-create-drop"):
            # Made, then the connection cut before any answer: the adapter can't tell whether it was.
            self.close_connection = True
            self.connection.shutdown(2)
            return
        self.reply(200, {"success": True, "errors": [], "messages": [],
                         "result": {"id": tid, "name": body.get("name"), "status": "active", "value": "short" if bad_value else val,
                                    "expires_on": body.get("expires_on"), "policies": body.get("policies")}})

    def flyql(self, b):
        if self.headers.get("Authorization") != FLY_ADMIN:
            return self.reply(200, {"data": None, "errors": [{"message": "You must be authenticated to view this."}]})
        req = json.loads(b)
        q, var = req.get("query", ""), req.get("variables") or {}
        if q == FLY.Q_APP:
            name = var.get("name")
            with V.lock:
                V.log.append(("fly", "app", name))
            if name not in V.apps:
                return self.reply(200, {"data": {"app": None}, "errors": [{"message": "Could not find App"}]})
            return self.reply(200, {"data": {"app": {"id": "app-" + name, "name": name,
                                                     "organization": {"id": "org-" + V.apps[name], "slug": V.apps[name]}}}})
        if q == FLY.M_CREATE:
            inp = var.get("input") or {}
            with V.lock:
                V.log.append(("fly", "create", json.dumps(inp, sort_keys=True)))
            if V.take_fail("fly-create"):
                return self.reply(200, {"data": None, "errors": [{"message": "internal error"}]})
            tid = "TGltaXRlZEFjY2Vzc1Rva2Vu" + rand(8)
            val = "FlyV1 fm2_" + rand(80, string.ascii_letters + string.digits + "_-")
            with V.lock:
                V.fly[tid] = {"value": val, "input": inp}
            return self.reply(200, {"data": {"createLimitedAccessToken": {"limitedAccessToken": {
                "id": tid, "tokenHeader": val, "expiresAt": "2027-03-01T00:00:00Z"}}}})
        if q == FLY.M_DELETE:
            tid = (var.get("input") or {}).get("id")
            with V.lock:
                V.log.append(("fly", "delete", tid))
            if V.take_fail("fly-delete"):
                return self.reply(200, {"data": None, "errors": [{"message": "internal error"}]})
            with V.lock:
                gone = V.fly.pop(tid, None)
            if gone is None:
                return self.reply(200, {"data": None, "errors": [{"message": "Could not find LimitedAccessToken"}]})
            return self.reply(200, {"data": {"deleteLimitedAccessToken": {"token": "root"}}})
        self.reply(200, {"data": None, "errors": [{"message": "unknown query"}]})


def serve():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# --- the adapters, each against its vendor's documented shape --------------------------------------------------------
def fake_send(answers):
    """A stand-in for an adapter's http(): records each request, answers from ANSWERS (a list of (status, bytes))."""
    sent = []

    def send(method, url, headers, body):
        sent.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        return answers.pop(0) if answers else (500, b"")
    return send, sent


def aws_checks():
    print("# AWS: IAM's Query API, signed (providers/aws/mint.py)")
    published = "wJalrXUtnFEMI/K7MDENG+bPxRfiCY" + "EXAMPLEKEY"
    check("Signature Version 4: the day's key is AWS's published one (20150830, us-east-1, iam)",
          AWS.signing_key(published, "20150830").hex() == "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9")
    when = datetime.datetime(2015, 8, 30, 12, 36, tzinfo=datetime.timezone.utc)
    h = AWS.sign("GET", "iam.amazonaws.com", "/", "Action=ListUsers&Version=2010-05-08",
                 {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, b"", "AKIDEXAMPLE", published, when=when)
    check("...and the request's signature is AWS's published one (IAM ListUsers)", h["authorization"] ==
          "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
          "SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
          h["authorization"])
    same = True
    for i in range(20):
        body = AWS.form({"Action": "CreateAccessKey", "UserName": "u" + rand(5) + " +/=", "Version": "2010-05-08"}).encode()
        args = ("POST", "iam.amazonaws.com", "/", "", {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, body,
                "AKIA" + rand(16, string.ascii_uppercase), rand(40))
        same = same and AWS.sign(*args, when=when) == EC2.sign(*args, "us-east-1", "iam", when=when)
    check("...and it agrees with providers/aws/ec2.py's, an implementation of its own, on random requests", same)
    check("the form encoding: sorted, RFC 3986 (space %20, ~ kept, / and + encoded)",
          AWS.form({"b": "a b~/+", "a": "1"}) == "a=1&b=a%20b~%2F%2B")
    ok_list = (200, b'<ListAccessKeysResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListAccessKeysResult>'
                    b'<AccessKeyMetadata/><IsTruncated>false</IsTruncated></ListAccessKeysResult></ListAccessKeysResponse>')
    kid, sec = "AK" + "IA" + rand(16, string.ascii_uppercase), rand(40)

    def made(k, s, user="ci-x"):
        return (200, f'<CreateAccessKeyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><CreateAccessKeyResult>'
                     f'<AccessKey><UserName>{user}</UserName><AccessKeyId>{k}</AccessKeyId><Status>Active</Status>'
                     f'<SecretAccessKey>{s}\n      </SecretAccessKey></AccessKey></CreateAccessKeyResult>'
                     f'</CreateAccessKeyResponse>'.encode())
    send, sent = fake_send([ok_list, made(kid, sec)])
    req = {"op": "create", "kind": "aws-access-key", "credential": AWS_ADMIN, "target": "ci-x", "name": "n", "lifetime_s": 86400}
    ans = AWS.handle(req, send=send)
    forms = [dict(urllib.parse.parse_qsl(s["body"].decode())) for s in sent]
    check("create: ListAccessKeys for the user first (IAM allows two), then CreateAccessKey for exactly that user",
          [f.get("Action") for f in forms] == ["ListAccessKeys", "CreateAccessKey"] and all(f.get("UserName") == "ci-x" for f in forms)
          and all(f.get("Version") == "2010-05-08" for f in forms), forms)
    check("...each a POST to https://iam.amazonaws.com/, form-encoded, signed for us-east-1/iam with the admin key's id",
          all(s["method"] == "POST" and s["url"] == "https://iam.amazonaws.com/"
              and s["headers"].get("content-type") == "application/x-www-form-urlencoded; charset=utf-8"
              and s["headers"].get("host") == "iam.amazonaws.com"
              and f"Credential={AWS_ADMIN['access_key_id']}/" in s["headers"]["authorization"]
              and "/us-east-1/iam/aws4_request" in s["headers"]["authorization"] for s in sent), [s["headers"] for s in sent])
    check("...and the answer is the outcome created, the key's id and its secret (IAM's whitespace taken out), no expiry",
          ans == {"outcome": "created", "key_id": kid, "value": sec, "expires": None}, ans)
    check("...the admin credential is in no request's URL or body (only in the signature it makes)",
          not any(AWS_ADMIN["secret_access_key"] in s["url"] + s["body"].decode() + json.dumps(s["headers"]) for s in sent))
    two = (200, b'<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><AccessKeyId>AKIAONE0000000001</AccessKeyId>'
                b'</member><member><AccessKeyId>AKIATWO0000000002</AccessKeyId></member></AccessKeyMetadata>'
                b'<IsTruncated>false</IsTruncated></ListAccessKeysResult></ListAccessKeysResponse>')
    send, sent = fake_send([two])
    ans = AWS.handle(dict(req), send=send)
    check("a user with two keys already: not created, before anything is made (code limit; no CreateAccessKey)",
          ans == {"outcome": "not_created", "error": "limit"} and len(sent) == 1, (ans, len(sent)))
    evil = (200, b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "boom">]><ListAccessKeysResponse>&e;</ListAccessKeysResponse>')
    send, sent = fake_send([evil])
    ans = AWS.handle(dict(req), send=send)
    check("an answer with a document type or an entity: refused (expat's handlers), nothing made",
          ans.get("outcome") == "not_created" and ans.get("error") == "bad_answer" and len(sent) == 1, ans)
    gone = (404, b'<ErrorResponse><Error><Type>Sender</Type><Code>NoSuchEntity</Code><Message>no key</Message></Error></ErrorResponse>')
    send, sent = fake_send([gone])
    ans = AWS.handle({"op": "delete", "kind": "aws-access-key", "credential": AWS_ADMIN, "target": "ci-x", "key_id": kid}, send=send)
    f = dict(urllib.parse.parse_qsl(sent[0]["body"].decode()))
    check("delete: DeleteAccessKey with the user and the key's id; NoSuchEntity (404) is gone",
          ans == {"outcome": "gone"} and f.get("Action") == "DeleteAccessKey" and f.get("AccessKeyId") == kid
          and f.get("UserName") == "ci-x", (ans, f))
    words = "VENDORWORDS " + AWS_ADMIN["secret_access_key"]
    send, _ = fake_send([(403, f'<ErrorResponse><Error><Code>AccessDenied</Code><Message>{words}</Message></Error></ErrorResponse>'.encode())])
    ans = AWS.handle(dict(req), send=send)
    check("an error answer: IAM's code as one of the vault's (forbidden) and the status, never its message",
          ans == {"outcome": "not_created", "error": "forbidden", "http": 403}, ans)
    send, _ = fake_send([ok_list, (500, b'<ErrorResponse><Error><Code>ServiceFailure</Code></Error></ErrorResponse>')])
    ans = AWS.handle(dict(req), send=send)
    check("CreateAccessKey answered 500: unknown (the request went; a key may exist)", ans.get("outcome") == "unknown", ans)

    def reset(method, url, headers, body):
        if "CreateAccessKey" in body.decode():
            raise ConnectionResetError("reset after sending")
        return ok_list
    ans = AWS.handle(dict(req), send=reset)
    check("...and a connection cut after the create was sent: unknown, never 'not created'", ans.get("outcome") == "unknown"
          and ans.get("error") == "bad_answer", ans)
    send, _ = fake_send([ok_list, made(kid, kid + "Zz/+abcdefghijklmnopqr")])
    ans = AWS.handle(dict(req), send=send)
    check("a key whose id is inside its secret: unknown, with no id (nothing secret-bearing is recorded)",
          ans.get("outcome") == "unknown" and "key_id" not in ans and "value" not in ans, ans)
    send, sent = fake_send([ok_list, made(kid, sec, user="ci-other"), (200, b'<DeleteAccessKeyResponse><ResponseMetadata><RequestId>r</RequestId>'
                                                                         b'</ResponseMetadata></DeleteAccessKeyResponse>')])
    ans = AWS.handle(dict(req), send=send)
    f = dict(urllib.parse.parse_qsl(sent[-1]["body"].decode())) if len(sent) == 3 else {}
    check("a key made for another user than the one asked for: deleted under the user it's under (by the adapter), "
          "and the answer says so (not created; that user; no secret)",
          ans == {"outcome": "not_created", "error": "bad_answer", "target": "ci-other", "deleted": True}
          and f.get("Action") == "DeleteAccessKey" and f.get("UserName") == "ci-other" and f.get("AccessKeyId") == kid, (ans, f))
    send, sent = fake_send([ok_list, made(kid, sec, user="ci-other"), gone])
    ans = AWS.handle(dict(req), send=send)
    check("...and when that delete fails (even 'no such key'): unknown, with the key's id and the user it's under, never "
          "gone (the vault keeps track of it there, and deletes nothing under the user it asked for)",
          ans == {"outcome": "unknown", "error": "bad_answer", "key_id": kid, "target": "ci-other"}, ans)
    for user, secret, why in ((sec, sec, "the key's secret as its user name"), (sec[:20], sec, "part of the key's secret as its user name"),
                              (AWS_ADMIN["secret_access_key"][:16], sec, "part of the admin credential as its user name"),
                              ("ci-other", kid[4:16] + rand(28), "another user, and an id sharing 12 characters with the key's secret")):
        send, sent = fake_send([ok_list, made(kid, secret, user=user), gone])
        ans = AWS.handle(dict(req), send=send)
        check(f"P2: an answer with {why}: unknown, with no target and no id (nothing of a secret "
              "comes back), and nothing deleted by it", ans == {"outcome": "unknown", "error": "bad_answer"} and len(sent) == 2
              and secret not in json.dumps(ans) and user[:12] not in json.dumps(ans), ans)
    send, sent = fake_send([ok_list, made(kid, sec, user="bad user;x")])
    ans = AWS.handle(dict(req), send=send)
    check("...and one whose user isn't an IAM user's name: unknown with no id (nothing is deleted under the wrong user)",
          ans == {"outcome": "unknown", "error": "bad_answer"} and len(sent) == 2, ans)
    for bad in ("https://evil.example.com", "http://127.0.0.1.evil.example:80", "http://localhost:1"):
        ans = AWS.handle(dict(req, endpoint=bad), send=fake_send([])[0])
        check(f"an endpoint other than IAM's own (or a test build's loopback) is refused: {bad}",
              ans == {"outcome": "not_created", "error": "endpoint_refused"}, ans)
    ans = AWS.handle(dict(req, target="ci x;rm"), send=fake_send([])[0])
    check("a target that isn't an IAM user's name: refused before anything is sent", ans == {"outcome": "not_created", "error": "bad_target"}, ans)
    ans = AWS.handle(dict(req, kind="cloudflare-token"), send=fake_send([])[0])
    check("a kind it doesn't make: refused", ans.get("outcome") == "not_created" and ans.get("error") == "bad_request", ans)
    check("every code an adapter answers with is one the vault describes in its own words",
          set(AWS.CODES) | set(CF.CODES) | set(FLY.CODES) <= set(re.findall(r'^    "([a-z_]+)": "', open(os.path.join(LAB, "vault", "Mint.swift")).read(), re.M)))
    check("its least-privilege policy: CreateAccessKey, ListAccessKeys and DeleteAccessKey, on users under one path, nothing else",
          AWS.POLICY["Statement"][0]["Action"] == ["iam:CreateAccessKey", "iam:ListAccessKeys", "iam:DeleteAccessKey"]
          and AWS.POLICY["Statement"][0]["Resource"].endswith(":user/metacomputer-mint/*") and len(AWS.POLICY["Statement"]) == 1)


def cf_checks():
    print("# Cloudflare: its token API (providers/cloudflare/mint.py)")
    tpl = {"policies": [{"effect": "allow", "resources": {f"com.cloudflare.api.account.zone.{ACCOUNT}": "*"},
                         "permission_groups": [{"id": PERM, "name": "DNS Write"}]}],
           "condition": {"request.ip": {"in": ["192.0.2.0/24"], "not_in": []}}}
    check("a template: policies (an effect, resources, permission groups by id) and optionally a condition",
          CF.check_template(tpl) is None)
    for bad, why in ((dict(tpl, expires_on="2099-01-01T00:00:00Z"), "an expiry (the vault's)"), (dict(tpl, name="x"), "a name"),
                     ({"policies": []}, "no policy"), ({"policies": [{"effect": "allow", "resources": {"x": "*"},
                                                                      "permission_groups": [{"id": PERM}]}]}, "a resource that isn't Cloudflare's"),
                     ({"policies": [{"effect": "allow", "resources": {"com.cloudflare.api.account.x": "*"},
                                     "permission_groups": [{"id": "nothex"}]}]}, "a permission group that isn't an id"),
                     ([], "not an object")):
        check(f"...refused: {why}", CF.check_template(bad) is not None)
    tid, val = "a" * 32, rand(40)
    send, sent = fake_send([(200, json.dumps({"success": True, "result": {"id": tid, "value": val, "expires_on": "2027-01-01T00:00:00Z"}}).encode())])
    now = datetime.datetime(2026, 12, 1, 12, 0, tzinfo=datetime.timezone.utc)
    req = {"op": "create", "kind": "cloudflare-token", "credential": {"token": CF_ADMIN}, "settings": {}, "target": "dns",
           "template": tpl, "name": "metacomputer proj/CF 2026-12-01T12:00:00Z", "lifetime_s": 90 * 86400}
    ans = CF.handle(req, send=send, now=now)
    body = json.loads(sent[0]["body"])
    check("create: POST https://api.cloudflare.com/client/v4/user/tokens with the admin token as Bearer, JSON",
          sent[0]["method"] == "POST" and sent[0]["url"] == "https://api.cloudflare.com/client/v4/user/tokens"
          and sent[0]["headers"]["Authorization"] == "Bearer " + CF_ADMIN and sent[0]["headers"]["Content-Type"] == "application/json",
          sent[0]["url"])
    check("...its body: the template's policies and condition, a name and expires_on (the lifetime from now, UTC), nothing else",
          body == {"name": req["name"], "policies": tpl["policies"], "condition": tpl["condition"], "expires_on": "2027-03-01T12:00:00Z"}, body)
    check("...the answer: created, the token's id, its value, its expiry", ans == {"outcome": "created", "key_id": tid, "value": val,
                                                                                "expires": "2027-01-01T00:00:00Z"}, ans)
    send, sent = fake_send([(200, json.dumps({"success": True, "result": {"id": tid, "value": val}}).encode())])
    CF.handle(dict(req, settings={"account_id": ACCOUNT}), send=send, now=now)
    check("with the account_id setting: an account-owned token (POST /accounts/ID/tokens)",
          sent[0]["url"] == f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/tokens", sent[0]["url"])
    send, sent = fake_send([(404, b'{"success":false,"errors":[{"code":1003,"message":"Invalid token"}]}')])
    ans = CF.handle({"op": "delete", "kind": "cloudflare-token", "credential": {"token": CF_ADMIN}, "settings": {}, "key_id": tid}, send=send)
    check("delete: DELETE /user/tokens/ID; 404 is gone", ans == {"outcome": "gone", "http": 404}
          and sent[0]["method"] == "DELETE" and sent[0]["url"].endswith("/user/tokens/" + tid), (ans, sent[0]["url"]))
    words = "VENDORWORDS " + CF_ADMIN + " " + val
    send, _ = fake_send([(400, json.dumps({"success": False, "errors": [{"code": 1001, "message": words}]}).encode())])
    ans = CF.handle(req, send=send, now=now)
    check("Cloudflare's refusal: a code of the vault's and the status, never its words (which here hold the admin token and "
          "a value)", ans == {"outcome": "not_created", "error": "bad_request", "http": 400}, ans)
    send, _ = fake_send([(502, b"bad gateway")])
    ans = CF.handle(req, send=send, now=now)
    check("a create answered 502: unknown (a token may exist)", ans.get("outcome") == "unknown", ans)
    same = rand(32)
    send, _ = fake_send([(200, json.dumps({"success": True, "result": {"id": same, "value": same}}).encode())])
    ans = CF.handle(req, send=send, now=now)
    check("an answer whose id is its value: unknown, with neither (a secret never becomes an id)",
          ans.get("outcome") == "unknown" and "key_id" not in ans and "value" not in ans, ans)
    send, _ = fake_send([(200, json.dumps({"success": True, "result": {"id": tid, "value": "short"}}).encode())])
    ans = CF.handle(req, send=send, now=now)
    check("a token that isn't one (too short) but has a usable id: unknown, with the id (for the vault to delete it by)",
          ans == {"outcome": "unknown", "error": "bad_answer", "http": 200, "key_id": tid}, ans)
    ans = CF.handle(dict(req, template=dict(tpl, expires_on="2099-01-01T00:00:00Z")), send=fake_send([])[0], now=now)
    check("a template with a field of its own (an expiry) in the request: refused before anything is sent",
          ans == {"outcome": "not_created", "error": "bad_template"}, ans)
    ans = CF.handle(dict(req, lifetime_s=60), send=fake_send([])[0], now=now)
    check("a lifetime under an hour: refused", ans == {"outcome": "not_created", "error": "bad_request"}, ans)


def fly_checks():
    print("# Fly.io: its GraphQL token mutations (providers/sprites/mint.py)")
    for given, want in ((FLY_ADMIN, FLY_ADMIN), ("FlyV1 fm2_a,fm2_b", "FlyV1 fm2_a,fm2_b"), ("fm2_x", "FlyV1 fm2_x"),
                        ("Bearer tok123", "Bearer tok123"), ("tok123", "Bearer tok123"), ("bearer FlyV1 fm1r_q", "FlyV1 fm1r_q"),
                        ("fo1_user,fm2_mac", "FlyV1 fm2_mac,fo1_user")):
        check(f"the Authorization header, as fly-go makes it: {given[:24]!r}", FLY.authorization(given) == want, FLY.authorization(given)[:40])
    check("the expiry as Go's duration (what flyctl sends): 90 days is 2160h0m0s", FLY.go_duration(90 * 86400) == "2160h0m0s"
          and FLY.go_duration(3600 + 61) == "1h1m1s")
    app = (200, json.dumps({"data": {"app": {"id": "a1", "name": "web-app", "organization": {"id": "o1", "slug": "myorg"}}}}).encode())
    val = "FlyV1 fm2_" + rand(60)
    tok = (200, json.dumps({"data": {"createLimitedAccessToken": {"limitedAccessToken": {"id": "T1", "tokenHeader": val,
                                                                                          "expiresAt": "2027-03-01T00:00:00Z"}}}}).encode())
    send, sent = fake_send([app, tok])
    req = {"op": "create", "kind": "fly-deploy-token", "credential": {"token": FLY_ADMIN}, "settings": {"org": "myorg"},
           "target": "web-app", "name": "metacomputer proj/FLY", "lifetime_s": 90 * 86400}
    ans = FLY.handle(req, send=send)
    q = [json.loads(s["body"]) for s in sent]
    check("create: the app's organization first (app(name:)), then createLimitedAccessToken, both POSTs to "
          "https://api.fly.io/graphql with the admin token's header",
          [x["query"] for x in q] == [FLY.Q_APP, FLY.M_CREATE] and all(s["url"] == "https://api.fly.io/graphql"
                                                                      and s["headers"]["Authorization"] == FLY_ADMIN for s in sent), q)
    check("...the deploy profile for exactly that app, its organization's id, a name and the expiry",
          q[1]["variables"] == {"input": {"name": "metacomputer proj/FLY", "organizationId": "o1", "profile": "deploy",
                                          "profileParams": {"app_id": "web-app"}, "expiry": "2160h0m0s"}}, q[1])
    check("...the answer: created, the token's id, its header (FlyV1 ...), its expiry",
          ans == {"outcome": "created", "key_id": "T1", "value": val, "expires": "2027-03-01T00:00:00Z"}, ans)
    send, sent = fake_send([(200, json.dumps({"data": {"app": {"id": "a2", "name": "web-app", "organization": {"id": "o2", "slug": "else"}}}}).encode())])
    ans = FLY.handle(req, send=send)
    check("an app in another organization than the kind's org setting: not created (scope_mismatch), no token asked for",
          ans == {"outcome": "not_created", "error": "scope_mismatch"} and len(sent) == 1, ans)
    send, _ = fake_send([app, (200, json.dumps({"data": None, "errors": [{"message": "VENDORWORDS " + FLY_ADMIN}]}).encode())])
    ans = FLY.handle(req, send=send)
    check("a create Fly refused (GraphQL errors): not created, a code, never Fly's words",
          ans.get("outcome") == "not_created" and "VENDORWORDS" not in json.dumps(ans) and FLY_ADMIN not in json.dumps(ans), ans)
    send, _ = fake_send([app, (502, b"")])
    ans = FLY.handle(req, send=send)
    check("a create answered 502: unknown", ans.get("outcome") == "unknown", ans)
    send, sent = fake_send([(200, b'{"data":null,"errors":[{"message":"Could not find LimitedAccessToken"}]}')])
    ans = FLY.handle({"op": "delete", "kind": "fly-deploy-token", "credential": {"token": FLY_ADMIN}, "key_id": "T1"}, send=send)
    check("delete: deleteLimitedAccessToken by the token's id; 'could not find' is gone",
          ans == {"outcome": "gone"} and json.loads(sent[0]["body"])["variables"] == {"input": {"id": "T1"}}
          and json.loads(sent[0]["body"])["query"] == FLY.M_DELETE, ans)
    send, _ = fake_send([(200, b'{"data":null,"errors":[{"message":"Not authorized to do this"}]}')])
    ans = FLY.handle({"op": "delete", "kind": "fly-deploy-token", "credential": {"token": FLY_ADMIN}, "key_id": "T1"}, send=send)
    check("...any other error: failed, with a code (unauthorized), never the words", ans == {"outcome": "failed", "error": "unauthorized", "http": 200}, ans)
    ans = FLY.handle(dict(req, target="Web_App"), send=fake_send([])[0])
    check("a target that isn't a Fly app's name: refused before anything is sent", ans == {"outcome": "not_created", "error": "bad_target"}, ans)


def adapter_program_checks():
    print("# the adapters as programs: `mint.py run`, the request on stdin, one JSON answer")
    for rel in ("providers/aws/mint.py", "providers/cloudflare/mint.py", "providers/sprites/mint.py"):
        r = subprocess.run([PY, "-I", "-S", "-B", os.path.join(LAB, rel), "run"], input='{"op": "describe"}', capture_output=True,
                           text=True, timeout=60, cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C"})
        ans = json.loads(r.stdout or "{}")
        check(f"{rel}: run in isolated mode, describe answers its kinds (one JSON object)", r.returncode == 0 and ans.get("ok")
              and ans.get("v") == 1 and ans.get("kinds"), r.stdout + r.stderr)
        r = subprocess.run([PY, "-I", "-S", "-B", os.path.join(LAB, rel), "run"], input="not json", capture_output=True, text=True,
                           timeout=60)
        check(f"{rel}: a request that isn't JSON: an answer saying so, exit 0", r.returncode == 0
              and json.loads(r.stdout).get("ok") is False, r.stdout)
        r = subprocess.run([PY, "-I", "-S", "-B", os.path.join(LAB, rel), "nope"], capture_output=True, text=True, timeout=60)
        check(f"{rel}: any other command line is a usage error (2)", r.returncode == 2, r.stderr)
    if os.path.exists(CLT_PY):
        for rel in ("providers/aws/mint.py", "providers/cloudflare/mint.py", "providers/sprites/mint.py"):
            src = open(os.path.join(LAB, rel)).read()
            r = subprocess.run([CLT_PY, "-I", "-S", "-B", "-c", src, "run"], input='{"op": "describe"}', capture_output=True, text=True,
                               timeout=60, cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
            check(f"{rel}: runs on the Command Line Tools' Python (3.9, root's) as the vault runs it (-c, the bytes)",
                  r.returncode == 0 and json.loads(r.stdout or "{}").get("ok") is True, r.stderr[-300:])
        r = subprocess.run([CLT_PY, "-I", "-S", "-B", "-c", "import ssl, socket, urllib.request, xml.parsers.expat; ssl.create_default_context(); print('ok')"],
                           capture_output=True, text=True, timeout=60, cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C"})
        check("...and has what the adapters use there (ssl and its certificates, urllib, expat)", r.stdout.strip() == "ok", r.stderr)
    r = subprocess.run([PY, "-I", "-S", "-B", "-c", "import ssl, urllib.request, xml.parsers.expat; ssl.create_default_context(); print('ok')"],
                       capture_output=True, text=True, timeout=60, cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C"})
    check("Python in the vault's isolated mode (-I -S -B, its fixed environment) has what the adapters use (ssl, urllib, expat)",
          r.stdout.strip() == "ok", r.stderr)


def kinds_checks():
    print("# the kinds this checkout's providers make (lib/mint.py)")
    r = subprocess.run([PY, os.path.join(LAB, "lib", "mint.py"), "kinds", "--json"], capture_output=True, text=True, timeout=60)
    ks = {k["kind"]: k for k in json.loads(r.stdout or "{}").get("kinds", [])}
    check("three kinds, each from its provider's folder: an IAM access key (aws), a Cloudflare token (cloudflare), a Fly.io "
          "deploy token (sprites: Fly.io's folder)", set(ks) == {"aws-access-key", "cloudflare-token", "fly-deploy-token"}
          and ks["aws-access-key"]["provider"] == "aws" and ks["cloudflare-token"]["provider"] == "cloudflare"
          and ks["fly-deploy-token"]["provider"] == "sprites" and ks["cloudflare-token"]["templates"] is True, ks)
    r = subprocess.run([PY, os.path.join(LAB, "lib", "mint.py"), "adapter", "aws-access-key"], capture_output=True, text=True, timeout=60)
    check("adapter KIND: the absolute path of its provider's mint.py", r.returncode == 0
          and r.stdout.strip() == os.path.realpath(os.path.join(LAB, "providers", "aws", "mint.py")), r.stdout)
    r = subprocess.run([PY, os.path.join(LAB, "lib", "mint.py"), "adapter", "no-such-kind"], capture_output=True, text=True, timeout=60)
    check("...a kind no provider makes: exit 1, said", r.returncode == 1 and "no provider" in r.stderr, r.stderr)
    shared = "".join(open(os.path.join(LAB, *f.split("/"))).read() for f in ("lib/mint.py", "vault/Mint.swift")
                     if os.path.exists(os.path.join(LAB, *f.split("/"))))
    check("...the shared code is there (lib/mint.py, vault/Mint.swift)", all(os.path.exists(os.path.join(LAB, *f.split("/")))
                                                                              for f in ("lib/mint.py", "vault/Mint.swift")))
    named = [w for w in ("aws", "amazon", "iam", "cloudflare", "fly", "sprite") if re.search(r"(?<![a-z])" + w + r"(?![a-z])", shared, re.I)]
    check("the shared code (lib/mint.py, vault/Mint.swift) names no vendor: each adapter says what it makes", not named, named)
    for rel in ("providers/aws/mint.py", "providers/cloudflare/mint.py", "providers/sprites/mint.py"):
        src = open(os.path.join(LAB, rel)).read()
        imports = set(re.findall(r"^(?:import|from) ([A-Za-z_.]+)", src, re.M))
        check(f"{rel}: one file, the standard library only (what the vault pins is all its code)",
              imports <= {"datetime", "hashlib", "hmac", "json", "os", "re", "socket", "ssl", "sys", "urllib.error", "urllib.request",
                          "xml.etree.ElementTree", "xml.parsers"}, imports)


# --- the vault ---------------------------------------------------------------------------------------------------------
class Vault:
    def __init__(self, bin_, endpoint):
        self.bin = bin_
        self.env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.path.join(TD, "home"), "MCOMP_VAULT_DIR": VDIR,
                    "LANG": "en_US.UTF-8", "MCOMP_VAULT_TEST_IGNORE_AGENT": "1", "MCOMP_EVENTS_SPOOL": os.path.join(TD, "spool"),
                    "MCOMP_VAULT_TEST_LOCAL_AUTH": "allow", "MCOMP_VAULT_TEST_MINT_ENDPOINT": endpoint,
                    "MCOMP_VAULT_TEST_MINT_TIMEOUT": "4", "MCOMP_VAULT_TEST_MINT_ANY_PYTHON": "1",
                    "MCOMP_VAULT_TEST_MINT_RECORD_FAIL": os.path.join(TD, "record-fail"),
                    "MCOMP_VAULT_TEST_LOCK_BEFORE_MINT": os.path.join(TD, "lock-before-mint")}
        os.makedirs(self.env["HOME"], exist_ok=True)
        os.makedirs(self.env["MCOMP_EVENTS_SPOOL"], exist_ok=True)
        self.unlock = None

    def run(self, *args, extra=None, cwd=None):
        r = subprocess.run([self.bin, *args], capture_output=True, text=True, env=dict(self.env, **(extra or {})),
                           stdin=subprocess.DEVNULL, timeout=300, cwd=cwd)
        outputs.append(r.stdout + r.stderr)
        return r

    def mint(self, *args, extra=None):
        r = self.run("mint", *args, "--json", extra=extra)
        try:
            j = json.loads(r.stdout or "{}")
        except ValueError:
            j = {}
        return r, j

    def tty(self, argv, answers, extra=None, under_agent=False, wait=90):
        env = dict(self.env, **(extra or {}))
        shown = " ".join(argv[:2])
        argv = [self.bin, *argv]
        if under_agent:
            env.pop("MCOMP_VAULT_TEST_IGNORE_AGENT", None)
            argv = [userterm.fake_agent("codex")] + argv
        p = ts.Pty(argv, env)
        try:
            for want, say in answers:
                p.expect(want)
                if say is not None:
                    p.send(say() if callable(say) else say)
            try:
                rc = p.wait(wait)
            except AssertionError:          # (still waiting for an answer it shouldn't have asked for: a failure, never a refusal)
                check(f"mcomp-vault {shown} ended by itself within {wait} s (not still waiting for an answer)", False, p.text()[-300:])
                rc = None
        finally:
            p.close()
        outputs.append(p.text())
        return rc, p.text()

    def start_unlock(self):
        p = ts.Pty([self.bin, "unlock", "--for", "30m", "--allow-multiplexer"], dict(self.env, MCOMP_VAULT_TEST_PROMPT_TIMEOUT="20"))
        p.expect("Vault passphrase: ")
        p.send(PASS + "\n")
        p.expect("unlocked until")
        for _ in range(100):
            if os.path.exists(os.path.join(VDIR, "vault.sock")):
                break
            time.sleep(0.05)
        self.unlock = p
        return p


def standin(path, body):
    open(path, "w").write(f"#!{PY}\n" + body)
    os.chmod(path, 0o755)
    return path


def store_file(store, name):
    return os.path.join(store, name.replace("/", "__"))


def setup_owner(v):
    print("# the owner's setup: destinations, kinds and mint rules, only at their own terminal")
    store, deploy, d = os.path.join(TD, "store"), os.path.join(TD, "deploy"), os.path.join(TD, "dests")
    for x in (store, deploy, d):
        os.makedirs(x)
    keystore = standin(os.path.join(d, "keystore"), f"""import os, sys
d = {store!r}
op, name = sys.argv[1], sys.argv[2].replace("/", "__")
if op == "check":
    sys.exit(0 if os.path.exists(os.path.join(d, name)) else 1)
open(os.path.join(d, name), "w").write(sys.stdin.read())
if os.path.exists({TD + "/fill-disk"!r}):      # (no record can be written from here on)
    open({TD + "/record-fail"!r}, "w").close()
""")
    flaky_flag = os.path.join(TD, "flaky-fails")
    flaky = standin(os.path.join(d, "flaky"), f"""import os, sys
v = sys.stdin.read()
if os.path.exists({flaky_flag!r}):
    sys.exit(5)
open(os.path.join({deploy!r}, sys.argv[1].replace("/", "__")), "w").write(v)
""")
    rc, out = v.tty(["init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")])
    check("a throwaway vault in this run's folder (a test build, never the owner's)", rc == 0, out[-300:])
    for args in (["keys", "--run", keystore, "--arg", "set", "--arg", "{name}", "--check-arg", "check", "--check-arg", "{name}",
                  "--stdin", "value"],
                 ["flaky", "--run", flaky, "--arg", "{name}", "--stdin", "value"],
                 ["vaultapi", "--vault", "--kind", "api", "--api-host", "api.example.com"]):
        rc, out = v.tty(["dest", "add", *args], [("Vault passphrase", PASS + "\n")])
        check(f"dest add {args[0]}", rc == 0, out[-300:])
    # The adapters, copied so one can be changed under the vault's pin (the repository's own stay as they are).
    ad = os.path.join(TD, "adapters")
    os.makedirs(ad)
    paths = {}
    for kind, rel in (("aws-access-key", "providers/aws/mint.py"), ("cloudflare-token", "providers/cloudflare/mint.py"),
                      ("fly-deploy-token", "providers/sprites/mint.py")):
        paths[kind] = os.path.join(ad, kind + ".py")
        shutil.copy(os.path.join(LAB, rel), paths[kind])
    tpl = {"policies": [{"effect": "allow", "resources": {f"com.cloudflare.api.account.zone.{ACCOUNT}": "*"},
                         "permission_groups": [{"id": PERM, "name": "DNS Write"}]}]}
    tfile = os.path.join(TD, "dns.json")
    json.dump(tpl, open(tfile, "w"))
    setup_aws = ["mint-setup", "aws-access-key", "--adapter", paths["aws-access-key"], "--python", PY]
    if os.stat(os.path.realpath(PY)).st_uid != 0:
        rc, out = v.tty(setup_aws, [], extra={"MCOMP_VAULT_TEST_MINT_ANY_PYTHON": ""}, wait=20)
        check("mint setup with a Python this account can change (this run's own): refused before it runs, before the "
              "passphrase (only a Python only root can change runs an adapter)", rc != 0 and "only root can change" in out
              and "passphrase" not in out.lower(), out[-300:])
    if os.path.exists(CLT_PY):
        rc, out = v.tty(["mint-setup", "cloudflare-token", "--adapter", paths["cloudflare-token"], "--python", CLT_PY, "--template",
                         "dns=" + os.path.join(TD, "dns.json")], [("Vault passphrase", "\x03")], extra={"MCOMP_VAULT_TEST_MINT_ANY_PYTHON": ""})
        check("...the Command Line Tools' Python (root's, its whole installation checked) is taken: the adapter's describe and "
              "the template's check ran with it, up to the passphrase", "Your vault passphrase confirms it" in out, out[-300:])
    else:
        print("SKIP the Command Line Tools' Python: not installed here")
    r = v.run(*setup_aws)
    check("mint setup without a terminal: refused, nothing stored", r.returncode != 0 and "own terminal" in r.stderr, r.stderr)
    if userterm.fake_agent("codex"):
        rc, out = v.tty(setup_aws, [], under_agent=True)
        check("mint setup from a terminal under an agent session: refused before it asks for anything",
              rc != 0 and "not from inside" in out and "passphrase" not in out.lower(), out[-300:])
    else:
        print("SKIP the agent-terminal checks: no C compiler for the stand-in")
    rc, out = v.tty(setup_aws, [("Vault passphrase", PASS + "\n"), ("access key ID: ", AWS_ADMIN["access_key_id"] + "\n"),
                                ("secret access key: ", AWS_ADMIN["secret_access_key"] + "\n")])
    check("mint setup aws-access-key at the owner's terminal: the adapter pinned, the admin credential typed hidden",
          rc == 0 and "Saved aws-access-key" in out and AWS_ADMIN["secret_access_key"] not in out, out[-400:])
    rc, out = v.tty(["mint-setup", "cloudflare-token", "--adapter", paths["cloudflare-token"], "--python", PY], [])
    check("a kind with templates needs at least one (refused before the passphrase)", rc != 0 and "--template" in out, out[-300:])
    badt = os.path.join(TD, "bad.json")
    json.dump(dict(tpl, expires_on="2099-01-01T00:00:00Z"), open(badt, "w"))
    rc, out = v.tty(["mint-setup", "cloudflare-token", "--adapter", paths["cloudflare-token"], "--python", PY, "--template", "dns=" + badt],
                    [])
    check("...and a template the adapter refuses (an expiry of its own) is refused at setup", rc != 0 and "nothing else" in out, out[-300:])
    rc, out = v.tty(["mint-setup", "cloudflare-token", "--adapter", paths["cloudflare-token"], "--python", PY, "--template", "dns=" + tfile],
                    [("Vault passphrase", PASS + "\n"), ("minting API token", CF_ADMIN + "\n")])
    check("mint setup cloudflare-token with the owner's template", rc == 0 and "Saved cloudflare-token" in out, out[-300:])
    rc, out = v.tty(["mint-setup", "fly-deploy-token", "--adapter", paths["fly-deploy-token"], "--python", PY, "--setting", "org=myorg"],
                    [("Vault passphrase", PASS + "\n"), ("minting token", FLY_ADMIN + "\n")])
    check("mint setup fly-deploy-token with its org setting", rc == 0 and "Saved fly-deploy-token" in out, out[-300:])
    rc, out = v.tty(["mint-setup", "fly-deploy-token", "--adapter", paths["fly-deploy-token"], "--python", PY, "--setting", "nope=1"], [])
    check("a setting the kind doesn't declare: refused", rc != 0 and "takes" in out, out[-200:])
    # Rules: only the owner, at their own terminal.
    rule = ["rule", "add", "mint", "--kind", "aws-access-key", "--targets", "ci-*", "--names", "proj/AWS_*", "--to", "keys", "--passphrase"]
    r = v.run(*rule)
    check("rule add mint without a terminal: refused", r.returncode != 0 and "own terminal" in r.stderr, r.stderr)
    if userterm.fake_agent("codex"):
        rc, out = v.tty(rule, [], under_agent=True)
        check("rule add mint under an agent session: refused before it asks", rc != 0 and "not from inside" in out, out[-300:])
    rc, out = v.tty(rule, [("Vault passphrase", PASS + "\n")])
    check("rule add mint (aws: targets ci-*, names proj/AWS_*, into keys, new names only), confirmed with the passphrase: "
          "the rule shown first, with its 90-day lifetime", rc == 0 and "Make a mint rule" in out and "lifetime of 90 days" in out
          and "Rule " in out, out[-500:])
    for args in (["--kind", "aws-access-key", "--targets", "ci-full", "--targets", "ci-other", "--names", "rot/AWS_*", "--to", "keys",
                  "--to", "flaky", "--rotate"],
                 ["--kind", "cloudflare-token", "--targets", "dns", "--names", "proj/CF_*", "--to", "keys", "--lifetime", "30d"],
                 ["--kind", "fly-deploy-token", "--targets", "web-*", "--targets", "other-app", "--names", "proj/FLY_*", "--to", "keys",
                  "--to", "flaky", "--allow-unchecked"],
                 ["--kind", "fly-deploy-token", "--targets", "web-*", "--names", "only/*", "--to", "keys", "--project",
                  os.path.join(TD, "proj")]):
        if "--project" in args:
            os.makedirs(os.path.join(TD, "proj"), exist_ok=True)
        rc, out = v.tty(["rule", "add", "mint", *args, "--passphrase"], [("Vault passphrase", PASS + "\n")])
        check(f"rule add mint {args[1]} {args[3]}", rc == 0 and "Rule " in out, out[-400:])
    rc, out = v.tty(["rule", "add", "mint", "--kind", "cloudflare-token", "--targets", "admin-all", "--names", "x/*", "--to", "keys",
                     "--passphrase"], [("Vault passphrase", PASS + "\n")])
    check("a rule can't name a template the owner didn't write", rc != 0 and "no template named admin-all" in out, out[-300:])
    rc, out = v.tty(["rule", "add", "mint", "--kind", "aws-access-key", "--targets", "ci-*", "--names", "x/*", "--to", "flaky",
                     "--passphrase"], [("Vault passphrase", PASS + "\n")])
    check("a rule for new names only can't name a destination that can't tell (no --check-arg) without --allow-unchecked",
          rc != 0 and "--allow-unchecked" in out, out[-300:])
    rc, out = v.tty(["rule", "add", "mint", "--kind", "nope-kind", "--targets", "x", "--names", "x/*", "--to", "keys", "--passphrase"],
                    [("Vault passphrase", PASS + "\n")])
    check("a rule for a kind that isn't set up: refused", rc != 0 and "set up" in out, out[-300:])
    return store, deploy, flaky_flag, paths


def raw_request(req):
    """One request straight to the vault's socket, as any program of the owner's could send it."""
    import socket
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(300)
    s.connect(os.path.join(VDIR, "vault.sock"))
    s.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        c = s.recv(65536)
        if not c:
            break
        buf += c
    s.close()
    outputs.append(buf.decode(errors="replace"))
    return json.loads(buf or b"{}")


def mint_checks(v, store, deploy, flaky_flag, paths):
    print("# minting under the rules")
    r, j = v.mint("aws-access-key", "--for", "ci-deploy", "--as", "proj/AWS_SECRET_ACCESS_KEY", "--id-as", "proj/AWS_ACCESS_KEY_ID")
    kid = j.get("key_id", "")
    ok = r.returncode == 0 and j.get("ok") is True and kid in V.aws and V.aws[kid][0] == "ci-deploy"
    check("an IAM access key for ci-deploy: made by the vendor, exit 0, the key's id, a fingerprint, its length", ok
          and j.get("fingerprint") and j.get("chars") == 40 and j.get("rotate_by") and "expires" not in j, r.stdout + r.stderr)
    if ok:
        check("...the secret and its id are in the owner's store (keys), each under its name",
              open(store_file(store, "proj/AWS_SECRET_ACCESS_KEY")).read() == V.aws[kid][1]
              and open(store_file(store, "proj/AWS_ACCESS_KEY_ID")).read() == kid)
        check("...and the agent's answer holds neither the secret nor anything of the admin credential",
              V.aws[kid][1] not in r.stdout + r.stderr and not any(a in r.stdout for a in ADMIN_VALUES))
    check("...every IAM request the vault's adapter sent was signed right (the stand-in checks each with ec2.py)", V.bad_sig == 0, V.bad_sig)
    r, j = v.mint("aws-access-key", "--for", "ci-deploy", "--as", "proj/AWS_SECRET_ACCESS_KEY", "--id-as", "proj/AWS_ACCESS_KEY_ID")
    check("the same names again: refused (new names only), nothing made at the vendor", r.returncode == 2
          and "already there" in j.get("reason", "") and len(V.users["ci-deploy"]) == 1, j)
    n_before = len(V.aws)
    for args, why, want in (
            (["aws-access-key", "--for", "admin", "--as", "proj/AWS_S2", "--id-as", "proj/AWS_I2"], "a target outside the rule's (admin)",
             "outside the targets"),
            (["aws-access-key", "--for", "ci-other", "--as", "other/AWS_S", "--id-as", "other/AWS_I"], "a name outside the rule's",
             "outside the names"),
            (["aws-access-key", "--for", "ci-other", "--as", "proj/AWS_S3", "--id-as", "proj/AWS_I3", "--to", "flaky"],
             "a destination the rule doesn't send to", "doesn't send it to"),
            (["aws-access-key", "--for", "ci-other", "--as", "proj/AWS_S4", "--id-as", "proj/AWS_I4", "--to", "nosuch"],
             "a destination that isn't defined", "no destination named"),
            (["aws-access-key", "--for", "ci-other", "--as", "proj/AWS_S5"], "an access key without --id-as", "--id-as"),
            (["cloudflare-token", "--for", "dns", "--as", "proj/CF_A", "--id-as", "proj/CF_ID"], "--id-as for a kind whose id isn't part "
             "of the key", "isn't part of the key"),
            (["cloudflare-token", "--for", "admin-all", "--as", "proj/CF_A"], "a template the owner didn't write", "no template named"),
            (["fly-deploy-token", "--for", "billing-app", "--as", "proj/FLY_X"], "an app outside the rule's targets", "outside the targets"),
            (["nope-kind", "--for", "x", "--as", "proj/X"], "a kind that isn't set up", "sets the kind up"),
            (["aws-access-key", "--for", "ci-deploy", "--as", "proj/AWS_SECRET_ACCESS_KEY", "--id-as", "proj/AWS_ACCESS_KEY_ID", "--rotate"],
             "--rotate under a rule for new names only", "needs a rule that says --rotate"),
            (["aws-access-key", "--for", "ci-other", "--as", "proj/AWS_S6", "--id-as", "proj/AWS_I6", "--rotate"],
             "--rotate with nothing minted under that name", "nothing to rotate"),
            (["aws-access-key", "--for", "Bad Target!", "--as", "proj/AWS_S7", "--id-as", "proj/AWS_I7"],
             "a target that isn't the kind's (and its words aren't repeated)", "the target isn't"),
            (["fly-deploy-token", "--for", "web-app", "--as", "only/TOKEN"], "a rule for one project, asked from elsewhere",
             "agent sessions in")):
        r, j = v.mint(*args)
        check(f"refused: {why}", r.returncode == 2 and want in j.get("reason", ""), (r.returncode, j.get("reason"), r.stderr[-200:]))
    check("...and none of them made anything at the vendor", len(V.aws) == n_before and not V.cf and not V.fly, (len(V.aws), V.cf, V.fly))
    r = v.run("mint", "cloudflare-token", "--for", "dns", "--as", "proj/CF_X", "--policy", "admin")
    check("an option the command doesn't have (an agent passing permissions): a usage error, nothing asked", r.returncode == 64, r.stderr)
    print("# an agent widening scope through the socket: what it adds is never read")
    broad = {"policies": [{"effect": "allow", "resources": {"com.cloudflare.api.user.x": "*"}, "permission_groups": [{"id": "f" * 32}]}]}
    ans = raw_request({"op": "mint", "kind": "cloudflare-token", "target": "dns", "name": "proj/CF_TOKEN", "dests": [],
                       "template": broad, "policies": broad["policies"], "lifetime_s": 20 * 365 * 86400, "credential": {"token": "x" * 40},
                       "endpoint": "http://127.0.0.1:1", "adapter": "/bin/sh"})
    tok = V.cf.get(ans.get("key_id", ""), {})
    life = (datetime.datetime.strptime(tok.get("body", {}).get("expires_on", "1970-01-01T00:00:00Z"), "%Y-%m-%dT%H:%M:%SZ")
            - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).days if tok else -1
    check("a Cloudflare token: made from the owner's template only (the request's template, policies, lifetime, credential, "
          "endpoint and adapter ignored), with the rule's 30-day lifetime, into keys",
          ans.get("ok") is True and tok and tok["body"]["policies"] == [{"effect": "allow", "resources": {f"com.cloudflare.api.account.zone.{ACCOUNT}": "*"},
                                                                         "permission_groups": [{"id": PERM, "name": "DNS Write"}]}]
          and 28 <= life <= 30 and tok["path"] == "/user/tokens"
          and open(store_file(store, "proj/CF_TOKEN")).read() == tok["value"], (ans, tok.get("body")))
    r, j = v.mint("fly-deploy-token", "--for", "web-app", "--as", "proj/FLY_TOKEN")
    tok = V.fly.get(j.get("key_id", ""), {})
    check("a Fly deploy token for web-app (deploy profile, that app, the rule's 90 days), into keys then flaky",
          r.returncode == 0 and tok and tok["input"]["profile"] == "deploy" and tok["input"]["profileParams"] == {"app_id": "web-app"}
          and tok["input"]["expiry"] == "2160h0m0s" and open(store_file(store, "proj/FLY_TOKEN")).read() == tok["value"]
          and open(store_file(deploy, "proj/FLY_TOKEN")).read() == tok["value"], (j, tok.get("input")))
    r, j = v.mint("fly-deploy-token", "--for", "other-app", "--as", "proj/FLY_OTHER")
    check("an app in another organization than the kind's setting (other-app): the vendor's part refuses, nothing stored",
          r.returncode == 4 and "isn't in the scope" in j.get("reason", "") and not os.path.exists(store_file(store, "proj/FLY_OTHER")), j)

    print("# a first destination that fails: nothing delivered, the new key deleted at the vendor again")
    os.chmod(os.path.join(TD, "dests", "keystore"), 0o644)      # (not executable: the pinned program can't run)
    r, j = v.mint("fly-deploy-token", "--for", "web-app", "--as", "proj/FLY_T2")
    check("...refused before anything is made (a destination whose program can't run is checked first)", r.returncode == 2
          and "nothing was made" in j.get("reason", "") and not any(t["input"]["name"].startswith("metacomputer proj/FLY_T2")
                                                                     for t in V.fly.values()), j)
    os.chmod(os.path.join(TD, "dests", "keystore"), 0o755)
    open(flaky_flag, "w").close()
    # flaky first: a rule whose first destination is flaky (made here for this check).
    rc, out = v.tty(["rule", "add", "mint", "--kind", "fly-deploy-token", "--targets", "web-app", "--names", "first/*", "--to", "flaky",
                     "--to", "keys", "--allow-unchecked", "--passphrase"], [("Vault passphrase", PASS + "\n")])
    n_fly = len(V.fly)
    deleted_before = sum(1 for x in V.log if x[:2] == ("fly", "delete"))
    r, j = v.mint("fly-deploy-token", "--for", "web-app", "--as", "first/FLY")
    check("the first destination fails: no later one gets it, the new key is deleted at the vendor, exit 4, said",
          rc == 0 and r.returncode == 4 and len(V.fly) == n_fly and "deleted at the vendor again" in j.get("reason", "")
          and sum(1 for x in V.log if x[:2] == ("fly", "delete")) == deleted_before + 1
          and not os.path.exists(store_file(store, "first/FLY")), j)
    info = json.loads(v.run("mint-info", "--json").stdout or "{}")
    check("...and no record of it is left (nothing holds it anywhere)", not any(m["name"] == "first/FLY" for m in info.get("minted", [])),
          info.get("minted"))
    V.fail.add("fly-delete")
    r, j = v.mint("fly-deploy-token", "--for", "web-app", "--as", "first/FLY2")
    kept = [t for t in V.fly.values() if t["input"]["name"].startswith("metacomputer first/FLY2 ")]
    info = json.loads(v.run("mint-info", "--json").stdout or "{}")
    m = next((x for x in info.get("minted", []) if x["name"] == "first/FLY2"), {})
    check("...and when deleting it at the vendor fails too: said (retry or revoke), the record kept with its key id, "
          "delivering", r.returncode == 4 and "deleting the new key failed" in j.get("reason", "") and len(kept) == 1
          and m.get("state") == "delivering" and m.get("key_id") and m.get("missing") == ["flaky", "keys"], (j, m))
    os.remove(flaky_flag)
    r = v.run("mint-retry", "first/FLY2", "--json")
    check("...mint retry once the destination works: delivered to both, the record active",
          r.returncode == 0 and kept and open(store_file(deploy, "first/FLY2")).read() == kept[0]["value"]
          and open(store_file(store, "first/FLY2")).read() == kept[0]["value"], r.stdout + r.stderr)

    print("# the vault as a destination, and a value the destination's form can't take")
    for args in (["--kind", "cloudflare-token", "--targets", "dns", "--names", "vlt/*", "--to", "vaultapi"],
                 ["--kind", "fly-deploy-token", "--targets", "web-app", "--names", "vlt/*", "--to", "vaultapi"]):
        rc, out = v.tty(["rule", "add", "mint", *args, "--passphrase"], [("Vault passphrase", PASS + "\n")])
    r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "vlt/CF")
    listing = json.loads(v.run("list", "--json").stdout or "{}")
    check("a Cloudflare token into the vault itself (an API key for tokens through the proxy): stored as vlt.CF",
          r.returncode == 0 and "vlt.CF" in json.dumps(listing), (j, listing))
    # The destination is for another API now, so the next key under that name is another account's.
    answer = [("Vault passphrase", PASS + "\n")]
    v.tty(["rule", "add", "mint", "--kind", "cloudflare-token", "--targets", "dns", "--names", "vlt/CF", "--to", "vaultapi", "--rotate",
           "--passphrase"], answer)
    rc, out = v.tty(["rule", "add", "--secret", "vlt.CF", "--project", TD, "--for", "1h", "--passphrase"], answer)
    rid = (re.findall(r"Rule ([0-9a-f]{8})", out) or ["-"])[0]

    def rotated():
        """A new key under the name: whether that worked, and whether the rule for vlt.CF is still there."""
        r_, _ = v.mint("cloudflare-token", "--for", "dns", "--as", "vlt/CF", "--rotate")
        return r_.returncode == 0, rid in [x["id"] for x in json.loads(v.run("rule", "list", "--json").stdout or "{}").get("rules", [])]
    same = rotated()
    v.tty(["dest", "add", "vaultapi", "--vault", "--kind", "api", "--api-host", "api2.example.com", "--replace"], answer)
    other = rotated()
    recs = [json.loads(l_) for l_ in open(os.path.join(VDIR, "audit.jsonl"))]
    check("a new key under a secret's name keeps the unattended rule that names it; one for another API's host ends it, which is said "
          "and recorded", rc == 0 and same == (True, True) and other == (True, False) and f"({rid})" in v.unlock.text()
          and [x.get("result") for x in recs if x.get("op") == "rule_remove" and x.get("rule_id") == rid] == ["ok"],
          (rid, same, other, v.unlock.text()[-600:]))
    n_fly, dels = len(V.fly), sum(1 for x in V.log if x[:2] == ("fly", "delete"))
    r, j = v.mint("fly-deploy-token", "--for", "web-app", "--as", "vlt/FLY")
    check("a Fly token (it has a space) into a vault API destination, which takes none: refused once the value is known, "
          "and the new key deleted at the vendor again", r.returncode == 4 and "without spaces" in j.get("reason", "")
          and "deleted at the vendor again" in j.get("reason", "") and len(V.fly) == n_fly
          and sum(1 for x in V.log if x[:2] == ("fly", "delete")) == dels + 1, j)
    api = ["--vault", "--kind", "api", "--api-host"]
    took = [h for h in ("api.example.com:65536", "api.example.com:0", "a..b", "-a.example", "a-.example", "x" * 64 + ".example")
            if v.run("dest", "add", "badhost", *api, h).returncode != 64]
    check("dest add refuses an API host that `set` refuses: a port outside 1-65535, an empty part, one too long or that starts or ends "
          "with '-'", not took, took)
    # (A destination that an earlier vault took with a port past 65535: a key's requests would go to another port than the one named.)
    v.tty(["dest", "add", "badhost", *api, "api.example.com:65979", "--replace"], answer, extra={"MCOMP_VAULT_TEST_EARLIER_API_HOST": "1"})
    v.tty(["rule", "add", "mint", "--kind", "cloudflare-token", "--targets", "dns", "--names", "old/*", "--to", "badhost", "--passphrase"], answer)
    r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "old/CF")
    held = v.run("list", "--json").stdout
    v.tty(["dest", "add", "badhost", *api, "api.example.com:443", "--replace"], answer)
    r2, j2 = v.mint("cloudflare-token", "--for", "dns", "--as", "old/CF")
    check("...with one saved earlier with such a host no key is made, and says how to add it again; once it is, it works", r.returncode == 2
          and not j.get("key_id") and "badhost: its API host (api.example.com:65979) isn't one" in j.get("reason", "") and "secrets dest add NAME --vault --kind api --api-host HOST --replace"
          in j.get("reason", "") and "old.CF" not in held and r2.returncode == 0, (r.returncode, j, r2.returncode, j2))

    print("# rotation: the new key everywhere first, then the old one deleted at the vendor")
    r, j = v.mint("aws-access-key", "--for", "ci-other", "--as", "rot/AWS_SECRET", "--id-as", "rot/AWS_ID")
    first = j.get("key_id")
    check("a key under the rotation rule (keys then flaky)", r.returncode == 0 and first in V.users["ci-other"], j)
    open(flaky_flag, "w").close()
    r, j = v.mint("aws-access-key", "--for", "ci-other", "--as", "rot/AWS_SECRET", "--id-as", "rot/AWS_ID", "--rotate")
    second = j.get("key_id")
    check("a rotation that reaches only the first destination: exit 4, the old key kept at the vendor (a destination still "
          "holds it), `mint retry` named", r.returncode == 4 and first in V.users["ci-other"] and second in V.users["ci-other"]
          and "mint retry" in j.get("reason", "") and j.get("old_key_active") == first
          and open(store_file(store, "rot/AWS_SECRET")).read() == V.aws[second][1]
          and open(store_file(deploy, "rot/AWS_SECRET")).read() == V.aws[first][1], j)
    r, j = v.mint("aws-access-key", "--for", "ci-other", "--as", "rot/AWS_SECRET", "--id-as", "rot/AWS_ID", "--rotate")
    check("...a new mint of that name waits until it's finished", r.returncode == 2 and "isn't finished" in j.get("reason", ""), j)
    os.remove(flaky_flag)
    V.fail.add("aws-delete")
    r = v.run("mint-retry", "rot/AWS_SECRET", "--json")
    j = json.loads(r.stdout or "{}")
    check("mint retry: the destination that lacked it gets it; the old key's delete fails at the vendor: said, still active",
          r.returncode == 0 and open(store_file(deploy, "rot/AWS_SECRET")).read() == V.aws[second][1]
          and open(store_file(deploy, "rot/AWS_ID")).read() == second and first in V.users["ci-other"]
          and j.get("old_key_active") == first and "mint retry" in j.get("note", ""), r.stdout + r.stderr)
    V.fail.add("aws-delete")
    r = v.run("mint-retry", "rot/AWS_SECRET", "--json")
    j = json.loads(r.stdout or "{}")
    check("mint retry while the vendor still can't delete the old key: exit 4, and the reason says so (never 'no answer')",
          r.returncode == 4 and "still active" in j.get("reason", "") and j.get("old_key_active") == first, r.stdout + r.stderr)
    r = v.run("mint-retry", "rot/AWS_SECRET", "--json")
    check("mint retry again: the old key deleted at the vendor (only now, every destination having the new one)",
          r.returncode == 0 and first not in V.users["ci-other"] and second in V.users["ci-other"], r.stdout + r.stderr)
    order = [x for x in V.log if x[0] == "aws" and x[1] in ("CreateAccessKey", "DeleteAccessKey") and x[2] == "ci-other"]
    check("...IAM saw: create, create, then the deletes (after the deliveries)", [x[1] for x in order]
          == ["CreateAccessKey", "CreateAccessKey", "DeleteAccessKey", "DeleteAccessKey", "DeleteAccessKey"], order)
    r, j = v.mint("aws-access-key", "--for", "ci-other", "--as", "rot/AWS_SECRET", "--id-as", "rot/AWS_ID", "--rotate")
    third = j.get("key_id")
    check("a rotation that reaches everything: delivered, then the old key deleted at once", r.returncode == 0
          and second not in V.users["ci-other"] and V.users["ci-other"] == [third] and "deleted at the vendor" in j.get("note", "")
          and open(store_file(deploy, "rot/AWS_SECRET")).read() == V.aws[third][1], j)
    r, j = v.mint("aws-access-key", "--for", "ci-full", "--as", "rot/AWS_FULL", "--id-as", "rot/AWS_FULLID")
    check("a user with two keys already: the vendor's part refuses (its limit), saying to delete or revoke one first, never to "
          "rotate (a rotation needs room for the new key too)", r.returncode == 4
          and "delete or revoke one there first" in j.get("reason", "") and "rotat" not in j.get("reason", ""), j)

    print("# outside the rules: asks the owner once (capture-policy --outside-rules ask), never for a rotation")
    rc, out = v.tty(["capture-policy", "--outside-rules", "ask"], [("Vault passphrase", PASS + "\n")])
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("r", v.mint("cloudflare-token", "--for", "dns", "--as", "asked/CF", "--to", "keys")))
    at = len(v.unlock.text())
    th.start()
    v.unlock.expect("Mint: make a new cloudflare-token", timeout=60)
    v.unlock.expect("Type asked/CF", timeout=10)
    question = v.unlock.text()[at:]
    v.unlock.send("asked/CF\n")
    th.join(120)
    r, j = box.get("r", (None, {}))
    check("a mint no rule covers asks at the unlock terminal; allowed there, it's made and stored", rc == 0 and r is not None
          and r.returncode == 0 and j.get("asked") is True and os.path.exists(store_file(store, "asked/CF")), j)
    check("...its question says who asks", re.search(r"\n +Asked by [^\r\n]*pid \d+", question) is not None, question)
    r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "asked/CF", "--to", "keys", "--rotate")
    check("...a rotation outside the rules is never asked: refused", r.returncode == 2 and "only a mint rule with --rotate" in j.get("reason", ""), j)
    rc, out = v.tty(["capture-policy", "--outside-rules", "refuse"], [("Vault passphrase", PASS + "\n")])

    print("# what the vault runs: the pinned adapter, its argv, environment and folder")
    spy_out = os.path.join(TD, "spy.json")
    spy_deleted = os.path.join(TD, "spy-deleted")
    spy_slow = os.path.join(TD, "spy-slow")
    spy = os.path.join(TD, "adapters", "spy.py")
    open(spy, "w").write("""import json, os, sys, time
KINDS = {"spy-key": {"label": "a spy", "target": "anything", "target_pattern": "^[a-z0-9]{1,10}$", "key_id_pattern": "^[0-9]{1,10}$",
         "credential": [{"name": "token", "label": "a token", "pattern": "^[A-Za-z0-9]{8,64}$"}], "settings": [],
         "templates": False, "expiry": True, "id_is_credential": False, "max_lifetime_s": 7 * 86400}}
req = json.loads(sys.stdin.read())
if req["op"] == "create" and os.path.exists(%r):
    print(open(%r).read())
    sys.exit(0)
if req["op"] == "create" and (req.get("target") == "slow" or os.path.exists(%r)):
    open(%r, "w").close()
    time.sleep(8)
if req["op"] == "create" and req.get("target") == "slow2":
    time.sleep(2)
if req["op"] != "describe":
    json.dump({"argv": sys.argv, "env": dict(os.environ), "cwd": os.getcwd(), "flags": [sys.flags.isolated, sys.flags.no_site,
               sys.flags.dont_write_bytecode], "got_credential": sorted(req.get("credential", {})), "op": req["op"]},
              open(%r, "w"))
if req["op"] == "delete":
    open(%r, "a").write(req.get("key_id", "") + "\\n")
n = str(int(time.time() * 1000) %% 100000)
print(json.dumps({"ok": True, "v": 1, "kinds": KINDS} if req["op"] == "describe" else
                 {"outcome": "created", "key_id": n, "value": "spyvalue" + "x" * 20 + n, "expires": None} if req["op"] == "create" else
                 {"outcome": "deleted"}))
""" % (os.path.join(TD, "spy-answer.json"), os.path.join(TD, "spy-answer.json"), spy_slow, os.path.join(TD, "spy-started"),
       spy_out, spy_deleted))
    spy_token = rand(24)
    rc, out = v.tty(["mint-setup", "spy-key", "--adapter", spy, "--python", PY], [("Vault passphrase", PASS + "\n"), ("a token: ", spy_token + "\n")])
    rc2, out2 = v.tty(["rule", "add", "mint", "--kind", "spy-key", "--targets", "spy", "--targets", "slow", "--targets", "slow2",
                       "--names", "spy/*", "--to", "keys", "--lifetime", "7d", "--passphrase"], [("Vault passphrase", PASS + "\n")])
    r, j = v.mint("spy-key", "--for", "spy", "--as", "spy/KEY")
    seen = json.load(open(spy_out)) if os.path.exists(spy_out) else {}
    check("the adapter runs as `PYTHON -I -S -B -c PINNED-BYTES run` (the bytes checked, never a file opened again) from /, in "
          "isolated mode, with the vault's fixed environment (PATH, HOME, the C locale: nothing of the unlock's), the credential "
          "only on its standard input",
          rc == 0 and rc2 == 0 and r.returncode == 0 and seen.get("argv") == ["-c", "run"] and seen.get("cwd") == "/"
          and seen.get("flags") == [1, 1, 1] and set(seen.get("env", {})) <= {"PATH", "HOME", "LANG", "LC_ALL", "__CF_USER_TEXT_ENCODING"}
          and spy_token not in json.dumps(seen.get("argv")) + json.dumps(seen.get("env")) and seen.get("got_credential") == ["token"],
          (j, seen))
    r, j = v.mint("spy-key", "--for", "slow", "--as", "spy/SLOW")
    r2 = v.run("mint-retry", "spy/SLOW", "--json")
    info = json.loads(v.run("mint-info", "--json").stdout or "{}")
    m = next((x for x in info.get("minted", []) if x["name"] == "spy/SLOW"), {})
    check("an adapter that doesn't answer in time: said (no usable answer: the vendor may or may not have made a key), the "
          "record kept as unknown (no key id); mint retry can't finish it and says what the owner does",
          r.returncode == 4 and "no usable answer" in j.get("reason", "") and "mint resolve" in j.get("reason", "")
          and m.get("state") == "unknown" and "key_id" not in m and m.get("unknowns")
          and r2.returncode == 2 and "mint resolve" in r2.stdout + r2.stderr, (j, m, r2.stdout[-300:]))
    r3, j3 = v.mint("spy-key", "--for", "spy", "--as", "spy/SLOW")
    check("...no new mint of that name until the owner resolves it", r3.returncode == 2 and "mint resolve" in j3.get("reason", ""), j3)
    rc, out = v.tty(["mint-resolve", "spy/SLOW"], [("Vault passphrase", PASS + "\n"), ("Type yes: ", "yes\n")])
    info = json.loads(v.run("mint-info", "--json").stdout or "{}")
    check("...the owner's mint resolve (after looking at the vendor) clears it: the record is gone",
          rc == 0 and "Resolved spy/SLOW" in out and not any(x["name"] == "spy/SLOW" for x in info.get("minted", [])), out[-300:])
    rc, out = v.tty(["rule", "add", "mint", "--kind", "spy-key", "--targets", "spy", "--targets", "slow", "--names", "rot2/*", "--to", "keys",
                     "--rotate", "--lifetime", "7d", "--passphrase"], [("Vault passphrase", PASS + "\n")])
    r1, j1 = v.mint("spy-key", "--for", "spy", "--as", "rot2/KEY")
    before = open(store_file(store, "rot2/KEY")).read() if os.path.exists(store_file(store, "rot2/KEY")) else None
    open(spy_slow, "w").close()
    r, j = v.mint("spy-key", "--for", "spy", "--as", "rot2/KEY", "--rotate")
    os.remove(spy_slow)
    info = json.loads(v.run("mint-info", "--json").stdout or "{}")
    m = next((x for x in info.get("minted", []) if x["name"] == "rot2/KEY"), {})
    check("a rotation whose adapter doesn't answer: the earlier key stays the current one (active, its id, in its "
          "destinations), with the possible key listed",
          r1.returncode == 0 and r.returncode == 4 and "still the key it was" in j.get("reason", "") and m.get("state") == "active"
          and m.get("key_id") == j1.get("key_id") and m.get("unknowns") and before
          and open(store_file(store, "rot2/KEY")).read() == before, (j, m))
    r4, j4 = v.mint("spy-key", "--for", "spy", "--as", "rot2/KEY", "--rotate")
    info = json.loads(v.run("mint-info", "--json").stdout or "{}")
    m = next((x for x in info.get("minted", []) if x["name"] == "rot2/KEY"), {})
    check("...the next rotation is refused until the owner resolves it, so the possible key never drops off the list",
          r4.returncode == 2 and "mint resolve" in j4.get("reason", "") and m.get("unknowns"), (j4, m))
    rc, out = v.tty(["mint-resolve", "rot2/KEY"], [("Vault passphrase", PASS + "\n"), ("Type yes: ", "yes\n")])
    r5, j5 = v.mint("spy-key", "--for", "spy", "--as", "rot2/KEY", "--rotate")
    check("...once resolved, the next rotation goes ahead", rc == 0 and r5.returncode == 0, (out[-200:], j5))
    with open(spy, "a") as f:
        f.write("# changed\n")
    r, j = v.mint("spy-key", "--for", "spy", "--as", "spy/KEY2")
    check("an adapter changed since setup: refused before anything is made (set it up again if the change is yours)",
          r.returncode == 2 and "changed since you set the kind up" in j.get("reason", ""), j)

    print("# revoke: only the owner, at their own terminal; the vendor deletes it; the destinations named")
    r = v.run("mint-revoke", "proj/FLY_TOKEN")
    check("mint revoke without a terminal: refused", r.returncode != 0 and "own terminal" in r.stderr, r.stderr)
    if userterm.fake_agent("codex"):
        rc, out = v.tty(["mint-revoke", "proj/FLY_TOKEN"], [], under_agent=True)
        check("mint revoke under an agent session: refused", rc != 0 and "not from inside" in out, out[-200:])
    fly_id = next(m["key_id"] for m in json.loads(v.run("mint-info", "--json").stdout)["minted"] if m["name"] == "proj/FLY_TOKEN")
    rc, out = v.tty(["mint-revoke", "proj/FLY_TOKEN"], [("Vault passphrase", PASS + "\n")])
    check("mint revoke at the owner's terminal: deleted at the vendor, and the destinations that still hold it named",
          rc == 0 and fly_id not in V.fly and "keys, flaky" in out and "no longer works" in out, out[-500:])
    info = json.loads(v.run("mint-info", "--json").stdout or "{}")
    m = next((x for x in info.get("minted", []) if x["name"] == "proj/FLY_TOKEN"), {})
    check("...the record stays, revoked (mint --rules says its destinations hold a deleted key's value)",
          m.get("state") == "revoked" and m.get("revoked"), m)
    rc, out = v.tty(["mint-revoke", "proj/FLY_TOKEN"], [("Vault passphrase", PASS + "\n")])
    check("...revoked twice: said, nothing sent", rc != 0 and "revoked already" in out, out[-200:])
    r = v.run("mint-info")
    check("mint-info (the agent may read it): kinds, rules, what was minted; never a credential or a value",
          r.returncode == 0 and "aws-access-key" in r.stdout and "proj/CF_TOKEN" in r.stdout
          and not any(a in r.stdout for a in ADMIN_VALUES), r.stdout[-400:])
    info = json.loads(v.run("mint-info", "--json").stdout or "{}")
    check("...its kinds list each credential field's name and never its value", all("credential" not in k and k.get("credential_fields")
                                                                                       for k in info.get("kinds", [])), info.get("kinds"))


def entry_of(v, name):
    info = json.loads(v.run("mint-info", "--json").stdout or "{}")
    return next((x for x in info.get("minted", []) if x["name"] == name), {})


def owner_tty(v, argv, more=()):
    """A command at the owner's terminal that asks for the passphrase first."""
    return v.tty(argv, [("Vault passphrase", PASS + "\n"), *more])


# A vendor's stand-in of its own for the checks below, as one adapter: a create waits while `cut-hold` is there (once
# `cut-started` says it runs) and answers what `cut-answer.json` says, if it's there; a key is deleted only with the
# credential and for the target it was made with, and not while `cut-fail` names it; the answer is lost while `cut-dark` is
# there, and no record can be written from then on (record-fail) while `cut-full` is. `cut-runs` lists what ran. Its second
# kind, cut-tpl, is the same with templates.
CUT = """import hashlib, json, os, sys, time
ADAPTER = 1
KINDS = {"cut-key": {"label": "a key cut off", "target": "anything", "target_pattern": "^[a-z0-9]{1,10}$", "key_id_pattern": "^[0-9]{1,10}$",
         "credential": [{"name": "token", "label": "a token", "pattern": "^[A-Za-z0-9]{8,64}$"}], "settings": [],
         "templates": False, "expiry": True, "id_is_credential": False, "max_lifetime_s": 7 * 86400}}
KINDS["cut-tpl"] = dict(KINDS["cut-key"], templates=True)
D = %r
def at(name):
    return os.path.join(D, name)
def lines(name):
    return open(at(name)).read().splitlines() if os.path.exists(at(name)) else []
def add(name, line):
    with open(at(name), "a") as f:
        f.write(line + "\\n")
req = json.loads(sys.stdin.read())
op = req["op"]
who = hashlib.sha256(req.get("credential", {}).get("token", "").encode()).hexdigest()[:16]
add("cut-runs", json.dumps({"op": op, "exe": sys.executable, "adapter": ADAPTER, "template": req.get("template")}))
if op == "describe":
    ans = {"ok": True, "v": 1, "kinds": KINDS}
elif op == "check-template":
    ans = {"ok": True}
elif op == "create":
    open(at("cut-started"), "w").close()
    while os.path.exists(at("cut-hold")):
        time.sleep(0.02)
    if os.path.exists(at("cut-answer.json")):
        ans = json.load(open(at("cut-answer.json")))
    else:
        kid = str(100 + len(lines("cut-made")))
        add("cut-made", " ".join([kid, who, req["target"]]))
        ans = {"outcome": "created", "key_id": kid, "value": "cutvalue" + "x" * 20 + kid, "expires": None}
else:
    kid = req["key_id"]
    made = [x.split() for x in lines("cut-made") if x.split()[0] == kid]
    if kid in lines("cut-fail"):
        ans = {"outcome": "failed", "error": "vendor_error"}
    elif not made or kid in lines("cut-gone"):
        ans = {"outcome": "gone"}
    elif made[0][1:] != [who, req["target"]]:
        ans = {"outcome": "failed", "error": "forbidden"}
    else:
        add("cut-gone", kid)
        ans = {"outcome": "unknown", "error": "no_answer"} if os.path.exists(at("cut-dark")) else {"outcome": "deleted"}
    if os.path.exists(at("cut-full")):
        open(at("record-fail"), "w").close()
print(json.dumps(ans))
"""


def cut(name):
    """One of the stand-in's files."""
    return os.path.join(TD, "cut-" + name)


def cut_lines(name):
    return open(cut(name)).read().splitlines() if os.path.exists(cut(name)) else []


def until(cond, seconds=60):
    """Waits for COND, the sign that something has got there; whether it came within SECONDS."""
    end = time.time() + seconds
    while not cond():
        if time.time() > end:
            return False
        time.sleep(0.05)
    return True


def restart_unlock(v, **env):
    """The unlock process ended at its terminal, and another started with ENV's changes to its environment."""
    v.unlock.send("\x03")
    v.unlock.wait(15)
    outputs.append(v.unlock.text())
    v.unlock.close()
    v.env.update(env)
    v.start_unlock()


def stop_unlock(v):
    """The unlock process stopped where it is (or gone already), with nothing of its own done about it."""
    os.kill(v.unlock.pid, signal.SIGKILL)
    os.waitpid(v.unlock.pid, 0)
    outputs.append(v.unlock.text())
    v.unlock.close()


def cut_off(v, *argv):
    """A mint whose unlock process is stopped while the vendor makes the key, before its answer is recorded."""
    if os.path.exists(cut("started")):
        os.remove(cut("started"))
    n_made = len(cut_lines("made"))
    open(cut("hold"), "w").close()
    th = threading.Thread(target=lambda: v.mint(*argv))
    th.start()
    up = until(lambda: os.path.exists(cut("started")))
    stop_unlock(v)
    th.join(60)
    os.remove(cut("hold"))
    made = until(lambda: len(cut_lines("made")) > n_made)       # (the vendor made it, and nobody heard)
    v.start_unlock()
    return up and made


def fix_checks(v, store, deploy, flaky_flag, paths):
    print("# the review's and the audit's findings (#139), each with a check of its own")
    state = {}
    def _f0():
        # F1: a rotation never touches another key's names.
        owner_tty(v, ["rule", "add", "mint", "--kind", "aws-access-key", "--targets", "ci-f1", "--names", "f1/*", "--to", "keys", "--rotate", "--passphrase"])
        owner_tty(v, ["rule", "add", "mint", "--kind", "cloudflare-token", "--targets", "dns", "--names", "f1/*", "--to", "keys", "--passphrase"])
        r1, j1 = v.mint("aws-access-key", "--for", "ci-f1", "--as", "f1/S1", "--id-as", "f1/I1")
        r2, j2 = v.mint("cloudflare-token", "--for", "dns", "--as", "f1/OTHER")
        other_before = open(store_file(store, "f1/OTHER")).read() if os.path.exists(store_file(store, "f1/OTHER")) else None
        keys_before = list(V.users["ci-f1"])
        r, j = v.mint("aws-access-key", "--for", "ci-f1", "--as", "f1/S1", "--id-as", "f1/OTHER", "--rotate")
        check("F1: a rotation whose --id-as is another minted key's name: refused, nothing made, the other key's name untouched",
              r1.returncode == 0 and r2.returncode == 0 and r.returncode == 2 and V.users["ci-f1"] == keys_before
              and open(store_file(store, "f1/OTHER")).read() == other_before, (j1.get("reason"), j2.get("reason"), j))

    def _f1():
        # F2: a rotation reaches every destination the old key went to.
        owner_tty(v, ["rule", "add", "mint", "--kind", "cloudflare-token", "--targets", "dns", "--names", "cf2/*", "--to", "keys", "--to",
                      "flaky", "--rotate", "--passphrase"])
        r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "cf2/A")
        first = j.get("key_id")
        r2, j2 = v.mint("cloudflare-token", "--for", "dns", "--as", "cf2/A", "--rotate", "--to", "keys")
        check("F2: a rotation with --to naming only some of the old key's destinations: refused (moving it is the owner's), the "
              "old token still live", r.returncode == 0 and r2.returncode == 2 and "every destination the old key went to" in j2.get("reason", "")
              and first in V.cf, j2)

        # F14: revoke during a partial rotation names every destination still holding the old key.
        open(flaky_flag, "w").close()
        r3, j3 = v.mint("cloudflare-token", "--for", "dns", "--as", "cf2/A", "--rotate")
        os.remove(flaky_flag)
        rc, out = owner_tty(v, ["mint-revoke", "cf2/A"])
        check("F14: revoking during a partial rotation deletes both tokens and names flaky too (it held the old one)",
              r3.returncode == 4 and rc == 0 and "flaky" in out and "keys" in out and first not in V.cf, out[-500:])

    def _f3():
        # A4 + A5: a rotation keeps its target; a mint rule is removed only at the owner's terminal.
        rc, out = owner_tty(v, ["rule", "add", "mint", "--kind", "fly-deploy-token", "--targets", "prod-app", "--names", "shared/*", "--to",
                                "keys", "--rotate", "--passphrase"])
        prod_rule = re.search(r"Rule ([0-9a-f]{8})", out).group(1) if re.search(r"Rule ([0-9a-f]{8})", out) else ""
        r, j = v.mint("fly-deploy-token", "--for", "prod-app", "--as", "shared/KEY")
        prod_tok = j.get("key_id")
        r2 = v.run("rule", "remove", prod_rule)
        check("A5: removing a mint rule without the owner's terminal: refused (only the owner removes one)", r2.returncode != 0
              and any(x["id"] == prod_rule for x in json.loads(v.run("rule", "list", "--json").stdout or "{}").get("rules", [])), r2.stderr)
        ans = raw_request({"op": "rule_remove", "id": prod_rule})
        check("...and straight to the socket: refused too, the owner's alone", ans.get("ok") is False and ans.get("owner_only") is True, ans)
        rc, out = owner_tty(v, ["rule", "remove", prod_rule])
        check("...the owner removes it at their own terminal, with the passphrase", rc == 0 and "Removed rule" in out, out[-200:])
        owner_tty(v, ["rule", "add", "mint", "--kind", "fly-deploy-token", "--targets", "dev-app", "--names", "shared/*", "--to", "keys",
                      "--rotate", "--passphrase"])
        r3, j3 = v.mint("fly-deploy-token", "--for", "dev-app", "--as", "shared/KEY", "--rotate")
        check("A4: a rotation under a rule for dev-app of a key minted for prod-app: refused (a rotation keeps its target), the "
              "production token untouched", r.returncode == 0 and r3.returncode == 2 and "keeps the target" in j3.get("reason", "")
              and prod_tok in V.fly, j3)

    def _f4():
        # A11: a mint rule asked for straight at the socket (no terminal): refused before anything is asked of macOS.
        before = v.unlock.text().count("rule asked for")
        ans = raw_request({"op": "rule_add", "use": "mint", "mint_kind": "cloudflare-token", "targets": ["dns"], "names": ["evil/*"],
                           "dests": ["keys"], "rotate": True, "unchecked": False, "for_s": 86400, "project": ""})
        rules = json.loads(v.run("rule", "list", "--json").stdout or "{}").get("rules", [])
        check("A11: a mint rule asked for by a program at the socket (not the owner's terminal): refused, no dialog, no rule",
              ans.get("ok") is False and "own terminal" in ans.get("reason", "") and v.unlock.text().count("rule asked for") == before
              and not any("evil/*" in (x.get("names") or []) for x in rules), ans)

    def _f5():
        # F5: a create whose answer never comes (the connection cut after the vendor made it): kept as unknown.
        V.fail.add("cf-create-drop")
        r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "f1/DROP")
        e = entry_of(v, "f1/DROP")
        made = [t for t in V.cf.values() if (t["body"].get("name") or "").startswith("metacomputer f1/DROP ")]
        check("F5: the vendor made it and the answer never came: unknown, kept (no live key untracked), the owner told to resolve",
              r.returncode == 4 and "mint resolve" in j.get("reason", "") and e.get("state") == "unknown" and e.get("unknowns") and len(made) == 1,
              (j, e))
        owner_tty(v, ["mint-resolve", "f1/DROP"], [("Type yes: ", "yes\n")])

    def _f6():
        # F7 / A2: a vendor's words never reach anything.
        V.cf_echo = "ECHOED" + rand(30)
        V.fail.add("cf-create-words")
        r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "f1/WORDS")
        audit = open(os.path.join(VDIR, "audit.jsonl")).read()
        check("F7/A2: a refusal whose words hold the admin token and a value: none of it in the answer, the audit log or the "
              "unlock terminal; the vault's own words", r.returncode == 4 and "VENDORWORDS" not in r.stdout + r.stderr + audit + v.unlock.text()
              and CF_ADMIN not in r.stdout + audit and V.cf_echo not in r.stdout + audit and "bad_request" not in j.get("reason", "-")
              and "refused the request" in j.get("reason", ""), j)

    def _f7():
        # A3: an id that's the value itself: never recorded or shown.
        V.fail.add("cf-id-is-value")
        r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "f1/IDVAL")
        leaked = [t["value"] for t in V.cf.values() if t["value"] in r.stdout + r.stderr + open(os.path.join(VDIR, "audit.jsonl")).read()
                  + json.dumps(entry_of(v, "f1/IDVAL"))]
        check("A3: an answer whose id is the token itself: never recorded, shown or delivered (kept as unknown, no id)",
              r.returncode == 4 and not leaked and entry_of(v, "f1/IDVAL").get("state") == "unknown"
              and not os.path.exists(store_file(store, "f1/IDVAL")), j)
        owner_tty(v, ["mint-resolve", "f1/IDVAL"], [("Type yes: ", "yes\n")])

    def _f8():
        # F17: a key that isn't one, and deleting it fails: kept with its id, never said deleted.
        V.fail.update({"cf-bad-value", "cf-delete"})
        r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "f1/BAD")
        e = entry_of(v, "f1/BAD")
        check("F17: a token the vault can't keep, whose delete then fails: kept as unknown with its id (revocable), never said deleted",
              r.returncode == 4 and "deleted at the vendor again" not in j.get("reason", "") and e.get("state") == "unknown"
              and any(u.get("key_id") for u in e.get("unknowns", [])), (j, e))
        rc, out = owner_tty(v, ["mint-revoke", "f1/BAD"])
        check("...and the owner's revoke deletes it by that id", rc == 0 and "deleted at the vendor" in out
              and not any(u.get("key_id") for u in entry_of(v, "f1/BAD").get("unknowns", [])), out[-300:])
        check("...which leaves nothing to resolve (the record revoked)", entry_of(v, "f1/BAD").get("state") == "revoked")

    def _f9():
        # F8 / A6: a retry needs a rule that still covers it; without one, only the owner finishes it.
        rc, out = owner_tty(v, ["rule", "add", "mint", "--kind", "cloudflare-token", "--targets", "dns", "--names", "f8/*", "--to", "keys",
                                "--to", "flaky", "--allow-unchecked", "--passphrase"])
        f8 = re.search(r"Rule ([0-9a-f]{8})", out).group(1) if re.search(r"Rule ([0-9a-f]{8})", out) else ""
        open(flaky_flag, "w").close()
        r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "f8/KEY")
        os.remove(flaky_flag)
        owner_tty(v, ["rule", "remove", f8])
        r2 = v.run("mint-retry", "f8/KEY", "--json")
        j2 = json.loads(r2.stdout or "{}")
        check("F8/A6: a retry after the owner removed the rule: refused (only the owner finishes it), nothing delivered",
              r.returncode == 4 and r2.returncode == 2 and j2.get("owner_only") is True and not os.path.exists(store_file(deploy, "f8/KEY")), j2)
        rc, out = owner_tty(v, ["mint-retry", "f8/KEY"])
        check("...the owner finishes it at their own terminal, with the passphrase", rc == 0 and os.path.exists(store_file(deploy, "f8/KEY")),
              out[-300:])

    def _f10():
        # F9: a retry goes through the required audit sink, as a mint does.
        owner_tty(v, ["rule", "add", "mint", "--kind", "cloudflare-token", "--targets", "dns", "--names", "f9/*", "--to", "keys",
                      "--to", "flaky", "--allow-unchecked", "--passphrase"])
        open(flaky_flag, "w").close()
        r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "f9/KEY")
        os.remove(flaky_flag)
        import socket as _s
        closed = _s.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        rc, out = owner_tty(v, ["audit-sink", "add", "req", "--kind", "webhook", "--url", f"http://127.0.0.1:{port}/req", "--required"])
        r2 = v.run("mint-retry", "f9/KEY", "--json")
        j2 = json.loads(r2.stdout or "{}")
        check("F9: a retry while a required audit sink can't be reached: refused before anything is delivered",
              r.returncode == 4 and r2.returncode == 2 and "required audit sink" in j2.get("reason", "")
              and not os.path.exists(store_file(deploy, "f9/KEY")), (out[-200:], j2))
        owner_tty(v, ["audit-sink", "remove", "req"])
        r3 = v.run("mint-retry", "f9/KEY", "--json")
        check("...once the sink is gone, the retry goes ahead", r3.returncode == 0 and os.path.exists(store_file(deploy, "f9/KEY")), r3.stdout)

    def _f11():
        # (The spy adapter was changed above, to see the pin refuse it: the owner sets it up again, keeping its credential.)
        rc, out = v.tty(["mint-setup", "spy-key", "--adapter", os.path.join(TD, "adapters", "spy.py"), "--python", PY, "--replace",
                         "--keep-credential"], [("Vault passphrase", PASS + "\n")])
        check("mint setup --replace --keep-credential pins the changed adapter again (the same credential and settings: the same "
              "setup generation)", rc == 0 and "Saved spy-key" in out and "earlier setup" not in out, out[-300:])

    def _f12():
        # F15 / A9: the owner's revoke waits for a mint of the same name in progress, and never loses to it.
        box = {}
        th = threading.Thread(target=lambda: box.setdefault("r", v.mint("spy-key", "--for", "slow2", "--as", "spy/RACE")))
        th.start()
        time.sleep(0.8)
        rc, out = owner_tty(v, ["mint-revoke", "spy/RACE"])
        th.join(60)
        rm, jm = box.get("r", (None, {}))
        e = entry_of(v, "spy/RACE")
        deleted = open(os.path.join(TD, "spy-deleted")).read().split() if os.path.exists(os.path.join(TD, "spy-deleted")) else []
        check("F15/A9: revoke during a mint of the same name waits for it, then deletes the key it made: revoked stays revoked",
              rm is not None and rm.returncode == 0 and rc == 0 and e.get("state") == "revoked" and jm.get("key_id") in deleted,
              (out[-300:], jm, e))

    def _f13():
        # F16: every destination took it, but the record couldn't be written: a failure, retryable.
        open(os.path.join(TD, "fill-disk"), "w").close()
        r, j = v.mint("spy-key", "--for", "spy", "--as", "spy/F16")
        for f in ("fill-disk", "record-fail"):
            os.remove(os.path.join(TD, f))
        check("F16: delivered, but the vault's record couldn't be written: not success (exit 4, no secret_minted), mint retry named",
              r.returncode == 4 and j.get("ok") is False and "mint retry" in j.get("reason", ""), j)

    def _f14():
        # F18: everything is checked again after the owner's answer.
        tmpd = standin(os.path.join(TD, "dests", "tmpdest"), "import sys\nif sys.argv[1] == 'check':\n    sys.exit(1)\nsys.stdin.read()\n")
        owner_tty(v, ["dest", "add", "tmpdest", "--run", tmpd, "--arg", "set", "--arg", "{name}", "--check-arg", "check", "--check-arg", "{name}",
                      "--stdin", "value"])
        owner_tty(v, ["capture-policy", "--outside-rules", "ask"])
        n_cf = len([x for x in V.log if x[:2] == ("cf", "create")])
        box = {}
        th = threading.Thread(target=lambda: box.setdefault("r", v.mint("cloudflare-token", "--for", "dns", "--as", "asked/F18", "--to", "tmpdest")))
        th.start()
        v.unlock.expect("Type asked/F18", timeout=60)
        rcd, outd = owner_tty(v, ["dest", "remove", "tmpdest"])
        v.unlock.send("asked/F18\n")
        th.join(120)
        r, j = box.get("r", (None, {}))
        check("F18: the owner removed the destination while the question waited: checked again after the answer, refused, nothing "
              "made at the vendor", rcd == 0 and r is not None and r.returncode == 2 and "checked again" in j.get("reason", "")
              and len([x for x in V.log if x[:2] == ("cf", "create")]) == n_cf, (outd[-200:], j))
        owner_tty(v, ["capture-policy", "--outside-rules", "refuse"])

    def _f15():
        # F19: an invalid --for never reaches the reason, the audit log or the events.
        marker = "Evil" + rand(12) + "!"
        r, j = v.mint("aws-access-key", "--for", marker, "--as", "proj/AWS_S9", "--id-as", "proj/AWS_I9")
        spool = "".join(open(f).read() for f in glob.glob(os.path.join(TD, "spool", "*.json")))
        check("F19: a --for that isn't a target of the kind: refused without repeating it (answer, audit log, events)",
              r.returncode == 2 and marker not in r.stdout + open(os.path.join(VDIR, "audit.jsonl")).read() + spool, j)

    def _f16():
        # F11: --passphrase with no --lifetime, for a kind whose keys can't last 90 days: its longest, shown and confirmed.
        rc, out = owner_tty(v, ["rule", "add", "mint", "--kind", "spy-key", "--targets", "spy", "--names", "f11/*", "--to", "keys", "--passphrase"],
                            [("Type yes: ", "yes\n")])
        check("F11: rule add mint --passphrase without --lifetime, for a kind whose keys last at most 7 days: its 7 days, shown "
              "and confirmed (as the Touch ID path does)", rc == 0 and "lifetime of 7 days" in out and "Rule " in out, out[-400:])

    def _f17():
        # F20: the wrapper takes one of --kinds and --rules, once.
        env = dict(v.env, MCOMP_VAULT_BIN=v.bin, MCOMP_VAULT_ALLOW_TEST_BUILD="1", PY=PY)
        r = subprocess.run([os.path.join(LAB, "bin", "metacomputer"), "secrets", "mint", "--kinds", "--rules"], capture_output=True,
                           text=True, env=env, timeout=120, stdin=subprocess.DEVNULL)
        outputs.append(r.stdout + r.stderr)
        r2 = subprocess.run([os.path.join(LAB, "bin", "metacomputer"), "secrets", "mint", "--kinds", "--kinds"], capture_output=True,
                            text=True, env=env, timeout=120, stdin=subprocess.DEVNULL)
        outputs.append(r2.stdout + r2.stderr)
        check("F20: secrets mint with both --kinds and --rules, or one twice: a usage error, nothing run", r.returncode != 0
              and r2.returncode != 0 and "one of them, once" in r.stderr + r2.stderr, (r.stderr[-300:], r2.stderr[-300:]))

    def _f18():
        # F3 / A10: a key is deleted with the setup that made it, even after the kind is set up again with another credential
        # and scope (an account's tokens).
        r, j = v.mint("cloudflare-token", "--for", "dns", "--as", "proj/CF_SCOPE")
        tok = j.get("key_id")
        rc, out = v.tty(["mint-setup", "cloudflare-token", "--adapter", paths["cloudflare-token"], "--python", PY, "--template",
                         "dns=" + os.path.join(TD, "dns.json"), "--setting", "account_id=" + ACCOUNT, "--replace"],
                        [("Vault passphrase", PASS + "\n"), ("minting API token", CF_ADMIN2 + "\n")])
        rc2, out2 = owner_tty(v, ["mint-revoke", "proj/CF_SCOPE"])
        check("F3/A10: after the kind is set up again (another token, account-owned), revoking a token the earlier setup made "
              "deletes it with that setup, really (the stand-in's user tokens no longer have it)", r.returncode == 0 and rc == 0
              and "keep its credential" in out and rc2 == 0 and tok not in V.cf, (out[-300:], out2[-300:]))
        r3, j3 = v.mint("cloudflare-token", "--for", "dns", "--as", "proj/CF_ACCT")
        check("...and a new token now comes from the account (the new setup)", r3.returncode == 0
              and V.cf.get(j3.get("key_id"), {}).get("path", "").startswith("/accounts/"), j3)

    def _r1():
        # R1: the unlock stopped after a rotation's reservation, before the vendor's answer was recorded: resolving puts the
        # key it was replacing back (with its destinations), never drops it.
        owner_tty(v, ["rule", "add", "mint", "--kind", "spy-key", "--targets", "spy", "--names", "r1/*", "--to", "keys", "--rotate",
                      "--lifetime", "7d", "--passphrase"])
        r1, j1 = v.mint("spy-key", "--for", "spy", "--as", "r1/KEY")
        first = j1.get("key_id")
        before = open(store_file(store, "r1/KEY")).read() if os.path.exists(store_file(store, "r1/KEY")) else None
        started = os.path.join(TD, "spy-started")
        if os.path.exists(started):
            os.remove(started)
        open(os.path.join(TD, "spy-slow"), "w").close()
        box = {}
        th = threading.Thread(target=lambda: box.setdefault("r", v.mint("spy-key", "--for", "spy", "--as", "r1/KEY", "--rotate")))
        th.start()
        for _ in range(200):
            if os.path.exists(started):
                break
            time.sleep(0.05)
        old = v.unlock
        os.kill(old.pid, signal.SIGKILL)       # the unlock stops while the vendor is making the new key
        os.waitpid(old.pid, 0)
        outputs.append(old.text())
        old.close()
        th.join(60)
        os.remove(os.path.join(TD, "spy-slow"))
        v.start_unlock()
        e = entry_of(v, "r1/KEY")
        check("R1: a rotation cut off before the vendor's answer was recorded: the record says so (pending, no key id, the "
              "possible key listed for the owner)", r1.returncode == 0 and os.path.exists(started) and e.get("state") == "pending"
              and "key_id" not in e and e.get("unknowns"), e)
        r2, j2 = v.mint("spy-key", "--for", "spy", "--as", "r1/KEY", "--rotate")
        check("...no new mint or rotation of the name until the owner resolves it", r2.returncode == 2 and "mint resolve" in j2.get("reason", ""), j2)
        rc, out = owner_tty(v, ["mint-resolve", "r1/KEY"], [("Type yes: ", "yes\n")])
        e = entry_of(v, "r1/KEY")
        check("...mint resolve puts the key it was replacing back: active, its id, its destinations, the store unchanged",
              rc == 0 and "is put back" in out and e.get("state") == "active" and e.get("key_id") == first and e.get("dests") == ["keys"]
              and before and open(store_file(store, "r1/KEY")).read() == before and not e.get("unknowns"), (out[-400:], e))
        r3, j3 = v.mint("spy-key", "--for", "spy", "--as", "r1/KEY", "--rotate")
        deleted = open(os.path.join(TD, "spy-deleted")).read().split() if os.path.exists(os.path.join(TD, "spy-deleted")) else []
        check("...and the next rotation replaces it as usual (the old key deleted at the vendor)", r3.returncode == 0 and first in deleted, j3)

    def _r2():
        # R2: a record in a state this version doesn't know, or with an earlier version's recovery note, counts as unknown:
        # it blocks mints and rotations of its name, and the owner resolves it; it's never dropped.
        owner_tty(v, ["rule", "add", "mint", "--kind", "spy-key", "--targets", "spy", "--names", "leg/*", "--to", "keys", "--rotate",
                      "--lifetime", "7d", "--passphrase"])
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        recs = {"leg/A": {"kind": "spy-key", "target": "spy", "state": "minting", "targets": ["keys"], "dests": [], "created": now,
                          "vendor_name": "metacomputer leg/A " + now},
                "leg/B": {"kind": "spy-key", "target": "spy", "state": "active", "key_id": "4242", "targets": ["keys"], "dests": ["keys"],
                          "created": now, "interrupted": "metacomputer leg/B " + now}}
        open(store_file(store, "leg/B"), "w").write("spyvalue-earlier-version")
        rcs = []
        for name, rec in recs.items():
            f = os.path.join(TD, "rec.json")
            json.dump(rec, open(f, "w"))
            rcs.append(owner_tty(v, ["test-mint-record", name, f])[0])
        a, b = entry_of(v, "leg/A"), entry_of(v, "leg/B")
        check("R2: a record in a state the code doesn't know (an earlier version's 'minting') reads as unknown, its possible key "
              "listed; one with an earlier version's recovery note keeps its key and lists the possible one",
              rcs == [0, 0] and a.get("state") == "unknown" and a.get("unknowns") and b.get("state") == "active"
              and b.get("key_id") == "4242" and b.get("unknowns"), (rcs, a, b))
        ra, ja = v.mint("spy-key", "--for", "spy", "--as", "leg/A")
        rb, jb = v.mint("spy-key", "--for", "spy", "--as", "leg/B", "--rotate")
        rr = v.run("mint-retry", "leg/A", "--json")
        rr2 = v.run("mint-retry", "leg/B", "--json")
        check("...both block a new mint and a rotation of the name until the owner resolves it; a retry drops neither (the "
              "unknown one's says to resolve it first)", ra.returncode == 2 and "mint resolve" in ja.get("reason", "")
              and rb.returncode == 2 and "mint resolve" in jb.get("reason", "") and rr.returncode == 2
              and "mint resolve" in rr.stdout + rr.stderr and entry_of(v, "leg/A").get("unknowns")
              and entry_of(v, "leg/B").get("unknowns"), (ja, jb, rr.stdout[-300:], rr2.stdout[-300:]))
        rca, outa = owner_tty(v, ["mint-resolve", "leg/A"], [("Type yes: ", "yes\n")])
        rcb, outb = owner_tty(v, ["mint-resolve", "leg/B"], [("Type yes: ", "yes\n")])
        a, b = entry_of(v, "leg/A"), entry_of(v, "leg/B")
        ra, ja = v.mint("spy-key", "--for", "spy", "--as", "leg/A")
        rb, jb = v.mint("spy-key", "--for", "spy", "--as", "leg/B", "--rotate")
        deleted = open(os.path.join(TD, "spy-deleted")).read().split() if os.path.exists(os.path.join(TD, "spy-deleted")) else []
        check("...the owner's mint resolve clears each (the one with no key gone, the other still its key); then they mint and "
              "rotate as usual", rca == 0 and rcb == 0 and not a and b.get("key_id") == "4242" and not b.get("unknowns")
              and ra.returncode == 0 and rb.returncode == 0 and "4242" in deleted, (outa[-200:], outb[-200:], ja, jb))

    def _p2():
        # P2: every field of an adapter's answer that the vault records or says is checked against the minted value too:
        # a target holding the value is never recorded or shown.
        leak = "q" + rand(9, string.ascii_lowercase + string.digits)      # (the spy kind's target form, and the value)
        ans_file = os.path.join(TD, "spy-answer.json")
        json.dump({"outcome": "unknown", "error": "bad_answer", "key_id": "77", "target": leak, "value": leak}, open(ans_file, "w"))
        n_audit = len(open(os.path.join(VDIR, "audit.jsonl")).read())
        n_unlock = len(v.unlock.text())
        r, j = v.mint("spy-key", "--for", "spy", "--as", "spy/P2")
        os.remove(ans_file)
        info = v.run("mint-info", "--json").stdout
        audit = open(os.path.join(VDIR, "audit.jsonl")).read()[n_audit:]
        spool = "".join(open(f).read() for f in glob.glob(os.path.join(TD, "spool", "*.json")))
        e = entry_of(v, "spy/P2")
        check("P2: an adapter's answer whose target is the minted value: never recorded or shown (the answer, mint --rules, "
              "the audit log, the events, the unlock terminal); the possible key kept as unknown, with no id to delete in "
              "the wrong place", r.returncode == 4 and e.get("state") == "unknown" and "key_id" not in e
              and all(u.get("target") == "spy" and "key_id" not in u for u in e.get("unknowns", [{}]))
              and leak not in r.stdout + r.stderr + info + audit + spool + v.unlock.text()[n_unlock:], (j, e))

    def _m3():
        # M3: a create the vault's locking stops before any of its request reached the adapter: the vendor got nothing, so
        # it's not_created (the reservation restored), never an unknown key that blocks the next mint until the owner acts.
        flag = os.path.join(TD, "lock-before-mint")
        open(flag, "w").close()
        r, j = v.mint("spy-key", "--for", "spy", "--as", "spy/M3")
        os.remove(flag)
        try:
            v.unlock.wait(15)
        except AssertionError:
            pass
        UNLOCK_TEXT.append(v.unlock.text())
        v.start_unlock()
        e = entry_of(v, "spy/M3")
        r2, j2 = v.mint("spy-key", "--for", "spy", "--as", "spy/M3")
        check("M3: a create stopped by the vault's locking before its request reached the adapter is not made and leaves no "
              "record (no unknown key): after a new unlock the same mint goes ahead", r.returncode != 0 and not e
              and "unknown" not in json.dumps(j) and r2.returncode == 0, (j, e, j2))

    cut_py, cut_py2 = (os.path.join(TD, "adapters", x) for x in ("cut.py", "cut2.py"))
    tokens = {"now": rand(24)}
    CUT_SETUP = ["mint-setup", "cut-key", "--adapter", cut_py, "--python"]

    def set_up(*args, python=PY, token=None, meanwhile=None, adapter=cut_py):
        """`mint setup cut-key` at the owner's terminal (TOKEN typed, or the credential kept), MEANWHILE run before it's typed."""
        def typed():
            if meanwhile:
                meanwhile()
            return token + "\n"
        if token:
            tokens["before"], tokens["now"] = tokens["now"], token
        return owner_tty(v, ["mint-setup", "cut-key", "--adapter", adapter, "--python", python, *args], [("a token: ", typed)] if token else ())

    def set_up_tpl(*args, **templates):
        """`mint setup cut-tpl` with these templates: its credential typed the first time, kept (--replace --keep-credential) after."""
        given = []
        for name, said in templates.items():
            f = os.path.join(TD, f"tpl-{name}.json")
            json.dump({"may": said}, open(f, "w"))
            given += ["--template", f"{name}={f}"]
        return owner_tty(v, ["mint-setup", "cut-tpl", "--adapter", cut_py, "--python", PY, *given, *args],
                         () if "--keep-credential" in args else [("a token: ", rand(24) + "\n")])

    def ran(op, n):
        """The stand-in's runs of OP since its run N."""
        return [x for x in map(json.loads, cut_lines("runs")[n:]) if x["op"] == op]

    def vendor_made(kid, target, token):
        """A key the stand-in made for another target than the one asked for, as its own list has it."""
        with open(cut("made"), "a") as f:
            f.write(f"{kid} {hashlib.sha256(token.encode()).hexdigest()[:16]} {target}\n")

    def possible(name):
        return entry_of(v, name).get("unknowns") or []

    def in_status(name):
        """The possible keys of NAME that `secrets status --json` lists."""
        return [x for x in json.loads(v.run("status", "--json").stdout or "{}").get("mint_unknowns", []) if x.get("name") == name]

    def resolve(name):
        """`mint resolve NAME`, answered yes (exit None when it has nothing to ask about)."""
        try:
            return owner_tty(v, ["mint-resolve", name], [("Type yes: ", "yes\n")])
        except AssertionError as e:
            return None, str(e)

    def _c0():
        open(cut_py, "w").write(CUT % (TD + "/",))
        open(cut_py2, "w").write((CUT % (TD + "/",)).replace("ADAPTER = 1", "ADAPTER = 2"))
        rc, out = set_up(token=tokens["now"])
        rc2, out2 = owner_tty(v, ["rule", "add", "mint", "--kind", "cut-key", "--targets", "spy", "--names", "cut/*", "--to", "keys", "--to", "flaky",
                                  "--rotate", "--lifetime", "7d", "--passphrase"])
        check("(a stand-in of its own for what follows: its kind and a rotation rule into keys, then flaky)", rc == rc2 == 0, (out[-200:], out2[-200:]))

    def _py():
        # What gets the admin credential is the program that was checked: every folder and link on the way to it, as it's
        # named, is root's, and the program they lead to is the one stored and run. (Checked here as a person's build does.)
        if not os.path.exists(CLT_PY):
            print("SKIP the Python an adapter runs with: the Command Line Tools' isn't installed here")
            return
        real = os.path.realpath(CLT_PY)
        restart_unlock(v, MCOMP_VAULT_TEST_MINT_ANY_PYTHON="")
        link, folder = os.path.join(TD, "py3"), os.path.join(TD, "clt")
        os.symlink(CLT_PY, link)
        os.symlink("/Library/Developer/CommandLineTools", folder)
        for py, what in ((link, "a link in a folder of this account's"), (folder + "/usr/bin/python3", "a folder that's such a link"),
                         (TD + "/../../.." + CLT_PY, "such a folder and back out of it")):
            rc, out = v.tty([*CUT_SETUP, py, "--replace"], [], wait=15)
            check(f"mint setup with root's own Python, reached through {what}: refused before the passphrase (what's named could "
                  "lead elsewhere the next time)", rc not in (0, None) and "only root can change" in out and "passphrase" not in out.lower(), out[-300:])
        rc, out = v.tty([*CUT_SETUP, "/usr/bin/python3", "--replace"], [], wait=15)
        check("...and with macOS's own /usr/bin/python3, which only starts another one: refused, saying so", rc not in (0, None)
              and "only starts another" in out and "passphrase" not in out.lower(), out[-300:])
        rc, out = set_up("--replace", "--keep-credential", python=CLT_PY)
        info = json.loads(v.run("mint-info", "--json").stdout or "{}")
        k = next((x for x in info.get("kinds", []) if x["kind"] == "cut-key"), {})
        check("the Command Line Tools' Python, reached through links in root's folders, is taken; the program they lead to is "
              "what's stored", rc == 0 and real != CLT_PY and k.get("python") == real and "problem" not in k and real in out, (k, out[-300:]))

        def programs(n):
            """The programs the adapter ran as since its run N."""
            return {json.loads(x)["exe"] for x in cut_lines("runs")[n:]}
        n = len(cut_lines("runs"))
        r, j = v.mint("cut-key", "--for", "spy", "--as", "cut/PY1")
        rc, out = owner_tty(v, ["mint-revoke", "cut/PY1"])
        check("...and what runs, for a mint and for your revoke", r.returncode == 0 and rc == 0 and programs(n) == {real}, (j, out[-300:], programs(n)))
        rc, out = owner_tty(v, ["test-mint-record", "--python", "cut-key", CLT_PY])
        n = len(cut_lines("runs"))
        r, j = v.mint("cut-key", "--for", "spy", "--as", "cut/PY2")
        check("a setup an earlier version stored, under the path as it was named, goes on working: the same check, and the "
              "program the links lead to runs", rc == 0 and r.returncode == 0 and programs(n) == {real}, (out[-200:], j, programs(n)))
        for py, why, *bare in ((link, "only root can change"), ("/usr/bin/python3", "only starts another"),
                               (real, "where its Python is installed", "--no-prefix"),
                               ("/usr/bin/python3", "where its Python is installed", "--no-prefix")):
            owner_tty(v, ["test-mint-record", "--python", "cut-key", py, *bare])
            n = len(cut_lines("runs"))
            r, j = v.mint("cut-key", "--for", "spy", "--as", "cut/PY3")
            rc, out = owner_tty(v, ["mint-revoke", "cut/PY2"])
            again = "secrets mint setup cut-key --replace --keep-credential"
            check(f"...one stored as {os.path.basename(os.path.dirname(py))}/{os.path.basename(py)} that doesn't "
                  f"{'say where its Python is installed' if bare else 'pass it'}: a mint and a revoke are "
                  "refused before anything runs, saying to set the kind up again", r.returncode == 2 and why in j.get("reason", "")
                  and again in j.get("reason", "") and rc not in (0, None) and why in out and again in out and programs(n) == set()
                  and entry_of(v, "cut/PY2").get("state") == "active", (j, out[-400:], programs(n)))
        rc, out = set_up("--replace", "--keep-credential", python=CLT_PY)
        rc2, out2 = owner_tty(v, ["mint-revoke", "cut/PY2"])
        check("...set up again, it goes on", rc == 0 and rc2 == 0 and entry_of(v, "cut/PY2").get("state") == "revoked", (out[-200:], out2[-200:]))

    def _py_end():
        was, v.env["MCOMP_VAULT_TEST_MINT_ANY_PYTHON"] = v.env["MCOMP_VAULT_TEST_MINT_ANY_PYTHON"], "1"
        rc, out = set_up("--replace", "--keep-credential")
        if was != "1":
            restart_unlock(v)
        check("(the suite's own Python again)", rc == 0, out[-200:])

    def _set_race():
        # What a setup keeps is worked out on the vault as it is when it's written, not as it was before the credential was typed.
        box = {}
        first = tokens["now"]
        rc, out = set_up("--replace", token=rand(24), meanwhile=lambda: box.setdefault("r", v.mint("cut-key", "--for", "spy", "--as", "cut/RACE")))
        r, j = box.get("r", (None, {}))
        check("a key minted while you type a kind's new credential: mint setup says it keeps the earlier setup", r is not None and r.returncode == 0
              and rc == 0 and "earlier setup (cut/RACE)" in out, (j, out[-400:]))
        rc, out = owner_tty(v, ["mint-revoke", "cut/RACE"])
        check("...and it's deleted at the vendor with the credential that made it", rc == 0 and j.get("key_id") in cut_lines("gone")
              and first != tokens["now"], out[-300:])

    def _remove_race():
        # `mint remove` looks at the live keys as it takes the kind out, not at what it read before: a key minted meanwhile.
        vfile, lock = os.path.join(VDIR, "vault.json"), os.path.join(VDIR, "vault.lock")
        was = open(vfile, "rb").read()
        r, j = v.mint("cut-key", "--for", "spy", "--as", "cut/REMOVE")
        now = open(vfile, "rb").read()
        fd = os.open(lock, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        open(vfile, "wb").write(was)
        p = ts.Pty([v.bin, "mint-remove", "cut-key"], v.env)
        p.expect("Vault passphrase")
        p.send(PASS + "\n")
        # It has read the vault once it waits for the vault's lock to write it.
        waits = until(lambda: "vault.lock" in subprocess.run(["/usr/sbin/lsof", "-p", str(p.pid)], capture_output=True, text=True).stdout, 30)
        open(vfile, "wb").write(now)
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        rc = p.wait(60)
        out = p.text()
        outputs.append(out)
        p.close()
        kinds = [k["kind"] for k in json.loads(v.run("mint-info", "--json").stdout or "{}").get("kinds", [])]
        check("mint remove of a kind a key was minted with after it read the vault: refused, naming the key; the kind stays", r.returncode == 0
              and waits and rc != 0 and "still live (cut/REMOVE)" in out and "cut-key" in kinds, (j, waits, out[-300:], kinds))
        rc, out = owner_tty(v, ["mint-revoke", "cut/REMOVE"])
        check("...which your revoke still deletes at the vendor", rc == 0 and j.get("key_id") in cut_lines("gone"), out[-300:])
        rc, out = owner_tty(v, ["mint-remove", "cut-key"])
        check("...and once every key of the kind is revoked and every possible one resolved, `mint remove` goes ahead", rc == 0, out[-300:])

    def _cut_first():
        # A first mint cut off before its answer, then revoked: the key the vendor may have made stays listed.
        cut_ok = cut_off(v, "cut-key", "--for", "spy", "--as", "cut/FIRST")
        e = entry_of(v, "cut/FIRST")
        rc, out = owner_tty(v, ["mint-revoke", "cut/FIRST"])
        r = v.run("mint-info")
        line = next((x for x in r.stdout.splitlines() if x.startswith("  cut/FIRST ")), "")
        kept = possible("cut/FIRST")
        check("revoking a mint cut off before the vendor's answer keeps the key the vendor may have made: for what, its name there "
              "and when, in mint --rules, and the revoke says to resolve it", cut_ok and e.get("state") == "pending" and rc == 0
              and entry_of(v, "cut/FIRST").get("state") == "revoked" and len(kept) == 1 and kept == e.get("unknowns")
              and kept[0]["vendor_name"].startswith("metacomputer cut/FIRST ") and "mint resolve cut/FIRST" in out
              and "the vendor may hold a key for spy" in line and "still hold the deleted key's value" not in line, (e, kept, out[-400:], line))
        st, text = in_status("cut/FIRST"), v.run("status").stdout
        check("...so do `secrets status` and its --json", [(x.get("kind"), x.get("target"), x.get("vendor_name")) for x in st]
              == [("cut-key", "spy", kept[0]["vendor_name"] if kept else None)] and "mint resolve cut/FIRST" in text, (st, text[-400:]))
        r2, j2 = v.mint("cut-key", "--for", "spy", "--as", "cut/FIRST", "--rotate")
        r3 = v.run("mint-retry", "cut/FIRST", "--json")
        rc4, out4 = owner_tty(v, ["mint-revoke", "cut/FIRST"])
        rc5, out5 = owner_tty(v, ["mint-remove", "cut-key"])
        check("...and until you resolve it no new mint takes the name, no retry or second revoke drops it, and its kind can't be removed",
              r2.returncode == 2 and "mint resolve cut/FIRST" in j2.get("reason", "") and r3.returncode == 2 and rc4 != 0
              and "mint resolve cut/FIRST" in out4 and rc5 != 0 and "still live (cut/FIRST)" in out5 and possible("cut/FIRST") == kept,
              (j2, r3.stdout[-200:], out4[-200:], out5[-300:]))
        rc, out = resolve("cut/FIRST")
        check("...mint resolve is what ends it", rc == 0 and not possible("cut/FIRST") and not in_status("cut/FIRST")
              and "mint resolve cut/FIRST" not in v.run("status").stdout, (out[-300:], in_status("cut/FIRST")))

    def _cut_rotation():
        # The same for a rotation: the key it was replacing is deleted, the one that may exist stays listed.
        r, j = v.mint("cut-key", "--for", "spy", "--as", "cut/ROT")
        cut_ok = cut_off(v, "cut-key", "--for", "spy", "--as", "cut/ROT", "--rotate")
        rc, out = owner_tty(v, ["mint-revoke", "cut/ROT"])
        e = entry_of(v, "cut/ROT")
        check("revoking a rotation cut off before the vendor's answer deletes the key it was replacing (its destinations named) and "
              "keeps the one that may exist", r.returncode == 0 and cut_ok and rc == 0 and j.get("key_id") in cut_lines("gone")
              and "no longer works: flaky, keys." in out and "mint resolve cut/ROT" in out and e.get("state") == "revoked" and "old_key_id" not in e
              and len(possible("cut/ROT")) == 1, (e, out[-500:]))
        rc, out = resolve("cut/ROT")
        check("...mint resolve ends that, and doesn't bring the deleted key back", rc == 0 and entry_of(v, "cut/ROT").get("state") == "revoked"
              and not possible("cut/ROT"), out[-300:])

    def _cut_older():
        # Records an earlier version (or another) left: a mint with no answer and nothing listed, a state this one doesn't know.
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec = {"kind": "cut-key", "target": "spy", "targets": ["keys"], "dests": [], "created": now}
        for name, more in (("cut/OLD1", {"state": "pending"}), ("cut/OLD2", {"state": "unknown"}), ("cut/OLD3", {"state": "minting"}),
                           ("cut/OLD4", {"state": "active", "key_id": "9", "interrupted": "metacomputer cut/OLD4 " + now}),
                           ("cut/OLD5", {"state": "rotating", "key_id": "9"})):
            f = os.path.join(TD, "rec.json")
            json.dump(dict(rec, vendor_name=f"metacomputer {name} {now}", **more), open(f, "w"))
            rc0, _ = owner_tty(v, ["test-mint-record", name, f])
            was = possible(name)
            rc, out = owner_tty(v, ["mint-revoke", name])
            e = entry_of(v, name)
            rc2, out2 = resolve(name)
            check(f"revoking a record another version left ({more['state']}{', a recovery note' if 'interrupted' in more else ''}"
                  f"{', a key' if 'key_id' in more else ''}): the possible key stays listed until mint resolve", rc0 == 0 and rc == 0 and len(was) == 1
                  and e.get("state") == "revoked" and [(x["target"], x["vendor_name"]) for x in e.get("unknowns", [])]
                  == [(x["target"], x["vendor_name"]) for x in was] and rc2 == 0 and not possible(name), (was, e, out[-300:], out2[-200:]))

    def _half():
        # A revoke that stops halfway: what it deleted is written down, and never delivered.
        r, j = v.mint("cut-key", "--for", "spy", "--as", "cut/HALF")
        first = j.get("key_id")
        open(flaky_flag, "w").close()
        r2, j2 = v.mint("cut-key", "--for", "spy", "--as", "cut/HALF", "--rotate")
        os.remove(flaky_flag)
        second = j2.get("key_id")
        open(cut("fail"), "w").write(f"{first}\n")
        rc, out = owner_tty(v, ["mint-revoke", "cut/HALF"])
        e = entry_of(v, "cut/HALF")
        check("a revoke whose second key the vendor doesn't delete: the first one's deletion is written down (revoked, the old key still "
              "to go), and it says what's done, who holds a dead key and what to run", r.returncode == 0 and r2.returncode == 4 and first and second
              and second in cut_lines("gone") and first not in cut_lines("gone") and rc == 4 and e.get("state") == "revoked"
              and e.get("old_key_id") == first and f"key {second} deleted" in out and f"deleting key {first} failed" in out
              and "run it again" in out.lower() and "still hold cut/HALF from a key that's deleted now" in out and "nothing was changed" not in out,
              (j2, e, out[-700:]))
        had = open(store_file(deploy, "cut/HALF")).read() if os.path.exists(store_file(deploy, "cut/HALF")) else ""
        n = len(cut_lines("runs"))
        r3 = v.run("mint-retry", "cut/HALF", "--json")
        r4, j4 = v.mint("cut-key", "--for", "spy", "--as", "cut/HALF", "--rotate")
        line = next((x for x in v.run("mint-info").stdout.splitlines() if x.startswith("  cut/HALF ")), "")
        check("...a retry sends the deleted key nowhere, and a new mint waits: both, and mint --rules, name the owner's revoke", r3.returncode == 2
              and "mint revoke cut/HALF" in r3.stdout and r4.returncode == 2 and "mint revoke cut/HALF" in j4.get("reason", "")
              and "(mint revoke deletes it)" in line and len(cut_lines("runs")) == n
              and open(store_file(deploy, "cut/HALF")).read() == had, (r3.stdout[-300:], j4, line))
        os.remove(cut("fail"))
        rc, out = owner_tty(v, ["mint-revoke", "cut/HALF"])
        e = entry_of(v, "cut/HALF")
        check("...run again, the revoke deletes the rest", rc == 0 and first in cut_lines("gone") and e.get("state") == "revoked"
              and "old_key_id" not in e and "flaky" in out, (e, out[-400:]))

    def _elsewhere():
        # The vendor says it made the key for another target than the one asked for: never delivered as this one's.
        n = len(cut_lines("runs"))
        vendor_made("77", "other", tokens["now"])
        json.dump({"outcome": "created", "key_id": "77", "target": "other", "value": "cutvalue" + rand(20)}, open(cut("answer.json"), "w"))
        r, j = v.mint("cut-key", "--for", "spy", "--as", "cut/ELSE")
        os.remove(cut("answer.json"))
        e = entry_of(v, "cut/ELSE")
        check("a key the vendor made for another target than the one asked for: delivered nowhere, kept as unknown with its id, where "
              "the vendor says it is", r.returncode == 4 and "mint resolve cut/ELSE" in j.get("reason", "") and "another target" in j.get("reason", "")
              and "refused" not in j.get("reason", "") and not os.path.exists(store_file(store, "cut/ELSE")) and e.get("state") == "unknown"
              and [(x["target"], x.get("key_id")) for x in e.get("unknowns", [])] == [("other", "77")] and len(cut_lines("runs")) == n + 1, (j, e))
        rc, out = owner_tty(v, ["mint-revoke", "cut/ELSE"])
        check("...and your revoke deletes it there", rc == 0 and "77" in cut_lines("gone") and not possible("cut/ELSE"), out[-300:])
        for name, ans, what in (("cut/ELSE2", {"outcome": "created", "key_id": "78", "target": "Not a target!", "value": "cutvalue" + rand(20)},
                                 "for one the vault can't record: kept with no id, so nothing is deleted in the wrong place"),
                                ("cut/ELSE3", {"outcome": "not_created", "error": "bad_answer", "target": "other"},
                                 "\"not made\", but for another target, and not deleted there: kept too")):
            json.dump(ans, open(cut("answer.json"), "w"))
            r, j = v.mint("cut-key", "--for", "spy", "--as", name)
            os.remove(cut("answer.json"))
            e = entry_of(v, name)
            rc, out = resolve(name)
            check(f"...{what}", r.returncode == 4 and "mint resolve " + name in j.get("reason", "") and "Not a target" not in r.stdout
                  and not os.path.exists(store_file(store, name)) and e.get("state") == "unknown" and len(e.get("unknowns", [])) == 1
                  and "key_id" not in e["unknowns"][0] and rc == 0, (j, e, out[-200:]))
        name = "cut/" + "L" * 60
        json.dump({"outcome": "created", "key_id": "79", "target": "Not a target!", "value": "cutvalue" + rand(20)}, open(cut("answer.json"), "w"))
        r, j = v.mint("cut-key", "--for", "spy", "--as", name)
        os.remove(cut("answer.json"))
        resolve(name)
        why = j.get("reason", "")
        check("a long answer comes whole: the command it names, and what comes after it", len(why) > 300 and f"`metacomputer secrets mint resolve {name}`" in why
              and why.endswith("the key's id is 79)"), why)
        # A line break at the end is no part of an id or a name.
        json.dump({"outcome": "created", "key_id": "7900000001\n", "value": "cutvalue" + rand(20)}, open(cut("answer.json"), "w"))
        r, j = v.mint("cut-key", "--for", "spy", "--as", "cut/LINE")
        os.remove(cut("answer.json"))
        e = entry_of(v, "cut/LINE")
        rc, out = resolve("cut/LINE")
        check("an answer whose id ends in a line break: kept as unknown, with no id, and delivered nowhere", r.returncode == 4 and rc == 0
              and e.get("state") == "unknown" and "key_id" not in (e.get("unknowns") or [{"key_id": 0}])[0]
              and not os.path.exists(store_file(store, "cut/LINE")), (j, e))
        for kid, end, what in (("7900000002", "\n", "a line break"), ("7900000003", "\r\n", "one with a carriage return")):
            vendor_made(kid, "spy", tokens["now"])
            json.dump({"outcome": "created", "key_id": kid, "value": "cutvalue" + rand(20) + end}, open(cut("answer.json"), "w"))
            r, j = v.mint("cut-key", "--for", "spy", "--as", "cut/VALUE")
            os.remove(cut("answer.json"))
            check(f"a new key whose value ends in {what}: not one the vault keeps, so it's deleted at the vendor again and delivered nowhere",
                  r.returncode == 4 and "wasn't one the vault keeps" in j.get("reason", "") and "deleted at the vendor again" in j.get("reason", "")
                  and kid in cut_lines("gone") and not entry_of(v, "cut/VALUE") and not os.path.exists(store_file(store, "cut/VALUE")), j)
        n = len(cut_lines("made"))
        got = [raw_request(dict({"op": "mint", "kind": "cut-key", "target": "spy", "name": "cut/LINE2", "dests": []}, **x)).get("reason", "")
               for x in ({"name": "cut/LINE2\n"}, {"id_name": "cut/LINE3\n"}, {"dests": ["somewhere\n"]}, {"kind": "cut-key\n"})]
        check("...and a request whose name, destination or kind ends in one is no request: nothing is made", len(cut_lines("made")) == n
              and all(x.startswith("bad request: ") for x in got), got)

    def _late_setup():
        # The kind set up again, or removed, after a mint was checked and before its record is reserved: nothing is made with
        # what the vault no longer has. (A destination that takes its time: `check` or `set` waits while gate-hold-OP is there,
        # and `set` fails while gate-fail is.)
        waiting = os.path.join(TD, "gate-waits")
        gate = standin(os.path.join(TD, "dests", "gate"), f"""import os, sys, time
op, hold = sys.argv[1], {TD + "/gate-hold-"!r} + sys.argv[1]
if os.path.exists(hold):
    open({waiting!r}, "w").close()
    while os.path.exists(hold):
        time.sleep(0.02)
if op == "check" or os.path.exists({TD + "/gate-fail"!r}):
    sys.exit(1)
open(os.path.join({store!r}, sys.argv[2].replace("/", "__")), "w").write(sys.stdin.read())
""")
        owner_tty(v, ["dest", "add", "gate", "--run", gate, "--arg", "set", "--arg", "{name}", "--check-arg", "check", "--check-arg", "{name}",
                      "--stdin", "value"])
        set_up_tpl(spy="read", other="read")
        for kind, names, more in (("cut-key", "gate/*", ["--to", "gate"]), ("cut-tpl", "gate/*", ["--to", "gate"]),
                                  ("cut-key", "late/*", ["--to", "keys", "--to", "gate", "--rotate"])):
            owner_tty(v, ["rule", "add", "mint", "--kind", kind, "--targets", "spy", "--names", names, *more, "--lifetime", "7d", "--passphrase"])
        keep = ("--replace", "--keep-credential")
        for name, kind, what, change in (
                ("gate/GONE", "cut-key", "a kind removed", lambda: owner_tty(v, ["mint-remove", "cut-key"])),
                ("gate/SET", "cut-key", "a kind set up again with another credential", lambda: set_up("--replace", token=rand(24))),
                ("gate/PIN", "cut-key", "a kind set up again with another adapter, its credential kept", lambda: set_up(*keep, adapter=cut_py2)),
                ("gate/TPL", "cut-tpl", "a kind set up again with another template for its target", lambda: set_up_tpl(*keep, spy="write", other="read")),
                ("gate/OTHER", "cut-tpl", "a kind set up again with a new template for another target", lambda: set_up_tpl(*keep, spy="write", other="write"))):
            if os.path.exists(waiting):
                os.remove(waiting)
            open(os.path.join(TD, "gate-hold-check"), "w").close()
            n, n_runs, box = len(cut_lines("made")), len(cut_lines("runs")), {}
            th = threading.Thread(target=lambda: box.setdefault("r", v.mint(kind, "--for", "spy", "--as", name)))
            th.start()
            up = until(lambda: os.path.exists(waiting))
            rc, out = change()
            os.remove(os.path.join(TD, "gate-hold-check"))
            th.join(60)
            r, j = box.get("r", (None, {}))
            if name == "gate/OTHER":
                check(f"...{what}: that changes nothing for this one, which is made", up and rc == 0 and r is not None and r.returncode == 0
                      and [x["template"] for x in ran("create", n_runs)] == [{"may": "write"}] and entry_of(v, name).get("state") == "active",
                      (out[-300:], j, entry_of(v, name)))
                continue
            e = entry_of(v, name)
            check(f"{what} while a mint of it is being checked: nothing is made with what the vault no longer has, and no record is left",
                  up and rc == 0 and r is not None and r.returncode == 2 and "nothing was made" in j.get("reason", "") and len(cut_lines("made")) == n
                  and not e, (out[-300:], j, e))
            if e:
                owner_tty(v, ["mint-revoke", name])
            if name == "gate/GONE":
                set_up(token=rand(24))

    def _late_secret():
        # A secret the owner stores, while the vendor makes the key, under the name a vault destination would give it.
        owner_tty(v, ["dest", "add", "latevault", "--vault", "--kind", "api", "--api-host", "api.example.com"])
        owner_tty(v, ["rule", "add", "mint", "--kind", "cut-key", "--targets", "spy", "--names", "mine/*", "--to", "latevault", "--lifetime", "7d",
                      "--passphrase"])
        if os.path.exists(cut("started")):
            os.remove(cut("started"))
        open(cut("hold"), "w").close()
        box = {}
        th = threading.Thread(target=lambda: box.setdefault("r", v.mint("cut-key", "--for", "spy", "--as", "mine/KEY")))
        th.start()
        up = until(lambda: os.path.exists(cut("started")))
        rc, out = owner_tty(v, ["set", "mine.KEY", "--kind", "text", "--origin", "https://mine.example"], [("Value for mine.KEY", "the-owner-s-own\n")])
        os.remove(cut("hold"))
        th.join(60)
        r, j = box.get("r", (None, {}))
        kinds = {x["name"]: x.get("kind") for x in json.loads(v.run("list", "--json").stdout or "{}").get("secrets", [])}
        check("a secret the owner stores under the name while the vendor makes the key: theirs stays, and the new key is deleted at the vendor again",
              up and rc == 0 and r is not None and r.returncode == 4 and kinds.get("mine.KEY") == "text"
              and "deleted at the vendor again" in j.get("reason", ""), (out[-200:], j, kinds.get("mine.KEY")))
        # The same before that, while a destination is asked whether it has the name (gate: _late_setup).
        for kind, target in (("cut-key", "spy"), ("aws-access-key", "ci-late")):
            owner_tty(v, ["rule", "add", "mint", "--kind", kind, "--targets", target, "--names", "both/*", "--to", "gate", "--to", "latevault",
                          "--lifetime", "7d", "--passphrase"])
        waiting, hold, seen = os.path.join(TD, "gate-waits"), os.path.join(TD, "gate-hold-check"), {}
        made = lambda: len(cut_lines("made")) + len(V.users["ci-late"])      # noqa: E731
        for name, mint, theirs in (("both/KEY", ["cut-key", "--for", "spy"], "both.KEY"),
                                   ("both/PAIR", ["aws-access-key", "--for", "ci-late", "--id-as", "both/PAIR_ID"], "both.PAIR_ID")):
            if os.path.exists(waiting):
                os.remove(waiting)
            open(hold, "w").close()
            n, box = made(), {}
            th = threading.Thread(target=lambda name=name, mint=mint, box=box: box.setdefault("r", v.mint(*mint, "--as", name)))
            th.start()
            up = until(lambda: os.path.exists(waiting))
            rc, out = owner_tty(v, ["set", theirs, "--kind", "text", "--origin", "https://mine.example"], [(f"Value for {theirs}", "the-owner-s-own\n")])
            os.remove(hold)
            th.join(60)
            r, j = box.get("r", (None, {}))
            kinds = {x["name"]: x.get("kind") for x in json.loads(v.run("list", "--json").stdout or "{}").get("secrets", [])}
            seen[name] = up, rc, r and r.returncode, "nothing was made" in j.get("reason", ""), made() - n, entry_of(v, name), kinds.get(theirs)
        check("...stored while a destination is asked whether it has the name (the key's, or its id's): nothing is made, and no record is left",
              all(x == (True, 0, 2, True, 0, {}, "text") for x in seen.values()), seen)

    def _late_retry():
        # The same for a retry, which makes nothing and may delete a rotation's old key once the destinations have the new one: that
        # takes minutes at most, and what gets the admin credential then is the kind as it's set up then.
        set_up("--replace", "--keep-credential")
        r, j = v.mint("cut-key", "--for", "spy", "--as", "late/RETRY")
        open(os.path.join(TD, "gate-fail"), "w").close()
        r2, j2 = v.mint("cut-key", "--for", "spy", "--as", "late/RETRY", "--rotate")
        os.remove(os.path.join(TD, "gate-fail"))
        waiting, hold = os.path.join(TD, "gate-waits"), os.path.join(TD, "gate-hold-set")
        if os.path.exists(waiting):
            os.remove(waiting)
        open(hold, "w").close()
        n, box = len(cut_lines("runs")), {}
        th = threading.Thread(target=lambda: box.setdefault("r", v.run("mint-retry", "late/RETRY", "--json")))
        th.start()
        up = until(lambda: os.path.exists(waiting))
        rc, out = set_up("--replace", "--keep-credential", adapter=cut_py2)
        os.remove(hold)
        th.join(60)
        r3, e = box.get("r"), entry_of(v, "late/RETRY")
        check("a kind set up again with another adapter while a retry sends a rotated key on: the old key is deleted by the adapter it's "
              "set up with now", r.returncode == 0 and r2.returncode == 4 and up and rc == 0 and r3 is not None and r3.returncode == 0
              and [x["adapter"] for x in ran("delete", n)] == [2] and j.get("key_id") in cut_lines("gone") and "old_key_id" not in e,
              (j2, r3 and r3.stdout[-300:], ran("delete", n), e))
        set_up("--replace", "--keep-credential")
        owner_tty(v, ["mint-revoke", "late/RETRY"])

    def _same_setup():
        # Whether a kind is still set up as a mint read it: every field of a setup counts, walked here as the code declares them,
        # but when and how it was set up, the setups it replaced, and the templates of other targets.
        src = open(os.path.join(LAB, "vault", "Mint.swift")).read()

        def fields(struct):
            body = re.search(r"^struct %s: Codable\b[^{\n]*\{\n(.*?)^\}" % struct, src, re.M | re.S)[1]
            return re.findall(r"^    var (\w+): (.+?)(?: = .+?)?(?:\s*//.*)?$", body, re.M)

        def value(t, n):
            """A value of type T; another for each N (a type this doesn't know raises)."""
            t = t.rstrip("?")
            if t in ("String", "Int", "Bool"):
                return {"String": f"text {n}", "Int": n, "Bool": n > 0}[t]
            if t == "[String: String]":
                return {"spy": f"text {n}", "other": "text"}
            m = re.fullmatch(r"\[(String: )?(\w+)\]", t)
            return {"g": value(m[2], n)} if m and m[1] else [value(m[2], n)] if m else {f: value(ft, n) for f, ft in fields(t)}
        base, cases = value("MintKind", 0), [("nothing", value("MintKind", 0), "same")]
        for f, t in fields("MintKind"):
            says = "same" if f in ("created", "confirmed", "retired") else "different"
            if f == "spec":
                cases += [(f"spec.{x}", dict(base, spec=dict(base[f], **{x: value(xt, 1)})), says) for x, xt in fields("MintSpec")]
            else:
                cases.append((f, dict(base, **{f: value(t, 1)}), says))
            if t.endswith("?"):
                cases.append((f"{f}, gone", {k: x for k, x in base.items() if k != f}, says))
        cases.append(("another target's template", dict(base, templates=dict(base["templates"], other="another")), "same"))
        files = [os.path.join(TD, f"kind-{i}.json") for i in range(len(cases) + 1)]
        for f, k in zip(files, [base] + [x[1] for x in cases]):
            json.dump(k, open(f, "w"))
        r = v.run("test-mint-record", "--same", "spy", *files)
        wrong = [(x[0], x[2], got) for x, got in zip(cases, r.stdout.split()) if x[2] != got]
        check(f"what a mint compares before it reserves its record, field by field ({len(cases)} cases): everything it's about to use, and "
              "nothing else", r.returncode == 0 and len(r.stdout.split()) == len(cases) > 20 and not wrong, (wrong, r.stderr[-300:]))

    def _unreadable():
        # The vault can't be read once the vendor has made the key (a rekey does that to the unlock process): the key can't be
        # written down, so it goes again with what made it, and what was written before the vendor was asked stays.
        vfile, aside = os.path.join(VDIR, "vault.json"), os.path.join(TD, "vault-aside.json")
        if os.path.exists(cut("started")):
            os.remove(cut("started"))
        open(cut("hold"), "w").close()
        n, box = len(cut_lines("made")), {}
        th = threading.Thread(target=lambda: box.setdefault("r", v.mint("cut-key", "--for", "spy", "--as", "cut/UNREAD")))
        th.start()
        up = until(lambda: os.path.exists(cut("started")))
        os.rename(vfile, aside)
        os.remove(cut("hold"))
        th.join(60)
        os.rename(aside, vfile)
        stop_unlock(v)              # (it may have locked by itself meanwhile, or not yet)
        v.start_unlock()
        (r, j), made = box.get("r", (None, {})), [x.split()[0] for x in cut_lines("made")[n:]]
        check("a vault that can't be read once the vendor has made a key: the key is deleted there again, and the mint stays listed as one to "
              "look into", up and r is not None and r.returncode not in (0, 2) and "so it was deleted at the vendor again" in j.get("reason", "")
              and len(made) == 1 and made[0] in cut_lines("gone") and [x.get("key_id") for x in possible("cut/UNREAD")] == [None],
              (j, made, entry_of(v, "cut/UNREAD")))
        owner_tty(v, ["mint-revoke", "cut/UNREAD"])
        resolve("cut/UNREAD")

    def odd(*do):
        """What the destination `odd` does with the next value it gets: stores it (not with `drop`), then `full` (no record can be
        written from then on), `wait` (until the test takes odd-hold away), `flood` (its output passes what the vault reads, so it's
        stopped there), or a number, its exit code."""
        open(os.path.join(TD, "odd-do"), "w").write(" ".join(do))

    def odd_has(name):
        f = os.path.join(deploy, "odd__" + name.replace("/", "__"))
        return open(f).read() if os.path.exists(f) else None

    def key_of(value):
        """The id of the stand-in's key with this value (its last digits)."""
        return (value or "").rsplit("x", 1)[-1]

    def room():
        """The disk has room again."""
        for f in (cut("full"), os.path.join(TD, "record-fail")):
            if os.path.exists(f):
                os.remove(f)

    def cut_mint(name, *more):
        r, j = v.mint("cut-key", "--for", "spy", "--as", name, *more)
        return r.returncode, j

    def retry(name):
        r = v.run("mint-retry", name, "--json")
        return r.returncode, json.loads(r.stdout or "{}")

    def _odd():
        prog = standin(os.path.join(TD, "dests", "odd"), f"""import os, sys, time
at = lambda name: os.path.join({TD!r}, name)
op, path = sys.argv[1], os.path.join({deploy!r}, "odd__" + sys.argv[2].replace("/", "__"))
if op == "check":
    sys.exit(0 if os.path.exists(path) else 1)
value, do = sys.stdin.read(), []
if os.path.exists(at("odd-do")):
    do = open(at("odd-do")).read().split()
    os.remove(at("odd-do"))
if "drop" not in do:
    open(path, "w").write(value)
if "full" in do:
    open(at("record-fail"), "w").close()
if "wait" in do:
    open(at("odd-hold"), "w").close()
    while os.path.exists(at("odd-hold")):
        time.sleep(0.02)
if "flood" in do:
    sys.stdout.write("x" * 200000)
    sys.stdout.flush()
    time.sleep(60)
sys.exit(next((int(x) for x in do if x.isdigit()), 0))
""")
        rcs = [owner_tty(v, ["dest", "add", "odd", "--run", prog, "--arg", "set", "--arg", "{name}", "--check-arg", "check", "--check-arg",
                             "{name}", "--stdin", "value"])[0],
               owner_tty(v, ["dest", "add", "oddvault", "--vault", "--kind", "api", "--api-host", "api.example.com"])[0]]
        for names, to in (("odd/*", ("odd", "keys")), ("keys/*", ("keys", "odd")), ("oddf/*", ("odd", "flaky")), ("landed/*", ("oddvault", "odd"))):
            rcs.append(owner_tty(v, ["rule", "add", "mint", "--kind", "cut-key", "--targets", "spy", "--names", names, "--to", to[0], "--to",
                                     to[1], "--rotate", "--lifetime", "7d", "--passphrase"])[0])
        check("(a destination that does what it's told, first and second, under rotation rules)", rcs == [0] * 6, rcs)

    def _undone():
        # A new key that's deleted again because no destination has it: nothing delivers it later, whatever stops the undoing.
        rc, j = cut_mint("odd/BACK")
        first, had = j.get("key_id"), odd_has("odd/BACK")
        for f in (cut("started"),):
            if os.path.exists(f):
                os.remove(f)
        open(cut("hold"), "w").close()
        open(cut("full"), "w").close()
        prog, box = os.path.join(TD, "dests", "odd"), {}
        th = threading.Thread(target=lambda: box.setdefault("r", cut_mint("odd/BACK", "--rotate")))
        th.start()
        up = until(lambda: os.path.exists(cut("started")))
        os.chmod(prog, 0o644)           # (its program can't run any more once the vendor has made the key)
        os.remove(cut("hold"))
        th.join(60)
        os.chmod(prog, 0o755)
        room()
        rc2, j2 = box.get("r", (None, {}))
        e, gone = entry_of(v, "odd/BACK"), cut_lines("gone")
        rc3, j3 = retry("odd/BACK")
        check("a rotation whose new key is deleted again, and whose record then can't be put back: the answer says so and what to run, and a "
              "retry sends the deleted key nowhere and leaves the key in use alone", rc == 0 and up and rc2 == 4
              and "deleted at the vendor again" in j2.get("reason", "") and "mint resolve odd/BACK" in j2.get("reason", "") and gone and gone[-1] != first
              and e.get("state") == "active" and e.get("key_id") == first and [x.get("key_id") for x in e.get("unknowns", [])] == gone[-1:]
              and odd_has("odd/BACK") == had and first not in cut_lines("gone"), (j2, e, gone[-2:], rc3, j3))
        rc, out = resolve("odd/BACK")
        rc2, j2 = cut_mint("odd/BACK", "--rotate")
        check("...once that's resolved, the next rotation replaces it as usual", rc == 0 and rc2 == 0 and first in cut_lines("gone")
              and key_of(odd_has("odd/BACK")) == j2.get("key_id"), (out[-200:], j2))

        # The same for a first mint.
        open(cut("full"), "w").close()
        odd("drop", "5")
        rc, j = cut_mint("odd/NEW")
        room()
        e, gone = entry_of(v, "odd/NEW"), cut_lines("gone")
        rc2, j2 = retry("odd/NEW")
        check("a first mint undone, its record not put back: said, kept as an unknown one with the key's id, and a retry refuses", rc == 4
              and "deleted at the vendor again" in j.get("reason", "") and "mint resolve odd/NEW" in j.get("reason", "") and e.get("state") == "unknown"
              and [x.get("key_id") for x in e.get("unknowns", [])] == gone[-1:] and rc2 == 2 and odd_has("odd/NEW") is None, (j, e, gone[-1:], rc2, j2))
        rc, out = owner_tty(v, ["mint-revoke", "odd/NEW"])
        check("...and your revoke finds the key gone and ends it", rc == 0 and "already gone" in out and entry_of(v, "odd/NEW").get("state") == "revoked"
              and not possible("odd/NEW"), out[-300:])

        # The disk is full before the vendor is asked to delete it: a record that would still deliver it keeps its key.
        odd("drop", "full", "5")
        rc, j = cut_mint("odd/FULL")
        room()
        e = entry_of(v, "odd/FULL")
        live = e.get("key_id") and e.get("key_id") not in cut_lines("gone")
        rc2, j2 = retry("odd/FULL")
        check("a first mint no destination took, while no record can be written: the key stays at the vendor, said, and a retry delivers it",
              rc == 4 and "couldn't be written" in j.get("reason", "") and "mint retry odd/FULL" in j.get("reason", "") and live and rc2 == 0
              and key_of(odd_has("odd/FULL")) == e.get("key_id") and entry_of(v, "odd/FULL").get("state") == "active", (j, e, j2))

        # The vendor's answer to the delete never comes: the key may be gone, so nothing delivers it.
        open(cut("dark"), "w").close()
        odd("drop", "5")
        rc, j = cut_mint("odd/DARK")
        os.remove(cut("dark"))
        e = entry_of(v, "odd/DARK")
        rc2, j2 = retry("odd/DARK")
        rc3, out = owner_tty(v, ["mint-revoke", "odd/DARK"])
        check("a delete at the vendor that got no answer: the key is never delivered after it, and your revoke settles it", rc == 4
              and "may still be at the vendor" in j.get("reason", "") and "mint revoke odd/DARK" in j.get("reason", "") and e.get("state") == "unknown"
              and rc2 == 2 and odd_has("odd/DARK") is None and rc3 == 0 and entry_of(v, "odd/DARK").get("state") == "revoked", (j, e, j2, out[-300:]))
        check("...and the answer names that key", j.get("key_id") and j.get("key_id") == cut_lines("made")[-1].split()[0] and j.get("fingerprint"), j)

        # The same on a rotation: the key in use is what the record goes back to, and never what's reported as the failed one. (Its first
        # destination's program can't be started any more: what runs it is gone.)
        sh, prog = (os.path.join(TD, "dests", x) for x in ("lame-sh", "lame"))
        os.symlink("/bin/sh", sh)
        open(prog, "w").write(f'#!{sh}\ncat > "{deploy}/lame"\n')
        os.chmod(prog, 0o755)
        rcs = [owner_tty(v, ["dest", "add", "lame", "--run", prog, "--stdin", "value"])[0],
               owner_tty(v, ["rule", "add", "mint", "--kind", "cut-key", "--targets", "spy", "--names", "lame/*", "--to", "lame", "--rotate",
                             "--lifetime", "7d", "--passphrase"])[0]]
        rc, j = cut_mint("lame/KEY")
        first, shown = j.get("key_id"), len(v.unlock.text())
        os.remove(sh)
        open(cut("dark"), "w").close()
        rc2, j2 = cut_mint("lame/KEY", "--rotate")
        os.remove(cut("dark"))
        new, e, said = cut_lines("made")[-1].split()[0], entry_of(v, "lame/KEY"), " ".join(v.unlock.text()[shown:].split())
        spool = v.env["MCOMP_EVENTS_SPOOL"]
        ev = [x.get("data", {}) for x in (json.load(open(os.path.join(spool, f))) for f in os.listdir(spool) if f.endswith(".json"))
              if x.get("type") == "secret_mint_failed" and x.get("data", {}).get("name") == "lame/KEY"]
        check("a rotation undone whose delete got no answer: the answer, the unlock terminal and the event name the new key, and the record is the "
              "key in use's, with the new one listed", rcs == [0, 0] and rc == 0 and rc2 == 4 and new != first and j2.get("key_id") == new
              and j2.get("fingerprint") and j2.get("fingerprint") != j.get("fingerprint") and j2.get("old_key_active") == first
              and f"key {new}, fingerprint {j2.get('fingerprint')}" in said and [(x.get("key_id"), x.get("fingerprint")) for x in ev] == [(new, j2.get("fingerprint"))]
              and e.get("key_id") == first and e.get("state") == "active" and [x.get("key_id") for x in e.get("unknowns", [])] == [new],
              (rcs, j, j2, e, ev, said[-400:]))
        owner_tty(v, ["mint-revoke", "lame/KEY"])

    def _landed():
        # A write that fails once the new file is in place (its folder can't be opened to flush it): what the vault holds counts, a
        # record as well as a secret of its own.
        if os.path.exists(cut("started")):
            os.remove(cut("started"))
        open(cut("hold"), "w").close()
        box = {}
        th = threading.Thread(target=lambda: box.setdefault("r", cut_mint("landed/KEY")))
        th.start()
        up = until(lambda: os.path.exists(cut("started")))
        os.chmod(VDIR, 0o300)
        try:
            os.remove(cut("hold"))
            th.join(60)
        finally:
            os.chmod(VDIR, 0o700)
        rc, j = box.get("r", (None, {}))
        e, listed = entry_of(v, "landed/KEY"), v.run("list", "--json").stdout
        check("a record that was written though the vault's folder couldn't be flushed: the key in it isn't deleted at the vendor, and goes on to "
              "its destinations", up and rc == 0 and e.get("state") == "active" and e.get("key_id") not in cut_lines("gone")
              and key_of(odd_has("landed/KEY")) == e.get("key_id") and "landed.KEY" in listed, (j, e))

        # A record of a development version, without a revision, that can't be taken out: it's there still, and that's said.
        f = os.path.join(TD, "rec.json")
        json.dump({"kind": "cut-key", "target": "spy", "state": "pending", "targets": ["odd"], "dests": [], "created": "2026-12-01T00:00:00Z",
                   "vendor_name": "metacomputer landed/NOREV"}, open(f, "w"))
        rc0, _ = owner_tty(v, ["test-mint-record", "landed/NOREV", f])

        def yes():
            os.chmod(VDIR, 0o500)
            return "yes\n"
        try:
            rc, out = owner_tty(v, ["mint-resolve", "landed/NOREV"], [("Type yes: ", yes)])
        finally:
            os.chmod(VDIR, 0o700)
        still = entry_of(v, "landed/NOREV").get("state")
        rc2, _ = resolve("landed/NOREV")
        check("a record that couldn't be taken out isn't said to be gone", rc0 == 0 and still == "pending" and rc not in (0, None) and "nothing was written" in out
              and "Resolved" not in out and rc2 == 0 and not entry_of(v, "landed/NOREV"), (rc, still, out[-300:], rc2))

    def _maybe():
        # A destination that was given the key and never said it has it: it may, so the key it may hold is never deleted without a word.
        odd("flood")
        rc, j = cut_mint("odd/MAY")
        e, d = entry_of(v, "odd/MAY"), {x["name"]: x for x in j.get("dests", [])}
        line = next((x for x in v.run("mint-info").stdout.splitlines() if x.startswith("  odd/MAY ")), "")
        check("a first destination stopped after it stored the key: the key stays at the vendor, and the answer, the record and mint --rules say "
              "the destination may have it", rc == 4 and key_of(odd_has("odd/MAY")) == j.get("key_id") and j.get("key_id") not in cut_lines("gone")
              and d.get("odd", {}).get("may_hold") is True and "odd may have it" in j.get("reason", "") and "mint retry odd/MAY" in j.get("reason", "")
              and e.get("state") == "delivering" and e.get("may_hold") == ["odd"] and "may be in odd" in line and "not yet in keys" in line,
              (j, e, line))
        rc, j = retry("odd/MAY")
        e = entry_of(v, "odd/MAY")
        check("...and a retry finishes it", rc == 0 and e.get("state") == "active" and "may_hold" not in e
              and key_of(open(store_file(store, "odd/MAY")).read()) == e.get("key_id"), (j, e))

        rc, j = cut_mint("odd/SAIDNO")
        first = j.get("key_id")
        odd("5")
        rc2, j2 = cut_mint("odd/SAIDNO", "--rotate")
        second = j2.get("key_id")
        check("a rotation whose first destination stored the new key and then failed: neither key is deleted (it may have the new one in the "
              "old one's place), and the answer says so", rc == 0 and rc2 == 4 and key_of(odd_has("odd/SAIDNO")) == second and second
              and not {first, second} & set(cut_lines("gone")) and "odd may have it" in j2.get("reason", "") and j2.get("old_key_active") == first
              and "`metacomputer secrets mint resolve odd/SAIDNO` deletes it and keeps the old one (`mint revoke` would end both)" in j2.get("reason", ""), j2)
        rc, j = retry("odd/SAIDNO")
        check("...a retry finishes the rotation: the old key deleted then", rc == 0 and first in cut_lines("gone") and second not in cut_lines("gone")
              and entry_of(v, "odd/SAIDNO").get("state") == "active", j)

        odd("5")
        rc, j = cut_mint("odd/DEAD")
        d = {x["name"]: x for x in j.get("dests", [])}
        check("a first mint whose destination stored the key and then failed: the key is deleted again, and the answer names who may hold it",
              rc == 4 and "deleted at the vendor again" in j.get("reason", "") and "odd had it before it failed" in j.get("reason", "")
              and d.get("odd", {}).get("may_hold") is True and "keys" not in d and not entry_of(v, "odd/DEAD")
              and key_of(odd_has("odd/DEAD")) in cut_lines("gone"), j)

    def _given_up():
        # A rotation that a destination never took, given up at the owner's terminal: the new key goes, and the one in use stays.
        def row(name):
            return next((x for x in v.run("mint-info").stdout.splitlines() if x.startswith(f"  {name} ")), "")

        def rotated(name, *do):
            """NAME minted, then rotated with its first destination doing DO: the two keys' ids, the record between, and what the rotation said."""
            rc, j = cut_mint(name)
            was = entry_of(v, name)
            odd(*do)
            rc2, j2 = cut_mint(name, "--rotate")
            return j.get("key_id"), j2.get("key_id"), was, rc == 0 and rc2 == 4 and entry_of(v, name).get("state") == "delivering", j2.get("reason", "")

        def gone(kid):
            return kid in cut_lines("gone")
        first, second, was, ready, why = rotated("odd/GIVE", "drop", "5")
        rc0, out0 = owner_tty(v, ["mint-resolve", "odd/GIVE"], [("Type yes: ", "no\n")])
        kept = rc0 not in (0, None) and entry_of(v, "odd/GIVE").get("state") == "delivering" and not gone(second)
        rc, out = resolve("odd/GIVE")
        e, flat = entry_of(v, "odd/GIVE"), " ".join(out.split())
        same = {k: x for k, x in was.items() if k != "dests"} == {k: x for k, x in e.items() if k not in ("dests", "may_hold", "missing")}
        check("a rotation given up: once you've said yes, the new key is deleted at the vendor and the one in use is the name's again, as it was", ready and kept
              and rc == 0 and gone(second) and not gone(first) and e.get("state") == "active" and e.get("key_id") == first and same, (why, out0[-200:], out[-600:], was, e))
        check("...the destination that may have the new key is named, before you say yes, with what gives it a key that works, and the record doesn't say it "
              "has the earlier one", "odd may have the new one" in flat.split("Type yes")[0] and "the vault keeps no copy" in flat
              and "`metacomputer secrets mint cut-key --for spy --as odd/GIVE --rotate`" in flat and e.get("dests") == ["keys"] and e.get("may_hold") == ["odd"]
              and "may be in odd" in row("odd/GIVE"), (flat[-900:], e, row("odd/GIVE")))
        odd("drop", "5")
        cut_mint("odd/GIVE", "--rotate")
        between = entry_of(v, "odd/GIVE")
        rc, out = resolve("odd/GIVE")
        e = entry_of(v, "odd/GIVE")
        check("...and still named after another rotation that ends the same way, while it lasts and once it's given up", rc == 0
              and between.get("old_key_id") == first and between.get("old_dests") == ["keys", "odd"] and e.get("key_id") == first
              and e.get("dests") == ["keys"] and e.get("may_hold") == ["odd"], (between, out[-300:], e))
        rc, j = retry("odd/GIVE")
        rc2, j2 = cut_mint("odd/GIVE", "--rotate")
        check("...a retry has nothing to send it and says so, and the next rotation gives every destination a new key", rc == 2 and "no copy" in j.get("reason", "")
              and "--rotate" in j.get("reason", "") and rc2 == 0 and gone(first) and entry_of(v, "odd/GIVE").get("dests") == ["odd", "keys"]
              and key_of(odd_has("odd/GIVE")) == j2.get("key_id"), (j, j2))

        # The first destination has the new key, and the second got it and failed.
        cut_mint("oddf/GIVE")
        first = entry_of(v, "oddf/GIVE").get("key_id")
        open(flaky_flag, "w").close()
        rc0, j0 = cut_mint("oddf/GIVE", "--rotate")
        os.remove(flaky_flag)
        rc, out = resolve("oddf/GIVE")
        e, flat = entry_of(v, "oddf/GIVE"), " ".join(out.split())
        check("one that reached the first destination: that one is named as having the deleted key, and as lacking the earlier one", rc0 == 4 and rc == 0
              and "odd has the new one" in flat and gone(j0.get("key_id")) and not gone(first) and e.get("key_id") == first and e.get("state") == "active"
              and "odd" not in e.get("dests", []) + e.get("may_hold", []) and e.get("missing") == ["odd", "flaky"] and "not in odd" in row("oddf/GIVE"),
              (j0, flat[-700:], e, row("oddf/GIVE")))

        # The vendor refuses to delete the new key, or never says.
        first, second, was, ready, why = rotated("odd/GIVENO", "drop", "5")
        open(cut("fail"), "w").write(f"{second}\n")
        rc, out = resolve("odd/GIVENO")
        os.remove(cut("fail"))
        e, flat = entry_of(v, "odd/GIVENO"), " ".join(out.split())
        rc2, j2 = retry("odd/GIVENO")
        check("...when the vendor refuses to delete the new key: said, and the rotation is as it was, so a retry can still finish it", ready and rc not in (0, None)
              and "deleting the new key failed" in flat and e.get("state") == "delivering" and e.get("key_id") == second and rc2 == 0 and gone(first)
              and not gone(second), (flat[-600:], e, j2))
        first, second, was, ready, why = rotated("odd/GIVEDARK", "drop", "5")
        open(cut("dark"), "w").close()
        rc, out = resolve("odd/GIVEDARK")
        os.remove(cut("dark"))
        e, flat = entry_of(v, "odd/GIVEDARK"), " ".join(out.split())
        rc2, out2 = resolve("odd/GIVEDARK")
        e2 = entry_of(v, "odd/GIVEDARK")
        check("...and when it never says: the key in use is the name's, with the new one listed until you've looked", ready and rc not in (0, None)
              and "may still be at the vendor" in flat and e.get("state") == "active" and e.get("key_id") == first and [x.get("key_id") for x in e.get("unknowns", [])] == [second]
              and rc2 == 0 and e2.get("key_id") == first and "unknowns" not in e2 and e2.get("dests") == ["keys"], (flat[-600:], e, out2[-300:], e2))

        # An earlier version's record of such a rotation kept only the old key's id, target and destinations.
        vendor_made("903", "spy", tokens["now"])
        vendor_made("904", "spy", tokens["now"])
        f = os.path.join(TD, "rec.json")
        json.dump({"kind": "cut-key", "target": "spy", "state": "delivering", "key_id": "904", "value": "cutvalue" + "x" * 20 + "904", "fingerprint": "f" * 16,
                   "expires": "2099-01-01T00:00:00Z", "vendor_name": "metacomputer odd/GIVEOLD new", "targets": ["odd", "keys"], "dests": [], "rotate": True,
                   "created": "2026-12-01T00:00:00Z", "old_key_id": "903", "old_target": "spy", "old_dests": ["keys", "odd"]}, open(f, "w"))
        rc0, _ = owner_tty(v, ["test-mint-record", "odd/GIVEOLD", f])
        rc, out = resolve("odd/GIVEOLD")
        e = entry_of(v, "odd/GIVEOLD")
        check("...an earlier version's record of one: the same, and nothing of the new key is left in the record", rc0 == 0 and rc == 0 and gone("904") and not gone("903")
              and e.get("state") == "active" and e.get("key_id") == "903" and not {"fingerprint", "expires", "old_key_id"} & set(e) and e.get("dests") == []
              and e.get("may_hold") == ["odd", "keys"], (out[-500:], e))

    def _written_down():
        # What each destination holds is written down as it goes: a stop between two of them loses none.
        odd("wait")
        th = threading.Thread(target=lambda: cut_mint("keys/KILLED"))
        th.start()
        up = until(lambda: os.path.exists(os.path.join(TD, "odd-hold")))       # (keys has it, and odd is at it)
        stop_unlock(v)
        os.remove(os.path.join(TD, "odd-hold"))
        th.join(60)
        v.start_unlock()
        e = entry_of(v, "keys/KILLED")
        rc, out = owner_tty(v, ["mint-revoke", "keys/KILLED"])
        flat = " ".join(out.split())
        check("a mint whose unlock process was stopped between two destinations: the record names the one that has it and the one that may, and so "
              "does your revoke", up and e.get("state") == "delivering" and e.get("dests") == ["keys"] and e.get("may_hold") == ["odd"] and rc == 0
              and "no longer works: keys." in flat and "may hold it too" in flat and "stopped first): odd." in flat, (e, out[-700:]))
        e = entry_of(v, "keys/KILLED")
        line = next((x for x in v.run("mint-info").stdout.splitlines() if x.startswith("  keys/KILLED ")), "")
        check("...and the revoked record goes on naming both", e.get("state") == "revoked" and e.get("dests") == ["keys"] and e.get("may_hold") == ["odd"]
              and "may be in odd" in line, (e, line))

        odd("full")
        open(flaky_flag, "w").close()
        rc, j = cut_mint("oddf/FULL")
        os.remove(flaky_flag)
        room()
        e = entry_of(v, "oddf/FULL")
        rc2, out = owner_tty(v, ["mint-revoke", "oddf/FULL"])
        flat = " ".join(out.split())
        check("a delivery that reached one of two while no record could be written: said, and the record from before it names both as ones "
              "that may have it", rc == 4 and "record couldn't be written" in j.get("reason", "") and e.get("may_hold") == ["odd", "flaky"]
              and rc2 == 0 and "stopped first): odd, flaky." in flat, (j, e, out[-500:]))

        # An earlier version's record doesn't say who was sent it.
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        vendor_made("901", "spy", tokens["now"])
        f = os.path.join(TD, "rec.json")
        json.dump({"kind": "cut-key", "target": "spy", "state": "delivering", "key_id": "901", "value": "cutvalue" + "x" * 20 + "901",
                   "targets": ["keys", "odd"], "dests": ["keys"], "created": now}, open(f, "w"))
        rc0, _ = owner_tty(v, ["test-mint-record", "keys/OLD", f])
        e = entry_of(v, "keys/OLD")
        rc, out = owner_tty(v, ["mint-revoke", "keys/OLD"])
        flat = " ".join(out.split())
        check("an earlier version's unfinished record: the destination it lacks may have it, and the revoke says so", rc0 == 0 and rc == 0
              and e.get("may_hold") == ["odd"] and "no longer works: keys." in flat and "stopped first): odd." in flat, (e, out[-500:]))

    def _same_record():
        # A rotation's record is the earlier key's until every destination has the new one: when it was made stays, whatever comes between.
        made = lambda: entry_of(v, "odd/MADE").get("created")
        rc, _ = cut_mint("odd/MADE")
        was, first = made(), entry_of(v, "odd/MADE").get("key_id")
        until(lambda: datetime.datetime.now().astimezone().isoformat(timespec="seconds") > was)         # (another second than that one)
        seen = {}
        json.dump({"outcome": "not_created", "error": "limit"}, open(cut("answer.json"), "w"))
        rc2, _ = cut_mint("odd/MADE", "--rotate")
        os.remove(cut("answer.json"))
        seen["refused"] = rc2 == 4 and entry_of(v, "odd/MADE").get("key_id") == first and made() == was
        up = cut_off(v, "cut-key", "--for", "spy", "--as", "odd/MADE", "--rotate")
        e = entry_of(v, "odd/MADE")
        seen["cut off"] = up and e.get("state") == "pending" and made() == was and [x["at"] > was for x in e.get("unknowns", [])] == [True]
        rc2, out = resolve("odd/MADE")
        seen["then resolved"] = rc2 == 0 and entry_of(v, "odd/MADE").get("key_id") == first and made() == was
        prog = os.path.join(TD, "dests", "odd")
        if os.path.exists(cut("started")):
            os.remove(cut("started"))
        open(cut("hold"), "w").close()
        th = threading.Thread(target=lambda: cut_mint("odd/MADE", "--rotate"))
        th.start()
        up = until(lambda: os.path.exists(cut("started")))
        os.chmod(prog, 0o644)
        os.remove(cut("hold"))
        th.join(60)
        os.chmod(prog, 0o755)
        seen["undone"] = up and entry_of(v, "odd/MADE").get("key_id") == first and entry_of(v, "odd/MADE").get("state") == "active" and made() == was
        odd("drop", "5")
        cut_mint("odd/MADE", "--rotate")
        seen["not delivered yet"] = entry_of(v, "odd/MADE").get("state") == "delivering" and made() == was
        rc3, _ = retry("odd/MADE")
        seen["delivered"] = rc3 == 0 and entry_of(v, "odd/MADE").get("state") == "active" and (made() or "") > was
        check("a rotation: the record says when the earlier key was made until every destination has the new one, whether it's refused, cut off, "
              "undone or only half done, and a possible key's own time is the rotation's", rc == 0 and list(seen.values()) == [True] * 6, (was, made(), seen))
        odd("drop", "5")
        cut_mint("odd/MADE", "--rotate")
        half = made()
        rc, out = owner_tty(v, ["mint-revoke", "odd/MADE"])
        check("...and one revoked halfway is the new key's record", rc == 0 and entry_of(v, "odd/MADE").get("state") == "revoked" and made() >= half, out[-300:])

    def _login():
        # The vault as a destination, where a login has the key's name by now: the login's 2FA code goes with it to nobody.
        def owner(argv, *more):
            return owner_tty(v, argv, more)[0]

        def last():
            return next((x for x in map(json.loads, reversed(open(os.path.join(VDIR, "audit.jsonl")).read().splitlines())) if x.get("op") == "mint"), {})
        pw = "Dummy-login-pw-1"
        outputs.append(pw)
        rcs = [cut_mint("landed/LOGIN")[0],
               owner(["set", "landed.LOGIN", "--kind", "password", "--origin", "https://login.example", "--username", "jane", "--replace"],
                     ("Password for", pw + "\n"), ("same password again", pw + "\n")),
               owner(["set", "jane-otp", "--kind", "totp", "--origin", "https://login.example"], ("TOTP seed", "JBSWY3DPEHPK3PXP\n")),
               owner(["test-legacy-totp-link", "jane-otp", "landed.LOGIN"]),
               owner(["policy", "jane-otp", "--approval", "each"])]            # (which ties it by the login's id, as an import does)
        shown = len(v.unlock.text())
        rc, j = cut_mint("landed/LOGIN", "--rotate")
        rec, said = last(), v.unlock.text()[shown:]
        check("a rotated key that takes a login's name in the vault: the login's 2FA code belongs to no login now, which is said and recorded",
              rcs == [0] * 5 and rc == 0 and rec.get("totp_unlinked") == ["jane-otp"]
              and "No longer tied to a login (landed.LOGIN now holds another account): jane-otp." in " ".join(said.split()), (rcs, j, rec, said[-300:]))
        rc, j = cut_mint("landed/LOGIN", "--rotate")
        check("...and the next key says nothing of it", rc == 0 and last().get("name") == "landed/LOGIN" and "totp_unlinked" not in last(), (j, last()))
        for n in ("jane-otp", "landed.LOGIN"):
            owner(["delete", n])

    def _left():
        # The program that asked for a key goes away: while its question waits, after your yes while it's checked again, and once the
        # vendor was asked.
        def asks(name, *more):
            err = open(os.path.join(TD, "left-err"), "w+")
            p = subprocess.Popen([v.bin, "mint", "cut-key", "--for", "spy", "--as", name, "--json", *more], env=v.env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=err, text=True)
            return p, lambda: open(err.name).read()

        def ended(p, secs=60):
            try:
                out = p.communicate(timeout=secs)[0]
            except subprocess.TimeoutExpired:
                p.kill()
                out = p.communicate()[0]
            outputs.append(out)
            return p.returncode, json.loads(out or "{}")

        def last(name):
            return [x.get("result") for x in map(json.loads, open(os.path.join(VDIR, "audit.jsonl"))) if x.get("op") == "mint" and x.get("name") == name]
        owner_tty(v, ["capture-policy", "--outside-rules", "ask"])
        n, seen = len(cut_lines("made")), {}
        for name, sig in (("left/STOPPED", signal.SIGINT), ("left/KILLED", signal.SIGKILL)):
            p, _ = asks(name, "--to", "keys")
            v.unlock.expect(f"Type {name}", timeout=60)
            shown = len(v.unlock.text())
            p.send_signal(sig)
            gone = until(lambda: "withdrawn: the program that asked went away" in v.unlock.text()[shown:])
            if not gone:
                v.unlock.send("no\n")
            rc, j = ended(p)
            until(lambda: last(name))
            seen[name] = gone, rc, j.get("status"), last(name), entry_of(v, name)
        check("a mint whose program is stopped while its question waits: the question goes, nothing is made, and the command says it was stopped",
              seen == {"left/STOPPED": (True, 4, "cancelled", ["cancelled"], {}), "left/KILLED": (True, -9, None, ["cancelled"], {})}
              and len(cut_lines("made")) == n, seen)

        waiting, hold = os.path.join(TD, "gate-waits"), os.path.join(TD, "gate-hold-check")
        if os.path.exists(waiting):
            os.remove(waiting)
        p, said = asks("left/YES", "--to", "gate")
        v.unlock.expect("Type left/YES", timeout=60)
        open(hold, "w").close()
        v.unlock.send("left/YES\n")
        up = until(lambda: os.path.exists(waiting))          # (allowed, and its destination is asked again)
        p.send_signal(signal.SIGINT)
        until(lambda: "withdrawing" in said() or p.poll() is not None)
        rc, j = ended(p) if until(lambda: p.poll() is not None, 10) else (None, {})
        os.remove(hold)
        if rc is None:
            rc, j = ended(p)
        until(lambda: last("left/YES"))
        check("...stopped after your yes, before the vendor is asked: nothing is made either", up and rc == 4 and j.get("status") == "cancelled"
              and last("left/YES") == ["cancelled"] and not entry_of(v, "left/YES") and len(cut_lines("made")) == n, (rc, j, last("left/YES")))
        owner_tty(v, ["capture-policy", "--outside-rules", "refuse"])

        # From there on it goes to its end: the key is delivered and recorded, whoever waits.
        seen = {}
        for name, sigs in (("keys/LEFT", 1), ("keys/IMPATIENT", 2), ("keys/KILLED2", 0)):
            if os.path.exists(cut("started")):
                os.remove(cut("started"))
            open(cut("hold"), "w").close()
            p, said = asks(name)
            up = until(lambda: os.path.exists(cut("started")))
            if sigs:
                p.send_signal(signal.SIGINT)
                until(lambda: "withdrawing" in said() or p.poll() is not None)
            if sigs != 1:
                p.send_signal(signal.SIGINT if sigs else signal.SIGKILL)
                got = ended(p)
            os.remove(cut("hold"))
            if sigs == 1:
                got = ended(p)
            active = until(lambda: entry_of(v, name).get("state") == "active")
            seen[name] = up, got[0], got[1].get("status"), "mint --rules" in got[1].get("reason", ""), active
        check("...once the vendor was asked, the mint goes on to its end: stopping the command waits for its answer, and a second Ctrl-C says where "
              "to look", seen == {"keys/LEFT": (True, 0, "ok", False, True), "keys/IMPATIENT": (True, 5, "unconfirmed", True, True),
                                  "keys/KILLED2": (True, -9, None, False, True)}, seen)

    def _odd_end():
        live = [x["name"] for x in json.loads(v.run("mint-info", "--json").stdout or "{}").get("minted", [])
                if x["name"].split("/")[0] in ("odd", "keys", "oddf", "landed") and x["state"] != "revoked"]
        rcs = [owner_tty(v, ["mint-revoke", name])[0] for name in live]
        check("(their keys revoked: nothing of the kind is left live for what follows)", live and set(rcs) == {0}, (live, rcs))

    def _stopped_revoke():
        # A revoke stopped right after any of its writes: the record never speaks of a key nobody made, and never loses one.
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        count = iter(range(301, 400))

        def key():
            """A key of the vendor's, made with the kind's credential."""
            kid = str(next(count))
            vendor_made(kid, "spy", tokens["now"])
            return kid

        def live(name):
            """The possible keys NAME's record speaks of: each one's id (None: it has none)."""
            return [x.get("key_id") for x in possible(name)]
        for i, (what, state, ids, old) in enumerate((("one possible key, its id known", "unknown", (True,), False),
                                                     ("the same, and an old key whose deletion fails", "unknown", (True,), True),
                                                     ("two, only one's id known", "unknown", (True, False), False),
                                                     ("a mint cut off, nothing listed", "pending", (), False))):
            name, seen = f"stop/S{i}", []
            for stop in ("1", "2", "3"):
                kids = [key() if x else None for x in ids]
                rec = {"kind": "cut-key", "target": "spy", "state": state, "targets": ["keys"], "dests": [], "created": now,
                       "vendor_name": f"metacomputer {name} {now}"}
                if kids:
                    rec["unknowns"] = [dict({"at": now, "target": "spy", "vendor_name": f"metacomputer {name} {now} {n}"},
                                            **({"key_id": k} if k else {})) for n, k in enumerate(kids)]
                if old:
                    rec.update(old_key_id=key(), old_target="spy", old_dests=["keys"])
                    open(cut("fail"), "w").write(rec["old_key_id"] + "\n")
                f = os.path.join(TD, "rec.json")
                json.dump(rec, open(f, "w"))
                owner_tty(v, ["test-mint-record", name, f])
                rc, out = v.tty(["mint-revoke", name], [("Vault passphrase", PASS + "\n")], extra={"MCOMP_VAULT_TEST_MINT_STOP_AFTER": stop})
                after = [x for x in (kids or [None]) if x not in cut_lines("gone")]
                seen.append((stop, rc, live(name), after))
                if os.path.exists(cut("fail")):
                    os.remove(cut("fail"))
                if rc == 0:
                    break
                rc2, out2 = owner_tty(v, ["mint-revoke", name])
                e, rest = entry_of(v, name), [x for x in (kids or [None]) if x is None]
                seen.append((stop + ", run again", rc2, live(name), rest))
                if e.get("state") != "revoked" or "old_key_id" in e or old and rec["old_key_id"] not in cut_lines("gone"):
                    seen.append((stop + ", not finished", e, None, 0))
            check(f"a revoke of {what}, stopped after each of its writes in turn: the record speaks of the keys the vendor may still hold and of "
                  "no other, and run again it finishes", len(seen) > 2 and seen[0][1] == -signal.SIGKILL and all(x[2] == x[3] for x in seen), seen)
            if live(name):
                resolve(name)

    for f, title in ((_f0, "F1: a rotation never touches another key's names."), (_f1, 'F2 and F14: a rotation reaches every destination the old key went to; revoke names them'), (_f3, 'A4 + A5: a rotation keeps its target; a mint rule is removed'), (_f4, 'A11: a mint rule asked for straight at the socket (no termin'), (_f5, 'F5: a create whose answer never comes (the connection cut af'), (_f6, "F7 / A2: a vendor's words never reach anything."), (_f7, "A3: an id that's the value itself: never recorded or shown."), (_f8, "F17: a key that isn't one, and deleting it fails: kept with "), (_f9, 'F8 / A6: a retry needs a rule that still covers it; without '), (_f10, 'F9: a retry goes through the required audit sink, as a mint '), (_f11, '(The spy adapter was changed above, to see the pin refuse it'), (_f12, "F15 / A9: the owner's revoke waits for a mint of the same na"), (_f13, "F16: every destination took it, but the record couldn't be w"), (_f14, "F18: everything is checked again after the owner's answer."), (_f15, 'F19: an invalid --for never reaches the reason, the audit lo'), (_f16, 'F11: --passphrase with no --lifetime, for a kind whose keys '), (_f17, 'F20: the wrapper takes one of --kinds and --rules, once.'), (_f18, 'F3 / A10: a key is deleted with the setup that made it, even'), (_r1, "R1: resolving a cut-off rotation puts the old key back"), (_r2, "R2: a record this version doesn't know counts as unknown"), (_p2, "P2: no answer field holding the minted value is recorded"), (_m3, "M3: a create stopped before its request went is not made"),
                     (_c0, "the stand-in for what follows"), (_late_setup, "a kind changed while a mint is checked"),
                     (_late_secret, "a secret stored while a mint is made"),
                     (_late_retry, "a kind changed while a retry sends a key on"), (_same_setup, "what a mint compares"),
                     (_py, "the Python an adapter runs with"), (_py_end, "the suite's own Python again"),
                     (_set_race, "a key minted while a kind is set up again"), (_cut_first, "a mint cut off, then revoked"),
                     (_cut_rotation, "a rotation cut off, then revoked"), (_cut_older, "another version's records, revoked"),
                     (_half, "a revoke that stops halfway"), (_unreadable, "a vault that can't be read"),
                     (_odd, "a destination that does what it's told"), (_undone, "a mint undone"),
                     (_landed, "a record written though its folder wasn't flushed"), (_maybe, "a destination that may have it"),
                     (_given_up, "a rotation given up"),
                     (_written_down, "a mint stopped between destinations"), (_left, "a mint whose program goes away"),
                     (_same_record, "when a rotated key was made"), (_login, "a key that takes a login's name"),
                     (_odd_end, "their keys revoked"),
                     (_stopped_revoke, "a revoke stopped between its writes"),
                     (_elsewhere, "a key made for another target"),
                     (_remove_race, "a key minted while its kind is removed")):
        safe(title, f)
        for leftover in (flaky_flag, os.path.join(TD, "record-fail"), os.path.join(TD, "spy-slow"), os.path.join(TD, "spy-answer.json"),
                         cut("hold"), cut("fail"), cut("answer.json"), cut("full"), cut("dark"),
                         *(os.path.join(TD, x) for x in ("gate-hold-check", "gate-hold-set", "gate-fail", "fill-disk", "odd-do", "odd-hold"))):
            if os.path.exists(leftover):      # (a group that stopped early leaves nothing for the next)
                os.remove(leftover)

def locked_checks(v):
    print("# a locked vault")
    v.unlock.send("\x03")
    v.unlock.wait(15)
    UNLOCK_TEXT.append(v.unlock.text())
    r, j = v.mint("aws-access-key", "--for", "ci-deploy", "--as", "proj/AWS_L", "--id-as", "proj/AWS_LI")
    check("a mint while the vault is locked: exit 3, saying to ask the owner to unlock", r.returncode == 3 and "unlock" in j.get("reason", ""), j)


def terminal_checks(v):
    """The owner's-terminal check, asked of the program that connects (the unlock here checks for agents, as a real one
    always does: no MCOMP_VAULT_TEST_IGNORE_AGENT), started by launchd so that nothing above it is one."""
    print("# a program that opens the vault's socket itself, at a terminal with no agent above it")
    env = dict({k: x for k, x in v.env.items() if k != "MCOMP_VAULT_TEST_IGNORE_AGENT"}, MCOMP_VAULT_TEST_PROMPT_TIMEOUT="20")
    ptys = []

    def terminal(*argv):
        ptys.append(ts.Pty(userterm.on_terminal(argv), env))
        return ptys[-1]

    def ask(program, name):
        """A mint rule for name, asked for by a program named `program` at a terminal of its own: the vault's answer."""
        req, ans = (os.path.join(TD, f"{program}.{x}") for x in ("request", "answer"))
        with open(req, "w") as f:
            f.write(json.dumps({"op": "rule_add", "use": "mint", "mint_kind": "cloudflare-token", "targets": ["dns"], "names": [name],
                                "dests": ["keys"], "rotate": False, "unchecked": False, "for_s": 86400, "project": ""}) + "\n")
        terminal(userterm.socket_client(program), os.path.join(VDIR, "vault.sock"), req, ans)
        for _ in range(600):
            if os.path.exists(ans):
                break
            time.sleep(0.1)
        text = open(ans).read() if os.path.exists(ans) else "{}"
        outputs.append(text)
        return json.loads(text)

    try:
        u = terminal(v.bin, "unlock", "--for", "10m", "--allow-multiplexer")
        u.expect("Vault passphrase: ")
        u.send(PASS + "\n")
        u.expect("unlocked until")
        yours, agents = ask("asker", "peer/*"), ask("codex", "agent/*")
        rules = json.loads(v.run("rule", "list", "--json").stdout or "{}").get("rules", [])
        names = [n for x in rules for n in x.get("names") or []]
        check("a program of yours at your terminal may bring up macOS's dialog for a mint rule", yours.get("ok") is True and "peer/*" in names, yours)
        check("...an agent that opens the socket itself may not, though nothing above it is one: refused, no dialog, no rule",
              agents.get("ok") is False and "own terminal" in agents.get("reason", "") and u.text().count("rule asked for") == 1
              and "agent/*" not in names, agents)
        v.run("lock")
        for _ in range(300):
            if not os.path.exists(os.path.join(VDIR, "vault.sock")):
                break
            time.sleep(0.05)
        outputs.append(u.text())
    finally:
        for p in ptys:
            os.kill(p.pid, signal.SIGKILL)
            os.waitpid(p.pid, 0)
            p.close()


def scan_checks(store, deploy):
    print("# the values, nowhere they shouldn't be")
    minted = [x[1] for x in V.aws.values()] + [t["value"] for t in V.cf.values()] + [t["value"] for t in V.fly.values()]
    # (deleted ones too: the stand-in forgets them, so collect what the stores got)
    for d in (store, deploy):
        for f in os.listdir(d):
            val = open(os.path.join(d, f)).read()
            if len(val) >= 20 and not re.match(r"^AKIA[A-Z0-9]{16}$", val):
                minted.append(val)
    minted = sorted(set(minted))
    check("the run minted values to look for", len(minted) >= 6, len(minted))
    text = "\n".join(outputs) + (UNLOCK_TEXT[0] if UNLOCK_TEXT else "")
    check("no minted value and no admin credential in any agent-visible output (the CLI's answers, the socket's) or the "
          "unlock terminal's transcript",
          not [x[:6] for x in minted + ADMIN_VALUES if x in text], [x[:6] for x in minted + ADMIN_VALUES if x in text])
    seen, leaks = 0, []
    keep_out = {os.path.realpath(x) for x in (store, deploy)}
    for dp, dirs, files in os.walk(TD):
        if os.path.realpath(dp) in keep_out:
            dirs[:] = []
            continue
        for f in files:
            path = os.path.join(dp, f)
            if f == "vault.json" or os.path.islink(path) or not os.path.isfile(path):
                continue
            data = open(path, "rb").read()
            seen += 1
            leaks += [(os.path.relpath(path, TD), x[:6]) for x in minted + ADMIN_VALUES if x.encode() in data]
    check(f"no minted value or admin credential in any file the run made outside the owner's stores ({seen} files: the "
          "audit log, the events' spool, the vault's folder, the adapters, the spy's record)", seen and not leaks, leaks[:10])
    audit = [json.loads(x) for x in open(os.path.join(VDIR, "audit.jsonl"))]
    mints = [a for a in audit if a.get("op") in ("mint", "mint_retry")]
    check("the audit log records each mint: name, kind, target, the vendor's key id and a fingerprint for one made, the "
          "destinations, the rule, the requester", mints and all({"name", "kind", "target", "result"} <= set(a) for a in mints)
          and any(a.get("key_id") and a.get("fingerprint") and a.get("rule_id") and a.get("delivered") for a in mints)
          and any(a.get("result") == "denied" for a in mints), mints[:2])
    check("...and setups, rules and revokes too (never a credential)", {"mint_setup", "rule_add", "mint_revoke"}
          <= {a.get("op") for a in audit})
    evs = []
    for f in glob.glob(os.path.join(TD, "spool", "*.json")):
        try:
            evs.append(json.load(open(f)))
        except ValueError:
            pass
    types = {e.get("type") for e in evs if e.get("family") == "security"}
    check("events for the owner's sinks: secret_minted, secret_mint_failed, secret_mint_refused",
          {"secret_minted", "secret_mint_failed", "secret_mint_refused"} <= types, types)


def main():
    srv = None
    procs = []
    v = None
    try:
        for name, fn in (("the AWS adapter", aws_checks), ("the Cloudflare adapter", cf_checks), ("the Fly.io adapter", fly_checks),
                         ("the adapters as programs", adapter_program_checks), ("the kinds", kinds_checks)):
            safe(name, fn)
        bin_ = os.environ.get("MCOMP_VAULT_TEST_BIN")
        if not bin_:
            bin_ = os.path.join(TD, "bin", "mcomp-vault-test")
            b = subprocess.run([os.path.join(LAB, "scripts", "build-vault.sh"), "--test", bin_], capture_output=True, text=True)
            check("build: the vault's test binary", b.returncode == 0, b.stderr[-800:])
        srv, endpoint = serve()
        v = Vault(bin_, endpoint)
        try:
            store, deploy, flaky_flag, paths = setup_owner(v)
            v.start_unlock()
            procs.append(v.unlock)
            rc, out = v.tty(["rule", "add", "mint", "--kind", "aws-access-key", "--targets", "ci-touch", "--names", "touch/*", "--to", "keys"],
                            [("Rule ", None)])
            check("rule add mint while unlocked: confirmed in macOS's dialog (the test build's stand-in)", rc == 0
                  and "mint rule" in v.unlock.text(), out[-300:])
            names = [f"long{i}/" + "N" * 60 + "_*" for i in range(16)]
            rc, out = v.tty(["rule", "add", "mint", "--kind", "aws-access-key", "--targets", "ci-long", *sum((["--names", n] for n in names), []),
                             "--to", "keys", "--passphrase"], [("Vault passphrase", PASS + "\n")])
            info = v.run("mint-info").stdout
            check("a mint rule is shown whole, however many names it allows: when it's made and in mint-info", rc == 0
                  and all(", ".join(names) in " ".join(t.split()) for t in (out.split("Vault passphrase")[-1], info)), (out[-300:], info))
            safe("minting under the rules", lambda: mint_checks(v, store, deploy, flaky_flag, paths))
            fix_checks(v, store, deploy, flaky_flag, paths)
            locked_checks(v)
            safe("a program that opens the socket itself", lambda: terminal_checks(v))
            scan_checks(store, deploy)
        except Exception as e:      # a vault without these commands: counted as a failure, never a stop without one
            check("the vault's part ran to its end", False, f"{type(e).__name__}: {str(e)[-300:]}")
    finally:
        if v is not None and getattr(v, "unlock", None) is not None and v.unlock not in procs:
            procs.append(v.unlock)        # (an unlock started again, after one was stopped on purpose)
        for p in procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
                os.waitpid(p.pid, 0)
            except (OSError, ChildProcessError):
                pass
            p.close()
        if srv:
            srv.shutdown()
        shutil.rmtree(TD, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
