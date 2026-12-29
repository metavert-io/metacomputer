"""Keys made on the Mac (`metacomputer secrets mint`, SECURITY.md "Keys made on the Mac (mint)"): a Fly.io deploy token
for one app, made with Fly's API and revoked with it. This folder is Fly.io's in metacomputer (its Sprites are a
place for a computer); this file is about Fly's apps, not Sprites, and shares nothing with the rest of the folder.

    python3 -I -S -B mint.py run       (run by the vault's unlock process only, never by hand: the request, the admin
                                        token among it, comes as one JSON object on its standard input)

The vault pins this file (its real path and its SHA-256) when the owner sets the kind up (`metacomputer secrets mint
setup fly-deploy-token`, their own terminal) and runs it with that interpreter in isolated mode, from /, with a fixed
environment. One file on purpose: everything that sees the admin token, besides Python's standard library, is what was
pinned.

Fly documents its tokens through flyctl (`fly tokens create deploy`, `fly tokens revoke`), which makes them with Fly's
GraphQL API at https://api.fly.io/graphql; this adapter sends the same requests flyctl and fly-go do (their public
source): the app's organization (`app(name:)`), then `createLimitedAccessToken` with the `deploy` profile and the app
(`profileParams: {app_id: APP}`) and an expiry, and `deleteLimitedAccessToken` by the token's id to revoke one. A deploy
token can manage and deploy that one app and nothing else. That GraphQL API isn't one Fly documents as stable: a change
on Fly's side shows as a refusal here, never as a broader token.

Requests ({"op": ...}) and their answers. An answer never holds a vendor's own words: a refusal is one of the fixed codes
the vault knows (CODES), with the HTTP status where there was one.
  describe                      {"ok": true, "v": 1, "kinds": KINDS}, read by the vault at setup
  create   {kind, credential, settings, target, name, lifetime_s}
           {"outcome": "created", "key_id": the token's id, "value": its header ("FlyV1 ..."), "expires": expiresAt},
           or "not_created" / "unknown" (sent, no usable answer: a token may exist) with {"error": CODE}
  delete   {kind, credential, key_id}
           {"outcome": "deleted"}, "gone" (Fly says it has no such token), "failed" or "unknown"

The admin token (docs/mint.md "Fly.io"): Fly has no token that may only create deploy tokens. The narrowest that can is
an organization's (`fly tokens create org --expiry ...`), which manages every app in that organization: keep the apps an
agent may deploy in an organization of their own, and give the token an expiry. With the `org` setting, a token is
made only for an app in that organization."""
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request

KINDS = {
    "fly-deploy-token": {
        "label": "a Fly.io deploy token for one app",
        "target": "a Fly app's name",
        "target_pattern": "^[a-z0-9][a-z0-9-]{0,62}$",
        "key_id_pattern": "^[A-Za-z0-9_=+/-]{1,200}$",
        "credential": [{"name": "token", "label": "the minting token (an organization's: fly tokens create org)",
                        "pattern": "^[\\x21-\\x7e]([\\x20-\\x7e]{18,4000})[\\x21-\\x7e]$"}],
        "settings": [{"name": "org", "label": "the organization's slug: tokens only for its apps",
                      "pattern": "^[a-z0-9][a-z0-9-]{0,62}$"}],
        "templates": False,
        "expiry": True,
        "id_is_credential": False,
        "max_lifetime_s": 20 * 365 * 86400,         # flyctl's longest (its default): 20 years
    },
}

API = "https://api.fly.io/graphql"
MAX_ANSWER = 1 << 20
TIMEOUT = 30
TEST_ENDPOINT = re.compile(r"^http://127\.0\.0\.1:[0-9]{1,5}$")
MACAROON = re.compile(r"^(fm1r|fm1a|fm2)_")
NAME_MAX = 120

Q_APP = "query($name: String!) { app(name: $name) { id name organization { id slug } } }"
M_CREATE = ("mutation($input: CreateLimitedAccessTokenInput!) { createLimitedAccessToken(input: $input) "
            "{ limitedAccessToken { id tokenHeader expiresAt } } }")
M_DELETE = "mutation($input: DeleteLimitedAccessTokenInput!) { deleteLimitedAccessToken(input: $input) { token } }"
GONE = re.compile(r"not found|could not find|couldn't find|already revoked|no such", re.I)   # (the vault takes "gone" as
#   proof only for a key made with the kind's current setup: the same organization's token)


CODES = ("bad_request", "bad_credential", "bad_target", "endpoint_refused", "unreachable", "no_answer", "bad_answer",
         "unauthorized", "forbidden", "not_found", "limit", "throttled", "vendor_refused", "vendor_error", "scope_mismatch")
# Fly's GraphQL errors, by their words, told apart into codes (the words themselves are never passed on).
UNAUTHORIZED = re.compile(r"authenticat|unauthori[sz]ed|not authori[sz]ed", re.I)
FORBIDDEN = re.compile(r"permission|forbidden|not allowed|access denied", re.I)


class Refused(Exception):
    """A request that can't go ahead: CODE (one of CODES), whether it reached Fly (SENT), the HTTP status, and for a
    GraphQL refusal whether Fly said the thing asked for doesn't exist (GONE)."""

    def __init__(self, code, sent=False, http=None, gone=False):
        super().__init__(code)
        self.code, self.sent, self.http, self.gone = (code if code in CODES else "vendor_refused"), sent, http, gone


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kw):
        return None


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                       urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def http(method, url, headers, body):
    """(status, body); Refused("unreachable") before anything reached Fly, Refused("no_answer", sent=True) for any
    other failure (it may have acted)."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with _opener().open(req, timeout=TIMEOUT) as r:
            status, data = r.status, r.read(MAX_ANSWER + 1)
    except urllib.error.HTTPError as e:
        try:
            status, data = e.code, e.read(MAX_ANSWER + 1)
        except Exception:
            raise Refused("no_answer", sent=True, http=e.code)
    except urllib.error.URLError as e:
        before = isinstance(e.reason, (ConnectionRefusedError, socket.gaierror, ssl.SSLCertVerificationError))
        raise Refused("unreachable" if before else "no_answer", sent=not before)
    except Exception:
        raise Refused("no_answer", sent=True)
    if len(data) > MAX_ANSWER:
        raise Refused("bad_answer", sent=True, http=status)
    return status, data


def authorization(token):
    """The Authorization header for a Fly token, as fly-go makes it: a scheme given is taken off; macaroons (fm1r_,
    fm1a_, fm2_) go as `FlyV1 a,b,...`, anything else as `Bearer`."""
    t = token.strip()
    while True:
        head, sep, rest = t.partition(" ")
        if sep and head.lower() in ("bearer", "flyv1"):
            t = rest.strip()
            continue
        break
    parts = [p.strip() for p in t.split(",") if p.strip()]
    macs = [p for p in parts if MACAROON.match(p)]
    others = [p for p in parts if not MACAROON.match(p)]
    return ("FlyV1 " if macs else "Bearer ") + ",".join(macs + others)


def go_duration(seconds):
    """A duration as Go's time.Duration prints one (what flyctl sends as the expiry): 2160h0m0s."""
    s = int(seconds)
    return "{}h{}m{}s".format(s // 3600, (s % 3600) // 60, s % 60)


class Fly:
    def __init__(self, credential, endpoint=None, send=None):
        if endpoint is not None and not TEST_ENDPOINT.fullmatch(endpoint):
            raise Refused("endpoint_refused")
        self.url = (endpoint + "/graphql") if endpoint else API
        self.auth = authorization(credential.get("token") or "")
        self.send = send or http

    def gql(self, query, variables):
        """The answer's data, or Refused: a status of 500 or more, or an answer that isn't GraphQL's, counts as sent with
        no usable answer; GraphQL's own errors (HTTP 200) mean Fly refused it, told apart by their words into a code."""
        body = json.dumps({"query": query, "variables": variables}).encode()
        status, raw = self.send("POST", self.url, {"Authorization": self.auth, "Content-Type": "application/json",
                                                   "Accept": "application/json"}, body)
        try:
            ans = json.loads(raw.decode() or "{}")
        except ValueError:
            ans = None
        if status >= 500 or status == 408:
            raise Refused("vendor_error", sent=True, http=status)
        if status != 200:
            raise Refused({401: "unauthorized", 403: "forbidden", 404: "not_found", 429: "throttled"}.get(status, "vendor_refused"),
                          http=status)
        if not isinstance(ans, dict):
            raise Refused("bad_answer", sent=True, http=status)
        errs = ans.get("errors")
        if errs:
            words = " ".join(str(e.get("message", "")) for e in errs if isinstance(e, dict))[:2000]
            gone = bool(GONE.search(words))
            code = "not_found" if gone else ("unauthorized" if UNAUTHORIZED.search(words) else
                                             ("forbidden" if FORBIDDEN.search(words) else "vendor_refused"))
            raise Refused(code, http=status, gone=gone)
        data = ans.get("data")
        if not isinstance(data, dict):
            raise Refused("bad_answer", sent=True, http=status)
        return data


def _target(req):
    t = req.get("target")
    if not isinstance(t, str) or not re.fullmatch(KINDS["fly-deploy-token"]["target_pattern"], t):
        raise Refused("bad_target")
    return t


def create(req, fly):
    app = _target(req)
    life = req.get("lifetime_s")
    if not isinstance(life, int) or not 3600 <= life <= KINDS["fly-deploy-token"]["max_lifetime_s"]:
        raise Refused("bad_request")
    name = req.get("name")
    if not isinstance(name, str) or not 1 <= len(name) <= NAME_MAX:
        raise Refused("bad_request")
    try:
        a = fly.gql(Q_APP, {"name": app}).get("app")
    except Refused as e:
        raise Refused(e.code, http=e.http)          # (a query makes nothing)
    org = a.get("organization") if isinstance(a, dict) else None
    if not isinstance(org, dict) or a.get("name") != app or not isinstance(org.get("id"), str) or not org["id"]:
        raise Refused("not_found")
    want = (req.get("settings") or {}).get("org")
    if want and org.get("slug") != want:
        raise Refused("scope_mismatch")
    try:
        data = fly.gql(M_CREATE, {"input": {"name": name, "organizationId": org["id"], "profile": "deploy",
                                            "profileParams": {"app_id": app}, "expiry": go_duration(life)}})
    except Refused as e:
        return {"outcome": "unknown" if e.sent else "not_created", "error": e.code, **({"http": e.http} if e.http else {})}
    tok = ((data.get("createLimitedAccessToken") or {}).get("limitedAccessToken")
           if isinstance(data.get("createLimitedAccessToken"), dict) else None)
    if not isinstance(tok, dict):
        return {"outcome": "unknown", "error": "bad_answer"}
    kid, header = tok.get("id"), tok.get("tokenHeader")
    if not isinstance(kid, str) or not re.fullmatch(KINDS["fly-deploy-token"]["key_id_pattern"], kid) \
            or (isinstance(header, str) and kid in header):
        return {"outcome": "unknown", "error": "bad_answer"}
    if not isinstance(header, str) or not re.fullmatch(r"^FlyV1 [\x21-\x7e]{20,8000}$", header):
        return {"outcome": "unknown", "error": "bad_answer", "key_id": kid}
    exp = tok.get("expiresAt")
    return {"outcome": "created", "key_id": kid, "value": header, "expires": exp if isinstance(exp, str) else None}


def delete(req, fly):
    kid = req.get("key_id")
    if not isinstance(kid, str) or not re.fullmatch(KINDS["fly-deploy-token"]["key_id_pattern"], kid):
        raise Refused("bad_request")
    try:
        fly.gql(M_DELETE, {"input": {"id": kid}})
    except Refused as e:
        if e.gone:
            return {"outcome": "gone"}
        return {"outcome": "unknown" if e.sent else "failed", "error": e.code, **({"http": e.http} if e.http else {})}
    return {"outcome": "deleted"}


def handle(req, send=None):
    """One request's answer (a dict), never an exception, never a vendor's words or a credential."""
    op = req.get("op") if isinstance(req, dict) else None
    fail = {"create": "not_created", "delete": "failed"}.get(op)
    try:
        if op == "describe":
            return {"ok": True, "v": 1, "kinds": KINDS}
        if req.get("kind") not in KINDS:
            raise Refused("bad_request")
        if op in ("create", "delete"):
            cred = req.get("credential")
            f = KINDS[req["kind"]]["credential"][0]
            if not isinstance(cred, dict) or not isinstance(cred.get("token"), str) or not re.fullmatch(f["pattern"], cred["token"]):
                raise Refused("bad_credential")
            fly = Fly(cred, endpoint=req.get("endpoint"), send=send)
            return create(req, fly) if op == "create" else delete(req, fly)
        raise Refused("bad_request")
    except Refused as e:
        out = {"error": e.code, **({"http": e.http} if e.http else {})}
        return dict(out, outcome=("unknown" if e.sent else fail)) if fail else dict(out, ok=False)
    except Exception:
        return {"outcome": "unknown", "error": "bad_answer"} if op in ("create", "delete") else {"ok": False, "error": "bad_answer"}


def main(argv):
    if argv in (["-h"], ["--help"]):
        print("usage: mint.py run   (the vault runs it; the request on its standard input, one JSON object)")
        return 0
    if argv != ["run"]:
        print("usage: mint.py run   (the vault runs it; the request on its standard input, one JSON object)",
              file=sys.stderr)
        return 2
    if os.environ.get("MCOMP_PARSE_ONLY") == "1":   # tests/test_help.py's valid forms: taken, nothing done
        print("parse-only: mint.py: taken " + json.dumps({"flags": [], "values": [], "words": 1, "max_words": 1}))
        sys.exit(99)        # parse only: nothing was done (never 0: a check run this way refuses)
    raw = sys.stdin.buffer.read(MAX_ANSWER + 1)
    try:
        req = json.loads(raw.decode()) if len(raw) <= MAX_ANSWER else None
    except ValueError:
        req = None
    del raw
    out = handle(req) if isinstance(req, dict) else {"ok": False, "error": "bad_request"}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
