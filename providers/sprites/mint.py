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

Requests ({"op": ...}):
  describe                      the kinds it makes (KINDS), read by the vault at setup
  create   {kind, credential, settings, target, name, lifetime_s}
           answers {"ok": true, "key_id": the token's id, "value": its header ("FlyV1 ..."), "expires": expiresAt}
  delete   {kind, credential, key_id}
           revokes it; one Fly no longer has answers {"ok": true, "gone": true}

The admin token (docs/mint.md "Fly.io"): Fly has no token that may only create deploy tokens. The narrowest that can is
an organization's (`fly tokens create org --expiry ...`), which manages every app in that organization: keep the apps an
agent may deploy in an organization of their own, and give the token an expiry. With the `org` setting, a token is
made only for an app in that organization."""
import json
import os
import re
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
GONE = re.compile(r"not found|could not find|couldn't find|already revoked|no such", re.I)


class Refused(Exception):
    """Why a request can't go ahead, in words the owner can act on (never a credential)."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kw):
        return None


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                       urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def http(method, url, headers, body):
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with _opener().open(req, timeout=TIMEOUT) as r:
            status, data = r.status, r.read(MAX_ANSWER + 1)
    except urllib.error.HTTPError as e:
        status, data = e.code, e.read(MAX_ANSWER + 1)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Refused("Fly's API couldn't be reached ({})".format(type(e).__name__))
    if len(data) > MAX_ANSWER:
        raise Refused("Fly's answer was larger than any it sends")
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
        if endpoint is not None and not TEST_ENDPOINT.match(endpoint):
            raise Refused("an endpoint other than Fly's own is refused")
        self.url = (endpoint + "/graphql") if endpoint else API
        self.auth = authorization(credential.get("token") or "")
        self.send = send or http

    def gql(self, query, variables):
        body = json.dumps({"query": query, "variables": variables}).encode()
        status, raw = self.send("POST", self.url, {"Authorization": self.auth, "Content-Type": "application/json",
                                                   "Accept": "application/json"}, body)
        try:
            ans = json.loads(raw.decode() or "{}")
        except ValueError:
            ans = None
        errs = ans.get("errors") if isinstance(ans, dict) else None
        if status != 200 or not isinstance(ans, dict) or errs:
            words = "; ".join(str(e.get("message", ""))[:200] for e in (errs or []) if isinstance(e, dict))[:400]
            raise Refused("Fly refused it (HTTP {}{})".format(status, ": " + words if words else ""), words)
        data = ans.get("data")
        if not isinstance(data, dict):
            raise Refused("Fly's answer had no data")
        return data


def _target(req):
    t = req.get("target")
    if not isinstance(t, str) or not re.match(KINDS["fly-deploy-token"]["target_pattern"], t):
        raise Refused("the target isn't a Fly app's name")
    return t


def create(req, fly):
    app = _target(req)
    life = req.get("lifetime_s")
    if not isinstance(life, int) or not 3600 <= life <= KINDS["fly-deploy-token"]["max_lifetime_s"]:
        raise Refused("a token's lifetime is an hour to 20 years")
    name = req.get("name")
    if not isinstance(name, str) or not 1 <= len(name) <= NAME_MAX:
        raise Refused("the token's name is 1 to {} characters".format(NAME_MAX))
    a = fly.gql(Q_APP, {"name": app}).get("app")
    org = a.get("organization") if isinstance(a, dict) else None
    if not isinstance(org, dict) or a.get("name") != app or not isinstance(org.get("id"), str) or not org["id"]:
        raise Refused("Fly has no app {} this token can see".format(app))
    want = (req.get("settings") or {}).get("org")
    if want and org.get("slug") != want:
        raise Refused("the app {} isn't in the organization {} (the kind's org setting)".format(app, want))
    data = fly.gql(M_CREATE, {"input": {"name": name, "organizationId": org["id"], "profile": "deploy",
                                        "profileParams": {"app_id": app}, "expiry": go_duration(life)}})
    tok = ((data.get("createLimitedAccessToken") or {}).get("limitedAccessToken")
           if isinstance(data.get("createLimitedAccessToken"), dict) else None)
    if not isinstance(tok, dict):
        raise Refused("Fly's answer had no token")
    kid, header = tok.get("id"), tok.get("tokenHeader")
    if not isinstance(kid, str) or not re.match(KINDS["fly-deploy-token"]["key_id_pattern"], kid) \
            or not isinstance(header, str) or not re.match(r"^FlyV1 [\x21-\x7e]{20,8000}$", header):
        raise Refused("Fly's answer wasn't a token")
    return {"ok": True, "key_id": kid, "value": header, "expires": tok.get("expiresAt")}


def delete(req, fly):
    kid = req.get("key_id")
    if not isinstance(kid, str) or not re.match(KINDS["fly-deploy-token"]["key_id_pattern"], kid):
        raise Refused("the key id isn't a token's id")
    try:
        fly.gql(M_DELETE, {"input": {"id": kid}})
    except Refused as e:
        if len(e.args) > 1 and e.args[1] and GONE.search(e.args[1]):
            return {"ok": True, "gone": True}
        raise
    return {"ok": True, "gone": False}


def scrub(text, req):
    cred = req.get("credential") if isinstance(req, dict) else None
    for v in (cred or {}).values() if isinstance(cred, dict) else ():
        if isinstance(v, str) and len(v) >= 8 and (v in text or any(p in text for p in re.split(r"[ ,]", v) if len(p) >= 16)):
            return "the adapter's error (withheld: it held part of the admin credential)"
    return text[:600]


def handle(req, send=None):
    """One request's answer (a dict), never an exception."""
    op = req.get("op") if isinstance(req, dict) else None
    try:
        if op == "describe":
            return {"ok": True, "v": 1, "kinds": KINDS}
        if req.get("kind") not in KINDS:
            raise Refused("this adapter doesn't make that kind of key")
        if op in ("create", "delete"):
            cred = req.get("credential")
            f = KINDS[req["kind"]]["credential"][0]
            if not isinstance(cred, dict) or not isinstance(cred.get("token"), str) or not re.match(f["pattern"], cred["token"]):
                raise Refused("the admin credential isn't a Fly token")
            fly = Fly(cred, endpoint=req.get("endpoint"), send=send)
            return create(req, fly) if op == "create" else delete(req, fly)
        raise Refused("not a request this adapter takes")
    except Refused as e:
        return {"ok": False, "error": scrub(str(e.args[0]), req)}
    except Exception as e:
        return {"ok": False, "error": "the adapter failed ({})".format(type(e).__name__)}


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
    out = handle(req) if isinstance(req, dict) else {"ok": False, "error": "the request wasn't one JSON object"}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
