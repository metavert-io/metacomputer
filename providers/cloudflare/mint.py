"""Keys made on the Mac (`metacomputer secrets mint`, SECURITY.md "Keys made on the Mac (mint)"): a Cloudflare API token,
made from a permission template the owner wrote, with Cloudflare's own API (POST .../tokens) and deleted with it
(DELETE .../tokens/ID).

    python3 -I -S -B mint.py run       (run by the vault's unlock process only, never by hand: the request, the admin
                                        token among it, comes as one JSON object on its standard input)

The vault pins this file (its real path and its SHA-256) when the owner sets the kind up (`metacomputer secrets mint
setup cloudflare-token`, their own terminal) and runs it with that interpreter in isolated mode, from /, with a fixed
environment. One file on purpose: everything that sees the admin token, besides Python's standard library, is what was
pinned.

What a token may do comes only from a template the owner wrote at setup (`--template NAME=FILE`: Cloudflare's own
`policies`, and optionally its `condition`, as its API takes them). An agent names a template; it never passes a
permission, a resource or a condition. The token's name and its expiry (the rule's lifetime) are the only fields added.

Requests ({"op": ...}):
  describe                          the kinds it makes (KINDS), read by the vault at setup
  check-template {kind, template}   whether a template is one this adapter sends (policies, optional condition, no more)
  create   {kind, credential, settings, target, template, name, lifetime_s}
           POST /user/tokens (or /accounts/ACCOUNT_ID/tokens with the account_id setting); answers
           {"ok": true, "key_id": result.id, "value": result.value, "expires": result.expires_on}
  delete   {kind, credential, settings, key_id}
           DELETE /user/tokens/ID (or the account's); one that's already gone (404) answers {"ok": true, "gone": true}

The admin token (docs/mint.md "Cloudflare"): Cloudflare has no permission that creates tokens only within limits, so
the token that mints can make a token with anything its owner may do: "User > API Tokens > Edit" (Cloudflare's "Create
additional tokens" template) for a user's tokens, "Account > Account API Tokens > Edit" for an account's. Its reach is
narrowed by whose it is (a member of the account with only the roles the minted tokens need), by an IP condition on
it, and by its own expiry; the templates narrow what this vault makes with it."""
import datetime
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request

KINDS = {
    "cloudflare-token": {
        "label": "a Cloudflare API token from a permission template you wrote",
        "target": "a token template's name (one you wrote at `mint setup`)",
        "target_pattern": "^[a-z0-9][a-z0-9_-]{0,31}$",
        "key_id_pattern": "^[A-Za-z0-9]{1,32}$",
        "credential": [{"name": "token", "label": "the minting API token (API Tokens: Edit)",
                        "pattern": "^[A-Za-z0-9_-]{20,200}$"}],
        "settings": [{"name": "account_id", "label": "an account's ID: account-owned tokens (none: the token's user's own)",
                      "pattern": "^[0-9a-f]{32}$"}],
        "templates": True,
        "expiry": True,
        "id_is_credential": False,
        "max_lifetime_s": None,
    },
}

API = "https://api.cloudflare.com/client/v4"
MAX_ANSWER = 1 << 20
MAX_TEMPLATE = 16384
TIMEOUT = 30
TEST_ENDPOINT = re.compile(r"^http://127\.0\.0\.1:[0-9]{1,5}$")
PERMISSION_ID = re.compile(r"^[0-9a-f]{32}$")
NAME_MAX = 120                  # Cloudflare's longest token name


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
        raise Refused("Cloudflare's API couldn't be reached ({})".format(type(e).__name__))
    if len(data) > MAX_ANSWER:
        raise Refused("Cloudflare's answer was larger than any it sends")
    return status, data


def check_template(t):
    """Why TEMPLATE isn't one this adapter sends, or None: an object with `policies` (each an effect, its resources and
    its permission groups by id) and optionally `condition`, nothing else (a name or an expiry is the vault's)."""
    if not isinstance(t, dict):
        return "a template is a JSON object"
    if len(json.dumps(t)) > MAX_TEMPLATE:
        return "a template is at most {} bytes".format(MAX_TEMPLATE)
    extra = sorted(set(t) - {"policies", "condition"})
    if extra:
        return "a template holds `policies` and optionally `condition`, nothing else ({}: the vault sets a token's name and expiry)".format(", ".join(extra))
    pol = t.get("policies")
    if not isinstance(pol, list) or not 1 <= len(pol) <= 32:
        return "`policies`: a list of 1 to 32 policies"
    for p in pol:
        if not isinstance(p, dict) or set(p) - {"effect", "resources", "permission_groups"}:
            return "each policy has `effect`, `resources` and `permission_groups` only"
        if p.get("effect") not in ("allow", "deny"):
            return "a policy's `effect` is allow or deny"
        res = p.get("resources")
        if not isinstance(res, dict) or not res or not all(isinstance(k, str) and k.startswith("com.cloudflare.") for k in res):
            return "a policy's `resources` name Cloudflare resources (com.cloudflare....)"
        groups = p.get("permission_groups")
        if not isinstance(groups, list) or not groups or not all(
                isinstance(g, dict) and isinstance(g.get("id"), str) and PERMISSION_ID.match(g["id"])
                and not set(g) - {"id", "name"} for g in groups):
            return "a policy's `permission_groups` are objects with a permission group's `id` (32 hex digits)"
    if "condition" in t:
        c = t["condition"]
        if not isinstance(c, dict) or set(c) - {"request.ip"} or not isinstance(c.get("request.ip"), dict) \
                or set(c["request.ip"]) - {"in", "not_in"} \
                or not all(isinstance(v, list) and all(isinstance(x, str) for x in v) for v in c["request.ip"].values()):
            return "`condition`: {\"request.ip\": {\"in\": [CIDR...], \"not_in\": [CIDR...]}}"
    return None


class API_:
    def __init__(self, credential, settings, endpoint=None, send=None):
        self.token = credential.get("token") or ""
        acct = (settings or {}).get("account_id")
        if acct is not None and not re.match(KINDS["cloudflare-token"]["settings"][0]["pattern"], str(acct)):
            raise Refused("the account_id setting isn't an account's ID")
        if endpoint is not None and not TEST_ENDPOINT.match(endpoint):
            raise Refused("an endpoint other than Cloudflare's own is refused")
        self.base = (endpoint or API) + ("/accounts/{}/tokens".format(acct) if acct else "/user/tokens")
        self.send = send or http

    def call(self, method, path, body=None):
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        status, raw = self.send(method, self.base + path, headers, data)
        try:
            ans = json.loads(raw.decode() or "{}")
        except ValueError:
            ans = None
        return status, ans if isinstance(ans, dict) else None


def errors_of(ans):
    errs = (ans or {}).get("errors") or []
    out = []
    for e in errs if isinstance(errs, list) else []:
        if isinstance(e, dict):
            out.append("{} {}".format(e.get("code", ""), str(e.get("message", ""))[:200]).strip())
    return "; ".join(out[:3])


def expiry(lifetime_s, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return (now + datetime.timedelta(seconds=int(lifetime_s))).strftime("%Y-%m-%dT%H:%M:%SZ")


def create(req, api, now=None):
    t = req.get("template")
    why = check_template(t)
    if why:
        raise Refused("the template: " + why)
    life = req.get("lifetime_s")
    if not isinstance(life, int) or life < 3600:
        raise Refused("a token's lifetime is at least an hour")
    name = req.get("name")
    if not isinstance(name, str) or not 1 <= len(name) <= NAME_MAX:
        raise Refused("the token's name is 1 to {} characters".format(NAME_MAX))
    body = {"name": name, "policies": t["policies"], "expires_on": expiry(life, now)}
    if "condition" in t:
        body["condition"] = t["condition"]
    status, ans = api.call("POST", "", body)
    if status not in (200, 201) or not ans or ans.get("success") is not True:
        raise Refused("Cloudflare refused the token (HTTP {}{})".format(status, ": " + errors_of(ans) if errors_of(ans) else ""))
    res = ans.get("result")
    if not isinstance(res, dict):
        raise Refused("Cloudflare's answer had no token")
    kid, value = res.get("id"), res.get("value")
    if not isinstance(kid, str) or not re.match(KINDS["cloudflare-token"]["key_id_pattern"], kid) \
            or not isinstance(value, str) or not re.match(r"^[\x21-\x7e]{20,200}$", value):
        raise Refused("Cloudflare's answer wasn't a token")
    return {"ok": True, "key_id": kid, "value": value, "expires": res.get("expires_on") or body["expires_on"]}


def delete(req, api):
    kid = req.get("key_id")
    if not isinstance(kid, str) or not re.match(KINDS["cloudflare-token"]["key_id_pattern"], kid):
        raise Refused("the key id isn't a token's id")
    status, ans = api.call("DELETE", "/" + kid)
    if status == 404:
        return {"ok": True, "gone": True}
    if status != 200 or not ans or ans.get("success") is not True:
        raise Refused("Cloudflare refused to delete the token (HTTP {}{})".format(status, ": " + errors_of(ans) if errors_of(ans) else ""))
    return {"ok": True, "gone": False}


def scrub(text, req):
    cred = req.get("credential") if isinstance(req, dict) else None
    for v in (cred or {}).values() if isinstance(cred, dict) else ():
        if isinstance(v, str) and len(v) >= 8 and v in text:
            return "the adapter's error (withheld: it held part of the admin credential)"
    return text[:600]


def handle(req, send=None, now=None):
    """One request's answer (a dict), never an exception."""
    op = req.get("op") if isinstance(req, dict) else None
    try:
        if op == "describe":
            return {"ok": True, "v": 1, "kinds": KINDS}
        if req.get("kind") not in KINDS:
            raise Refused("this adapter doesn't make that kind of key")
        if op == "check-template":
            why = check_template(req.get("template"))
            return {"ok": True} if why is None else {"ok": False, "error": why}
        if op in ("create", "delete"):
            cred = req.get("credential")
            f = KINDS[req["kind"]]["credential"][0]
            if not isinstance(cred, dict) or not isinstance(cred.get("token"), str) or not re.match(f["pattern"], cred["token"]):
                raise Refused("the admin credential isn't an API token")
            api = API_(cred, req.get("settings"), endpoint=req.get("endpoint"), send=send)
            return create(req, api, now) if op == "create" else delete(req, api)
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
