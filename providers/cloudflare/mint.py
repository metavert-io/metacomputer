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

Requests ({"op": ...}) and their answers. An answer never holds a vendor's own words: a refusal is one of the fixed codes
the vault knows (CODES), with the HTTP status where there was one.
  describe                          {"ok": true, "v": 1, "kinds": KINDS}, read by the vault at setup
  check-template {kind, template}   {"ok": true}, or {"ok": false, "error": "bad_template", "why": ...} (the adapter's
                                    own words about the owner's file, shown at setup only)
  create   {kind, credential, settings, target, template, name, lifetime_s}
           POST /user/tokens (or /accounts/ACCOUNT_ID/tokens with the account_id setting): {"outcome": "created",
           "key_id": result.id, "value": result.value, "expires": result.expires_on}, or "not_created" / "unknown"
           (sent, no usable answer: a token may exist) with {"error": CODE}
  delete   {kind, credential, settings, key_id}
           DELETE /user/tokens/ID (or the account's): {"outcome": "deleted"}, "gone" (404), "failed" or "unknown"

The admin token (docs/mint.md "Cloudflare"): Cloudflare has no permission that creates tokens only within limits, so
the token that mints can make a token with anything its owner may do: "User > API Tokens > Edit" (Cloudflare's "Create
additional tokens" template) for a user's tokens, "Account > Account API Tokens > Edit" for an account's. Its reach is
narrowed by whose it is (a member of the account with only the roles the minted tokens need), by an IP condition on
it, and by its own expiry; the templates narrow what this vault makes with it."""
import datetime
import json
import os
import re
import socket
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
MAX_LIFETIME = 365 * 86400      # the longest the vault asks for (vault/Mint.swift maxMintLifetime)


CODES = ("bad_request", "bad_credential", "bad_target", "bad_template", "endpoint_refused", "unreachable", "no_answer",
         "bad_answer", "unauthorized", "forbidden", "not_found", "limit", "throttled", "vendor_refused", "vendor_error")


class Refused(Exception):
    """A request that can't go ahead: CODE (one of CODES), whether it reached the vendor (SENT), the HTTP status."""

    def __init__(self, code, sent=False, http=None):
        super().__init__(code)
        self.code, self.sent, self.http = (code if code in CODES else "vendor_refused"), sent, http


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kw):
        return None


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                       urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def http(method, url, headers, body):
    """(status, body); Refused("unreachable") before anything reached Cloudflare, Refused("no_answer", sent=True)
    for any other failure (it may have acted)."""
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


def status_code(status):
    return {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "limit",
            429: "throttled"}.get(status, "vendor_error" if status >= 500 else "vendor_refused")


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
                isinstance(g, dict) and isinstance(g.get("id"), str) and PERMISSION_ID.fullmatch(g["id"])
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
        if acct is not None and not re.fullmatch(KINDS["cloudflare-token"]["settings"][0]["pattern"], str(acct)):
            raise Refused("bad_request")
        if endpoint is not None and not TEST_ENDPOINT.fullmatch(endpoint):
            raise Refused("endpoint_refused")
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


def expiry(lifetime_s, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return (now + datetime.timedelta(seconds=int(lifetime_s))).strftime("%Y-%m-%dT%H:%M:%SZ")


def create(req, api, now=None):
    t = req.get("template")
    if check_template(t):
        raise Refused("bad_template")
    life = req.get("lifetime_s")
    if not isinstance(life, int) or not 3600 <= life <= MAX_LIFETIME:
        raise Refused("bad_request")
    name = req.get("name")
    if not isinstance(name, str) or not 1 <= len(name) <= NAME_MAX:
        raise Refused("bad_request")
    body = {"name": name, "policies": t["policies"], "expires_on": expiry(life, now)}
    if "condition" in t:
        body["condition"] = t["condition"]
    try:
        status, ans = api.call("POST", "", body)
    except Refused as e:
        return {"outcome": "unknown" if e.sent else "not_created", "error": e.code}
    if status >= 500 or status == 408:
        return {"outcome": "unknown", "error": "vendor_error", "http": status}
    if status not in (200, 201):
        return {"outcome": "not_created", "error": status_code(status), "http": status}
    res = ans.get("result") if ans and ans.get("success") is True else None
    if not isinstance(res, dict):
        return {"outcome": "unknown", "error": "bad_answer", "http": status}
    kid, value = res.get("id"), res.get("value")
    if not isinstance(kid, str) or not re.fullmatch(KINDS["cloudflare-token"]["key_id_pattern"], kid) \
            or (isinstance(value, str) and (kid in value or value in kid)):
        return {"outcome": "unknown", "error": "bad_answer", "http": status}
    if not isinstance(value, str) or not re.fullmatch(r"^[\x21-\x7e]{20,200}$", value):
        return {"outcome": "unknown", "error": "bad_answer", "http": status, "key_id": kid}
    exp = res.get("expires_on")
    return {"outcome": "created", "key_id": kid, "value": value,
            "expires": exp if isinstance(exp, str) else body["expires_on"]}


def delete(req, api):
    kid = req.get("key_id")
    if not isinstance(kid, str) or not re.fullmatch(KINDS["cloudflare-token"]["key_id_pattern"], kid):
        raise Refused("bad_request")
    try:
        status, ans = api.call("DELETE", "/" + kid)
    except Refused as e:
        return {"outcome": "unknown" if e.sent else "failed", "error": e.code}
    if status == 404:
        return {"outcome": "gone", "http": 404}
    if status >= 500 or status == 408:
        return {"outcome": "unknown", "error": "vendor_error", "http": status}
    if status != 200 or not ans or ans.get("success") is not True:
        return {"outcome": "failed", "error": status_code(status) if status != 200 else "bad_answer", "http": status}
    return {"outcome": "deleted"}


def handle(req, send=None, now=None):
    """One request's answer (a dict), never an exception, never a vendor's words or a credential."""
    op = req.get("op") if isinstance(req, dict) else None
    fail = {"create": "not_created", "delete": "failed"}.get(op)
    try:
        if op == "describe":
            return {"ok": True, "v": 1, "kinds": KINDS}
        if req.get("kind") not in KINDS:
            raise Refused("bad_request")
        if op == "check-template":
            why = check_template(req.get("template"))
            return {"ok": True} if why is None else {"ok": False, "error": "bad_template", "why": why}
        if op in ("create", "delete"):
            cred = req.get("credential")
            f = KINDS[req["kind"]]["credential"][0]
            if not isinstance(cred, dict) or not isinstance(cred.get("token"), str) or not re.fullmatch(f["pattern"], cred["token"]):
                raise Refused("bad_credential")
            api = API_(cred, req.get("settings"), endpoint=req.get("endpoint"), send=send)
            return create(req, api, now) if op == "create" else delete(req, api)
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
