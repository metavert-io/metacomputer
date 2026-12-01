"""Keys made on the Mac (`metacomputer secrets mint`, SECURITY.md "Keys made on the Mac (mint)"): an IAM user's access
key, made with IAM's own API (CreateAccessKey) and deleted with it (DeleteAccessKey).

    python3 -I -S -B mint.py run       (run by the vault's unlock process only, never by hand: the request, the admin
                                        credential among it, comes as one JSON object on its standard input)

The vault pins this file (its real path and its SHA-256) when the owner sets the kind up (`metacomputer secrets mint
setup aws-access-key`, their own terminal) and runs it with that interpreter in isolated mode, from /, with a fixed
environment. It is one file on purpose: everything that sees the admin credential, besides Python's standard library,
is what was pinned. What it answers on its standard output is one JSON object: the new key's id and its secret
(`create`), or whether the key is gone (`delete`), or why not; never the admin credential.

Requests ({"op": ...}):
  describe                      the kinds it makes (KINDS), read by the vault at setup
  create   {kind, credential, target, name, lifetime_s}
           checks the user has room for another key (ListAccessKeys: IAM allows two), then CreateAccessKey for that
           user; answers {"ok": true, "key_id": AccessKeyId, "value": SecretAccessKey, "expires": null}
  delete   {kind, credential, target, key_id}
           DeleteAccessKey; a key that's already gone (NoSuchEntity) answers {"ok": true, "gone": true}

IAM's Query API, POST to https://iam.amazonaws.com/ (IAM is global: signed for us-east-1, service iam), Version
2010-05-08, signed with Signature Version 4 by the standard library (no SDK, no `aws` command). Its XML answers are read
by expat with handlers that refuse a document type or any entity. A redirect is never followed, a proxy never used, and
an answer is read up to 1 MiB.

The least-privilege admin credential (docs/mint.md "AWS"): an IAM user of its own whose only policy is POLICY below,
for users under one path (`/metacomputer-mint/`), so it can make, list and delete access keys for those users and do
nothing else: not for itself (it isn't under that path), not for any other user, no other IAM action."""
import datetime
import hashlib
import hmac
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from xml.parsers import expat

KINDS = {
    "aws-access-key": {
        "label": "an AWS IAM user's access key (an access key ID and its secret access key)",
        "target": "an IAM user's name",
        "target_pattern": "^[A-Za-z0-9+=,.@_-]{1,64}$",
        "key_id_pattern": "^[A-Z0-9]{16,128}$",
        "credential": [{"name": "access_key_id", "label": "the minting user's access key ID",
                        "pattern": "^[A-Z0-9]{16,128}$"},
                       {"name": "secret_access_key", "label": "its secret access key",
                        "pattern": "^[A-Za-z0-9/+=]{16,128}$"}],
        "settings": [],
        "templates": False,
        # IAM access keys have no expiry of their own: the vault records when one is due for rotation instead.
        "expiry": False,
        # A program needs the key's ID too (AWS_ACCESS_KEY_ID): `mint --id-as NS/NAME` delivers it beside the secret.
        "id_is_credential": True,
        "max_lifetime_s": None,
    },
}

# The policy the minting user gets (docs/mint.md prints it with its account and path filled in): these three actions,
# on users under the path only.
POLICY_ACTIONS = ("iam:CreateAccessKey", "iam:ListAccessKeys", "iam:DeleteAccessKey")
POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "MintAccessKeysForUsersUnderOnePath", "Effect": "Allow",
                   "Action": list(POLICY_ACTIONS),
                   "Resource": "arn:aws:iam::ACCOUNT_ID:user/metacomputer-mint/*"}],
}

HOST = "iam.amazonaws.com"
REGION = "us-east-1"            # IAM's endpoint is global; its requests are signed for us-east-1
SERVICE = "iam"
VERSION = "2010-05-08"
ALGORITHM = "AWS4-HMAC-SHA256"
MAX_ANSWER = 1 << 20
MAX_KEYS = 2                    # IAM's quota: access keys per user
TIMEOUT = 30
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
# Test builds of the vault only (a stand-in for IAM on this Mac's loopback): any other endpoint is refused.
TEST_ENDPOINT = re.compile(r"^http://127\.0\.0\.1:[0-9]{1,5}$")


class Refused(Exception):
    """Why a request can't go ahead, in words the owner can act on (never a credential)."""


# --- Signature Version 4 ---------------------------------------------------------------------------------------------
def enc(value):
    """RFC 3986 percent-encoding, as Signature Version 4 wants it (every byte but the unreserved ones)."""
    return "".join(c if c in UNRESERVED else "".join("%{:02X}".format(b) for b in c.encode()) for c in str(value))


def form(params):
    """A request's parameters as the Query API takes them: sorted, each NAME=VALUE encoded, joined by &."""
    return "&".join("{}={}".format(enc(k), enc(v)) for k, v in sorted(params.items()))


def _hmac(key, text):
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def signing_key(secret, date, region=REGION, service=SERVICE):
    k = _hmac(("AWS4" + secret).encode(), date)
    k = _hmac(k, region)
    k = _hmac(k, service)
    return _hmac(k, "aws4_request")


def sign(method, host, path, query, headers, body, access_key, secret, region=REGION, service=SERVICE, when=None):
    """The headers that sign this request: every header given plus host, x-amz-date and Authorization."""
    when = when or datetime.datetime.now(datetime.timezone.utc)
    amz_date, date = when.strftime("%Y%m%dT%H%M%SZ"), when.strftime("%Y%m%d")
    out = {k.lower(): str(v).strip() for k, v in headers.items()}
    out["host"] = host
    out["x-amz-date"] = amz_date
    names = sorted(out)
    canonical_query = "&".join(sorted(query.split("&"))) if query else ""
    canonical = "\n".join([method, path or "/", canonical_query,
                           "".join("{}:{}\n".format(k, " ".join(out[k].split())) for k in names),
                           ";".join(names), hashlib.sha256(body or b"").hexdigest()])
    scope = "{}/{}/{}/aws4_request".format(date, region, service)
    to_sign = "\n".join([ALGORITHM, amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    signature = hmac.new(signing_key(secret, date, region, service), to_sign.encode(), hashlib.sha256).hexdigest()
    out["authorization"] = "{} Credential={}/{}, SignedHeaders={}, Signature={}".format(
        ALGORITHM, access_key, scope, ";".join(names), signature)
    return out


# --- IAM's XML answers -----------------------------------------------------------------------------------------------
def _refuse(*_args):
    raise Refused("IAM's answer had a document type or an entity")


def _tag(el):
    return el.tag.rsplit("}", 1)[-1]


def _value(el):
    kids = list(el)
    if not kids:
        return (el.text or "").strip()
    if all(_tag(k) == "member" for k in kids):
        return [_value(k) for k in kids]
    return {_tag(k): _value(k) for k in kids}


def parse(data):
    """(root tag, value) of an answer's XML, read by expat with handlers that refuse a document type and any entity."""
    if len(data or b"") > MAX_ANSWER:
        raise Refused("IAM's answer was larger than any it sends")
    tree = ET.TreeBuilder()
    p = expat.ParserCreate(namespace_separator="}")
    p.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    p.StartDoctypeDeclHandler = p.EntityDeclHandler = p.UnparsedEntityDeclHandler = _refuse
    p.NotationDeclHandler = p.ExternalEntityRefHandler = p.SkippedEntityHandler = _refuse
    p.StartElementHandler = tree.start
    p.EndElementHandler = tree.end
    p.CharacterDataHandler = tree.data
    p.buffer_text = True
    try:
        p.Parse(data or b"", True)
        root = tree.close()
    except (expat.ExpatError, AssertionError):
        root = None
    if root is None:
        raise Refused("IAM's answer wasn't XML")
    return _tag(root), _value(root)


def error_of(data):
    """(code, message) of an <ErrorResponse>, or ("", "")."""
    try:
        root, v = parse(data)
    except Refused:
        return "", ""
    e = v.get("Error") if root == "ErrorResponse" and isinstance(v, dict) else None
    if not isinstance(e, dict):
        return "", ""
    return str(e.get("Code") or ""), str(e.get("Message") or "")


# --- HTTP: no redirect, no proxy, a cap on what's read ---------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kw):
        return None             # a redirect comes back as its own status, which is refused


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
        raise Refused("IAM couldn't be reached ({})".format(type(e).__name__))
    if len(data) > MAX_ANSWER:
        raise Refused("IAM's answer was larger than any it sends")
    return status, data


class IAM:
    def __init__(self, credential, endpoint=None, send=None, when=None):
        self.key_id = credential.get("access_key_id") or ""
        self.secret = credential.get("secret_access_key") or ""
        if endpoint is not None and not TEST_ENDPOINT.match(endpoint):
            raise Refused("an endpoint other than IAM's own is refused")
        self.url = (endpoint + "/") if endpoint else "https://" + HOST + "/"
        self.host = endpoint[len("http://"):] if endpoint else HOST
        self.send = send or http
        self.when = when

    def request(self, action, params):
        """(status, root, value) of one Query API call, or Refused with IAM's error code and message."""
        body = form(dict(params, Action=action, Version=VERSION)).encode()
        headers = sign("POST", self.host, "/", "", {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
                       body, self.key_id, self.secret, when=self.when)
        status, data = self.send("POST", self.url, headers, body)
        if status != 200:
            code, message = error_of(data)
            raise Refused("IAM refused {} (HTTP {}{})".format(action, status, ": " + code + (" - " + message if message else "")
                                                               if code else ""), code)
        root, v = parse(data)
        if root != action + "Response" or not isinstance(v, dict):
            raise Refused("IAM's answer to {} wasn't one".format(action))
        return v

    def keys_of(self, user):
        v = self.request("ListAccessKeys", {"UserName": user})
        res = v.get(action_result("ListAccessKeys")) or {}
        if not isinstance(res, dict):
            raise Refused("IAM's list of access keys wasn't one")
        if str(res.get("IsTruncated") or "false").lower() == "true":
            raise Refused("IAM's list of the user's access keys was cut short")
        meta = res.get("AccessKeyMetadata") or []
        meta = meta if isinstance(meta, list) else []
        return [m.get("AccessKeyId", "") for m in meta if isinstance(m, dict)]


def action_result(action):
    return action + "Result"


# --- the requests ----------------------------------------------------------------------------------------------------
def _target(req):
    t = req.get("target")
    if not isinstance(t, str) or not re.match(KINDS["aws-access-key"]["target_pattern"], t):
        raise Refused("the target isn't an IAM user's name")
    return t


def create(req, iam):
    user = _target(req)
    have = iam.keys_of(user)
    if len(have) >= MAX_KEYS:
        raise Refused("{} already has {} access keys, IAM's limit ({}): delete one first, or rotate one this vault "
                      "minted".format(user, len(have), ", ".join(have)))
    res = iam.request("CreateAccessKey", {"UserName": user}).get(action_result("CreateAccessKey"))
    k = res.get("AccessKey") if isinstance(res, dict) else None
    if not isinstance(k, dict):
        raise Refused("IAM's answer to CreateAccessKey had no key")
    kid, secret = k.get("AccessKeyId") or "", "".join((k.get("SecretAccessKey") or "").split())
    if not re.match(KINDS["aws-access-key"]["key_id_pattern"], kid) or not re.match(r"^[A-Za-z0-9/+=]{16,128}$", secret):
        raise Refused("IAM's answer to CreateAccessKey wasn't a key")
    if k.get("UserName") and k.get("UserName") != user:
        # Never kept: a key for another user than the one asked for is deleted at once.
        try:
            iam.request("DeleteAccessKey", {"UserName": k.get("UserName"), "AccessKeyId": kid})
        except Refused:
            pass
        raise Refused("IAM made the key for another user than the one asked for")
    return {"ok": True, "key_id": kid, "value": secret, "expires": None}


def delete(req, iam):
    user = _target(req)
    kid = req.get("key_id")
    if not isinstance(kid, str) or not re.match(KINDS["aws-access-key"]["key_id_pattern"], kid):
        raise Refused("the key id isn't an access key ID")
    try:
        iam.request("DeleteAccessKey", {"UserName": user, "AccessKeyId": kid})
    except Refused as e:
        if len(e.args) > 1 and e.args[1] == "NoSuchEntity":
            return {"ok": True, "gone": True}
        raise
    return {"ok": True, "gone": False}


def handle(req, send=None, when=None):
    """One request's answer (a dict), never an exception."""
    op = req.get("op") if isinstance(req, dict) else None
    try:
        if op == "describe":
            return {"ok": True, "v": 1, "kinds": KINDS}
        if req.get("kind") not in KINDS:
            raise Refused("this adapter doesn't make that kind of key")
        if op in ("create", "delete"):
            cred = req.get("credential")
            if not isinstance(cred, dict) or not all(isinstance(cred.get(f["name"]), str) and re.match(f["pattern"], cred[f["name"]])
                                                     for f in KINDS[req["kind"]]["credential"]):
                raise Refused("the admin credential isn't an access key ID and a secret access key")
            iam = IAM(cred, endpoint=req.get("endpoint"), send=send, when=when)
            return create(req, iam) if op == "create" else delete(req, iam)
        raise Refused("not a request this adapter takes")
    except Refused as e:
        return {"ok": False, "error": scrub(str(e.args[0]), req)}
    except Exception as e:      # an answer it didn't expect: said, never a trace (which could hold a value)
        return {"ok": False, "error": "the adapter failed ({})".format(type(e).__name__)}


def scrub(text, req):
    """TEXT with nothing of the admin credential in it (IAM's messages don't hold one; this keeps it so)."""
    cred = req.get("credential") if isinstance(req, dict) else None
    for v in (cred or {}).values() if isinstance(cred, dict) else ():
        if isinstance(v, str) and len(v) >= 8 and v in text:
            return "the adapter's error (withheld: it held part of the admin credential)"
    return text[:600]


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
