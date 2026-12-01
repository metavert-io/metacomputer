"""Keys made on the Mac (`metacomputer secrets mint`, SECURITY.md "Keys made on the Mac (mint)"): an IAM user's access
key, made with IAM's own API (CreateAccessKey) and deleted with it (DeleteAccessKey).

    python3 -I -S -B mint.py run       (run by the vault's unlock process only, never by hand: the request, the admin
                                        credential among it, comes as one JSON object on its standard input)

The vault pins this file (its real path and its SHA-256) when the owner sets the kind up (`metacomputer secrets mint
setup aws-access-key`, their own terminal) and runs it with that interpreter in isolated mode, from /, with a fixed
environment. It is one file on purpose: everything that sees the admin credential, besides Python's standard library,
is what was pinned. What it answers on its standard output is one JSON object: the new key's id and its secret
(`create`), or whether the key is gone (`delete`), or why not; never the admin credential.

Requests ({"op": ...}) and their answers. An answer never holds a vendor's own words: a refusal is one of the fixed codes
the vault knows (CODES), with the HTTP status where there was one.
  describe                      {"ok": true, "v": 1, "kinds": KINDS}, read by the vault at setup
  create   {kind, credential, target, name, lifetime_s}
           checks the user has room for another key (ListAccessKeys: IAM allows two), then CreateAccessKey for that
           user. {"outcome": "created", "key_id": AccessKeyId, "value": SecretAccessKey, "expires": null}, or
           "not_created" (IAM said no, or nothing was sent), or "unknown" (the request went and no usable answer came
           back: a key may exist), each with {"error": CODE}
  delete   {kind, credential, target, key_id}
           DeleteAccessKey: {"outcome": "deleted"}, "gone" (NoSuchEntity), "failed" or "unknown", with {"error": CODE}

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
import socket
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


# The only words a refusal carries: the vault writes its own descriptions for these (never a vendor's text).
CODES = ("bad_request", "bad_credential", "bad_target", "endpoint_refused", "unreachable", "no_answer", "bad_answer",
         "unauthorized", "forbidden", "not_found", "limit", "throttled", "vendor_refused", "vendor_error")


class Refused(Exception):
    """A request that can't go ahead: CODE (one of CODES), whether the request reached the vendor (SENT: a create that
    was sent and got no usable answer may have made a key), and the HTTP status where there was one."""

    def __init__(self, code, sent=False, http=None):
        super().__init__(code)
        self.code, self.sent, self.http = (code if code in CODES else "vendor_refused"), sent, http


# IAM's error codes the adapter tells apart (a code outside this list is "vendor_refused"); never its message.
IAM_CODES = {"LimitExceeded": "limit", "NoSuchEntity": "not_found", "AccessDenied": "forbidden",
             "AccessDeniedException": "forbidden", "InvalidClientTokenId": "unauthorized",
             "SignatureDoesNotMatch": "unauthorized", "IncompleteSignature": "unauthorized",
             "ExpiredToken": "unauthorized", "Throttling": "throttled", "ServiceFailure": "vendor_error",
             "ServiceUnavailable": "vendor_error", "InvalidInput": "bad_request", "ValidationError": "bad_request"}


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
    raise Refused("bad_answer", sent=True)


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
        raise Refused("bad_answer", sent=True)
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
        raise Refused("bad_answer", sent=True)
    return _tag(root), _value(root)


def error_code(data):
    """IAM's error code from an <ErrorResponse>, as one of CODES (its message is never read), or ""."""
    try:
        root, v = parse(data)
    except Refused:
        return ""
    e = v.get("Error") if root == "ErrorResponse" and isinstance(v, dict) else None
    return IAM_CODES.get(str(e.get("Code") or ""), "") if isinstance(e, dict) else ""


# --- HTTP: no redirect, no proxy, a cap on what's read ---------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kw):
        return None             # a redirect comes back as its own status, which is refused


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                       urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def http(method, url, headers, body):
    """(status, body). A failure before anything reached the vendor (refused connection, no such host, a certificate
    that doesn't verify) is Refused("unreachable"); any other (a timeout, a reset, a cut answer) may come after the
    vendor acted: Refused("no_answer", sent=True)."""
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
    """A refusal's code for an HTTP status that isn't IAM's own word."""
    return {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "limit",
            429: "throttled"}.get(status, "vendor_error" if status >= 500 else "vendor_refused")


class IAM:
    def __init__(self, credential, endpoint=None, send=None, when=None):
        self.key_id = credential.get("access_key_id") or ""
        self.secret = credential.get("secret_access_key") or ""
        if endpoint is not None and not TEST_ENDPOINT.match(endpoint):
            raise Refused("endpoint_refused")
        self.url = (endpoint + "/") if endpoint else "https://" + HOST + "/"
        self.host = endpoint[len("http://"):] if endpoint else HOST
        self.send = send or http
        self.when = when

    def request(self, action, params):
        """The answer's value for one Query API call, or Refused with a code (IAM's own code, mapped, or the status's).
        A status of 500 or more, a cut answer or one that isn't IAM's counts as sent with no usable answer."""
        body = form(dict(params, Action=action, Version=VERSION)).encode()
        headers = sign("POST", self.host, "/", "", {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
                       body, self.key_id, self.secret, when=self.when)
        status, data = self.send("POST", self.url, headers, body)
        if status != 200:
            raise Refused(error_code(data) or status_code(status), sent=status >= 500 or status == 408, http=status)
        root, v = parse(data)
        if root != action + "Response" or not isinstance(v, dict):
            raise Refused("bad_answer", sent=True, http=status)
        return v

    def keys_of(self, user):
        v = self.request("ListAccessKeys", {"UserName": user})
        res = v.get(action_result("ListAccessKeys")) or {}
        if not isinstance(res, dict) or str(res.get("IsTruncated") or "false").lower() == "true":
            raise Refused("bad_answer")
        meta = res.get("AccessKeyMetadata") or []
        meta = meta if isinstance(meta, list) else []
        return [m.get("AccessKeyId", "") for m in meta if isinstance(m, dict)]


def action_result(action):
    return action + "Result"


# --- the requests ----------------------------------------------------------------------------------------------------
def _target(req):
    t = req.get("target")
    if not isinstance(t, str) or not re.match(KINDS["aws-access-key"]["target_pattern"], t):
        raise Refused("bad_target")
    return t


def overlaps(text, secrets):
    """Whether TEXT shares anything with one of SECRETS (each of 8 characters or more): holds one, is held by one (8
    characters or more of it), or has 12 characters in a row of one. Such text is never answered."""
    for sec in secrets:
        if not isinstance(sec, str) or len(sec) < 8:
            continue
        if sec in text or (len(text) >= 8 and text in sec) or any(text[i:i + 12] in sec for i in range(len(text) - 11)):
            return True
    return False


def create(req, iam):
    user = _target(req)
    try:
        have = iam.keys_of(user)
    except Refused as e:
        raise Refused(e.code, sent=False, http=e.http)      # (a list makes nothing)
    if len(have) >= MAX_KEYS:
        raise Refused("limit")              # two keys already, IAM's limit: one must go first (delete it, or revoke it)
    try:
        res = iam.request("CreateAccessKey", {"UserName": user}).get(action_result("CreateAccessKey"))
    except Refused as e:
        return {"outcome": "unknown" if e.sent else "not_created", "error": e.code, **({"http": e.http} if e.http else {})}
    k = res.get("AccessKey") if isinstance(res, dict) else None
    if not isinstance(k, dict):
        return {"outcome": "unknown", "error": "bad_answer"}
    raw = k.get("SecretAccessKey") if isinstance(k.get("SecretAccessKey"), str) else ""
    kid, secret = k.get("AccessKeyId") or "", "".join(raw.split())
    secrets = [secret, raw, iam.secret]
    if not isinstance(kid, str) or not re.match(KINDS["aws-access-key"]["key_id_pattern"], kid) or overlaps(kid, secrets):
        return {"outcome": "unknown", "error": "bad_answer"}
    other = k.get("UserName")
    if other and isinstance(other, str) and overlaps(other, secrets):
        # A user name holding the key's secret (or the admin's): a broken answer. Nothing of it comes back, and nothing is
        # deleted by it; the vault keeps the possible key as unknown, with no id.
        return {"outcome": "unknown", "error": "bad_answer"}
    if other and other != user:
        # Made for another user than the one asked for: deleted under that user, here (the vault would delete it under
        # the one it asked for, where it isn't). If that fails, the answer names the user it's under, so the vault keeps
        # track of it there; one that isn't a user name leaves no id to delete by, so the vault keeps it as unknown.
        if not isinstance(other, str) or not re.match(KINDS["aws-access-key"]["target_pattern"], other):
            return {"outcome": "unknown", "error": "bad_answer"}
        try:
            iam.request("DeleteAccessKey", {"UserName": other, "AccessKeyId": kid})
        except Refused:
            return {"outcome": "unknown", "error": "bad_answer", "key_id": kid, "target": other}
        return {"outcome": "not_created", "error": "bad_answer", "target": other, "deleted": True}
    if not re.match(r"^[A-Za-z0-9/+=]{16,128}$", secret):
        # Made, but not a key the vault keeps: the vault deletes it by its id (and keeps track of it until that's done).
        return {"outcome": "unknown", "error": "bad_answer", "key_id": kid}
    return {"outcome": "created", "key_id": kid, "value": secret, "expires": None}


def delete(req, iam):
    user = _target(req)
    kid = req.get("key_id")
    if not isinstance(kid, str) or not re.match(KINDS["aws-access-key"]["key_id_pattern"], kid):
        raise Refused("bad_request")
    try:
        iam.request("DeleteAccessKey", {"UserName": user, "AccessKeyId": kid})
    except Refused as e:
        if e.code == "not_found" and e.http == 404:
            return {"outcome": "gone"}
        return {"outcome": "unknown" if e.sent else "failed", "error": e.code, **({"http": e.http} if e.http else {})}
    return {"outcome": "deleted"}


def handle(req, send=None, when=None):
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
            if not isinstance(cred, dict) or not all(isinstance(cred.get(f["name"]), str) and re.match(f["pattern"], cred[f["name"]])
                                                     for f in KINDS[req["kind"]]["credential"]):
                raise Refused("bad_credential")
            iam = IAM(cred, endpoint=req.get("endpoint"), send=send, when=when)
            return create(req, iam) if op == "create" else delete(req, iam)
        raise Refused("bad_request")
    except Refused as e:
        out = {"error": e.code, **({"http": e.http} if e.http else {})}
        return dict(out, outcome=("unknown" if e.sent else fail)) if fail else dict(out, ok=False)
    except Exception:           # an answer it didn't expect: a fixed code, never a trace (which could hold a value)
        return {"outcome": "unknown", "error": "bad_answer"} if op == "create" else \
            ({"outcome": "unknown", "error": "bad_answer"} if op == "delete" else {"ok": False, "error": "bad_answer"})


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
