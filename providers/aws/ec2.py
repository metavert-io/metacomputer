"""What talking to EC2 takes, with Python's standard library alone (no SDK): the Signature Version 4 signing of a
request, the Query API's form encoding, and its XML answers read into plain values. Pure functions: nothing here
opens a connection (lib/provider_http.py sends what providers/aws/adapter.py makes)."""
import datetime
import hashlib
import hmac
import xml.etree.ElementTree as ET
from xml.parsers import expat

VERSION = "2016-11-15"          # the EC2 Query API's version
SERVICE = "ec2"
ALGORITHM = "AWS4-HMAC-SHA256"
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
MAX_XML = 8 * 1024 * 1024


def enc(value):
    """RFC 3986 percent-encoding, as Signature Version 4 wants it (every byte but the unreserved ones)."""
    return "".join(c if c in UNRESERVED else "".join(f"%{b:02X}" for b in c.encode()) for c in str(value))


def form(params):
    """A request's parameters as the Query API takes them: sorted, each NAME=VALUE encoded, joined by &."""
    return "&".join(f"{enc(k)}={enc(v)}" for k, v in sorted(params.items()))


def _hmac(key, text):
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def signing_key(secret, date, region, service=SERVICE):
    """The day's key for one region and service (AWS4 + the secret, then the date, region, service, aws4_request)."""
    k = _hmac(("AWS4" + secret).encode(), date)
    k = _hmac(k, region)
    k = _hmac(k, service)
    return _hmac(k, "aws4_request")


def sign(method, host, path, query, headers, body, access_key, secret, region, service=SERVICE, when=None,
         session_token=None):
    """The headers that sign this request (Signature Version 4): every header given plus host, x-amz-date, the session
    token's x-amz-security-token when there is one, and Authorization. `query` is its query string as sent (already
    form()-encoded), `body` its bytes. `when` a UTC datetime (now, when None). Returns a new dict; nothing is sent."""
    when = when or datetime.datetime.now(datetime.timezone.utc)
    amz_date, date = when.strftime("%Y%m%dT%H%M%SZ"), when.strftime("%Y%m%d")
    out = {k.lower(): str(v).strip() for k, v in headers.items()}
    out["host"] = host
    out["x-amz-date"] = amz_date
    if session_token:
        out["x-amz-security-token"] = session_token
    names = sorted(out)
    canonical_query = "&".join(sorted(query.split("&"))) if query else ""
    canonical = "\n".join([method, path or "/", canonical_query, "".join(f"{k}:{' '.join(out[k].split())}\n" for k in names),
                           ";".join(names), hashlib.sha256(body or b"").hexdigest()])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join([ALGORITHM, amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    signature = hmac.new(signing_key(secret, date, region, service), to_sign.encode(), hashlib.sha256).hexdigest()
    out["authorization"] = (f"{ALGORITHM} Credential={access_key}/{scope}, SignedHeaders={';'.join(names)}, "
                            f"Signature={signature}")
    return out


class BadAnswer(ValueError):
    """An answer that isn't the XML the Query API sends."""


def _tag(el):
    return el.tag.rsplit("}", 1)[-1]


def _value(el):
    kids = list(el)
    if not kids:
        # An empty list ("...Set", <ipRanges/>) reads as [], any other empty element as "".
        return [] if _tag(el).endswith(("Set", "Info", "Permissions", "Egress", "Ranges")) and not (el.text or "").strip() \
            else (el.text or "").strip()
    if all(_tag(k) == "item" for k in kids):
        return [_value(k) for k in kids]
    return {_tag(k): _value(k) for k in kids}


def _refuse(*_args):
    raise BadAnswer("an answer with a document type or entities")


def parse(data):
    """An answer's XML as plain values: an element of <item>s is a list, one of other elements a dict, a leaf its
    text. (root tag, value). Read by expat itself, with a handler that refuses the answer at a document type
    declaration and at any entity, notation or external entity it meets, wherever it is and whatever the answer's
    encoding (expat decodes UTF-16 and the rest before it looks), so no entity is ever declared, let alone expanded; one
    past MAX_XML, or one that doesn't parse, is refused too."""
    data = data or b""
    if len(data) > MAX_XML:
        raise BadAnswer("an answer larger than any EC2 sends")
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
        p.Parse(data, True)
        root = tree.close()
    except (expat.ExpatError, AssertionError):
        root = None
    if root is None:
        raise BadAnswer("an answer that isn't XML")
    return _tag(root), _value(root)


def error_of(data):
    """(code, message) of an error answer (<Response><Errors><Error>...), or ("", "") when it isn't one."""
    try:
        _root, v = parse(data)
    except BadAnswer:
        return "", ""
    errs = v.get("Errors") if isinstance(v, dict) else None
    e = (errs or {}).get("Error") if isinstance(errs, dict) else None
    if not isinstance(e, dict):
        return "", ""
    return str(e.get("Code") or ""), str(e.get("Message") or "")


def tags(obj):
    """{key: value} of a resource's tagSet."""
    out = {}
    for t in (obj or {}).get("tagSet") or []:
        if isinstance(t, dict) and t.get("key"):
            out[t["key"]] = t.get("value") or ""
    return out


def items(v):
    """A list from an answer's value ([] for "" or anything that isn't one)."""
    return v if isinstance(v, list) else []


def tag_spec(n, resource, tag_map):
    """The TagSpecification.N parameters that tag a resource as it's made."""
    out = {f"TagSpecification.{n}.ResourceType": resource}
    for i, (k, v) in enumerate(tag_map.items(), 1):
        out[f"TagSpecification.{n}.Tag.{i}.Key"] = k
        out[f"TagSpecification.{n}.Tag.{i}.Value"] = v
    return out


def filters(*pairs):
    """Filter.N.Name / Filter.N.Value.M parameters from (name, value or values) pairs; a pair whose value is None is
    left out."""
    out, n = {}, 0
    for name, values in pairs:
        if values is None:
            continue
        n += 1
        out[f"Filter.{n}.Name"] = name
        for i, val in enumerate(values if isinstance(values, (list, tuple)) else [values], 1):
            out[f"Filter.{n}.Value.{i}"] = val
    return out
