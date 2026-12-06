#!/usr/bin/env python3
"""Parity of the payment rails' move into folders (payments/<rail>/, item 27): the same sequences through two checkouts'
TEST builds of mcomp-vault (and their Python), the outputs compared byte for byte but for what differs on every run by
its nature, each kind named (Norm): temporary folders, ports, times read from the clock, process ids, the random ids
the vault makes, and its keys, nonces and signatures. Nothing is replaced for its shape alone: amounts, texts, field
names, deterministic hashes and the order of everything are compared as they are.

Not a no-VM suite of its own (it needs the checkout it compares with): run it when the payment code moves.

    python3 tests/test_payments_parity.py --old-ref REF            REF (a commit) against this checkout, each built here
    python3 tests/test_payments_parity.py --old-tree DIR [--new-tree DIR] [--old-bin BIN] [--new-bin BIN]
        [--keep DIR] [--twice] [--parts static,cli,scenario]
    python3 tests/test_payments_parity.py --self-test               the harness's own checks (no build; tests/test_payments.py)

What it drives, each through both builds, and compares:
  static     `help`, `selftest`, `_argspecs`; every form's refusals (no words, an unknown option, a request for usage, a
             value option without its value or with an option for it, a flag twice, a word too many) and its valid line
             parse-only (MCOMP_PARSE_ONLY=1); the payment commands with no vault, or with an empty one (locked, refused,
             their usage); `merchant-rules --file/--ucp-file` on a set of /agents.md texts and UCP profiles (the rules'
             decisions); `version` and `version --json` (the build's source hash, which differs by design, replaced)
  cli        the Shop rail's Python (`metacomputer shop`): its help, its refusals, `status` with a stand-in Shop CLI,
             `complete` and `card` handing over to a stand-in `metacomputer secrets`; and `metacomputer help shop`
  scenario   tests/test_vault_payments.py's whole scenario (each checkout's own copy) against each build: every vault
             command line it runs and its answer (exit status, stdout, stderr), the unlock terminal's transcript, the
             audit log, the VM stand-in's and the Shop CLI stand-in's calls, every check's name and outcome, and each AP2
             mandate decoded and verified (Norm.mandate)
--twice runs the old build's scenario twice first: what differs between those two runs is noise this harness misses.
Exit 0 when everything compared is the same (and the self-test passes: it runs first, every time).

How what differs on every run is compared (Norm). The old build has no hook for its clock, its keys or its randomness
(adding one would change the vault), so nothing can be made deterministic from outside; instead:
  - each incidental value of a named kind is replaced by the kind and a number given in order of first appearance in
    that run (`<purchase#3>`): one value is one placeholder everywhere, two different values never share one, so a
    purchase id reused where it shouldn't be, or a port where another was, still compares different;
  - what's signed or hashed is verified before it's replaced, never masked: each AP2 mandate's ES256 signature with the
    vault's public key (found in the same run, its kid checked as the key's RFC 7638 thumbprint), each digest it names
    as a disclosure's SHA-256, its checkout hash as the SHA-256 of the checkout JWT it discloses, its expiry as its
    issue time plus a number of seconds compared as it is; each Web Bot Auth signature (Ed25519, RFC 9421) over the
    signature base rebuilt from its own headers, with the key the vault's directory gives, its keyid that key's
    thumbprint, its expiry as created plus seconds. One that doesn't verify is left as it is, so it compares different;
  - a JWT or base64 text in an output or an input (a checkout JWT, the Shop CLI's module hooks) is compared decoded;
  - the kinds: temporary folders (/tmp/mcvp-*, macOS's /var/folders), the Shop CLI's run folders (shop-run-*; the
    vault folder's listing is sorted again once they're replaced), the Shop rail's program (lib/shop.py, now
    payments/shop/shop.py: what this move changed), the build's source hash (`version`), loopback ports and the
    stand-in VM's ssh port, clock times (the moment a terminal line was written; never the time inside a timestamp,
    ISO 8601 or a date and a space), minutes and seconds left (read from the clock), process ids,
    UUIDs, purchase keys (each whole key, named with the 8-digit public id it gives: one with any digit changed is
    another key) and their 8-digit display, request ids, a card's id, reservation and checkout tags made from a port,
    the audit chain's hashes and MACs, the pinned CLI's tree hash, the CONNECT proxy's token, SSH keys and their
    fingerprints, an audit sink's signing key (shown once), JWK coordinates, nonces and the durations the vault measures (age_s, elapsed_ms). Lifetimes the vault
    sets are compared, not replaced: what's left of one a moment after it was set (expires_in_s, and a terminal's "N s
    left" and "(N min left)"), and an expiry beside its record's own time, each rounded up (10 seconds, 5 minutes: 600 s
    and 86,400 s, or 600 s and 590 s, compare different). Absolute times (ISO 8601) are compared as their offset from
    the start of the run they're in, signed (the sign of the offset itself, so one 4 s before and one 4 s after differ)
    and rounded to 10 s; in text too ("unlocked until ..."), and kept as they are where there's no run (or no zone). In a
    record, only named event times (EVENT_FIELDS: ts, created, bound, ...) are erased; every other time is a signed
    offset from the record's own start (START_FIELDS: ts, since, created, issued, started, reserved, bound), or else
    from its run's start, or else kept as it is. A JSON document is normalised once, as a value: the text rules never
    run over it again. A signature's created and expires are read from its parameters in any order; a lifetime keeps
    its sign (-9 s is never 0 s). The terminal's echo of a Ctrl-C the scenario sends (it races an unlock's own end) is
    left out of the terminals compared. So how they relate survives, and one already
    past compares different from one ahead. Each complete JSON document in an output (a command's answer, a record shown in
    a terminal, pretty-printed or on one line) is parsed first and compared as the value it is. Nothing else.
  - order is compared as it is everywhere. (The purchases one lock or expiry ends are written in the vault's
    dictionary's order, which differs run to run; each lock or expiry in this scenario ends one, and were there two,
    --twice would show their order as a difference.)
"""
import argparse
import base64
import binascii
import datetime
import difflib
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)


# --- verifying what's signed: ES256 (P-256) and Ed25519, the standard library only ------------------------------------
def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff        # P-256 (FIPS 186-4 D.1.2.3)
_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
      0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _ec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % _P == 0:
        return None
    if a == b:
        lam = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, _P) % _P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x = (lam * lam - a[0] - b[0]) % _P
    return x, (lam * (a[0] - x) - a[1]) % _P


def _ec_mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = _ec_add(out, pt)
        pt = _ec_add(pt, pt)
        k >>= 1
    return out


def es256_verify(x, y, msg, sig):
    """An ES256 signature (r||s, 64 bytes) of msg by the P-256 key (x, y)."""
    if len(x) != 32 or len(y) != 32 or len(sig) != 64:
        return False
    q = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
    if (q[1] * q[1] - q[0] ** 3 + 3 * q[0] - _B) % _P:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < _N and 0 < s < _N):
        return False
    w = pow(s, -1, _N)
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    pt = _ec_add(_ec_mul(e * w % _N, _G), _ec_mul(r * w % _N, q))
    return pt is not None and pt[0] % _N == r


def es256_public(d):
    x, y = _ec_mul(d, _G)
    return x.to_bytes(32, "big"), y.to_bytes(32, "big")


def es256_sign(d, msg, k):
    """For the self-test's own mandates only (a fixed k is fine for test data, never for a real key)."""
    r = _ec_mul(k, _G)[0] % _N
    s = pow(k, -1, _N) * (int.from_bytes(hashlib.sha256(msg).digest(), "big") + r * d) % _N
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


_EQ = 2 ** 255 - 19                                                       # Ed25519 (RFC 8032 5.1)
_EL = 2 ** 252 + 27742317777372353535851937790883648493
_ED = -121665 * pow(121666, -1, _EQ) % _EQ
_EI = pow(2, (_EQ - 1) // 4, _EQ)


def _ed_x(y, sign):
    xx = (y * y - 1) * pow(_ED * y * y + 1, -1, _EQ) % _EQ
    x = pow(xx, (_EQ + 3) // 8, _EQ)
    if (x * x - xx) % _EQ:
        x = x * _EI % _EQ
    if (x * x - xx) % _EQ or (x == 0 and sign):
        return None
    return _EQ - x if x & 1 != sign else x


def _ed_add(p, q):
    t = _ED * p[0] * q[0] * p[1] * q[1] % _EQ
    return ((p[0] * q[1] + q[0] * p[1]) * pow(1 + t, -1, _EQ) % _EQ,
            (p[1] * q[1] + p[0] * q[0]) * pow(1 - t, -1, _EQ) % _EQ)


def _ed_mul(k, p):
    out = (0, 1)
    while k:
        if k & 1:
            out = _ed_add(out, p)
        p = _ed_add(p, p)
        k >>= 1
    return out


_EBY = 4 * pow(5, -1, _EQ) % _EQ
_EB = (_ed_x(_EBY, 0), _EBY)


def _ed_point(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _ed_x(y, sign) if y < _EQ else None
    return None if x is None else (x, y)


def ed25519_verify(pub, msg, sig):
    """An Ed25519 signature (RFC 8032 5.1.7) of msg by the public key pub (32 bytes)."""
    if len(sig) != 64:
        return False
    a, r = _ed_point(pub), _ed_point(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= _EL:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _EL
    return _ed_mul(s, _EB) == _ed_add(r, _ed_mul(h, a))


def thumbprint(jwk):
    """A JWK's RFC 7638 thumbprint (its required members, sorted, no spaces), base64url."""
    req = {"EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x")}.get(jwk.get("kty"), ())
    return b64u(hashlib.sha256(json.dumps({k: jwk.get(k) for k in req}, separators=(",", ":"), sort_keys=True).encode()).digest())


# --- normalising: what differs on every run, each kind named, nothing else ---------------------------------------------
B64U = r"[A-Za-z0-9_-]"
SDJWT = re.compile(rf"{B64U}+\.{B64U}+\.{B64U}+(?:~{B64U}+)+~")
JWT = re.compile(rf"\beyJ{B64U}*\.{B64U}*\.{B64U}*")
JS_DATA = re.compile(r"(data:text/javascript;base64,)([A-Za-z0-9+/]+={0,2})")
# The kinds of number a JSON field holds that differ on every run: process ids, ports, durations the vault measures.
PID_KEYS = {"pid", "peer_pid", "client_pid", "claude_pid", "host_pid", "on_behalf_pid", "ppid"}
PORT_KEYS = {"port", "ssh_port"}
MEASURED_KEYS = {"age_s", "elapsed_ms"}
# Lifetimes: what's left of one the vault set, a moment after it set it (expires_in_s), and an expiry beside the record's
# own time (an audit record's "ts": its until, expires). Compared as the lifetime rounded up to the next LIFETIME_STEP
# seconds (lifetime()): the moment between (always under LIFETIME_STEP s, always making it shorter) compares the same,
# and any other lifetime doesn't (600 s against 86,400 s, or against 590 s).
LIFETIME_KEYS = {"expires_in_s"}
EXPIRY_FIELDS = {"until", "expires", "expires_at", "longest_until", "expiry", "valid_until", "not_after"}
# Times of events, named: erased (<time>) wherever they are. An expiry is never one of them.
EVENT_FIELDS = {"ts", "since", "created", "bound", "updated", "started", "issued", "at", "time", "last_used", "renewed",
                "revoked", "settled", "reserved"}
# What an expiry in the same record is compared from, the first there: the record's own time, or when what it ends began.
START_FIELDS = ("ts", "since", "created", "issued", "started", "reserved", "bound")
LIFETIME_STEP = 10


# A signature's parameters (RFC 9421), one run of ;key=value: a value quoted (also JSON-escaped, \"...\"), or a bare token
# (a number, a boolean, a word); keys of letters, digits, dashes and underscores.
SIG_PARAM = r';([A-Za-z_][A-Za-z0-9_-]*)=(\\"(?:[^"\\]|\\[^"])*?\\"|"[^"]*"|[^;\s,"\\()]+)'
SIG_PARAMS = r'(?:' + SIG_PARAM.replace("([A-Za-z_]", "(?:[A-Za-z_]").replace(")=(", ")=(?:", 1) + r')+'


def signed(seconds):
    """A signed offset in seconds, rounded to LIFETIME_STEP: "+ ~600 s", "- ~86400 s"."""
    r = round(abs(float(seconds)) / LIFETIME_STEP) * LIFETIME_STEP
    return f"{'+' if float(seconds) >= 0 else '-'} ~{r} s"         # the sign of the offset itself: expired or not


def lifetime(seconds):
    """What's left of a lifetime, rounded up to LIFETIME_STEP, its sign kept first (-9 s is never 0 s)."""
    x = float(seconds)
    return f"<lifetime {'-' if x < 0 else ''}~{math.ceil(abs(x) / LIFETIME_STEP) * LIFETIME_STEP} s>"


def iso_time(s):
    """An ISO 8601 time with its zone (as the vault and the audit log write them) in Unix seconds, or None."""
    if not isinstance(s, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)", s):
        return None
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
# The fields whose text the rules know by the field's name (Norm's `"name":"..."` rules).
NAMED_FIELDS = {"purchase_id", "purchase", "request_id", "id", "hash", "prev", "mac", "tree", "x", "y", "source"}


class Norm:
    """One run's normaliser: call it on a value (a str, a list, a dict) to get what parity compares. Numbers given to a
    kind's values (`<port#2>`) are this run's; build one for each run (each build's) and compare their results."""

    def __init__(self, tree=None, binpath=None, work=None):
        self.anchor = None          # the start of the run being normalised (Unix seconds): times are compared from it
        self.n = {}
        self.exact = {}             # a value verified or decoded already -> what it's compared as
        self.mandates = []          # each AP2 mandate, decoded and verified (mandate())
        self.report = {"mandates": 0, "mandate signatures verified": 0, "web bot auth signatures": 0,
                       "web bot auth signatures verified": 0, "unverified": []}
        lits = []
        for path, name in ((binpath, "<BIN>"), (work, "<WORK>"), (tree, "<LAB>")):
            if path:
                lits += [(p, name) for p in {os.path.realpath(path), path}]
        lits.sort(key=lambda x: -len(x[0]))
        self.lits = lits
        self.lit_rx = re.compile("|".join(re.escape(p) for p, _ in lits)) if lits else None
        self.lit_map = dict(lits)
        self._exact_rx = None
        r = []

        def rule(rx, fn):
            r.append((re.compile(rx), fn))
        # temporary folders: the scenario's own (tempfile.mkdtemp("mcvp-")) and macOS's per-user one
        rule(r"(/private)?(/tmp/mcvp-[A-Za-z0-9_]+)", lambda m: (m[1] or "") + self.id("tmp", m[2]))
        rule(r"(/private)?/var/folders/[A-Za-z0-9_+-]+/[A-Za-z0-9_+-]+/([TC])/", lambda m: (m[1] or "") + f"<TMPDIR {m[2]}>/")
        # the Shop rail's program: lib/shop.py before this move, payments/shop/shop.py after it
        rule(r"<LAB>/(?:lib/shop\.py|payments/shop/shop\.py)", lambda m: "<SHOP_PY>")
        rule(r"\bshop-run-([0-9a-f]{16})\b", lambda m: "shop-run-" + self.id("shop-run", m[1]))
        # the build's source hash (`version`): the two checkouts' sources differ, as they're meant to
        rule(r'(build, source |"source":\s*")[0-9a-f]{16}\b', lambda m: m[1] + "<source hash>")
        # ports: what the scenario's listeners got (the stand-in merchant, the stand-in VM's ssh)
        rule(r"\b(127\.0\.0\.1|localhost):(\d{2,5})\b", lambda m: m[1] + ":" + self.id("port", m[2]))
        rule(r'("(?:port|ssh_port)"\s*:\s*)(\d{2,5})\b', lambda m: m[1] + self.id("port", m[2]))
        # times read from the clock, and what's left of a period
        rule(r"\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?", self._iso)
        # a clock time on its own (a terminal's), never the time inside a timestamp (after its T or t, or a date and a
        # space; before its Z or z, fraction or zone)
        rule(r"(?<![\dTt:])(?<!\d{4}-\d\d-\d\d )\d\d:\d\d:\d\d(?![\d:]|[Zz]|\.\d|[+-]\d\d:?\d\d)", lambda m: "<clock>")
        # minutes and seconds left of a lifetime, a moment after it was set: compared rounded up (5 min, 10 s), not erased
        rule(r"\((\d+) min left\)", lambda m: f"(~{math.ceil(int(m[1]) / 5) * 5} min left)")
        rule(r"\b(\d+) s left\b", lambda m: f"~{math.ceil(int(m[1]) / LIFETIME_STEP) * LIFETIME_STEP} s left")
        rule(r'("(?:age_s|elapsed_ms)"\s*:\s*)\d+(?:\.\d+)?', lambda m: m[1] + "<measured>")
        rule(r'("expires_in_s"\s*:\s*)(\d+(?:\.\d+)?)', lambda m: m[1] + lifetime(m[2]))
        rule(SIG_PARAMS, self._sig_params)
        # process ids
        rule(r"\b(pid|PID|process) (\d+)\b", lambda m: m[1] + " " + self.id("pid", m[2]))
        rule(r'("(?:' + "|".join(sorted(PID_KEYS)) + r')"\s*:\s*)(\d+)\b', lambda m: m[1] + self.id("pid", m[2]))
        # ids the vault makes at random
        rule(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", lambda m: self.id("uuid", m[0]))
        rule(r'("purchase_id"\s*:\s*")([0-9a-f]{32})"', lambda m: m[1] + self.key(m[2]) + '"')
        rule(r'("purchase"\s*:\s*")([0-9a-f]{8})"', lambda m: m[1] + self.id("purchase", m[2]) + '"')
        rule(r"\b([Pp]urchase) ([0-9a-f]{8})\b", lambda m: m[1] + " " + self.id("purchase", m[2]))
        rule(r"\bres:([0-9a-f]{32})\b", lambda m: "res:" + self.id("reservation", m[1]))
        rule(r"\bap2:([0-9a-f]{16})\b", lambda m: "ap2:" + self.id("checkout-tag", m[1]))
        rule(r'("(?:request_id|id)"\s*:\s*")([0-9a-f]{8})"', lambda m: m[1] + self.id("request", m[2]) + '"')
        rule(r"\b(Request|request|approve|deny) ([0-9a-f]{8})\b", lambda m: m[1] + " " + self.id("request", m[2]))
        rule(r'("(?:hash|prev)"\s*:\s*")([0-9a-f]{64})"', lambda m: m[1] + self.id("audit-hash", m[2]) + '"')
        rule(r'("mac"\s*:\s*")([0-9a-f]{64})"', lambda m: m[1] + self.id("audit-mac", m[2]) + '"')
        rule(r'("tree"\s*:\s*")([0-9a-f]{16,64})"', lambda m: m[1] + self.id("tree", m[2]) + '"')
        rule(r"(http://mc:)([0-9a-f]{48})(@)", lambda m: m[1] + self.id("proxy-token", m[2]) + m[3])
        rule(r"\bcard-([0-9a-f]{16})\b", lambda m: "card-" + self.id("card", m[1]))
        # keys the vault or the scenario makes
        rule(r"\bSHA256:([A-Za-z0-9+/]{43})\b", lambda m: "SHA256:" + self.id("ssh-fingerprint", m[1]))
        rule(r"\b(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) (AAAA[A-Za-z0-9+/]+={0,2})", lambda m: m[1] + " " + self.id("ssh-key", m[2]))
        rule(r'("(x|y)"\s*:\s*")(' + B64U + r'{43})"', lambda m: m[1] + self.id("key-" + m[2], m[3]) + '"')
        rule(r'(nonce=\\?")(' + B64U + r'{43})(\\?")', lambda m: m[1] + self.id("nonce", m[2]) + m[3])
        # an audit sink's signing key, printed once when it's added (32 random bytes, base64): only one of that length
        rule(r"(Its signing key \(shown once;[^\n]*\n[ \t]*)([A-Za-z0-9+/]{43}=)",
             lambda m: m[1] + (self.id("sink-key", m[2]) if len(base64.b64decode(m[2])) == 32 else m[2]))
        self.rules = r

    def id(self, kind, value):
        d = self.n.setdefault(kind, {})
        if value not in d:
            d[value] = len(d) + 1
        return f"<{kind}#{d[value]}>"

    def key(self, k):
        """A purchase's key (32 hex digits) as the whole value it is, with the public id it gives (the first 8 hex digits
        of its SHA-256, what the vault's records and terminal show): a key with any digit changed is another key, with
        another id, never the same placeholder."""
        return self.id("purchase-key", k)[:-1] + " of " + self.id("purchase", hashlib.sha256(k.encode()).hexdigest()[:8]) + ">"

    def _iso(self, m):
        """An absolute time: its offset from the start of the run it's in (rounded to 10 s), so how times relate survives
        (an expiry 10 minutes or a day on); "<time>" only where there's no run (a time with no zone, a file)."""
        t = iso_time(m[0])
        if t is None or self.anchor is None:
            return m[0]                 # no run to measure it from (or no zone): kept as it is, never erased
        return f"<run start {signed(t - self.anchor)}>"     # never erased: how far ahead, or behind

    def at(self, anchor, v):
        """v, normalised as part of a run that started at `anchor` (Unix seconds; None: no run)."""
        before, self.anchor = self.anchor, anchor
        try:
            return self(v)
        finally:
            self.anchor = before

    def _sig_params(self, m):
        """A signature's parameters (RFC 9421: ;created=...;keyid=...;expires=..., in any order): its created time, and its
        expiry as created plus the seconds it lasts; an expiry with no created kept as it is."""
        params = re.findall(SIG_PARAM, m[0])
        created = next((int(v) for k, v in params if k == "created" and re.fullmatch(r"\d{9,11}", v)), None)
        out = []
        for k, v in params:
            if k == "created" and created is not None:
                v = "<time>"
            elif k == "expires" and created is not None and re.fullmatch(r"\d{9,11}", v):
                v = f"<created+{int(v) - created}s>"
            out.append(f";{k}={v}")
        return "".join(out)

    def verified(self, value, as_):
        self.exact[value] = as_
        self._exact_rx = None

    # -- text --------------------------------------------------------------------------------------------------------
    def text(self, s, parse_json=True):
        if parse_json and ("{" in s or "[" in s):
            # Each JSON document is normalised as the value it is, and only the text between them goes through the rules.
            return "".join(x if is_json else self.text(x, parse_json=False) for is_json, x in self.json_docs(s))
        if self.exact:
            if self._exact_rx is None:
                self._exact_rx = re.compile("|".join(re.escape(k) for k in sorted(self.exact, key=len, reverse=True)))
            s = self._exact_rx.sub(lambda m: self.exact[m[0]], s)
        s = JWT.sub(self._jwt, s)
        s = JS_DATA.sub(lambda m: m[1][:-len("base64,")] + "<decoded: " + self.text(self._b64text(m[2])) + ">", s)
        if self.lit_rx:
            s = self.lit_rx.sub(lambda m: self.lit_map[m[0]], s)
        for rx, fn in self.rules:
            s = rx.sub(fn, s)
        return s

    def json_docs(self, s):
        """Each complete JSON document in a text (a command's answer, a record shown in a terminal, pretty-printed or on
        one line), starting a line and ending one, is parsed and normalised as the value it is (so its times are compared
        as they relate), then written back compactly: [(is_json, text)]; everything else is left for the text rules."""
        dec = json.JSONDecoder()
        out, pos, n = [], 0, len(s)
        while pos < n:
            nl = s.find("\n", pos)
            line_end = n if nl < 0 else nl
            first = pos + (len(s[pos:line_end]) - len(s[pos:line_end].lstrip(" \t")))
            if first < line_end and s[first] in "{[":
                try:
                    obj, end = dec.raw_decode(s, first)
                except ValueError:
                    obj, end = None, -1
                if isinstance(obj, (dict, list)):
                    tail_end = s.find("\n", end)
                    tail_end = n if tail_end < 0 else tail_end
                    if not s[end:tail_end].strip():
                        out.append((False, s[pos:first]))
                        out.append((True, "<json " + json.dumps(self(obj), ensure_ascii=False, separators=(",", ":")) + ">"))
                        pos = end
                        continue
            out.append((False, s[pos:line_end + 1]))
            pos = line_end + 1
        return out

    @staticmethod
    def _b64text(s):
        try:
            return base64.b64decode(s).decode("utf-8")
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return s

    def _jwt(self, m):
        """A JWT (a checkout's, as the scenario hands it over): its header and payload compared decoded, its signature as
        it is (the scenario's own stand-in bytes)."""
        h, p, sig = m[0].split(".")
        try:
            hd, pd = b64u_dec(h).decode("utf-8"), b64u_dec(p).decode("utf-8")
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return m[0]
        if not hd.startswith("{"):
            return m[0]
        return f"<JWT header {hd} payload {self.text(pd)} signature {sig}>"

    def __call__(self, v, key=None):
        if isinstance(v, str):
            return self.text(v)
        if isinstance(v, bool) or v is None:
            return v
        if isinstance(v, (int, float)):
            if key in PID_KEYS:
                return self.id("pid", str(v))
            if key in PORT_KEYS:
                return self.id("port", str(v))
            if key in MEASURED_KEYS:
                return "<measured>"
            if key in LIFETIME_KEYS:
                return lifetime(v)
            return v
        if isinstance(v, list):
            out = []
            for i, x in enumerate(v):
                prev = v[i - 1] if i else None
                if prev == "--port" and isinstance(x, str) and x.isdigit():
                    out.append(self.id("port", x))
                elif prev == "--purchase" and isinstance(x, str) and re.fullmatch(r"[0-9a-f]{8}(?:[0-9a-f]{24})?", x):
                    out.append(self.key(x) if len(x) == 32 else self.id("purchase", x))
                else:
                    out.append(self(x))
            return out
        if isinstance(v, dict):
            # Only named event times are erased (EVENT_FIELDS). Every other time is a signed offset from the record's own
            # start (START_FIELDS: its ts, since, created, ...), or else from its run's start, or else kept as it is.
            ref = next(((f, iso_time(v.get(f))) for f in START_FIELDS if iso_time(v.get(f)) is not None), (None, None))
            out = {}
            for k, x in v.items():
                t = iso_time(x)
                if t is not None and k in EVENT_FIELDS:
                    out[k] = "<time>"
                elif t is not None and ref[0] is not None:
                    out[k] = f"<{ref[0]} {signed(t - ref[1])}>"
                elif t is not None and self.anchor is not None:
                    out[k] = f"<run start {signed(t - self.anchor)}>"
                elif t is not None:
                    out[k] = x              # no reference at all: kept as it is, so it still compares
                else:
                    out[k] = self._field(k, x) if isinstance(x, str) else self(x, key=k)
            return out
        return v

    def _field(self, k, x):
        """A field's text: for a field the rules know by its name (NAMED_FIELDS: `"hash":"..."`), as its JSON would be
        read; any other as text."""
        if k not in NAMED_FIELDS or '"' in x or "\\" in x:
            return self.text(x)
        try:
            got = json.loads(self.text(json.dumps({k: x}, ensure_ascii=False), parse_json=False))
            return got[k] if isinstance(got, dict) and list(got) == [k] else self.text(x)
        except ValueError:
            return self.text(x)

    # -- what a run says about its keys, and what they signed ----------------------------------------------------------
    def learn(self, outputs):
        """Before anything of a run is normalised: its keys (the vault's AP2 key from `ap2 key --json`, its Web Bot Auth
        key from the directory), each kid that's a key's thumbprint, each checkout JWT a mandate discloses (its SHA-256
        is the checkout's hash), then every mandate (mandate()) and every Web Bot Auth signature (wba()), verified with
        those keys. outputs: [(argv, text)], the run's outputs in their order."""
        self.ec_keys, self.okp_keys = {}, []
        objs = [(argv, o) for argv, text in outputs for o in _json_objects(text)]
        for _argv, o in objs:
            if o.get("kty") == "EC" and o.get("crv") == "P-256" and all(isinstance(o.get(k), str) for k in ("x", "y", "kid")):
                self.ec_keys.setdefault(o["kid"], o)
            d = o.get("directory")
            for k in (d.get("keys") if isinstance(d, dict) and isinstance(d.get("keys"), list) else []):
                if isinstance(k, dict) and k.get("kty") == "OKP" and isinstance(k.get("x"), str) and k not in self.okp_keys:
                    self.okp_keys.append(k)
        for kid, jwk in self.ec_keys.items():
            if thumbprint(jwk) == kid:
                self.verified(kid, f"<thumbprint of {self.id('key-x', jwk['x'])}: verified>")
        for k in self.okp_keys:
            self.verified(thumbprint(k), f"<thumbprint of {self.id('key-x', k['x'])}: verified>")
        toks = []
        for _argv, text in outputs:
            toks += [m[0] for m in SDJWT.finditer(text) if m[0] not in toks]
        for tok in toks:                    # the checkout JWTs first: a payment mandate names the checkout's hash too
            for disc in tok.split("~")[1:-1]:
                try:
                    v = json.loads(b64u_dec(disc))
                except (ValueError, binascii.Error):
                    continue
                if isinstance(v, list) and len(v) == 3 and v[1] == "checkout_jwt" and isinstance(v[2], str):
                    self.verified(b64u(hashlib.sha256(v[2].encode()).digest()),
                                  f"<sha256 of {self.id('checkout-jwt', v[2])}: verified>")
        for tok in toks:
            d = self.mandate(tok)
            if d is not None:
                self.mandates.append(d)
                self.verified(tok, f"<mandate#{len(self.mandates)}>")
        for argv, o in objs:
            h = o.get("headers")
            if isinstance(h, dict) and "Signature" in h and "Signature-Input" in h:
                self.wba(o, argv)

    def mandate(self, tok):
        """An SD-JWT the vault signed (header.payload.signature~disclosure~...~), compared as its parts' bytes, decoded,
        once it's checked: its ES256 signature with the key its header names (a key of this run's whose thumbprint is
        that kid), every digest it names (_sd, "...") a disclosure's SHA-256, each disclosure's salt 16 random bytes.
        Then only these are replaced: the signature (verified), the digests (by the disclosure each is), the salts, the
        kid (the key's thumbprint), the checkout's hash (the SHA-256 of the checkout JWT a disclosure carries), and the
        times (iat as <time>, exp and nbf as iat plus their seconds). Whatever doesn't check out stays as it is, and is
        listed in the run's report. None when it isn't an SD-JWT."""
        parts = tok.split("~")
        jws = parts[0].split(".")
        if len(jws) != 3 or parts[-1] != "":
            return None
        try:
            hb, pb, sig = b64u_dec(jws[0]).decode("utf-8"), b64u_dec(jws[1]).decode("utf-8"), b64u_dec(jws[2])
            header, payload = json.loads(hb), json.loads(pb)
            discs = [b64u_dec(d).decode("utf-8") for d in parts[1:-1]]
            parsed = [json.loads(x) for x in discs]
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return None
        self.report["mandates"] += 1
        kid = header.get("kid") if isinstance(header, dict) else None
        jwk = self.ec_keys.get(kid)
        if jwk and thumbprint(jwk) == kid and es256_verify(b64u_dec(jwk["x"]), b64u_dec(jwk["y"]),
                                                            (jws[0] + "." + jws[1]).encode(), sig):
            self.report["mandate signatures verified"] += 1
            sig_as = f"<ES256 signature by {self.id('key-x', jwk['x'])}: verified>"
        else:
            sig_as = jws[2]
            self.report["unverified"].append(f"mandate {self.report['mandates']}: its signature")
        digests = {b64u(hashlib.sha256(d.encode()).digest()): i for i, d in enumerate(parts[1:-1])}
        named = []

        def walk(v):
            if isinstance(v, dict):
                for k, x in v.items():
                    if k == "_sd" and isinstance(x, list):
                        named.extend(x)
                    elif k == "...":
                        named.append(x)
                    else:
                        walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)
        walk(payload)
        for p in parsed:
            walk(p)
        rep = {}
        for dg in named:
            if isinstance(dg, str) and dg in digests:
                rep[dg] = f"<digest of disclosure {digests[dg]}>"
            else:
                self.report["unverified"].append(f"mandate {self.report['mandates']}: a digest no disclosure has")

        def render(text, salt=False):
            for dg, as_ in rep.items():
                text = text.replace(f'"{dg}"', f'"{as_}"')
            if salt:
                m = re.match(rf'\["({B64U}{{22}})",', text)
                if m and len(b64u_dec(m[1])) == 16:
                    text = '["<salt>",' + text[m.end():]
            iat = re.findall(r'"iat":(\d+)', text)
            if len(iat) == 1:
                t0 = int(iat[0])
                text = text.replace(f'"iat":{t0}', '"iat":"<time>"')
                text = re.sub(r'"(exp|nbf)":(\d+)', lambda m: f'"{m[1]}":"<iat+{int(m[2]) - t0}s>"', text)
            return self.text(text)
        return {"header": render(hb), "payload": render(pb), "disclosures": [render(d, salt=True) for d in discs],
                "signature": sig_as}

    def wba(self, o, argv):
        """A Web Bot Auth signature the vault made (its Signature and Signature-Input headers, RFC 9421): the signature
        base rebuilt from them (each covered component: @authority from the URL it's for, signature-agent from its own
        header; then @signature-params) and its Ed25519 signature verified with the directory's key whose thumbprint is
        its keyid. Then the signature compares as verified; one that doesn't stays as it is."""
        self.report["web bot auth signatures"] += 1
        h = o["headers"]
        m = re.fullmatch(r"sig1=:([A-Za-z0-9+/]+={0,2}):", str(h.get("Signature", "")))
        inp = str(h.get("Signature-Input", ""))
        cov = re.match(r'sig1=\(((?:"[^"]+" ?)*)\)', inp)
        keyid = re.search(r';keyid="([^"]+)"', inp)
        url = str(o.get("origin") or o.get("url") or next((a for a in argv if str(a).startswith("https://")), ""))
        comps = []
        for name in re.findall(r'"([^"]+)"', cov[1]) if cov else []:
            if name == "@authority":
                comps.append((name, urlsplit(url).netloc.lower()))
            elif name == "signature-agent" and "Signature-Agent" in h:
                comps.append((name, h["Signature-Agent"]))
            else:
                comps = None
                break
        key = next((k for k in self.okp_keys if keyid and thumbprint(k) == keyid[1]), None)
        if m and cov and comps and key:
            base = "\n".join(f'"{a}": {b}' for a, b in comps) + '\n"@signature-params": ' + inp[len("sig1="):]
            try:
                ok = ed25519_verify(b64u_dec(key["x"]), base.encode(), base64.b64decode(m[1]))
            except (ValueError, binascii.Error):
                ok = False
            if ok:
                self.report["web bot auth signatures verified"] += 1
                self.verified(m[1], f"<Ed25519 signature by {self.id('key-x', key['x'])}: verified>")
                return
        self.report["unverified"].append(f"web bot auth signature {self.report['web bot auth signatures']}")


def _json_objects(text):
    """The JSON objects a command printed: the whole output, or each line of it."""
    out = []
    for chunk in [text] + (text.split("\n") if "\n" in text.strip() else []):
        chunk = chunk.strip()
        if chunk.startswith("{"):
            try:
                v = json.loads(chunk)
            except ValueError:
                continue
            if isinstance(v, dict):
                out.append(v)
    return out


def masker(tree=None, binpath=None, work=None):
    """A function that normalises one value as a run of its own would (a fresh Norm each call)."""
    return lambda v: Norm(tree, binpath, work)(v)


# --- static: the vault's own outputs -------------------------------------------------------------------------------
AGENTS_CASES = [
    "## Checkout\nDo not work around the tools by *scripting* checkout forms or page controls.\n"
    "If checkout tools are unavailable, ask the buyer to continue on the checkout page. Do not fall back to scripted form fills.\nPowered by Shopify.",
    "Agents must never enter card details for a buyer.",
    "# Agents\nYou may browse and compare. Checkout is open to agents acting for a buyer.",
    "# Agents\nWhen you reach checkout, ask the buyer to complete checkout themselves.\n",
    "No automated checkouts.", "Bot purchases are prohibited here.", "Don't type payment details into our forms.",
    "Hand off to the customer at payment.", "Automated purchasing is welcome.", "", "x" * 300,
    "You must not submit credit card information. Thanks!", "Agents: do NOT fallback to scripts.",
    "# Agents\nDo not automate checkout.\n", "Agents may browse, but checkout is reserved for customers.",
    "# Agents\n- Agents may browse products\n- Automated checkout is disabled\n",
    "## Checkout for AI agents\nAgents may check out on behalf of the customer. See https://shop.example.com/checkout/help, e.g. returns.\n",
]
UCP_CASES = [
    '{"payment":{"handlers":[{"id":"dev.shopify.shop_pay"},{"id":"com.google.pay"}]},"capabilities":["dev.ucp.shopping.ap2_mandate"]}',
    '{"payment":{"handlers":[]}}', '[1,2,3]', '{"x": {"payment_handler": "com.example.card"}}', "not json",
    '{"handlers": ["com.Example.PAY", "a.b"], "name": "Card.Pay.Network"}',
]


def static_runs(tree, binpath, work):
    """[(label, argv, env extra, stdin)] for the static part."""
    vd_empty = os.path.join(work, "vd-empty")
    os.makedirs(vd_empty, exist_ok=True)
    base = {"MCOMP_VAULT_DIR": vd_empty}
    runs = [("help", ["help"], {}, ""), ("-h", ["-h"], {}, ""), ("no command", [], {}, ""),
            ("selftest", ["selftest"], {}, ""), ("argspecs", ["_argspecs"], base, ""),
            ("version", ["version", "--json"], {}, ""), ("unknown command", ["shopify-pay"], base, "")]
    specs = json.loads(subprocess.run([binpath, "_argspecs"], capture_output=True, text=True,
                                      env=dict(os.environ, **base)).stdout)
    for form in sorted(specs):
        s = specs[form]
        words = form.split(" ")
        cmd, sub = words[0], words[1:]
        if cmd.startswith("-") or cmd == "help":
            continue
        pick = []
        if len(sub) == 1 and sub[0].startswith("--"):          # a form an option picks (pay --done)
            pick = [sub[0]] + (["x"] if sub[0] in ("--purchase", "--request") else [])
            sub = []
        head = [cmd] + sub + pick
        lines = [("bare", head), ("bogus", head + ["--bogus"]), ("help", head + ["--help"]), ("hx", head + ["-hx"]),
                 ("words+1", head + ["w"] * (min(s["max"], 4) + 1))]
        # The option that picks the form is in head already: its own cases put it there once (without its value, or
        # with an option for one), and "twice" is head's plus one more.
        for v in s["values"][:6]:
            if f"--{v}" in pick:
                lines += [(f"--{v} last", [cmd] + sub + [f"--{v}"]), (f"--{v} --x", [cmd] + sub + [f"--{v}", "--x"]),
                          (f"--{v} twice", head + [f"--{v}", "b"])]
            else:
                lines += [(f"--{v} last", head + [f"--{v}"]), (f"--{v} --x", head + [f"--{v}", "--x"]),
                          (f"--{v} twice", head + [f"--{v}", "a", f"--{v}", "b"])]
        for f in s["flags"][:6]:
            lines.append((f"--{f} twice", head + [f"--{f}"] if f"--{f}" in pick else head + [f"--{f}", f"--{f}"]))
        valid = head + ["w"] * s["min"]
        for v in s["values"]:
            if f"--{v}" not in pick:
                valid += [f"--{v}", "1"]
        for f in s["flags"]:
            if f"--{f}" not in pick:
                valid.append(f"--{f}")
        for label, argv in lines:
            runs.append((f"form {form}: {label}", argv, base, ""))
        runs.append((f"form {form}: parse-only", valid, dict(base, MCOMP_PARSE_ONLY="1"), ""))
    pay = [("pay, no vault", ["pay", "visa", "--vm", "v", "--origin", "https://shop.example", "--total-selector", "#t"]),
           ("pay --purchase, no vault", ["pay", "--purchase", "0" * 32, "--vm", "v", "--field", "number"]),
           ("pay --done, no vault", ["pay", "--purchase", "0" * 32, "--done"]),
           ("shop-complete, no vault", ["shop-complete", "gid://shopify/Checkout/1", "--vm", "v", "--shop", "a.example",
                                        "--instrument", os.path.join(work, "inst.json")]),
           ("shop-complete, bad shop", ["shop-complete", "c", "--vm", "v", "--shop", "A_B", "--instrument", "-"]),
           ("shop-card, no vault", ["shop-card", "n", "--spend-request", "spend_12345678"]),
           ("shop-card, bad wait", ["shop-card", "n", "--spend-request", "spend_12345678", "--wait", "500"]),
           ("shop-cli show, no terminal", ["shop-cli", "show"]), ("shop-cli set, no terminal", ["shop-cli", "set"]),
           ("shop-cli, no sub", ["shop-cli"]), ("shop-cli bad", ["shop-cli", "x"]),
           ("spend-resolve, no terminal", ["spend-resolve"]), ("spend-resolve bad", ["spend-resolve", "--discard-pending", "x"]),
           ("ap2 init, no terminal", ["ap2", "init"]), ("ap2 key, no vault", ["ap2", "key"]), ("ap2, no sub", ["ap2"]),
           ("ap2 sign, no vault", ["ap2", "sign", "visa", "--vm", "v", "--origin", "https://shop.example", "--checkout-jwt",
                                   os.path.join(work, "co.jwt")]),
           ("ap2 sign, bad jwt", ["ap2", "sign", "visa", "--vm", "v", "--origin", "https://shop.example", "--checkout-jwt",
                                  os.path.join(work, "inst.json")]),
           ("ap2 sign, bad ttl", ["ap2", "sign", "visa", "--vm", "v", "--origin", "https://shop.example", "--checkout-jwt",
                                  os.path.join(work, "co.jwt"), "--ttl", "2h"]),
           ("wba, no sub", ["wba"]), ("wba init, no terminal", ["wba", "init", "--agent", "https://a.example"]),
           ("wba init, bad agent", ["wba", "init", "--agent", "http://a.example"]), ("wba on, no terminal", ["wba", "on"]),
           ("wba status, no vault", ["wba", "status"]), ("wba directory --days", ["wba", "directory", "--days", "5"]),
           ("wba directory --headers bad days", ["wba", "directory", "--headers", "--days", "99"]),
           ("wba sign, bad url", ["wba", "sign", "ftp://a.example"]), ("wba sign, no vault", ["wba", "sign", "https://a.example/x"]),
           ("merchant-rules, no site", ["merchant-rules"]), ("merchant-rules, bad site", ["merchant-rules", "shop.example"]),
           ("merchant-rules, loopback", ["merchant-rules", "http://127.0.0.1:9"]),
           ("merchant-rules, loopback json", ["merchant-rules", "http://127.0.0.1:9", "--json"]),
           ("merchant-rules, file and site", ["merchant-rules", "https://a.example", "--file", os.path.join(work, "a0.md")]),
           ("merchant-rules, bad ucp file", ["merchant-rules", "--ucp-file", os.path.join(work, "u4.json")])]
    open(os.path.join(work, "inst.json"), "w").write('{"id": "i"}')
    open(os.path.join(work, "co.jwt"), "w").write("eyJhbGciOiJFUzI1NiJ9.eyJ4IjoxfQ.c2ln\n")
    for label, argv in pay:
        runs.append((label, argv, base, ""))
    for i, t in enumerate(AGENTS_CASES):
        open(os.path.join(work, f"a{i}.md"), "w").write(t)
        for fmt in ([], ["--json"]):
            runs.append((f"merchant-rules --file a{i} {fmt}", ["merchant-rules", "--file", os.path.join(work, f"a{i}.md")] + fmt,
                         base, ""))
    for i, t in enumerate(UCP_CASES):
        open(os.path.join(work, f"u{i}.json"), "w").write(t)
        runs.append((f"merchant-rules --ucp-file u{i}", ["merchant-rules", "--file", os.path.join(work, "a2.md"), "--ucp-file",
                                                          os.path.join(work, f"u{i}.json"), "--json"], base, ""))
    # An empty vault (made, never unlocked): the commands that need it unlocked, or a terminal.
    return runs


def run_static(tree, binpath, work):
    out = {}
    os.makedirs(work, exist_ok=True)
    for label, argv, extra, stdin in static_runs(tree, binpath, work):
        t0 = time.time()
        r = subprocess.run([binpath] + argv, capture_output=True, text=True, input=stdin, timeout=60,
                           env=dict(os.environ, HOME=os.path.join(work, "home"), **extra))
        rec = {"argv": argv, "rc": r.returncode, "out": r.stdout, "err": r.stderr}
        out[label] = Norm(tree, binpath, work).at(t0, rec)
    return out


# --- cli: the Shop rail's Python ------------------------------------------------------------------------------------
SHOP_STANDIN = """#!/bin/sh
# A stand-in for Shopify's shop CLI (status and login only): answers from $SHOP_STANDIN_MODE.
case "$SHOP_STANDIN_MODE:$1:$2" in
  in:account:) echo '{"ok": true, "data": {"signed_in": true, "email": "never-print@example.com"}}' ;;
  out:account:) echo '{"ok": false, "error": {"code": "auth_required"}}' ;;
  odd:account:) echo 'not json' ;;
  *:account:login) echo '{"ok": true, "data": {"pending": {"verification_uri_complete": "https://shop.app/device?code=ABCD-1234", "user_code": "ABCD-1234"}}}' ;;
  *) echo '{"ok": false}'; exit 3 ;;
esac
"""
SECRETS_STANDIN = """#!/bin/sh
# A stand-in for `metacomputer secrets ...`: what it was given, and a fixed answer.
printf '%s\\n' "$*" >> "$STANDIN_LOG"
cat >> "$STANDIN_LOG"
echo '{"ok": true, "outcome": "completed", "total": "USD 1.00"}'
"""


def shop_program(tree):
    for p in ("payments/shop/shop.py", "lib/shop.py"):
        if os.path.isfile(os.path.join(tree, p)):
            return os.path.join(tree, p)
    raise SystemExit(f"{tree}: no Shop program")


def run_cli(tree, binpath, work):
    out = {}
    os.makedirs(work, exist_ok=True)
    prog = shop_program(tree)
    shop = os.path.join(work, "shop")
    open(shop, "w").write(SHOP_STANDIN)
    os.chmod(shop, 0o755)
    sec = os.path.join(work, "mc")
    open(sec, "w").write(SECRETS_STANDIN)
    os.chmod(sec, 0o755)
    inst = os.path.join(work, "inst.json")
    open(inst, "w").write('{"id": "instrument-a"}')
    log = os.path.join(work, "standin.log")
    home = os.path.join(work, "home")
    os.makedirs(home, exist_ok=True)
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "LANG": "en_US.UTF-8", "MCOMP_SHOP_CLI": shop, "MCOMP_SELF": sec,
           "STANDIN_LOG": log}
    cases = [("help", ["--help"], {}), ("no sub", [], {}), ("bad sub", ["x"], {}),
             ("status help", ["status", "--help"], {}), ("login help", ["login", "--help"], {}),
             ("complete help", ["complete", "--help"], {}), ("card help", ["card", "--help"], {}),
             ("status in", ["status"], {"SHOP_STANDIN_MODE": "in"}), ("status in json", ["status", "--json"], {"SHOP_STANDIN_MODE": "in"}),
             ("status out", ["status"], {"SHOP_STANDIN_MODE": "out"}), ("status odd", ["status", "--json"], {"SHOP_STANDIN_MODE": "odd"}),
             ("status none", ["status", "--json"], {"MCOMP_SHOP_CLI": ""}),
             ("login", ["login", "--wait", "0"], {"SHOP_STANDIN_MODE": "in"}),
             ("login wait bad", ["login", "--wait", "500"], {}),
             ("complete", ["complete", "gid://shopify/Checkout/1?key=k", "--shop", "a-store.example", "--instrument", "@" + inst,
                           "--account", "myshop"], {"MCOMP_VM_NAME": "pvm"}),
             ("complete stdin", ["complete", "gid://shopify/Checkout/2", "--shop", "a-store.example", "--instrument", "-"], {}),
             ("complete bad shop", ["complete", "c1", "--shop", "A_B", "--instrument", "-"], {}),
             ("complete bad checkout", ["complete", "c 1", "--shop", "a.example", "--instrument", "-"], {}),
             ("complete inline instrument", ["complete", "c1", "--shop", "a.example", "--instrument", '{"id":1}'], {}),
             ("complete bad account", ["complete", "c1", "--shop", "a.example", "--instrument", "-", "--account", "a/b"], {}),
             ("card", ["card", "mycard", "--spend-request", "spend_12345678", "--wait", "5"], {}),
             ("card bad", ["card", "my card", "--spend-request", "x"], {}),
             ("parse-only complete", ["complete", "c1", "--shop", "a.example", "--instrument", "-"], {"MCOMP_PARSE_ONLY": "1"})]
    for label, argv, extra in cases:
        if os.path.exists(log):
            os.remove(log)
        t0 = time.time()
        r = subprocess.run([sys.executable, prog] + argv, capture_output=True, text=True, timeout=60,
                           input='{"id": "instrument-b"}', env=dict(env, **extra))
        rec = {"argv": argv, "rc": r.returncode, "out": r.stdout, "err": r.stderr,
               "standin": open(log).read() if os.path.exists(log) else ""}
        out[label] = Norm(tree, binpath, work).at(t0, rec)
    # `metacomputer help shop` and its subcommands (bin/metacomputer runs the rail's program for them).
    for label, argv in (("mc help shop", ["help", "shop"]), ("mc help shop complete", ["help", "shop", "complete"]),
                        ("mc shop --help", ["shop", "--help"]), ("mc shop complete --help", ["shop", "complete", "--help"]),
                        ("mc shop card --help", ["shop", "card", "--help"]), ("mc shop status --help", ["shop", "status", "--help"]),
                        ("mc help secrets", ["help", "secrets"])):
        t0 = time.time()
        r = subprocess.run([os.path.join(tree, "bin", "metacomputer")] + argv, capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, HOME=home, MCOMP_SESSIONS_DIR=os.path.join(work, "sessions")),
                           stdin=subprocess.DEVNULL)
        out[label] = Norm(tree, binpath, work).at(t0, {"argv": argv, "rc": r.returncode, "out": r.stdout, "err": r.stderr})
    return out


# --- scenario: tests/test_vault_payments.py, recorded ----------------------------------------------------------------
def record(tree, binpath, outfile):
    """(In a child process.) Runs TREE's tests/test_vault_payments.py against BIN, recording what parity compares."""
    sys.path.insert(0, os.path.join(tree, "tests"))
    os.environ["MCOMP_VAULT_TEST_BIN"] = binpath
    import test_secrets as ts
    import test_vault_payments as tvp
    rec = {"runs": [], "ptys": [], "files": {}, "checks": []}
    local = threading.local()
    real_run, real_popen, real_rmtree = subprocess.run, subprocess.Popen, shutil.rmtree
    lock = threading.Lock()

    def ours(argv):
        a = [str(x) for x in (argv if isinstance(argv, (list, tuple)) else [argv])]
        return any(x == binpath or x.endswith("shop.py") or x.endswith("/mc-self") for x in a)

    def text(v):
        return v.decode(errors="replace") if isinstance(v, bytes) else v

    def run(*a, **k):
        local.inner = True
        t0 = time.time()
        try:
            r = real_run(*a, **k)
        finally:
            local.inner = False
        argv = a[0] if a else k.get("args")
        if ours(argv):
            with lock:
                rec["runs"].append({"argv": [str(x) for x in argv], "input": text(k.get("input")), "rc": r.returncode,
                                    "out": text(r.stdout), "err": text(r.stderr), "t0": t0})
        return r

    class Popen(real_popen):
        def __init__(self, args, *a, **k):
            super().__init__(args, *a, **k)
            self._rec = None
            if ours(args) and not getattr(local, "inner", False):
                self._rec = {"argv": [str(x) for x in args], "bg": True, "t0": time.time()}
                with lock:
                    rec["runs"].append(self._rec)

        def communicate(self, *a, **k):
            o, e = super().communicate(*a, **k)
            if self._rec is not None:
                self._rec.update({"rc": self.returncode, "out": text(o), "err": text(e)})
            return o, e

    real_init = ts.Pty.__init__

    def pty_init(self, argv, env):
        t0 = time.time()
        real_init(self, argv, env)
        with lock:
            rec["ptys"].append((list(argv), self, t0))

    def rmtree(path, *a, **k):
        p = str(path)
        if re.search(r"/tmp/mcvp-", p) and os.path.isdir(os.path.join(p, "v")):
            for rel in ("v/audit.jsonl", "stub/calls.jsonl", "shopdata/calls.jsonl"):
                f = os.path.join(p, rel)
                if os.path.isfile(f):
                    rec["files"][rel] = open(f, encoding="utf-8", errors="replace").read()
            rec["files"]["v/ (names)"] = sorted(os.listdir(os.path.join(p, "v")))
        return real_rmtree(path, *a, **k)

    real_check = ts.check

    def check(name, cond, detail=""):
        rec["checks"].append([name, bool(cond)])
        return real_check(name, cond, detail)

    subprocess.run, subprocess.Popen, shutil.rmtree = run, Popen, rmtree
    ts.Pty.__init__ = pty_init
    ts.check = tvp.check = check
    try:
        rc = tvp.main()
    finally:
        subprocess.run, subprocess.Popen, shutil.rmtree = real_run, real_popen, real_rmtree
    rec["rc"] = rc
    rec["ptys"] = [{"argv": a, "out": p.buf.decode(errors="replace"), "t0": t0} for a, p, t0 in rec["ptys"]]
    with open(outfile, "w") as f:
        json.dump(rec, f)
    return 0


def run_scenario(tree, binpath, work, n, reuse=False):
    out = os.path.join(work, f"scenario-{n}.json")
    log = os.path.join(work, f"scenario-{n}.log")
    if reuse and os.path.exists(out):
        return digest(tree, binpath, json.load(open(out)))
    with open(log, "w") as lf:
        r = subprocess.run([sys.executable, os.path.abspath(__file__), "_record", tree, binpath, out], stdout=lf,
                           stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=tree,
                           env=dict(os.environ, MCOMP_SESSIONS_DIR=os.path.join(work, f"sessions-{n}")), timeout=3600)
    if r.returncode != 0 or not os.path.exists(out):
        raise SystemExit(f"the scenario didn't run through ({tree}; its log: {log})")
    return digest(tree, binpath, json.load(open(out)))


def digest(tree, binpath, raw):
    """A recorded scenario as parity compares it: its keys, mandates and signatures checked first (Norm.learn), then
    every output, the unlock terminal, the files and the audit log (parsed) normalised with one numbering for the run.
    Order is kept everywhere."""
    norm = Norm(tree, binpath)
    outs = [(x.get("argv") or [], x.get(k) or "") for x in raw["runs"] for k in ("out", "err")]
    outs += [(p.get("argv") or [], p.get("out") or "") for p in raw["ptys"]]
    norm.learn(outs)
    def each(xs):           # each run or terminal from its own start (a recording without starts: no run)
        return [norm.at(x.get("t0"), {k: y for k, y in x.items() if k != "t0"}) for x in xs]

    def no_echo(ptys):      # the terminal's echo of a Ctrl-C the scenario sends races an unlock's own end: not compared
        return [dict(p, out=p.get("out", "").replace("^C", "")) for p in ptys]
    d = {"rc": raw["rc"], "checks": norm(raw["checks"]), "runs": each(raw["runs"]), "ptys": each(no_echo(raw["ptys"])),
         "files": norm(raw["files"]),
         "audit": [norm(json.loads(ln)) for ln in raw["files"].get("v/audit.jsonl", "").splitlines() if ln.strip()]}
    if isinstance(d["files"].get("v/ (names)"), list):    # the vault folder's names, sorted: by the random ones, too
        d["files"]["v/ (names)"] = sorted(d["files"]["v/ (names)"])
    d["mandates"] = norm.mandates
    d["verified"] = norm.report
    return d


# --- comparing -----------------------------------------------------------------------------------------------------
def split_lines(v):
    """Text with line breaks as its lines (so a difference shows as the lines that differ)."""
    if isinstance(v, str) and "\n" in v:
        return v.split("\n")
    if isinstance(v, list):
        return [split_lines(x) for x in v]
    if isinstance(v, dict):
        return {k: split_lines(x) for k, x in v.items()}
    return v


def lines_of(v):
    return json.dumps(split_lines(v), indent=1, sort_keys=True, ensure_ascii=False).splitlines()


def compare(name, a, b, report):
    if a == b:
        report.append(f"same: {name}")
        return True
    diff = list(difflib.unified_diff(lines_of(a), lines_of(b), "old", "new", n=2, lineterm=""))
    report.append(f"DIFFERENT: {name} ({len(diff)} diff lines)")
    report.extend("    " + d for d in diff[:200])
    return False


# --- the harness's own checks --------------------------------------------------------------------------------------
def ed25519_sign(seed, msg):
    """For the self-test's own signatures only (RFC 8032 5.1.6)."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)

    def enc(p):
        return (p[1] | ((p[0] & 1) << 255)).to_bytes(32, "little")
    pub = enc(_ed_mul(a, _EB))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _EL
    rb = enc(_ed_mul(r, _EB))
    k = int.from_bytes(hashlib.sha512(rb + pub + msg).digest(), "little") % _EL
    return pub, rb + ((r + k * a) % _EL).to_bytes(32, "little")


def _test_mandate(d, k, salt, checkout_hash=None, sign_with=None, stray_digest=False):
    """A checkout mandate as the vault makes one (an SD-JWT, ES256, a disclosure carrying the checkout JWT and one the
    delegate payload), signed with the P-256 key d and nonce k: for the self-test."""
    cjwt = b64u(b'{"alg":"ES256"}') + "." + b64u(b'{"id":"co-1","merchant":{"website":"http://127.0.0.1:50298"}}') + ".c2ln"
    chash = checkout_hash or b64u(hashlib.sha256(cjwt.encode()).digest())
    d1 = b64u(json.dumps([b64u(salt[:16]), "checkout_jwt", cjwt], separators=(",", ":")).encode())
    elem = {"_sd": [b64u(hashlib.sha256(d1.encode()).digest())] + (["A" * 43] if stray_digest else []),
            "checkout_hash": chash, "exp": 1700000900, "iat": 1700000000, "vct": "mandate.checkout.1"}
    d2 = b64u(json.dumps([b64u(salt[16:32]), elem], separators=(",", ":"), sort_keys=True).encode())
    x, y = es256_public(d)
    jwk = {"crv": "P-256", "kty": "EC", "x": b64u(x), "y": b64u(y)}
    head = b64u(json.dumps({"alg": "ES256", "kid": thumbprint(jwk)}, separators=(",", ":"), sort_keys=True).encode())
    body = b64u(json.dumps({"_sd_alg": "sha-256", "delegate_payload": [{"...": b64u(hashlib.sha256(d2.encode()).digest())}]},
                           separators=(",", ":"), sort_keys=True).encode())
    sig = es256_sign(sign_with or d, (head + "." + body).encode(), k)
    key_out = json.dumps(dict(jwk, kid=thumbprint(jwk), alg="ES256", ok=True, status="ok", use="sig"), sort_keys=True,
                         separators=(",", ":"))
    return [(["ap2", "key", "--json"], key_out),
            (["ap2", "sign"], json.dumps({"checkout_hash": chash, "checkout_mandate": f"{head}.{body}.{b64u(sig)}~{d1}~{d2}~",
                                          "ok": True}, sort_keys=True, indent=2))]


def _test_wba(seed, created, nonce, tamper=False):
    """`wba directory --headers` and `wba sign URL` as the vault answers them, signed with the Ed25519 key seed."""
    pub, _ = ed25519_sign(seed, b"")
    x = b64u(pub)
    kid = thumbprint({"crv": "Ed25519", "kty": "OKP", "x": x})
    params = f'("@authority" "signature-agent");created={created};keyid="{kid}";alg="ed25519";expires={created + 60};' \
             f'nonce="{nonce}";tag="web-bot-auth"'
    base = '"@authority": shop.example\n"signature-agent": "https://agent.example"\n"@signature-params": ' + params
    _, sig = ed25519_sign(seed, base.encode())
    if tamper:
        sig = sig[:-1] + bytes([sig[-1] ^ 1])
    directory = {"agent": "https://agent.example", "directory": {"keys": [{"crv": "Ed25519", "kty": "OKP", "x": x}]},
                 "keyid": kid, "ok": True, "status": "ok", "url": "https://agent.example/.well-known/x"}
    signed = {"headers": {"Signature": "sig1=:" + base64.b64encode(sig).decode() + ":", "Signature-Agent": '"https://agent.example"',
                          "Signature-Input": "sig1=" + params}, "keyid": kid, "ok": True, "origin": "https://shop.example",
              "status": "ok", "valid_s": 60}
    return [(["wba", "directory"], json.dumps(directory, indent=2, sort_keys=True)),
            (["wba", "sign", "https://shop.example/x"], json.dumps(signed, indent=2, sort_keys=True))]


def _as_compared(outputs):
    """Outputs as one run's digest compares them: (the outputs normalised, the mandates, the report)."""
    n = Norm()
    n.learn(outputs)
    return n([t for _a, t in outputs]), n.mandates, n.report


def self_test():
    """The harness's own checks, no build needed: [(what, passed)]. What the payments audit found its earlier masks
    erased now compares different; what only differs run to run compares the same; signatures are verified."""
    out = []

    def t(name, ok):
        out.append((name, bool(ok)))
    # the verifiers on published vectors: RFC 6979 A.2.5 (P-256, SHA-256, "sample"), RFC 8032 7.1 tests 1 and 2
    ux = bytes.fromhex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6")
    uy = bytes.fromhex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
    rs = bytes.fromhex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
                       "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
    t("ES256 verifies RFC 6979's P-256 vector, and refuses it with the message or a signature byte changed",
      es256_verify(ux, uy, b"sample", rs) and not es256_verify(ux, uy, b"samplf", rs)
      and not es256_verify(ux, uy, b"sample", rs[:-1] + bytes([rs[-1] ^ 1])))
    t("ES256's key and signer here agree with RFC 6979's (its private key gives its public key)",
      es256_public(0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721) == (ux, uy))
    v1 = (bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), b"",
          bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"))
    v2 = (bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"), bytes.fromhex("72"),
          bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"))
    t("Ed25519 verifies RFC 8032's tests 1 and 2, and refuses test 2 with its message or a signature byte changed",
      ed25519_verify(*v1) and ed25519_verify(*v2) and not ed25519_verify(v2[0], b"\x73", v2[2])
      and not ed25519_verify(v2[0], v2[1], v2[2][:-1] + bytes([v2[2][-1] ^ 1])))
    t("Ed25519's signer here makes RFC 8032 test 1's signature",
      ed25519_sign(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), b"") == (v1[0], v1[2]))
    # what must compare different: the audit's four pairs, and more of the same kind
    m = masker("/fake/tree", "/fake/bin/vault")
    diff = [("an amount in a JSON text (100000000, 900000000)", '{"amount":100000000}', '{"amount":900000000}'),
            ("an amount in a sentence (10000000, 90000000)", "charged 10000000", "charged 90000000"),
            ("a long field name (43 a's, 43 b's)", {"a" * 43: 1}, {"b" * 43: 1}),
            ("a duration the vault sets (valid_s 60, 86400)", {"valid_s": 60}, {"valid_s": 86400}),
            ("a test card number in a stand-in's log", '"value": "4242424242424242"', '"value": "4000056655665556"'),
            ("a 64-digit hex value that isn't the audit chain's", '"sha256":"' + "a" * 64 + '"', '"sha256":"' + "b" * 64 + '"'),
            ("records in another order (two purchases a lock ended)",
             [{"op": "pay_end", "outcome": "locked", "name": "a"}, {"op": "pay_end", "outcome": "locked", "name": "b"}],
             [{"op": "pay_end", "outcome": "locked", "name": "b"}, {"op": "pay_end", "outcome": "locked", "name": "a"}]),
            ("one purchase id where the other run has two", "purchase aaaaaaaa then purchase bbbbbbbb",
             "purchase cccccccc then purchase cccccccc"),
            ("two ports where the other run has one", "http://127.0.0.1:50001 and 127.0.0.1:50002",
             "http://127.0.0.1:60001 and 127.0.0.1:60001"),
            ("a lifetime of 600 s and one of 86,400 s (expires_in_s)", {"expires_in_s": 600}, {"expires_in_s": 86400}),
            ("...in a command's JSON output", '{"expires_in_s":599,"ok":true}', '{"expires_in_s":86399,"ok":true}'),
            ("...and 600 s against 590 s", {"expires_in_s": 600}, {"expires_in_s": 590}),
            ("an audit record's expiry 600 s and 86,400 s after its own time",
             {"ts": "2026-12-01T22:00:00.250000Z", "until": "2026-12-01T17:10:00-05:00"},
             {"ts": "2026-12-01T22:00:00.250000Z", "until": "2026-12-02T17:00:00-05:00"}),
            ("an expiry 10 minutes and one a day after a record's own time, in a command's JSON output",
             '{"ts":"2026-12-01T22:00:00Z","until":"2026-12-01T22:10:00Z","ok":true}\n',
             '{"ts":"2026-12-01T22:00:00Z","until":"2026-12-02T22:00:00Z","ok":true}\n'),
            ("...in a JSON line in a terminal's text",
             'unlocked\r\n  {"ts":"2026-12-01T22:00:00Z","expires":"2026-12-01T22:10:00Z"}\r\nlocked\r\n',
             'unlocked\r\n  {"ts":"2026-12-01T22:00:00Z","expires":"2026-12-02T22:00:00Z"}\r\nlocked\r\n'),
            ("a terminal's minutes left: 5 against 25", "request 1d0d3bc8 (5 min left)", "request 1d0d3bc8 (25 min left)"),
            ("a terminal's seconds left: 30 against 590", "code 30 s left", "code 590 s left"),
            ("a purchase key given back with its last 24 characters changed, against the one the vault gave",
             ['{"purchase_id":"' + "5e288959" + "a" * 24 + '"}', ["pay", "--purchase", "5e288959" + "a" * 24, "--done"]],
             ['{"purchase_id":"' + "5e288959" + "a" * 24 + '"}', ["pay", "--purchase", "5e288959" + "b" * 24, "--done"]])]
    for name, a, b in diff:
        t(f"{name} compares DIFFERENT", m(a) != m(b))
    same = [("a record's process id and measured seconds", {"requester": {"client_pid": 10588}, "expires_in_s": 599},
             {"requester": {"client_pid": 98707}, "expires_in_s": 598}),
            ("a lifetime measured a moment later (599 s, 591 s)", {"expires_in_s": 599}, {"expires_in_s": 591}),
            ("a command's JSON output: its record's time and expiry both a moment later",
             '{"ts":"2026-12-01T22:00:00.100Z","until":"2026-12-01T22:10:00Z"}\n', '{"ts":"2026-12-01T22:03:00.900Z","until":"2026-12-01T22:13:00Z"}\n'),
            ("a terminal's minutes and seconds left, a moment later (30 and 29 min, 600 and 595 s)",
             "(30 min left) 600 s left", "(29 min left) 595 s left"),
            ("an audit sink's signing key, made at random when it's added",
             "Its signing key (shown once; `audit-sink show s --key` shows it again):\r\n    AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\r\n",
             "Its signing key (shown once; `audit-sink show s --key` shows it again):\r\n    AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\r\n"),
            ("an audit record's expiry, its own time a moment later",
             {"ts": "2026-12-01T22:00:00.100000Z", "until": "2026-12-01T17:30:00-05:00"},
             {"ts": "2026-12-01T22:00:00.900000Z", "until": "2026-12-01T17:30:00-05:00"}),
            ("a purchase key (a new one every run), given back as it was given",
             ['{"purchase_id":"' + "5e288959" + "a" * 24 + '"}', ["pay", "--purchase", "5e288959" + "a" * 24, "--done"]],
             ['{"purchase_id":"' + "9cb9bac9" + "c" * 24 + '"}', ["pay", "--purchase", "9cb9bac9" + "c" * 24, "--done"]])]
    for name, a, b in same:
        t(f"{name}, different on every run: the same", m(a) == m(b))
    # times: complete JSON documents (pretty-printed too) parsed first; every absolute time compared from its run's start
    # (rounded to 10 s), and in a record with no time of its own outside a run, from its earliest time
    def ma(anchor, v):
        return Norm().at(datetime.datetime.fromisoformat(anchor.replace("Z", "+00:00")).timestamp(), v)
    pretty = lambda until: json.dumps({"ts": "2026-12-01T22:00:00Z", "until": until, "ok": True}, indent=2) + "\n"
    timed_diff = [
        ("a pretty-printed record's expiry 10 minutes and one a day after its time",
         lambda: m(pretty("2026-12-01T22:10:00Z")), lambda: m(pretty("2026-12-02T22:00:00Z"))),
        ("a file's record (no time of its own): since and expires 10 minutes and a day apart",
         lambda: m({"since": "2026-12-01T22:00:00Z", "expires": "2026-12-01T22:10:00Z"}),
         lambda: m({"since": "2026-12-01T22:00:00Z", "expires": "2026-12-02T22:00:00Z"})),
        ("a run's longest_until 10 minutes against a day on, its expires_in_s the same",
         lambda: ma("2026-12-01T22:00:00Z", '{"longest_until":"2026-12-01T22:10:00Z","expires_in_s":600}\n'),
         lambda: ma("2026-12-01T22:00:00Z", '{"longest_until":"2026-12-02T22:00:00Z","expires_in_s":600}\n')),
        ("a run's text naming an end 10 minutes against a day after the run started",
         lambda: ma("2026-12-01T22:00:00Z", "unlocked until 2026-12-01T22:10:00Z"),
         lambda: ma("2026-12-01T22:00:00Z", "unlocked until 2026-12-02T22:00:00Z"))]
    timed_diff += [
        ("a run's longest_until 10 s against 60 s ahead, its expires_in_s the same (inside the event window)",
         lambda: ma("2026-12-02T12:00:00Z", '{"longest_until":"2026-12-02T12:00:10Z","expires_in_s":10}\n'),
         lambda: ma("2026-12-02T12:00:00Z", '{"longest_until":"2026-12-02T12:01:00Z","expires_in_s":10}\n')),
        ("a run's expiry a day ago against 30 s ahead (expired against still valid)",
         lambda: ma("2026-12-02T12:00:00Z", '{"expires":"2026-12-01T12:00:00Z"}\n'),
         lambda: ma("2026-12-02T12:00:00Z", '{"expires":"2026-12-02T12:00:30Z"}\n'))]
    timed_diff += [
        ("a run's text naming an end a day before against 30 s after the run started",
         lambda: ma("2026-12-02T12:00:00Z", "unlocked until 2026-12-01T12:00:00Z"),
         lambda: ma("2026-12-02T12:00:00Z", "unlocked until 2026-12-02T12:00:30Z")),
        ("a standalone expiry (no run, no record time) days apart",
         lambda: m({"expires": "2026-12-01T12:00:00Z"}), lambda: m({"expires": "2026-12-05T12:00:00Z"})),
        ("a run's expiry 4 s before against 4 s after its start (expired against still valid)",
         lambda: ma("2026-12-02T12:00:00Z", '{"expires":"2026-12-02T11:59:56Z"}\n'),
         lambda: ma("2026-12-02T12:00:00Z", '{"expires":"2026-12-02T12:00:04Z"}\n'))]
    timed_diff += [
        ("a file's JSON text: an expiry days apart (no run, no record time)",
         lambda: m('{"expires":"2026-12-01T12:00:00Z"}\n'), lambda: m('{"expires":"2026-12-05T12:00:00Z"}\n')),
        ("a record's deadline 10 minutes and a day after its time (a field that isn't a named expiry)",
         lambda: m({"ts": "2026-12-01T22:00:00Z", "deadline": "2026-12-01T22:10:00Z"}),
         lambda: m({"ts": "2026-12-01T22:00:00Z", "deadline": "2026-12-02T22:00:00Z"})),
        ("a record's expiry 10 minutes against a day before its created time",
         lambda: m({"created": "2026-12-01T22:10:00Z", "expires": "2026-12-01T22:00:00Z"}),
         lambda: m({"created": "2026-12-02T22:00:00Z", "expires": "2026-12-01T22:00:00Z"})),
        ("...and against one at its created time",
         lambda: m({"created": "2026-12-01T22:10:00Z", "expires": "2026-12-01T22:00:00Z"}),
         lambda: m({"created": "2026-12-01T22:00:00Z", "expires": "2026-12-01T22:00:00Z"})),
        ("a run's zone-less expiry days apart",
         lambda: ma("2026-12-01T22:00:00Z", {"expires": "2026-12-01T22:10:00"}), lambda: ma("2026-12-01T22:00:00Z", {"expires": "2026-12-05T22:10:00"})),
        ("a text time with no run, days apart", lambda: m("unlocked until 2026-12-01T12:00:00Z"), lambda: m("unlocked until 2026-12-05T12:00:00Z")),
        ("a signature's expires before its created, the expiry 60 s against 100,000,060 s on",
         lambda: m('sig1=("@authority");expires=1796177146;created=1796177086;keyid="k"'),
         lambda: m('sig1=("@authority");expires=1896177146;created=1796177086;keyid="k"')),
        ("a lifetime 9 s past against none left", lambda: m({"expires_in_s": -9}), lambda: m({"expires_in_s": 0}))]
    timed_diff += [
        ("a run's zone-less time the same day, 12:10:00 against 23:59:59",
         lambda: ma("2026-12-01T12:00:00Z", "until 2026-12-01T12:10:00"), lambda: ma("2026-12-01T12:00:00Z", "until 2026-12-01T23:59:59")),
        ("a time with its zone outside a run, the same day, 12:10:00 against 23:59:59",
         lambda: m("until 2026-12-01T12:10:00Z"), lambda: m("until 2026-12-01T23:59:59Z")),
        ("a zone-less time outside a run, the same day, 12:10:00 against 23:59:59",
         lambda: m("until 2026-12-01T12:10:00"), lambda: m("until 2026-12-01T23:59:59")),
        ("a lower-case timestamp (t, z), the same day, 12:10:00 against 23:59:59",
         lambda: m("until 2026-12-01t12:10:00z"), lambda: m("until 2026-12-01t23:59:59z")),
        ("a date and a time with a space between, the same day, 12:10:00 against 23:59:59",
         lambda: m("until 2026-12-01 12:10:00"), lambda: m("until 2026-12-01 23:59:59"))]
    for name, a, b in timed_diff:
        t(f"{name} compares DIFFERENT", a() != b())
    timed_same = [
        ("a signature's lifetime (60 s) from two runs, its parameters JSON-escaped with a bare word, a boolean and a key "
         "with an underscore between created and expires",
         lambda: m('{"Signature-Input":"sig1=(\\"@authority\\");created=1796177086;keyid=\\"k\\";tag=web_bot;is_ok=true;expires=1796177146"}\n'),
         lambda: m('{"Signature-Input":"sig1=(\\"@authority\\");created=1796180000;keyid=\\"k\\";tag=web_bot;is_ok=true;expires=1796180060"}\n')),
        ("the same signature lifetime in plain text with JSON-escaped quotes (not a JSON document)",
         lambda: m('log: sig1=(\\"@authority\\");created=1796177086;keyid=\\"k\\";tag=web_bot;is_ok=true;expires=1796177146 sent'),
         lambda: m('log: sig1=(\\"@authority\\");created=1796180000;keyid=\\"k\\";tag=web_bot;is_ok=true;expires=1796180060 sent')),
        ("the same signature lifetime in plain text",
         lambda: m('sig1=("@authority");created=1796177086;keyid="k";tag=web_bot;is_ok=true;expires=1796177146'),
         lambda: m('sig1=("@authority");created=1796180000;keyid="k";tag=web_bot;is_ok=true;expires=1796180060')),
        ("times (each its run's start), a clock, a pid, a purchase, a request, a port, a temporary folder",
         lambda: ma("2026-12-02T03:02:38Z", "2026-12-01T22:02:38-05:00 21:02:40  purchase 5e288959 (pid 7056) request 1d0d3bc8 http://127.0.0.1:50298 /tmp/mcvp-s6r17eps/v"),
         lambda: ma("2026-12-02T03:00:24Z", "2026-12-01T22:00:24-05:00 21:00:26  purchase 9cb9bac9 (pid 95733) request fab6fe85 http://127.0.0.1:65096 /tmp/mcvp-zvccwhq0/v")),
        ("two runs an hour apart, each naming an end 10 minutes after it started",
         lambda: ma("2026-12-01T22:00:00.300Z", '{"since":"2026-12-01T22:00:00Z","expires":"2026-12-01T22:10:00Z"}\n'),
         lambda: ma("2026-12-01T23:00:00.700Z", '{"since":"2026-12-01T23:00:01Z","expires":"2026-12-01T23:10:01Z"}\n')),
        ("a pretty-printed record and the same on one line",
         lambda: m(pretty("2026-12-01T22:10:00Z")), lambda: m(json.dumps({"ts": "2026-12-01T22:00:00Z", "until": "2026-12-01T22:10:00Z", "ok": True}) + "\n"))]
    timed_same += [
        ("a signature made at another time, the same 60 s lifetime, expires first",
         lambda: m('sig1=("@authority");expires=1796177146;created=1796177086;keyid="k"'),
         lambda: m('sig1=("@authority");expires=1796177999;created=1796177939;keyid="k"'))]
    for name, a, b in timed_same:
        t(f"{name}: the same", a() == b())
    # mandates: verified, then compared decoded (two signings of one checkout are the same; anything else isn't)
    d, d2 = 0x51A7E1D5C0FFEE, 0xBADC0DE
    salt1, salt2 = bytes(range(32)), bytes(range(100, 132))
    a = _as_compared(_test_mandate(d, 11, salt1))
    b = _as_compared(_test_mandate(d, 13, salt2))
    t("a mandate signed twice (another nonce, other salts): verified both times, the same",
      a == b and a[2]["mandate signatures verified"] == 1 and not a[2]["unverified"])
    c = _as_compared(_test_mandate(d, 13, salt2, checkout_hash="b" * 43))
    t("the audit's pair: a mandate whose checkout hash differs (b*43, not the checkout JWT's) compares DIFFERENT",
      c[1] != a[1] and c[0] != a[0])
    e = _as_compared(_test_mandate(d, 13, salt2, sign_with=d2))
    t("a mandate whose signature doesn't verify with the vault's key compares DIFFERENT, and is reported",
      e != a and e[2]["unverified"])
    f = _as_compared(_test_mandate(d, 13, salt2, stray_digest=True))
    t("a mandate naming a digest no disclosure has compares DIFFERENT, and is reported", f != a and f[2]["unverified"])
    # Web Bot Auth: verified, then created and expires compared as created plus seconds
    w1 = _as_compared(_test_wba(b"\x01" * 32, 1796177086, "Q" * 43))
    w2 = _as_compared(_test_wba(b"\x01" * 32, 1796176951, "R" * 43))
    w3 = _as_compared(_test_wba(b"\x01" * 32, 1796176951, "R" * 43, tamper=True))
    t("a Web Bot Auth signature made twice (another time, another nonce): verified both times, the same",
      w1 == w2 and w1[2]["web bot auth signatures verified"] == 1 and not w1[2]["unverified"])
    t("a Web Bot Auth signature that doesn't verify compares DIFFERENT, and is reported", w3 != w2 and w3[2]["unverified"])
    return out


def build(tree, out):
    r = subprocess.run([os.path.join(tree, "scripts", "build-vault.sh"), "--test", out], capture_output=True, text=True,
                       cwd=tree)
    if r.returncode != 0:
        raise SystemExit(f"{tree}: the test build failed:\n{r.stderr[-2000:]}")
    return out


def given_bin(src, out):
    """A build the caller gave (--old-bin/--new-bin), copied to `out` so both builds run under one name."""
    if not os.path.isfile(src):
        raise SystemExit(f"{src}: no such build")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    if os.path.realpath(src) != os.path.realpath(out):
        shutil.copy2(src, out)
    return out


def main(argv):
    if argv[:1] == ["_record"]:
        return record(*argv[1:4])
    ap = argparse.ArgumentParser(prog="tests/test_payments_parity.py")
    ap.add_argument("--old-ref")
    ap.add_argument("--old-tree")
    ap.add_argument("--new-tree", default=LAB)
    ap.add_argument("--old-bin")
    ap.add_argument("--new-bin")
    ap.add_argument("--keep")
    ap.add_argument("--twice", action="store_true")
    ap.add_argument("--parts", default="static,cli,scenario")
    ap.add_argument("--reuse", action="store_true", help="compare the scenarios --keep's folder recorded already")
    ap.add_argument("--self-test", action="store_true", help="only the harness's own checks (no build)")
    a = ap.parse_args(argv)
    st = self_test()
    for name, ok in st:
        if a.self_test or not ok:
            print(f"{'PASS' if ok else 'FAIL'}  self-test: {name}")
    if a.self_test or not all(ok for _n, ok in st):
        print(f"\nself-test: {sum(ok for _n, ok in st)}/{len(st)} passed")
        return 0 if all(ok for _n, ok in st) else 1
    if bool(a.old_ref) == bool(a.old_tree):
        ap.error("one of --old-ref REF or --old-tree DIR")
    work = a.keep or tempfile.mkdtemp(prefix="mcpp-")
    os.makedirs(work, exist_ok=True)
    old = a.old_tree
    if a.old_ref:
        old = os.path.join(work, "old-tree")
        os.makedirs(old, exist_ok=True)
        arch = subprocess.run(["git", "-C", LAB, "archive", a.old_ref], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", old], input=arch, check=True)
    new = a.new_tree
    # Each build under the same name, in a folder of its own (the unlock terminal names the program that asked).
    ob, nb = os.path.join(work, "old", "mcomp-vault-test"), os.path.join(work, "new", "mcomp-vault-test")
    # A build given with --old-bin/--new-bin is copied there too, so it runs under the same name as the other: the
    # program's name reaches the audit log (requester.client) and the unlock terminal, and isn't normalised away.
    old_bin = given_bin(a.old_bin, ob) if a.old_bin else (ob if a.reuse else build(old, ob))
    new_bin = given_bin(a.new_bin, nb) if a.new_bin else (nb if a.reuse else build(new, nb))
    parts = a.parts.split(",")
    report, same = [], True
    if "static" in parts:
        so = run_static(old, old_bin, os.path.join(work, "static-old"))
        sn = run_static(new, new_bin, os.path.join(work, "static-new"))
        report.append(f"static: {len(so)} runs old, {len(sn)} new")
        same &= compare("static: the run list", sorted(so), sorted(sn), report)
        for k in sorted(set(so) & set(sn)):
            same &= compare(f"static: {k}", so[k], sn[k], report)
    if "cli" in parts:
        co = run_cli(old, old_bin, os.path.join(work, "cli-old"))
        cn = run_cli(new, new_bin, os.path.join(work, "cli-new"))
        for k in sorted(set(co) | set(cn)):
            same &= compare(f"cli: {k}", co.get(k), cn.get(k), report)
    if "scenario" in parts:
        runs = []
        if a.twice:
            runs.append(("old (a second time)", run_scenario(old, old_bin, work, "old2", a.reuse)))
        ro = run_scenario(old, old_bin, work, "old", a.reuse)
        rn = run_scenario(new, new_bin, work, "new", a.reuse)
        pairs = [("old against old", runs[0][1], ro)] if runs else []
        pairs.append(("old against new", ro, rn))
        for label, x, y in pairs:
            report.append(f"scenario, {label}: {len(x['runs'])}/{len(y['runs'])} vault runs, {len(x['audit'])}/{len(y['audit'])} "
                          f"audit records, {len(x['mandates'])}/{len(y['mandates'])} mandates, "
                          f"{sum(c[1] for c in x['checks'])}/{len(x['checks'])} and {sum(c[1] for c in y['checks'])}/"
                          f"{len(y['checks'])} checks passed")
            report.append(f"scenario, {label}: verified: {x['verified']['mandate signatures verified']}/{x['verified']['mandates']} and "
                          f"{y['verified']['mandate signatures verified']}/{y['verified']['mandates']} mandate signatures, "
                          f"{x['verified']['web bot auth signatures verified']}/{x['verified']['web bot auth signatures']} and "
                          f"{y['verified']['web bot auth signatures verified']}/{y['verified']['web bot auth signatures']} "
                          "Web Bot Auth signatures")
            for k in ("rc", "checks", "runs", "ptys", "audit", "files", "mandates", "verified"):
                same &= compare(f"scenario, {label}: {k}", x[k], y[k], report)
    report.append("ALL THE SAME" if same else "DIFFERENCES FOUND")
    text = "\n".join(report) + "\n"
    open(os.path.join(work, "report.txt"), "w").write(text)
    print("\n".join(r for r in report if not r.startswith("    ")))
    print(f"(the report, with every difference: {os.path.join(work, 'report.txt')})")
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
