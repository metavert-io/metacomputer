"""Keys a site makes, hidden in what an agent reads (SECURITY.md, "Keys a site makes (capture)").

A site that creates a key inside the VM (an API key, an access key, a token, a signing or client secret, a connection
string) shows it on its page. Whatever reads that page back (a window's accessibility tree, a page read, a script's
result, the clipboard, the hub's own notes) would hand it to the agent, and into its transcript. The hub
(lib/mcp_hub.py, on_upstream) passes every message from the driver through mask_message, right after the card masks
(lib/cardmask.py) and before anything else sees it: each credential it finds is replaced by a handle,

    ⟦secret h7kq2mf: 40 chars, looks like an access key ID, https://console.example.com⟧

and the value stays in the hub's memory (CaptureState), for TTL_S seconds after it was last seen, bound to the
computer, the window and the site the read came from. `metacomputer secrets capture HANDLE --as NS/NAME` then has the
hub hand the value to the vault (vault/Capture.swift), which stores it under the owner's rules; the agent never holds
it.

What counts as a credential is data (lib/secret_formats.json), never code:
- known formats (patterns, anywhere in any text);
- a long, high-entropy string next to a label that names a key, secret, token or password (the same line or the two
  lines before it, an accessibility node whose name says so, or one of the two rows before it);
- on a capture rule's site (the vault's capture-sites.json) and inside a `secrets capture --begin` shield: every long,
  high-entropy string, known format or not.
It is a heuristic: a key in a format nobody listed, shown away from any label on a site no rule names, isn't caught
(`secrets capture --begin` first covers that). A value, once found, is hidden wherever it appears in that message and
in every later message from that computer while its handle lives.

Pixels can't be masked: while a handle (or a --begin shield) is live on a window, the hub withholds screenshots of
that window (and of the whole desktop), and the desktop recording's time range is blanked when it's saved
(lib/recording.py blank, from RUN_DIR/capture-shields.jsonl).

The action-log relay (lib/actionlog.py), a separate process, uses the stateless form (mask_value with no state):
the same detection, with a fixed mask and no handle.
"""
import collections
import json
import math
import os
import re
import secrets
import stat
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
FORMATS_FILE = os.path.join(HERE, "secret_formats.json")
OPEN, CLOSE = "⟦", "⟧"                    # a handle's brackets: never left in the VM's own text (neutral())
HANDLE_RE = re.compile(r"⟦secret (h[a-z2-7]{6}): [^⟦⟧\n]{1,300}⟧")
HANDLE_ID_RE = re.compile(r"^h[a-z2-7]{6}$")
MASK = "[secret hidden by metacomputer]"  # the stateless form (the action log): no handle, no value
TTL_S = 300                               # a handle lives this long after its value was last seen in a read
MAX_LIFE_S = 900                          # ...and never longer than this after it was made
MAX_HANDLES = 64                          # live handles per computer: past it, the oldest go first
PREROLL_S = 15                            # a handle found in a read: the key was on screen before the hub saw it
BEGIN_MAX_S = 1800                        # a --begin shield lasts at most this long (default BEGIN_DEFAULT_S)
BEGIN_DEFAULT_S = 600
MAX_NODES = 2_000_000                     # a message with more values isn't checked: it isn't passed on
MAX_VALUE = 8192                          # a value longer than this is never a handle's (masked all the same)
SHIELDS_FILE = "capture-shields.jsonl"    # in the computer's RUN_DIR: when screenshots were withheld (recordings)
SITES_FILE = "capture-sites.json"         # in the vault folder: the capture rules' sites (the vault writes it)
SHIELD_NOTE = ("metacomputer withheld the screenshot: a secret's handle is live on this window (or a `secrets capture "
               "--begin` shield is on), and pixels can't be masked. Read the window without a screenshot; the masked "
               "text has the handle. Screenshots come back once the handle has been captured or has expired.")
SHIELD_REFUSAL = ("Refused by the metacomputer hub: {what} while a secret's handle is live on {where} (or a `secrets "
                  "capture --begin` shield is on): pixels can't be masked. Read the window without a screenshot "
                  "(get_window_state with include_screenshot false); capture the handle with `metacomputer secrets "
                  "capture HANDLE --as NS/NAME`, or let it expire, and screenshots come back.")
RECORDING_NOTE = ("metacomputer stopped the driver's recording: a secret is on screen. Start a new one after the capture "
                  "(the desktop recording, `metacomputer record`, is blanked for that time instead).")
SECRET_NOTE = ("metacomputer hid {n} secret(s) in this result as handles (⟦secret h…⟧): the value stays in the hub. "
               "Store one with `metacomputer secrets capture HANDLE --as NS/NAME [--to DEST]`; never try to reveal it.")

# Fields whose values are the driver's own ids, opaque tokens it minted or names it chose: never masked as a guess (a
# known format or a value found elsewhere still is).
ID_KEYS = {"element_token", "snapshot_id", "tab_id", "target_id", "ref", "session", "capture_id", "window_id", "pid",
           "app_name", "bundle_id", "continuation", "role", "node", "frame", "mode", "status", "code", "tree_format",
           "coordinate_frame", "jsonrpc", "id", "type", "mimeType", "mime_type", "snapshot", "invalidated_snapshot_ids"}
CUE_KEYS = {"name", "label", "title", "description", "placeholder", "aria_label", "arialabel", "help", "role_description"}
VALUE_KEYS = {"value", "text", "content", "current_value", "valuetext", "value_text"}
SCREEN_KEYS = ("screenshot", "screenshot_base64", "image_base64", "png", "jpeg", "jpg", "webp", "thumbnail",
               "screenshot_file_path")
# An address bar's accessible name, as browsers give it (the vault's human-mode fill reads the same words,
# vault/Human.swift BAR_NAMES): no browser is named, only the words.
BAR_NAMES = ("search with", "or enter address", "search or enter address", "address and search bar", "address bar")
BAR_ROLES = ("combo box", "entry", "text", "textbox", "combobox", "edit")
# The page's own content: an address bar is the browser's only when it comes before the page's document in the tree
# (the toolbar is drawn before the content) and isn't inside it, so a page can't show one of its own.
DOC_ROLES = ("document web", "document frame", "document", "web area", "rootwebarea", "webarea")
_BAR_LINE = re.compile(r'(?:combo box|entry|text box|textbox|edit) "([^"\n]{0,200})" value="([^"\n]{1,4096})"')
_ROLE_LINE = re.compile(r'^\s*(?:- )?(?:\[\d+\] )?([a-z][a-z ]{1,40}?) "')
_SNAP_URL = re.compile(r"\bsnapshot \S+ of (https?://[^\s:]+(?::[0-9]{1,5})?)[/\s:]")
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_DRIVER_ID = re.compile(r"^(?:s[0-9a-f]{8}(?::\d+)?|p\d+(?::\d+)?|(?:tab|bt)-[0-9a-f-]{36})$")


class Unfinished(Exception):
    """The check couldn't finish: the caller doesn't pass the message on."""


# --- the detectors (data) ---------------------------------------------------------------------------------------------
class Detector:
    def __init__(self, data):
        self.formats = [(f["kind"], re.compile(f["pattern"])) for f in data["formats"]]
        self.labels = re.compile(data["labels"])
        self.labelled = (int(data["labelled"]["min_len"]), float(data["labelled"]["min_bits"]))
        self.site_wide = (int(data["site_wide"]["min_len"]), float(data["site_wide"]["min_bits"]))

    def known(self, text):
        """[(start, end, kind)] of the known formats in text."""
        out = []
        for kind, rx in self.formats:
            for m in rx.finditer(text):
                if "v" in rx.groupindex and m.group("v"):
                    out.append((m.start("v"), m.end("v"), kind))
                else:
                    out.append((m.start(), m.end(), kind))
        return out

    def cue_before(self, text, s):
        """Whether a label names a key, secret, token or password just before position s: on the same line, or on the
        two lines before it (at most 160 characters back)."""
        w = text[max(0, s - 160):s]
        cut = [i for i, c in enumerate(w) if c == "\n"]
        if len(cut) >= 3:
            w = w[cut[-3] + 1:]
        return bool(self.labels.search(w))

    def spans(self, text, strong=False, cue=False):
        """[(start, end, kind)]: known formats; a long high-entropy token after a label (or anywhere when cue: the
        object or a row before it is labelled so); with strong, every long high-entropy token."""
        out = self.known(text)
        lmin, lbits = self.labelled
        smin, sbits = self.site_wide
        for m in _TOKEN.finditer(text):
            tok = m.group()
            if _DRIVER_ID.match(tok) or "//" in tok:
                continue
            if any(s <= m.start() < e for s, e, _k in out):
                continue
            if strong and entropic(tok, smin, sbits):
                out.append((m.start(), m.end(), "a long random string"))
            elif entropic(tok, lmin, lbits) and (cue or self.cue_before(text, m.start())):
                out.append((m.start(), m.end(), "a labelled secret"))
        return out


def entropic(tok, min_len, min_bits):
    """A long string that looks random: at least min_len characters and min_bits of Shannon entropy per character,
    with letters and digits both (or 32+ characters of mixed case at 4 bits)."""
    t = tok.strip("=")
    if len(t) < min_len or len(t) > MAX_VALUE:
        return False
    counts = collections.Counter(t)
    bits = -sum(c / len(t) * math.log2(c / len(t)) for c in counts.values())
    if bits < min_bits:
        return False
    digit = any(c.isdigit() for c in t)
    letter = any(c.isalpha() for c in t)
    if digit and letter:
        return True
    return len(t) >= 32 and any(c.isupper() for c in t) and any(c.islower() for c in t) and bits >= 4.0


_DETECTOR = None
_DET_LOCK = threading.Lock()


def detector():
    global _DETECTOR
    with _DET_LOCK:
        if _DETECTOR is None:
            with open(FORMATS_FILE, encoding="utf-8") as f:
                _DETECTOR = Detector(json.load(f))
        return _DETECTOR


def kind_of(value):
    """The kind a value looks like, by the known formats alone (a field or clipboard capture), or None."""
    for s, e, k in detector().known(value):
        if s == 0 and e == len(value):
            return k
    return None


# --- sites ------------------------------------------------------------------------------------------------------------
def origin_of(url, assume_https=False):
    """'https://Example.com:443/a?b' -> 'https://example.com'; 'example.com/x' -> 'https://example.com' with
    assume_https (an address bar leaves out https://); None without an http(s) origin."""
    if not isinstance(url, str):
        return None
    t = url.strip()
    if not t or len(t) > 4096 or any(c.isspace() for c in t):
        return None
    if "://" not in t:
        if not assume_https:
            return None
        host = re.split(r"[/?#]", t, maxsplit=1)[0].lower()
        if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?", host) or "." not in host.split(":")[0]:
            return None
        t = "https://" + t
    try:
        u = urllib.parse.urlsplit(t)
        port = u.port
    except ValueError:
        return None
    scheme, host = u.scheme.lower(), (u.hostname or "").lower()
    if scheme not in ("http", "https") or not host or u.username is not None or u.password is not None:
        return None
    if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", host):
        return None
    default = 443 if scheme == "https" else 80
    return scheme + "://" + host + ("" if port in (None, default) else ":" + str(port))


def _bar_label(label):
    lab = (label or "").strip().lower()
    return any(b in lab for b in BAR_NAMES)


def site_of(res):
    """The page's site a result shows, read before anything is masked: a page tool's `url` (the browser's), else the
    browser's own address bar in the accessibility tree: an entry named like one that comes before the page's document
    and isn't inside it (never the page's text, title or an element of its own). None when it shows none."""
    if not isinstance(res, dict):
        return None
    sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
    o = origin_of(sc.get("url")) if isinstance(sc.get("url"), str) else None
    if o:
        return o
    els = sc.get("elements")
    if isinstance(els, list):
        els = [e for e in els[:20000] if isinstance(e, dict)]
        roles = [str(e.get("role") or "").lower() for e in els]
        first_doc = next((i for i, r in enumerate(roles) if r in DOC_ROLES), None)
        by_index = {e.get("element_index"): e for e in els if isinstance(e.get("element_index"), int)}
        for i, e in enumerate(els):
            # Before the page's document in the tree, with a document after it (a read filtered by a query, which may
            # leave both out, tells nothing), and with no document among the ancestors it names.
            if first_doc is None or i >= first_doc:
                break
            if roles[i] not in BAR_ROLES or not _bar_label(e.get("label") or e.get("name")):
                continue
            up, seen, inside = e.get("parent_index"), 0, False
            while isinstance(up, int) and seen < 64:
                par = by_index.get(up)
                if par is None:
                    break
                if str(par.get("role") or "").lower() in DOC_ROLES:
                    inside = True
                    break
                up, seen = par.get("parent_index"), seen + 1
            o = None if inside else origin_of(e.get("value"), assume_https=True)
            if o:
                return o
    texts = [sc.get("tree_markdown")] if isinstance(sc.get("tree_markdown"), str) else []
    for c in (res.get("content") or [])[:16] if isinstance(res.get("content"), list) else []:
        if isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str):
            texts.append(c["text"])
    for t in texts:
        t = t[:4 << 20]
        doc_at = None                    # where the page's document starts in this text (its first line naming one)
        pos = 0
        for line in t.split("\n"):
            m = _ROLE_LINE.match(line)
            if m and m.group(1).strip() in DOC_ROLES:
                doc_at = pos
                break
            pos += len(line) + 1
        if doc_at is not None:
            for m in _BAR_LINE.finditer(t, 0, doc_at):
                if _bar_label(m.group(1)):
                    o = origin_of(m.group(2), assume_https=True)
                    if o:
                        return o
        m = _SNAP_URL.search(t[:4096])
        if m:
            o = origin_of(m.group(1))
            if o:
                return o
    return None


def window_of(args, res=None):
    """(window id, pid) a call or its result names; (None, None) when neither does."""
    wid = pid = None
    sc = res.get("structuredContent") if isinstance(res, dict) and isinstance(res.get("structuredContent"), dict) else {}
    for src in (args if isinstance(args, dict) else {}, (args or {}).get("observe") if isinstance(args, dict) else None, sc):
        if not isinstance(src, dict):
            continue
        w, p = src.get("window_id"), src.get("pid")
        if wid is None and isinstance(w, int) and not isinstance(w, bool):
            wid = w
        if pid is None and isinstance(p, int) and not isinstance(p, bool):
            pid = p
    return wid, pid


# --- masking ----------------------------------------------------------------------------------------------------------
def neutral(s):
    """The VM's text with the hub's handle brackets taken out: a page can't show something that reads as a handle."""
    return s.replace(OPEN, "[").replace(CLOSE, "]") if (OPEN in s or CLOSE in s) else s


def _binary(d):
    """The fields of an object that hold encoded binary data (an image's or audio's data, a blob): never read here."""
    skip = set()
    if d.get("type") in ("image", "audio") and "data" in d:
        skip.add("data")
    mime = d.get("mimeType") or d.get("mime_type")
    if isinstance(mime, str) and mime.lower().startswith(("image/", "audio/", "video/")):
        skip.update(k for k in ("data", "blob", "base64", "bytes") if k in d)
    if "blob" in d:
        skip.add("blob")
    for k, v in d.items():
        if str(k).lower() in SCREEN_KEYS[:-1] or (isinstance(v, str) and v[:11].lower() in ("data:image/", "data:audio/", "data:video/")):
            skip.add(k)
    return skip


def _walk_strings(value):
    """Every string in a JSON value (keys too), with whether it's a key, its field's name, whether its object or a row
    before it is labelled as a secret, and how to put a new one in its place. Bounded, without recursion."""
    det = detector()
    root = [value]
    stack = [(root, 0, None, False)]
    seen = 0
    while stack:
        holder, k, field, cue = stack.pop()
        v = holder[k]
        seen += 1
        if seen > MAX_NODES:
            raise Unfinished("too many values to check")
        if isinstance(v, dict):
            skip = _binary(v)
            labelled = any(isinstance(x, str) and len(x) <= 200 and str(kk).lower() in CUE_KEYS and det.labels.search(x)
                           for kk, x in v.items())
            for key in list(v.keys()):
                if isinstance(key, str):
                    yield ("key", v, key, None, False)
                if key in skip:
                    continue
                stack.append((v, key, str(key), cue or (labelled and str(key).lower() in VALUE_KEYS)))
        elif isinstance(v, list):
            prev = collections.deque(maxlen=2)
            for i, x in enumerate(v):
                row_cue = cue or any(prev)
                stack.append((v, i, field, row_cue))
                if isinstance(x, dict):
                    words = " ".join(str(y) for kk, y in x.items() if isinstance(y, str) and len(y) <= 200
                                     and str(kk).lower() in CUE_KEYS | VALUE_KEYS)
                    prev.append(bool(det.labels.search(words)) and not any(
                        isinstance(y, str) and _TOKEN.search(y) and entropic(_TOKEN.search(y).group(), 16, 3.0)
                        for y in x.values()))
                else:
                    prev.append(False)
        elif isinstance(v, str):
            yield ("value", holder, k, field, cue)
    return root[0]


def find_values(value, strong=False):
    """{secret value: kind} in a JSON value (keys and strings at any depth)."""
    det = detector()
    found = {}
    for where, holder, k, field, cue in list(_walk_strings(value)):
        s = k if where == "key" else holder[k]
        if not s or len(s) < 8:
            continue
        idfield = field is not None and field.lower() in ID_KEYS
        spans = det.known(s) if idfield else det.spans(s, strong=strong, cue=cue and (field or "").lower() in VALUE_KEYS)
        for a, b, kind in spans:
            val = s[a:b]
            if val and val not in found:
                found[val] = kind
    return found


def replace_values(value, values, replace):
    """Every occurrence of each of values (longest first) in every string of a JSON value (keys too) replaced by
    replace(found value) -> text, and the VM's handle brackets neutralised; in place. Returns how many it replaced."""
    rx = re.compile("|".join(re.escape(x) for x in sorted(values, key=len, reverse=True))) if values else None
    count = [0]

    def sub(s):
        s = neutral(s)
        if rx is None:
            return s

        def one(m):
            count[0] += 1
            return replace(m.group())
        return rx.sub(one, s)
    root = [value]
    stack = [(root, 0)]
    seen = 0
    while stack:
        holder, k = stack.pop()
        v = holder[k]
        seen += 1
        if seen > MAX_NODES:
            raise Unfinished("too many values to check")
        if isinstance(v, dict):
            skip = _binary(v)
            items = list(v.items())
            v.clear()
            for key, x in items:
                nk = sub(key) if isinstance(key, str) else key
                v[nk] = x
                if key not in skip:
                    stack.append((v, nk))
        elif isinstance(v, list):
            for i in range(len(v)):
                stack.append((v, i))
        elif isinstance(v, str):
            holder[k] = sub(v)
    return count[0]


def mask_value(value, strong=False):
    """The stateless form (the action-log relay): every secret found replaced by MASK, in place. (value, count)."""
    found = find_values(value, strong=strong)
    n = replace_values(value, found, lambda _v: MASK)
    return value, n


def mask_text(text, strong=False):
    """Plain text with every secret found replaced by MASK; never raises (text that can't be checked is withheld)."""
    try:
        box = [text]
        mask_value(box, strong=strong)
        return box[0]
    except Exception:
        return "[text withheld: metacomputer couldn't check it for secrets]"


def strip_screens(res):
    """A result's screenshots taken out (image content, screenshot fields, a screenshot's file in the VM), in place.
    Returns how many."""
    if not isinstance(res, dict):
        return 0
    n = 0
    c = res.get("content")
    if isinstance(c, list):
        kept = [x for x in c if not (isinstance(x, dict) and x.get("type") in ("image", "audio"))]
        n += len(c) - len(kept)
        res["content"] = kept
    stack = [res.get("structuredContent")]
    seen = 0
    while stack:
        v = stack.pop()
        seen += 1
        if seen > MAX_NODES:
            raise Unfinished("too many values to check")
        if isinstance(v, dict):
            for k in list(v.keys()):
                x = v[k]
                if str(k).lower() in SCREEN_KEYS or (isinstance(x, str) and x[:11].lower() == "data:image/"):
                    del v[k]
                    n += 1
                else:
                    stack.append(x)
        elif isinstance(v, list):
            stack.extend(v)
    return n


def has_screens(res):
    if not isinstance(res, dict):
        return False
    c = res.get("content")
    if isinstance(c, list) and any(isinstance(x, dict) and x.get("type") in ("image", "audio") for x in c):
        return True
    return any(k in json.dumps(res.get("structuredContent") or {})[:2_000_000] for k in ('"screenshot', '"png"', "data:image/"))


# --- the hub's own state: handles, shields, sites ---------------------------------------------------------------------
class Handle:
    __slots__ = ("hid", "value", "window", "pid", "site", "kind", "made", "seen", "captured")

    def __init__(self, hid, value, window, pid, site, kind, now):
        self.hid, self.value, self.window, self.pid, self.site, self.kind = hid, value, window, pid, site, kind
        self.made = self.seen = now
        self.captured = None

    def expires(self, ttl):
        return min(self.seen + ttl, self.made + max(ttl, MAX_LIFE_S))

    def text(self):
        return (f"{OPEN}secret {self.hid}: {len(self.value)} chars, looks like {self.kind}, "
                f"{self.site or 'no site'}{CLOSE}")

    def listing(self, ttl, now):
        d = {"handle": self.hid, "chars": len(self.value), "kind": self.kind, "site": self.site,
             "window_id": self.window, "expires_in_s": max(0, int(self.expires(ttl) - now))}
        if self.captured:
            d["captured_as"] = self.captured
        return d


def _new_hid(taken):
    while True:
        h = "h" + "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(6))
        if h not in taken:
            return h


def ttl_from(env):
    """The handles' time to live: MCOMP_CAPTURE_TTL_S (1-900 seconds; for the tests), else TTL_S."""
    try:
        v = int((env or {}).get("MCOMP_CAPTURE_TTL_S") or 0)
    except ValueError:
        v = 0
    return v if 1 <= v <= MAX_LIFE_S else TTL_S


class CaptureState:
    """One computer's handles (values in memory only), where its windows' pages are, and its shields. Thread-safe."""

    def __init__(self, vm, run_dir, vault_dir, ttl=TTL_S, clock=time.time):
        self.vm, self.run_dir, self.vault_dir, self.ttl, self.clock = vm, run_dir, vault_dir, ttl, clock
        self.lock = threading.RLock()
        self.handles = collections.OrderedDict()     # handle id -> Handle
        self.window_sites = collections.OrderedDict()  # window id -> (site, when): the last read that showed one
        self.begun = None                            # a --begin shield: {"id", "window_id", "site", "until", "since"}
        self.open_shields = {}                       # window (None: every window) -> shield id, written to SHIELDS_FILE
        self._sites = (None, frozenset())            # (the sites file's mtime and size, its sites)

    # -- the shields' record, for recordings (lib/recording.py blank) --
    def _log_shield(self, event, sid, when, window):
        if not self.run_dir:
            return
        path = os.path.join(self.run_dir, SHIELDS_FILE)
        try:
            os.makedirs(self.run_dir, exist_ok=True)
            try:
                st = os.lstat(path)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                    return
                if st.st_size > (256 << 10):
                    self._prune_shields(path)
            except FileNotFoundError:
                pass
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps({"event": event, "id": sid, "t": round(when, 3),
                                    "window_id": window if isinstance(window, int) else None}) + "\n")
        except OSError:
            pass

    def _prune_shields(self, path):
        """Keep the last two days' records (the file is a record of the hub's own, rewritten whole)."""
        cut = self.clock() - 2 * 86400
        keep = []
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    if float(json.loads(line).get("t", 0)) >= cut:
                        keep.append(line)
                except (ValueError, AttributeError):
                    continue
        tmp = path + f".tmp-{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.writelines(keep)
        os.replace(tmp, path)

    def _shield_on(self, window, since):
        if window not in self.open_shields:
            sid = secrets.token_hex(6)
            self.open_shields[window] = sid
            self._log_shield("start", sid, since, window)

    def _shield_off(self, window):
        sid = self.open_shields.pop(window, None)
        if sid:
            self._log_shield("end", sid, self.clock(), window)

    def _settle_shields(self):
        """Close the record of every window that no live handle (and no --begin shield) covers any more."""
        live = {h.window for h in self.handles.values()}
        if self.begun:
            live.add(self.begun["window_id"])
        for w in list(self.open_shields):
            if w not in live:
                self._shield_off(w)

    # -- state --
    def sweep(self):
        """Expired handles go (their values dropped), a --begin shield past its time ends."""
        with self.lock:
            now = self.clock()
            for hid in [h for h, x in self.handles.items() if x.expires(self.ttl) <= now]:
                self.handles.pop(hid).value = ""
            if self.begun and self.begun["until"] <= now:
                self.begun = None
            self._settle_shields()

    def rule_sites(self):
        """The capture rules' sites, from the vault's capture-sites.json (re-read when it changes)."""
        if not self.vault_dir:
            return frozenset()
        path = os.path.join(self.vault_dir, SITES_FILE)
        try:
            st = os.stat(path)
        except OSError:
            self._sites = (None, frozenset())
            return frozenset()
        key = (st.st_mtime_ns, st.st_size)
        if self._sites[0] != key:
            try:
                with open(path, "rb") as f:
                    data = json.loads(f.read(1 << 20).decode("utf-8"))
                sites = frozenset(s for s in data.get("sites") or [] if isinstance(s, str) and origin_of(s) == s)
            except (OSError, ValueError, AttributeError):
                sites = frozenset()
            self._sites = (key, sites)
        return self._sites[1]

    def shielded(self, window):
        """Whether screenshots of this window are withheld now: a live handle on it, or on no known window, or a
        --begin shield on it or on every window."""
        self.sweep()
        with self.lock:
            if self.begun and self.begun["window_id"] in (None, window):
                return True
            return any(h.window in (None, window) for h in self.handles.values())

    def any_shield(self):
        self.sweep()
        with self.lock:
            return bool(self.handles) or self.begun is not None

    def strong(self, window, site):
        """Whether every long high-entropy string is masked on this read: a --begin shield on its window, or its site
        is a capture rule's."""
        with self.lock:
            if self.begun and self.begun["window_id"] in (None, window):
                return True
        return bool(site) and site in self.rule_sites()

    def saw_site(self, window, site):
        """A read of window showed site: a handle of that window on another site goes (the page moved on), and so
        does a --begin shield there."""
        if window is None or not site:
            return
        with self.lock:
            self.window_sites[window] = (site, self.clock())
            self.window_sites.move_to_end(window)
            while len(self.window_sites) > 512:
                self.window_sites.popitem(last=False)
            for hid in [h for h, x in self.handles.items() if x.window == window and x.site and x.site != site]:
                self.handles.pop(hid).value = ""
            if self.begun and self.begun["window_id"] == window and self.begun["site"] and self.begun["site"] != site:
                self.begun = None
            self._settle_shields()

    def site_for(self, window):
        with self.lock:
            s = self.window_sites.get(window)
            return s[0] if s else None

    def mask_message(self, msg, window=None, pid=None, site=None):
        """A message from the driver with every secret found (and every live handle's value) replaced by its handle,
        in place. Returns (how many, whether a new handle was made). Raises Unfinished when it can't finish."""
        self.sweep()
        if site is None and window is not None:
            site = self.site_for(window)
        with self.lock:
            begun = self.begun
        if site is None and begun and begun["window_id"] in (None, window):
            site = begun["site"]
        found = find_values(msg, strong=self.strong(window, site))
        now = self.clock()
        made = []
        with self.lock:
            live = {h.value: h for h in self.handles.values() if h.value}
            values = dict.fromkeys(live, None)
            values.update(found)

            def handle_for(v):
                h = live.get(v)
                if h is not None:
                    if h.window == window or h.window is None:
                        h.seen = now
                    return h.text()
                if len(v) > MAX_VALUE:
                    return MASK
                h = Handle(_new_hid(self.handles), v, window, pid, site, values.get(v) or "a secret", now)
                while len(self.handles) >= MAX_HANDLES:
                    self.handles.popitem(last=False)[1].value = ""
                self.handles[h.hid] = h
                live[v] = h
                made.append(h)
                self._shield_on(window, now - PREROLL_S)
                return h.text()
            n = replace_values(msg, values, handle_for)
        return n, bool(made)

    def take(self, hid, window=None):
        """(handle, None) for a capture, or (None, why not). The handle must be live on this computer, from the window
        named (when one is), and its window must still show its site."""
        self.sweep()
        if not isinstance(hid, str) or not HANDLE_ID_RE.match(hid):
            return None, "not a handle (⟦secret h…⟧ shows one, like h7kq2mf)"
        with self.lock:
            h = self.handles.get(hid)
            if h is None or not h.value:
                return None, (f"no live handle {hid} on computer {self.vm}: it expired (a handle lives {self.ttl} s "
                              "after its value was last read), was read on another computer, or the page moved on. "
                              "Read the page again for a fresh one")
            if window is not None and h.window is not None and h.window != window:
                return None, f"handle {hid} was read in window {h.window}, not window {window}"
            now_site = self.window_sites.get(h.window, (None, 0))[0] if h.window is not None else None
            if now_site and h.site and now_site != h.site:
                return None, f"handle {hid} was read on {h.site}, and its window shows {now_site} now"
            return h, None

    def mark_captured(self, hid, name):
        with self.lock:
            h = self.handles.get(hid)
            if h is not None:
                h.captured = name

    def unmask(self, text):
        """Text the hub itself masked, with its live handles' values put back (the hub's own reads only: a field or the
        clipboard read for a capture, never anything an agent gets)."""
        if not isinstance(text, str):
            return text
        with self.lock:
            def back(m):
                h = self.handles.get(m.group(1))
                return h.value if h is not None and h.value else m.group()
            return HANDLE_RE.sub(back, text)

    def begin(self, window, site, seconds):
        with self.lock:
            now = self.clock()
            secs = max(10, min(int(seconds or BEGIN_DEFAULT_S), BEGIN_MAX_S))
            self.begun = {"id": secrets.token_hex(6), "window_id": window, "site": site, "since": now, "until": now + secs}
            self._shield_on(window, now)
            return {"window_id": window, "site": site, "until": int(now + secs), "seconds": secs}

    def end(self):
        with self.lock:
            had = self.begun is not None
            self.begun = None
            self._settle_shields()
            return had

    def close(self):
        """The hub ends: every value dropped, every shield's record closed."""
        with self.lock:
            for h in self.handles.values():
                h.value = ""
            self.handles.clear()
            self.begun = None
            self._settle_shields()

    def status(self):
        self.sweep()
        with self.lock:
            now = self.clock()
            out = {"handles": [h.listing(self.ttl, now) for h in self.handles.values()], "ttl_s": self.ttl}
            if self.begun:
                out["shield"] = {"window_id": self.begun["window_id"], "site": self.begun["site"],
                                 "ends_in_s": max(0, int(self.begun["until"] - now))}
            return out


def open_shields(run_dir, now=None):
    """Whether the shields' record says a shield is open now (the action-log relay, a process of its own, masks every
    long random string then)."""
    path = os.path.join(run_dir or "", SHIELDS_FILE)
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()[-400:]
    except OSError:
        return False
    started = {}
    for line in lines:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("event") == "start":
            started[r.get("id")] = float(r.get("t") or 0)
        elif r.get("event") == "end":
            started.pop(r.get("id"), None)
    now = time.time() if now is None else now
    return any(now - t < MAX_LIFE_S + PREROLL_S + BEGIN_MAX_S for t in started.values())


def intervals(path, started, ended, margin=2.0):
    """The time ranges [(from, to)] of a recording (seconds from its start) that a shield covered, from the shields'
    record: each shield's start (less margin) to its end (plus margin), an unended one to the recording's end; merged."""
    spans = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    t = float(r.get("t"))
                except (ValueError, TypeError, AttributeError):
                    continue
                sid = r.get("id")
                if r.get("event") == "start":
                    spans[sid] = [t, None]
                elif r.get("event") == "end" and sid in spans:
                    spans[sid][1] = t
    except FileNotFoundError:
        return []
    out = []
    for a, b in spans.values():
        b = ended if b is None else b
        lo, hi = max(a - margin, started), min(b + margin, ended)
        if hi > lo:
            out.append([round(lo - started, 3), round(hi - started, 3)])
    out.sort()
    merged = []
    for a, b in out:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return [tuple(x) for x in merged]
