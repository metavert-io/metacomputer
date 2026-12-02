"""Keys a site makes, hidden in what an agent reads (SECURITY.md, "Keys a site makes (capture)").

A site that creates a key inside the VM (an API key, an access key, a token, a signing or client secret, a connection
string) shows it on its page. Whatever reads that page back (a window's accessibility tree, a page read, a script's
result, the clipboard, the hub's own notes) would hand it to the agent, and into its transcript. The hub
(lib/mcp_hub.py, on_upstream) passes every message from the driver through mask_message, right after the card masks
(lib/cardmask.py) and before anything else sees it: each credential it finds is replaced by a handle,

    ⟦secret h7kq2mf: 40 chars, looks like an access key ID, https://console.example.com⟧

and the value stays in the hub's memory (CaptureState), for TTL_S seconds after it was last seen, bound to the
computer, the window and the site the read came from. A value found only by a guess (a label nearby, or every long random
string: GUESS_KINDS) holds for TTL_S seconds after it was found, never renewed: when it ends, the same value found again
in the same window is still masked (MASK), but makes no new handle and holds nothing (no screenshot withheld, nothing
refused) outside a `--begin` shield on that window; its text stays masked wherever it shows, label or not, for as long as
its handle's would have been kept (while reads show it, at most MAX_LIFE_S after it was found: CaptureState.quiet). `metacomputer secrets capture HANDLE --as NS/NAME` then has the
hub hand the value to the vault (vault/Capture.swift), which stores it under the owner's rules; the agent never holds
it.

What counts as a credential is data (lib/secret_formats.json), never code:
- known formats (patterns, anywhere in any text);
- a long, high-entropy string next to a label that names a key, secret, token or password (the same line or the two
  lines before it, an accessibility node whose name says so, or one of the two rows before it);
- on a capture rule's site (the vault's capture-sites.json) and inside a `secrets capture --begin` shield: every long,
  high-entropy string, known format or not; in a command's output outside the hub (`sh`, `inspect`: words_ok) while
  a value is held or shown, the same but a run of words, short numbers and file extensions joined by hyphens,
  underscores, dots or slashes (a file's name, a slug, a version: wordy());
and never by a guess (a label nearby) in the driver's own ids (ID_KEYS, _DRIVER_ID) or the number in a `name=number`
pair it writes (window_id=12345678): a `name=value` token whose name is a word or words (window_id, element_index) is
judged on its value alone, and a value of digits alone is never a labelled secret.
It is a heuristic: a key in a format nobody listed, shown away from any label on a site no rule names, isn't caught
(`secrets capture --begin` first covers that). A value, once found, is hidden wherever it appears in that message and
in every later message from that computer while its handle lives. No field is left out because of its name: only an
image or a sound whose bytes are one (checked) is passed over.

Pixels can't be masked: a window a secret was shown in is "on display" (CaptureState.displays) from the read that found
it until a whole read of that window shows none (its handle's expiry doesn't end it, but for a window only guesses put
on display: their expiry does); meanwhile the hub withholds screenshots of that window and of the whole desktop, and
the desktop recording's time range is blanked when it's saved (lib/recording.py blank, from
RUN_DIR/capture-shields.jsonl and the hub's own record).

The action-log relay (lib/actionlog.py), a separate process, uses the stateless form (mask_value with no state):
the same detection, with a fixed mask and no handle; it keeps no free text of the VM's while the hub holds a value.
"""
import base64
import binascii
import collections
import hashlib
import hmac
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
MAX_LIFE_S = 900                          # ...and never longer than this after it was made (one a read finds)
MAX_HANDLES = 64                          # live handles per computer: past it, the oldest go first
INNER_WORK = 20_000_000                  # one message's search for known keys inside guesses (chars x keys): past it, a
                                          # guess counts as holding one (fails closed: it holds as a known format's)
MAX_SPENT = 4096                          # guesses whose hold ended, remembered (keyed digests) per computer
PREROLL_S = 15                            # a handle found in a read: the key was on screen before the hub saw it
BEGIN_MAX_S = 1800                        # a --begin shield lasts at most this long (default BEGIN_DEFAULT_S)
BEGIN_DEFAULT_S = 600
BEAT_S = 60                               # the hub says its open shields are still open this often (the record)
BEAT_GRACE_S = 150                        # a shield whose hub stopped saying so ends this long after its last word
MAX_NODES = 2_000_000                     # a message with more values isn't checked: it isn't passed on
MAX_VALUE = 8192                          # a value longer than this is never a handle's (masked all the same)
MIN_REGISTERED = 8                        # a --from capture takes a value at least this long (it is masked from then on)
SHIELDS_FILE = "capture-shields.jsonl"    # in the computer's RUN_DIR: when screenshots were withheld (recordings)
QUARANTINE_FILE = "capture-quarantine.jsonl"   # in RUN_DIR: driver recordings a shield stopped (never copied out)
SITES_FILE = "capture-sites.json"         # in the vault folder: the capture rules' sites (the vault writes it)
LIVE_KEY = "values"                       # the shields' record: a span while any value is held (no window's)
SITE_HIDDEN = "a site not shown (its address looks like it holds a secret)"
SHIELD_NOTE = ("metacomputer withheld the screenshot: a secret was shown in this window (or a `secrets capture "
               "--begin` shield is on), and pixels can't be masked. Read the window without a screenshot; the masked "
               "text has the handle. Screenshots of it come back once a whole read of the window (no query) shows no "
               "secret: close the key's dialog or leave the page, then read it again.")
SHIELD_REFUSAL = ("Refused by the metacomputer hub: {what} while a secret is shown on {where} (or a `secrets "
                  "capture --begin` shield is on): pixels can't be masked. Read the window without a screenshot "
                  "(get_window_state with include_screenshot false); capture the handle with `metacomputer secrets "
                  "capture HANDLE --as NS/NAME`, then close the key's dialog or leave the page and read the window "
                  "again (a whole read, no query): once it shows no secret, screenshots come back.")
RECORDING_NOTE = ("metacomputer stopped the driver's recording: a secret is on screen. Its files are kept out of what "
                  "metacomputer copies to the Mac (only the owner copies them). Start a new one once the window shows "
                  "no secret (the desktop recording, `metacomputer record`, is blanked for that time instead).")
SECRET_NOTE = ("metacomputer hid {n} secret(s) in this result as handles (⟦secret h…⟧): the value stays in the hub. "
               "Store one with `metacomputer secrets capture HANDLE --as NS/NAME [--to DEST]`; never try to reveal it.")

# Fields whose values are the driver's own ids, opaque tokens it minted or names it chose: never masked as a guess (a
# known format or a value found elsewhere still is).
ID_KEYS = {"element_token", "snapshot_id", "element_index", "parent_index", "tab_id", "target_id", "ref", "session", "capture_id", "window_id", "pid",
           "app_name", "bundle_id", "continuation", "role", "node", "frame", "mode", "status", "code", "tree_format",
           "coordinate_frame", "jsonrpc", "id", "type", "mimeType", "mime_type", "snapshot", "invalidated_snapshot_ids"}
CUE_KEYS = {"name", "label", "title", "description", "placeholder", "aria_label", "arialabel", "help", "role_description"}
VALUE_KEYS = {"value", "text", "content", "current_value", "valuetext", "value_text"}
SCREEN_KEYS = ("screenshot", "screenshot_base64", "image_base64", "png", "jpeg", "jpg", "webp", "thumbnail",
               "screenshot_file_path")
# The tools whose results say which page a window shows, and how: a window's read (its tree, the browser's own address
# bar in its toolbar) and the browser's page tools (the url the browser reports for the tab). No other result names a
# site: a script's or a batch's output is the page's to shape.
TREE_SITE_TOOLS = ("get_window_state",)
URL_SITE_TOOLS = ("get_browser_state", "page")
# An address bar's accessible name, as browsers give it (the vault's human-mode fill reads the same words,
# vault/Human.swift BAR_NAMES): no browser is named, only the words.
BAR_NAMES = ("search with", "or enter address", "search or enter address", "address and search bar", "address bar")
BAR_ROLES = ("combo box", "entry", "text", "textbox", "combobox", "edit")
TOOLBAR_ROLES = ("tool bar", "toolbar")
# The page's own content, and what a page can open over the browser (a prompt's entry): an address bar is the
# browser's only when it's inside the browser's toolbar, comes before the page's document in the tree (the toolbar is
# drawn before the content) and isn't inside a document or a dialog, so a page can't show one of its own.
DOC_ROLES = ("document web", "document frame", "document", "web area", "rootwebarea", "webarea")
PAGE_OWNED_ROLES = DOC_ROLES + ("dialog", "alert", "alert dialog", "file chooser")
# One row of the driver's markdown tree: its indent, index, role, name and (when it has one) value.
_ROW = re.compile(r'^( *)- \[(\d{1,7})\] ([a-z][a-z ]{0,40}?) "((?:[^"\\\n]|\\.){0,400})"(?: value="((?:[^"\\\n]|\\.){0,4096})")?')
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")   # never in a handle's value (a PEM's line breaks are)
# A token that is a name, '=' and a value (window_id=12345678, pid=1482): judged on its value alone when the name is
# lowercase words joined by underscores (each a word: _word_piece), never a random string's own '=' padding.
_NAME_EQ = re.compile(r"([a-z][a-z_]{0,40})=(?=[^=])")
# The pieces of a joined token (wordy()), and what a piece that reads as a word, a short number or an extension is.
_PIECE_SEP = re.compile(r"[-_./]")
_WORD_PIECE = re.compile(r"\d{0,4}([A-Za-z]{2,12})\d{0,4}")
_HEX_PIECE = re.compile(r"[0-9a-fA-F]{8,}")
_TIME_PIECE = re.compile(r"\d{1,4}T\d{1,4}|\d{1,4}Z")      # a date's and a time's joint, a time's zone (02T14, 22Z)
_CONSONANTS4 = re.compile(r"[b-df-hj-np-tv-xz]{4}", re.I)
LABELLED, RANDOM = "a labelled secret", "a long random string"
GUESS_KINDS = (LABELLED, RANDOM)          # what only a guess finds (not a known format): its hold isn't renewed
_DRIVER_ID = re.compile(r"^(?:s[0-9a-f]{8}(?::\d+)?|p\d+(?::\d+)?|(?:tab|bt)-[0-9a-f-]{36})$")
_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")
_DATA_URL = re.compile(r"data:(image|audio|video)/[a-z0-9.+-]{1,40};base64,", re.I)
# What image and sound files start with: a field is passed over only when its bytes are one of these.
_MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"ID3", b"OggS", b"fLaC", b"\x1aE\xdf\xa3")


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

    def spans(self, text, strong=False, cue=False, words_ok=False):
        """[(start, end, kind)]: known formats; a long high-entropy token after a label (or anywhere when cue: the
        object or a row before it is labelled so); with strong, every long high-entropy token (but, with words_ok, a run
        of words: wordy). A `name=value` token whose name is words is masked when either the whole token or its value
        qualifies (the value alone when it does), and passed over only when its value is digits alone or a driver id
        (window_id=12345678): the name is never stripped to judge less."""
        out = self.known(text)
        for m in _TOKEN.finditer(text):
            tok, start = m.group(), m.start()
            if _DRIVER_ID.match(tok) or "//" in tok:
                continue
            nv = _NAME_EQ.match(tok)
            cands = [(tok, start)]
            if nv and all(_word_piece(p) for p in nv.group(1).split("_") if p):
                val = tok[nv.end():]
                if val.isdigit() or _DRIVER_ID.match(val):
                    continue            # the driver's name=number or name=id (window_id=12345678): no guess
                cands.insert(0, (val, start + nv.end()))     # the value alone first, then the whole token
            if any(s <= at < e for _t, at in cands for s, e, _k in out):
                continue                # (a known format already masks it, or its value)
            for t, at in cands:
                kind = self._guess(text, t, at, strong, cue, words_ok)
                if kind:
                    out.append((at, at + len(t), kind))
                    break
        return out

    def _guess(self, text, tok, start, strong, cue, words_ok):
        """RANDOM or LABELLED when tok (at start in text) is a long random string to mask, else None."""
        lmin, lbits = self.labelled
        smin, sbits = self.site_wide
        if strong and entropic(tok, smin, sbits) and not (words_ok and wordy(tok)):
            return RANDOM
        if not tok.isdigit() and entropic(tok, lmin, lbits) and (cue or self.cue_before(text, start)):
            return LABELLED
        return None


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


def _word_piece(p):
    """Whether one piece of a joined token reads as a word (letters with a vowel, in one case or capitalised, at most a
    few digits before or after: erdos, TASK3, cliff1, Notes), a short number (504, 2026, a time's 02T14) or an
    extension (zip)."""
    if p.isdigit():
        return len(p) <= 8
    if _TIME_PIECE.fullmatch(p):
        return True
    m = _WORD_PIECE.fullmatch(p)
    if not m:
        return False
    w = m.group(1)
    if not (w.islower() or w.isupper() or (w[0].isupper() and w[1:].islower())):
        return False
    if _HEX_PIECE.fullmatch(p) or _CONSONANTS4.search(w):
        return False
    return any(c in "aeiouyAEIOUY" for c in w)


def wordy(tok):
    """Whether a token is a run of pieces joined by hyphens, underscores, dots or slashes that are mostly words, short
    numbers and extensions (a file's name, a slug, a version): at least two pieces, two thirds of them words, every other
    piece at most 3 characters, and not three or more pieces all of one length (a code in groups, like XXXX-XXXX-XXXX).
    Judged by its pieces, never the joined string: a hex id, a hash, base64 or a key's shape (a prefix and a random body)
    has a piece that isn't a word, longer than that."""
    pieces = [p for p in _PIECE_SEP.split(tok) if p]
    if len(pieces) < 2 or (len(pieces) >= 3 and len({len(p) for p in pieces}) == 1):
        return False
    words = [p for p in pieces if _word_piece(p)]
    if not any(not p.isdigit() for p in words) or 3 * len(words) < 2 * len(pieces):
        return False
    # Most of its words have no digit in them (erdos, distance): generated pieces each with a number (Cobalt7-River93)
    # aren't a file's name.
    lettered = [p for p in words if not p.isdigit() and not _TIME_PIECE.fullmatch(p)]
    if 2 * sum(1 for p in lettered if not any(c.isdigit() for c in p)) < len(lettered):
        return False
    return all(len(p) <= 3 for p in pieces if not _word_piece(p))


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
def _host_ok(host):
    """A host name as the vault takes one (vault/Util.swift canonicalOrigin): letters, digits and '-' in each label,
    no label empty, longer than 63 or starting or ending with '-', at most 253 in all."""
    if not host or len(host) > 253 or host.endswith("."):
        return False
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", lab) for lab in host.split("."))


def origin_of(url, assume_https=False):
    """'https://Example.com:443/a?b' -> 'https://example.com'; 'example.com/x' -> 'https://example.com' with
    assume_https (an address bar leaves out https://); None without an origin the vault can name. The same canonical
    form as the vault's (vault/Util.swift canonicalOrigin): https on any port (443 left out), http only to this
    computer's own loopback with its port given (never 80, which the vault can't name)."""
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
    if scheme not in ("http", "https") or u.username is not None or u.password is not None or not _host_ok(host):
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    if scheme == "http":
        if host not in ("127.0.0.1", "localhost") or port in (None, 80):
            return None
        return f"http://{host}:{port}"
    return "https://" + host + ("" if port in (None, 443) else ":" + str(port))


def _bar_label(label):
    lab = (label or "").strip().lower()
    return any(b in lab for b in BAR_NAMES)


def _bar_from_elements(els):
    """The site in the browser's address bar from a read's element list: an entry named like one, inside the
    browser's toolbar (by the parents the driver names), before the page's document and inside no document or dialog.
    None when there's none (a read filtered by a query, which may leave the toolbar or the document out, tells
    nothing)."""
    els = [e for e in els[:20000] if isinstance(e, dict)]
    roles = [str(e.get("role") or "").lower() for e in els]
    first_doc = next((i for i, r in enumerate(roles) if r in DOC_ROLES), None)
    if first_doc is None:
        return None
    by_index = {e.get("element_index"): e for e in els if isinstance(e.get("element_index"), int)
                and not isinstance(e.get("element_index"), bool)}
    for i in range(first_doc):
        e = els[i]
        if roles[i] not in BAR_ROLES or not _bar_label(e.get("label") or e.get("name")):
            continue
        up, seen, toolbar, outside = e.get("parent_index"), 0, False, True
        while isinstance(up, int) and not isinstance(up, bool) and seen < 64:
            par = by_index.get(up)
            if par is None:
                break
            r = str(par.get("role") or "").lower()
            if r in PAGE_OWNED_ROLES:
                outside = False
                break
            toolbar = toolbar or r in TOOLBAR_ROLES
            up, seen = par.get("parent_index"), seen + 1
        o = origin_of(e.get("value"), assume_https=True) if toolbar and outside else None
        if o:
            return o
    return None


def _bar_from_markdown(text):
    """The same from the driver's markdown tree, read only when it's a whole one: rows [0], [1], [2]... each once and in
    order (a name with a line break in it can't make a row of its own then), the bar's ancestors by indentation."""
    stack, expect, rows = [], 0, []
    for line in text[:4 << 20].split("\n"):
        m = _ROW.match(line)
        if not m:
            continue
        if int(m.group(2)) != expect:
            return None                  # a filtered or partial read, or a row that isn't the driver's: nothing
        expect += 1
        indent, role = len(m.group(1)), m.group(3).strip()
        while stack and stack[-1][0] >= indent:
            stack.pop()
        rows.append((role, m.group(4), m.group(5), [r for _i, r in stack]))
        stack.append((indent, role))
    first_doc = next((i for i, r in enumerate(rows) if r[0] in DOC_ROLES), None)
    if first_doc is None:
        return None
    for role, label, value, ancestors in rows[:first_doc]:
        if role not in BAR_ROLES or not _bar_label(label) or value is None:
            continue
        if not any(a in TOOLBAR_ROLES for a in ancestors) or any(a in PAGE_OWNED_ROLES for a in ancestors):
            continue
        o = origin_of(value, assume_https=True)
        if o:
            return o
    return None


def site_of(res, tool=None):
    """The page's site a result shows, read before anything is masked, from what the browser says and nothing the page
    shapes: a page tool's result (get_browser_state, page) the url the browser reports for the tab; a window's read
    (get_window_state) the browser's own address bar in its toolbar (its element list, else a whole markdown tree).
    Never the page's text or title, a script's or a batch's result, or an element of the page's own. None when it shows
    none."""
    if not isinstance(res, dict) or res.get("isError"):
        return None
    sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
    if tool in URL_SITE_TOOLS:
        url = sc.get("url")
        if not isinstance(url, str) and isinstance(sc.get("page"), dict):
            url = sc["page"].get("url")
        return origin_of(url) if isinstance(url, str) else None
    if tool not in TREE_SITE_TOOLS:
        return None
    if isinstance(sc.get("elements"), list):
        return _bar_from_elements(sc["elements"])
    if isinstance(sc.get("tree_markdown"), str):
        return _bar_from_markdown(sc["tree_markdown"])
    for c in (res.get("content") or [])[:16] if isinstance(res.get("content"), list) else []:
        if isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str):
            return _bar_from_markdown(c["text"])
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


def safe_site(site, values=()):
    """A site as a handle or an answer may show it: None when its address itself looks like it holds a secret (a
    known format or a long random string in a label, or a value the hub holds), so a handle never spells one."""
    if not site:
        return None
    try:
        low = site.lower()
        host = (urllib.parse.urlsplit(site).hostname or "") if "://" in site else ""
        if (find_values([site], strong=True) or find_values([site.upper()], strong=True)
                or any(entropic(lab, 12, 3.0) for lab in host.split("."))
                or any(v and len(v) >= MIN_REGISTERED and v.lower() in low for v in values)):
            return SITE_HIDDEN
    except Exception:       # noqa: BLE001  (a check that fails hides the site)
        return SITE_HIDDEN
    return site


# --- masking ----------------------------------------------------------------------------------------------------------
def neutral(s):
    """The VM's text with the hub's handle brackets taken out: a page can't show something that reads as a handle."""
    return s.replace(OPEN, "[").replace(CLOSE, "]") if (OPEN in s or CLOSE in s) else s


def media_bytes(v):
    """Whether a string is an image or a sound, checked: base64 (or a data: URL of an image, a sound or a video) that
    decodes to the start of a known image or sound file. Only such a field is passed over by the detectors; a field's
    name, or a type or a MIME type the VM wrote beside it, never passes one over."""
    if not isinstance(v, str) or len(v) < 64:
        return False
    m = _DATA_URL.match(v[:80])
    body = v[m.end():] if m else v
    if len(body) % 4 or not _B64.fullmatch(body):
        return False
    try:
        head = base64.b64decode(body[:64], validate=True)
    except (binascii.Error, ValueError):
        return False
    return (head.startswith(_MAGIC) or (head[:4] == b"RIFF" and head[8:12] in (b"WEBP", b"WAVE", b"AVI "))
            or head[4:8] == b"ftyp")


def _binary(d):
    """The fields of an object that hold an image's or a sound's bytes (checked: media_bytes): never read here."""
    return {k for k, v in d.items() if isinstance(v, str) and len(v) >= 64 and media_bytes(v)}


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


def find_values(value, strong=False, words_ok=False):
    """{secret value: kind} in a JSON value (keys and strings at any depth). A value found by a known format anywhere
    is that format's, whatever a guess elsewhere in it said."""
    det = detector()
    found = {}
    for where, holder, k, field, cue in list(_walk_strings(value)):
        s = k if where == "key" else holder[k]
        if not s or len(s) < 8:
            continue
        idfield = field is not None and field.lower() in ID_KEYS
        spans = det.known(s) if idfield else det.spans(s, strong=strong, cue=cue and (field or "").lower() in VALUE_KEYS,
                                                       words_ok=words_ok)
        for a, b, kind in spans:
            val = s[a:b]
            if val and (val not in found or (found[val] in GUESS_KINDS and kind not in GUESS_KINDS)):
                found[val] = kind
    return found


def replace_values(value, values, replace, neutralize=True):
    """Every occurrence of each of values (longest first) in every string of a JSON value (keys too) replaced by
    replace(found value) -> text, and (neutralize) the VM's handle brackets neutralised; in place. Returns how many it
    replaced."""
    rx = re.compile("|".join(re.escape(x) for x in sorted(values, key=len, reverse=True))) if values else None
    count = [0]

    def sub(s):
        s = neutral(s) if neutralize else s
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


def mask_value(value, strong=False, extra=(), words_ok=False):
    """The stateless form (the action-log relay, sh, the CLI): every secret found, and each of extra (values the hub
    holds), replaced by MASK, in place. words_ok: a command's output (wordy runs aren't random). (value, count)."""
    found = find_values(value, strong=strong, words_ok=words_ok)
    found.update((v, None) for v in extra if isinstance(v, str) and v)
    n = replace_values(value, found, lambda _v: MASK)
    return value, n


def mask_text(text, strong=False, extra=(), words_ok=False):
    """Plain text with every secret found replaced by MASK; never raises (text that can't be checked is withheld)."""
    try:
        box = [text]
        mask_value(box, strong=strong, extra=extra, words_ok=words_ok)
        return box[0]
    except Exception:
        return "[text withheld: metacomputer couldn't check it for secrets]"


def mask_bytes(data, strong=False, extra=(), words_ok=False):
    """Bytes (a program's output) with every secret masked, whatever they hold: bytes that aren't UTF-8 stay as they
    are around what's masked (they are read as stand-ins, never a reason to skip the check). (bytes, count)."""
    text = data.decode("utf-8", "surrogateescape")
    box = [text]
    _v, n = mask_value(box, strong=strong, extra=extra, words_ok=words_ok)
    return (box[0].encode("utf-8", "surrogateescape") if n or box[0] != text else data), n


# A cut in a long output (the shell channel keeps its first and last part): what crosses it can't be told from text,
# so the run of key-like characters on each side of the cut is withheld, and a private key's block that the cut opens
# or closes.
_RUN_END = re.compile(rb"[^\s\"'<>]{1,8192}\Z")
_RUN_START = re.compile(rb"\A[^\s\"'<>]{1,8192}")
_PEM_BEGIN = re.compile(rb"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PEM_END = re.compile(rb"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----")
CUT_MARK = b"[cut: metacomputer withheld what crosses here]"


def trim_cut(head, tail):
    """(head, tail) of an output cut in two, each with what may be part of a secret at the cut withheld."""
    if head:
        m = _RUN_END.search(head)
        if m:
            head = head[:m.start()] + CUT_MARK
        b = [x for x in _PEM_BEGIN.finditer(head)]
        if b and not _PEM_END.search(head, b[-1].end()):
            head = head[:b[-1].start()] + CUT_MARK
    if tail:
        m = _RUN_START.search(tail)
        if m:
            tail = CUT_MARK + tail[m.end():]
        e = _PEM_END.search(tail)
        if e and not _PEM_BEGIN.search(tail, 0, e.start()):
            tail = CUT_MARK + tail[e.end():]
    return head, tail


def strip_screens(res):
    """A result's screenshots taken out (image content, screenshot fields, a screenshot's file in the VM, any image's
    bytes anywhere in it), in place. Returns how many."""
    if not isinstance(res, dict):
        return 0
    n = 0
    c = res.get("content")
    if isinstance(c, list):
        kept = [x for x in c if not (isinstance(x, dict) and x.get("type") in ("image", "audio", "resource", "resource_link"))]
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
                if str(k).lower() in SCREEN_KEYS or (isinstance(x, str) and (x[:11].lower() == "data:image/" or media_bytes(x))):
                    del v[k]
                    n += 1
                else:
                    stack.append(x)
        elif isinstance(v, list):
            for i in range(len(v) - 1, -1, -1):
                x = v[i]
                if isinstance(x, str) and (x[:11].lower() == "data:image/" or media_bytes(x)):
                    del v[i]
                    n += 1
                else:
                    stack.append(x)
    return n


# --- the hub's own state: handles, what's on display, shields, sites -------------------------------------------------
class Handle:
    __slots__ = ("hid", "value", "window", "pid", "site", "shown", "kind", "made", "seen", "captured", "sticky", "nowin",
                 "guess")

    def __init__(self, hid, value, window, pid, site, kind, now, held=(), sticky=False):
        self.hid, self.value, self.window, self.pid, self.site, self.kind = hid, value, window, pid, site, kind
        self.shown = safe_site(site, [value, *held])   # the site as the handle says it: never one that spells a secret
        self.made = self.seen = now
        self.captured = None
        self.sticky = sticky        # a value a --from capture took: no detector finds it again, so it lives while seen
        self.nowin = window is None
        self.guess = not sticky and kind in GUESS_KINDS   # found only by a guess: its first TTL, never renewed

    def expires(self, ttl):
        if self.sticky:
            return self.seen + ttl
        if self.guess:
            return self.made + ttl
        return min(self.seen + ttl, self.made + max(ttl, MAX_LIFE_S))

    def text(self):
        return (f"{OPEN}secret {self.hid}: {len(self.value)} chars, looks like {self.kind}, "
                f"{self.shown or 'no site'}{CLOSE}")

    def found_by(self):
        """Which rule found it, in words (never the value)."""
        if self.sticky:
            return "a --from capture"
        return {LABELLED: "a label nearby", RANDOM: "every long random string (a capture rule's site or a shield)"}.get(
            self.kind, "a known format")

    def listing(self, ttl, now):
        d = {"handle": self.hid, "chars": len(self.value), "kind": self.kind, "site": self.shown,
             "window_id": self.window, "expires_in_s": max(0, int(self.expires(ttl) - now)),
             "found_by": self.found_by(), "age_s": max(0, int(now - self.made)), "renewed_by_reads": not self.guess}
        if self.captured:
            d["captured_as"] = self.captured
        return d

    def held_words(self, ttl, now):
        """One line on what this handle holds, for a refusal: its id, what it looked like, the rule, where and how long
        ago it was found, and when it ends."""
        where = f"window {self.window}" if self.window is not None else "no one window"
        left = _span(self.expires(ttl) - now)
        if self.guess:
            ends = f"ends in {left}"
        elif self.sticky:
            ends = f"ends {_span(ttl)} after reads stop showing it ({left} now)"
        else:
            ends = (f"ends in {left} unless a read shows it again (at most "
                    f"{_span(self.made + max(ttl, MAX_LIFE_S) - now)} more)")
        return f"{self.hid}, {self.kind} ({self.found_by()}) found {_span(now - self.made)} ago in {where}, {ends}"


def _span(seconds):
    """A time span in words: '40 s', '4 min'."""
    s = max(0, int(seconds))
    return f"{s} s" if s < 60 else f"{(s + 30) // 60} min"


OWNER_HINT = ("The owner can list what's held with `metacomputer secrets held` and end a hold with `metacomputer "
              "secrets release HANDLE` (or `--all`), at their own terminal.")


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


def _pid_alive(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except OSError:
        return True


class CaptureState:
    """One computer's handles (values in memory only), where its windows' pages are, which windows show a secret, and
    its shields. Thread-safe.

    A window is on display (displays) from a read that showed a secret in it (a handle's value, found or held) until a
    whole read of that window (no query, nothing cut; the hub says which: mask_message's whole) shows none, or a list
    of every window no longer has it; a handle's expiry doesn't end it. A value read from no window (a script's result,
    the clipboard) puts every window on display while a handle that was read so lives. Screenshots of a window on
    display (and of the desktop while any is) are withheld, and its time is recorded for the desktop recording."""

    def __init__(self, vm, run_dir, vault_dir, ttl=TTL_S, clock=time.time):
        self.vm, self.run_dir, self.vault_dir, self.ttl, self.clock = vm, run_dir, vault_dir, ttl, clock
        self.lock = threading.RLock()
        self.handles = collections.OrderedDict()     # handle id -> Handle
        self.window_sites = collections.OrderedDict()  # window id -> (site, when): the last read that showed one
        self.begun = None                            # a --begin shield: {"id", "window_id", "site", "until", "since"}
        self.displays = collections.OrderedDict()    # window (None: every window) -> {"since", "strong", "guess"}
        self.open_shields = {}                       # key (a window, None, LIVE_KEY) -> shield id, in SHIELDS_FILE
        self.spans = collections.deque(maxlen=4096)  # [id, key, from, to|None]: the hub's own record (recordings)
        self.record_ok = True                        # False once the shields' record couldn't be written
        self.quarantined = []                        # the driver recordings a shield stopped (QUARANTINE_FILE too)
        self._last_beat = 0.0
        self._sites = (None, frozenset())            # (the sites file's mtime and size, its sites)
        # A guess whose hold ended, by the window it was read in and a keyed digest of its value (never the value): found
        # there again, it's masked and makes no new handle (outside a --begin shield on that window).
        # The value itself, as a handle's, while its handle would have lived (TTL_S after the last read that shows it, at
        # most MAX_LIFE_S after it was found): its text is masked wherever it shows, label or not, holding nothing.
        self._spent_key = secrets.token_bytes(32)
        self.spent = collections.OrderedDict()      # (window, digest) -> when its hold ended
        self.quiet = collections.OrderedDict()      # value -> {"made", "seen"}: a spent guess's text, still masked
        self.unchecked = 0                          # guesses held as a key's past INNER_WORK (not searched)

    # -- the shields' record, for recordings (lib/recording.py blank) and the commands outside the hub --
    def _write(self, rec):
        """One line of the shields' record. False when it couldn't be written (the hub's own record then decides:
        what reads the file asks the hub first)."""
        if not self.run_dir:
            return True
        path = os.path.join(self.run_dir, SHIELDS_FILE)
        try:
            os.makedirs(self.run_dir, exist_ok=True)
            try:
                st = os.lstat(path)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                    raise OSError("the shields' record isn't a file of this user's")
                if st.st_size > (256 << 10):
                    self._prune_shields(path)
            except FileNotFoundError:
                pass
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps(rec) + "\n")
            return True
        except OSError:
            self.record_ok = False
            return False

    def _log_shield(self, event, sid, when, key):
        rec = {"event": event, "id": sid, "t": round(when, 3), "pid": os.getpid(),
               "window_id": key if isinstance(key, int) and not isinstance(key, bool) else None}
        if key == LIVE_KEY:
            rec["kind"] = LIVE_KEY
        self._write(rec)

    def _prune_shields(self, path):
        """Keep the last two days' records and every open shield's (the file is a record of the hub's own, rewritten
        whole)."""
        cut = self.clock() - 2 * 86400
        keep, opened = [], set(self.open_shields.values())
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    if float(r.get("t", 0)) >= cut or r.get("id") in opened:
                        keep.append(line)
                except (ValueError, AttributeError, TypeError):
                    continue
        tmp = path + f".tmp-{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.writelines(keep)
        os.replace(tmp, path)

    def _wanted(self):
        """{key: since} of the shields that should be open now."""
        want = {}
        for w, d in self.displays.items():
            want[w] = d["since"]
        if self.begun:
            want.setdefault(self.begun["window_id"], self.begun["since"])
        if any(h.value for h in self.handles.values()) or self.quiet:
            # (a spent guess's text too: the action-log relay, which can't ask what the hub masks, keeps none of the
            # VM's free text while this is open)
            want[LIVE_KEY] = min([h.made for h in self.handles.values()] + [q["made"] for q in self.quiet.values()])
        return want

    def _sync_shields(self):
        """Open a shield's record for every window now on display (and for the held values), close the rest."""
        want = self._wanted()
        now = self.clock()
        for key, since in want.items():
            if key not in self.open_shields:
                sid = secrets.token_hex(6)
                self.open_shields[key] = sid
                self.spans.append([sid, key, since, None])
                self._log_shield("start", sid, since, key)
        for key in [k for k in self.open_shields if k not in want]:
            sid = self.open_shields.pop(key)
            for sp in self.spans:
                if sp[0] == sid and sp[3] is None:
                    sp[3] = now
            self._log_shield("end", sid, now, key)

    def _beat(self):
        """The record says the open shields are still open (BEAT_S apart): one whose hub went away without closing it
        ends BEAT_GRACE_S after its last word (intervals, open_shields)."""
        now = self.clock()
        if self.open_shields and now - self._last_beat >= BEAT_S:
            self._last_beat = now
            self._write({"event": "beat", "ids": sorted(self.open_shields.values()), "t": round(now, 3),
                         "pid": os.getpid()})

    def _display_on(self, window, since, strong, guesses=None):
        """window on display. guesses: {handle id: when its hold ends} of the guesses alone that showed in it (None:
        something else did, a known format or a value a capture took): a window only guesses put on display goes off
        when the last of those times has passed (or at a whole read that shows none), whatever became of the handles
        (one pushed out at MAX_HANDLES, or dropped when its own window moved on, still counts until its time)."""
        d = self.displays.get(window)
        if d is None:
            self.displays[window] = {"since": since, "strong": bool(strong),
                                     "guess": dict(guesses) if guesses is not None else None}
        else:
            d["strong"] = d["strong"] or bool(strong)
            if d.get("guess") is not None:
                if guesses is None:
                    d["guess"] = None
                else:
                    for hid, until in guesses.items():
                        d["guess"][hid] = max(until, d["guess"].get(hid, 0))
        d = self.displays[window]
        if d.get("guess") is not None and len(d["guess"]) > MAX_SPENT:
            d["guess"] = None           # (more than it keeps track of: held until a whole read shows none)

    def _digest(self, value):
        return hmac.new(self._spent_key, value.encode("utf-8", "surrogateescape"), hashlib.sha256).digest()

    def _spend(self, h, now):
        """A guess's hold ended at its expiry (sweep) or by the owner's release (release()); a handle pushed out at
        MAX_HANDLES, dropped when its window moved on or when the hub ends isn't spent: its window and digest kept
        (bounded), and its value kept for masking only while its handle would have lived (quiet: no hold, no display,
        no capture)."""
        dg = self._digest(h.value)
        self.spent[(h.window, dg)] = now
        self.spent.move_to_end((h.window, dg))
        while len(self.spent) > MAX_SPENT:
            self.spent.popitem(last=False)
        if self.quiet_ends({"made": h.made, "seen": h.seen}) > now:
            self.quiet[h.value] = {"made": h.made, "seen": h.seen}
            self.quiet.move_to_end(h.value)
            while len(self.quiet) > MAX_HANDLES:
                self.quiet.popitem(last=False)

    def quiet_ends(self, q):
        """When a spent guess's text stops being masked: as a handle's would (TTL after the last read that showed it,
        at most MAX_LIFE_S after it was found)."""
        return min(q["seen"] + self.ttl, q["made"] + max(self.ttl, MAX_LIFE_S))

    def _firm(self, hid):
        """A handle that is no longer a guess's alone (a known format found it, a capture took it): every display it
        showed in counts as firm (kept until a whole read shows none)."""
        for d in self.displays.values():
            if d.get("guess") is not None and hid in d["guess"]:
                d["guess"] = None

    # -- state --
    def sweep(self):
        """Expired handles go (their values dropped; a guess's window and digest kept, so it holds nothing there again),
        a --begin shield past its time ends, a window only guesses put on display goes off once they've all ended,
        every window goes off display once no handle read from no window is left, the record says what's open."""
        with self.lock:
            now = self.clock()
            for hid in [h for h, x in self.handles.items() if x.expires(self.ttl) <= now]:
                h = self.handles.pop(hid)
                if h.guess and h.value:
                    self._spend(h, now)
                h.value = ""
            for v in [v for v, q in self.quiet.items() if self.quiet_ends(q) <= now]:
                del self.quiet[v]
            if self.begun and self.begun["until"] <= now:
                self.begun = None
            for w, d in list(self.displays.items()):
                if d.get("guess") is not None:
                    d["guess"] = {x: until for x, until in d["guess"].items() if until > now}
                    if not d["guess"]:
                        self.displays.pop(w)
            if None in self.displays and not any(h.nowin and h.value for h in self.handles.values()):
                self.displays.pop(None)
            self._sync_shields()
            self._beat()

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
        """Whether screenshots of this window are withheld now: it's on display (or every window is: a value read from
        no window), or a --begin shield is on it or on every window."""
        self.sweep()
        with self.lock:
            if self.begun and self.begun["window_id"] in (None, window):
                return True
            return window in self.displays or None in self.displays

    def any_shield(self):
        """Whether any window is on display or shielded: the desktop's screenshots are withheld then."""
        self.sweep()
        with self.lock:
            return bool(self.displays) or self.begun is not None

    def held(self):
        """Whether the hub holds any value now (a live handle)."""
        self.sweep()
        with self.lock:
            return any(h.value for h in self.handles.values())

    def strong(self, window, site):
        """Whether every long high-entropy string is masked on this read: a --begin shield on its window, or its site
        is a capture rule's."""
        with self.lock:
            if self.begun and self.begun["window_id"] in (None, window):
                return True
        return bool(site) and site in self.rule_sites()

    def saw_site(self, window, site):
        """A read of window showed site: a handle of that window on another site goes (the page moved on), and so
        does a --begin shield there. The window stays on display until a whole read of it shows no secret."""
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
            self._sync_shields()

    def forget_site(self, window):
        """A fresh read of window showed no site the hub can trust: what it knew of the window's page goes."""
        with self.lock:
            self.window_sites.pop(window, None)

    def site_for(self, window):
        with self.lock:
            s = self.window_sites.get(window)
            return s[0] if s else None

    def windows_listed(self, ids):
        """A list of every window (list_windows with no filter) without some on display: they're gone, and so is what
        they showed."""
        with self.lock:
            for w in [w for w in self.displays if isinstance(w, int) and w not in ids]:
                self.displays.pop(w)
            self._sync_shields()

    def mask_message(self, msg, window=None, pid=None, site=None, whole=False, bind=None, tool_answer=True):
        """A message from the driver with every secret found (and every live handle's value) replaced by its handle,
        in place. window: the one window the message is about (None: it may be any window's, like a batch's or a
        script's result); bind: the window a new handle is bound to when window is None (a batch's own window). The
        window is put on display when it showed a secret, or taken off when this is a whole read of it (whole: no
        query, nothing cut) that shows none. Returns (how many, whether a new handle was made). Raises Unfinished when
        it can't finish. tool_answer: the message answers a tool call (not the driver's handshake or its tool list,
        where every long random string isn't masked: they're the driver's own words)."""
        self.sweep()
        home = window if window is not None else bind
        if site is None and home is not None:
            site = self.site_for(home)
        with self.lock:
            begun = self.begun
        if site is None and begun and begun["window_id"] in (None, home):
            site = begun["site"]
        strong = tool_answer and self.strong(home, site)
        found = find_values(msg, strong=strong)
        now = self.clock()
        made = []
        shielded_here = bool(begun) and begun["window_id"] in (None, home) and begun["until"] > now
        with self.lock:
            live = {h.value: h for h in self.handles.values() if h.value}
            # Each live handle's value the message shows (on its text as the replacement sees it, the VM's handle
            # brackets taken out; at most MAX_HANDLES searches), even inside a longer value masked with it: renewed,
            # bound, promoted when a known format finds it now, and it keeps its window on display.
            strings = [neutral(k if where == "key" else holder[k]) for where, holder, k, _f, _c in _walk_strings(msg)]

            def shows(v):
                return any(v in x for x in strings)       # each string on its own, as the replacement matches
            guesses, firm, quiet_n, made = {}, False, [0], []
            # A known format anywhere in the message puts its window on display, masked on its own or inside a longer
            # value; a longer value with one inside it holds as a known format's (live below, new in handle_for).
            known = sorted((v for v, k in found.items() if k not in GUESS_KINDS), key=len, reverse=True)
            firm = bool(known)
            inner_rx = re.compile("|".join(re.escape(v) for v in known)) if known else None
            known_chars = sum(len(v) for v in known)
            work = [0]

            def inner_kind(v):
                """The known format found inside v (a guess's value), or None; past INNER_WORK for this message, any
                guess counts as holding one (it can't be told cheaply, so it holds: never less)."""
                if inner_rx is None:
                    return None
                work[0] += len(v) * known_chars     # (the alternation tries every key at each position)
                if work[0] > INNER_WORK:
                    self.unchecked += 1
                    return "a secret (not checked for a key inside it)"
                m = inner_rx.search(v)
                return found[m.group()] if m else None
            for h in [h for h in live.values() if shows(h.value)]:
                h.seen = now
                h.nowin = h.nowin or window is None
                if window is not None and site and not h.site:
                    # A value first read where no page was known, now read in a window whose page is: bound to it.
                    h.window, h.pid, h.site = window, pid, site
                    h.shown = safe_site(site, live)
                kind = found.get(h.value)
                inner = inner_kind(h.value) if h.guess else None
                if h.guess and ((kind is not None and kind not in GUESS_KINDS) or inner):
                    # A known format found it (or one inside it) now: it holds as one from here on (renewed, its
                    # displays kept).
                    h.guess, h.kind = False, kind if kind is not None and kind not in GUESS_KINDS else inner
                    self._firm(h.hid)
                if h.guess:
                    guesses[h.hid] = h.expires(self.ttl)
                else:
                    firm = True
            quiet = set()
            for v, q in self.quiet.items():
                if v not in live and shows(v):
                    q["seen"] = now         # a spent guess's text, masked while reads keep showing it (holds nothing)
                    quiet.add(v)
            values = dict.fromkeys(live, None)
            values.update(found)
            for v in quiet:
                values.setdefault(v, None)
            firm_box = [firm]

            def handle_for(v):
                # Each value as the replacement meets it, string by string, in order (as before: a handle is made
                # only for what is masked, so nested values can't push the live ones out).
                h = live.get(v)
                if h is not None:
                    return h.text()
                kind = values.get(v)
                m = inner_kind(v) if kind is None or kind in GUESS_KINDS else None
                if m is None and not shielded_here and ((kind is None and v in quiet) or (
                        kind in GUESS_KINDS and (home, self._digest(v)) in self.spent)):
                    quiet_n[0] += 1         # a guess whose hold ended: masked, and holds nothing (in a shield: a handle)
                    return MASK
                if len(v) > MAX_VALUE or _CONTROL.search(v):
                    firm_box[0] = True      # (a value no handle takes: too long, or a control character in it)
                    return MASK
                h = Handle(_new_hid(self.handles), v, home, pid, site, m or kind or "a secret", now, held=live)
                h.nowin = window is None
                while len(self.handles) >= MAX_HANDLES:
                    self.handles.popitem(last=False)[1].value = ""
                self.handles[h.hid] = h
                live[v] = h
                made.append(h)
                if h.guess:
                    guesses[h.hid] = h.expires(self.ttl)
                else:
                    firm_box[0] = True
                return h.text()
            n = replace_values(msg, values, handle_for) - quiet_n[0]
            firm = firm_box[0]
            shown = firm or bool(guesses)
            if shown:
                self._display_on(window, now - PREROLL_S, strong, None if firm else guesses)
            elif whole and window is not None and window in self.displays:
                # Off display only when this read, at the strength the window went on display with, shows nothing.
                if not (self.displays[window]["strong"] and not strong and find_values(msg, strong=True)):
                    self.displays.pop(window)
            self._sync_shields()
        return (n if shown else 0), bool(made)

    def register(self, value, window, pid, site, kind):
        """A value a --from capture took (a field, the clipboard, the selection), which no detector may find again:
        held as a handle from now on (masked wherever it shows while reads keep showing it), and its window on
        display. Returns the handle."""
        now = self.clock()
        with self.lock:
            for h in self.handles.values():
                if h.value == value:
                    h.seen, h.sticky, h.guess = now, True, False
                    self._firm(h.hid)
                    break
            else:
                h = Handle(_new_hid(self.handles), value, window, pid, site, kind, now,
                           held=[x.value for x in self.handles.values()], sticky=True)
                while len(self.handles) >= MAX_HANDLES:
                    self.handles.popitem(last=False)[1].value = ""
                self.handles[h.hid] = h
            self._display_on(window, now - PREROLL_S, True)
            self._sync_shields()
            return h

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
                              f"after its value was last read; one only a guess found, {self.ttl} s after it was found), "
                              "was read on another computer, or the page moved on. Read the page again for a fresh one "
                              "(a guess's value read again in its window is masked without a handle: `metacomputer "
                              "secrets capture --begin --window-id W` first, then read it)")
            if window is not None and h.window is not None and h.window != window:
                return None, f"handle {hid} was read in window {h.window}, not window {window}"
            now_site = self.window_sites.get(h.window, (None, 0))[0] if h.window is not None else None
            if now_site and h.site and now_site != h.site:
                return None, f"handle {hid} was read on {h.shown}, and its window shows {safe_site(now_site)} now"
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

    def scrub(self, obj):
        """An answer of the hub's own, with every value it holds replaced by that value's handle, in place (its own
        words, handles included, kept). Returns how many."""
        with self.lock:
            live = {h.value: h for h in self.handles.values() if h.value}
            if not live:
                return 0
            return replace_values(obj, live, lambda v: live[v].text(), neutralize=False)

    def mask_texts(self, obj, strong=False, words_ok=True):
        """Text a command outside the hub was given by the VM (`metacomputer sh`'s output, `inspect`'s): every value the
        hub holds as its handle, every other secret the detectors find (with words_ok: a run of words isn't a random
        string, a command's output being full of files' names) and every spent guess's value as MASK; in place (no new
        handle, no window on display). Returns how many."""
        found = find_values(obj, strong=strong, words_ok=words_ok)
        with self.lock:
            live = {h.value: h for h in self.handles.values() if h.value}
            values = dict(found)
            values.update(dict.fromkeys(self.quiet))
            values.update(dict.fromkeys(live, None))
            return replace_values(obj, values, lambda v: live[v].text() if v in live else MASK)

    def held_values(self):
        with self.lock:
            return [h.value for h in self.handles.values() if h.value]

    def masked_values(self):
        """Every value the hub masks in text without finding it: its live handles' and its spent guesses' (quiet)."""
        with self.lock:
            return self.held_values() + list(self.quiet)

    def begin(self, window, site, seconds):
        with self.lock:
            now = self.clock()
            secs = max(10, min(int(seconds or BEGIN_DEFAULT_S), BEGIN_MAX_S))
            self.begun = {"id": secrets.token_hex(6), "window_id": window, "site": site, "since": now, "until": now + secs}
            self._sync_shields()
            return {"window_id": window, "site": safe_site(site), "until": int(now + secs), "seconds": secs}

    def begun_on(self, window):
        """The --begin shield on window (or on every window), or None."""
        with self.lock:
            b = self.begun
            return b if b and b["window_id"] in (None, window) and b["until"] > self.clock() else None

    def end(self):
        with self.lock:
            had = self.begun is not None
            self.begun = None
            self._sync_shields()
            return had

    def quarantine(self, dirs):
        """The driver's recording a shield stopped: its folders (None: one the hub doesn't know) are recorded, and what
        metacomputer copies from the computer leaves them out (bin/metacomputer, lib/capture_gate.py)."""
        rec = {"t": round(self.clock(), 3), "dirs": sorted({d for d in dirs if isinstance(d, str) and d}) or None}
        with self.lock:
            self.quarantined.append(rec)
        if self.run_dir:
            try:
                os.makedirs(self.run_dir, exist_ok=True)
                fd = os.open(os.path.join(self.run_dir, QUARANTINE_FILE), os.O_WRONLY | os.O_CREAT | os.O_APPEND
                             | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "a") as f:
                    f.write(json.dumps(rec) + "\n")
            except OSError:
                self.record_ok = False

    def close(self):
        """The hub ends: every value dropped, every shield's record closed."""
        with self.lock:
            for h in self.handles.values():
                h.value = ""
            self.handles.clear()
            self.quiet.clear()
            self.begun = None
            self.displays.clear()
            self._sync_shields()

    def status(self):
        self.sweep()
        with self.lock:
            now = self.clock()
            out = {"handles": [h.listing(self.ttl, now) for h in self.handles.values()], "ttl_s": self.ttl,
                   "on_display": [w if w is not None else "every window" for w in self.displays]}
            if self.begun:
                out["shield"] = {"window_id": self.begun["window_id"], "site": safe_site(self.begun["site"]),
                                 "ends_in_s": max(0, int(self.begun["until"] - now))}
            return out

    def state(self, since=None):
        """What the commands outside the hub ask (lib/capture_gate.py): whether a value is held, whether a shield is
        open, why (what holds it, in words: why()), the shields' spans since a time (the hub's own record: it holds when
        the file couldn't be written), and the quarantined recordings. Never a value."""
        self.sweep()
        with self.lock:
            lo = float(since) if isinstance(since, (int, float)) and not isinstance(since, bool) else 0.0
            spans = [[sp[2], sp[3]] for sp in self.spans if sp[1] != LIVE_KEY and (sp[3] is None or sp[3] >= lo)]
            held = any(h.value for h in self.handles.values())
            shielded = bool(self.displays) or bool(self.begun)
            out = {"held": held, "shielded": shielded, "spans": spans, "record_ok": self.record_ok,
                   "quarantined": list(self.quarantined)}
            if held or shielded:
                out["why"] = self.why()
            return out

    def why(self):
        """What holds this computer now, in words for a refusal or a note: each live handle (its id, what it looked
        like, the rule that found it, where and how long ago, when it ends), the windows still on display, a --begin
        shield, and what the owner can do (OWNER_HINT). Never a value."""
        self.sweep()
        with self.lock:
            now = self.clock()
            live = [h for h in self.handles.values() if h.value]
            parts = [h.held_words(self.ttl, now) for h in live[-4:]]
            if len(live) > 4:
                parts.insert(0, f"{len(live) - 4} more handle(s)")
            held_in = {h.window for h in live}
            shown = [w for w in self.displays if w not in held_in]
            if shown:
                parts.append("still on display (until a whole read of it, no query, shows no secret): "
                             + ", ".join(f"window {w}" if w is not None else "every window" for w in shown[:8]))
            if self.begun:
                w = self.begun["window_id"]
                parts.append(f"a `secrets capture --begin` shield on {'window ' + str(w) if w is not None else 'every window'}"
                             f", ends in {_span(self.begun['until'] - now)} (or at `--end`)")
            if not parts:
                return "Nothing is held now."
            return "What holds it: " + "; ".join(parts) + ". " + OWNER_HINT

    def release(self, hid=None):
        """The owner ends a hold now (`metacomputer secrets release`, at their own terminal: the hub checks): one handle,
        or every one (hid None). Its value is dropped (a guess's window and digest kept, as at its expiry: found there
        again, it holds nothing), and the windows it held on display come off unless another live handle was read
        there; --all takes every window off display (a --begin shield stays: `--end` ends it). Returns
        [{handle, kind, found_by, window_id}] of what was released (never a value)."""
        with self.lock:
            now = self.clock()
            hs = list(self.handles.values()) if hid is None else [h for h in [self.handles.get(hid)] if h is not None]
            out = []
            for h in hs:
                self.handles.pop(h.hid, None)
                if h.guess and h.value:
                    self._spend(h, now)
                if h.value:
                    out.append({"handle": h.hid, "kind": h.kind, "found_by": h.found_by(), "window_id": h.window})
                h.value = ""
            if hid is None:
                self.displays.clear()
            else:
                for o in out:
                    w = o["window_id"]
                    if w in self.displays and not any(x.value and x.window == w for x in self.handles.values()):
                        self.displays.pop(w)
                if None in self.displays and not any(x.nowin and x.value for x in self.handles.values()):
                    self.displays.pop(None)
            self._sync_shields()
            return out


def _read_shields(path, tail=None):
    """{shield id: [from, to|None, last word, kind]} from the shields' record. FileNotFoundError when there's none;
    OSError when it can't be read (the caller fails closed)."""
    spans = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    for line in lines[-tail:] if tail else lines:
        try:
            r = json.loads(line)
            t = float(r.get("t"))
        except (ValueError, TypeError, AttributeError):
            continue
        ev = r.get("event")
        if ev == "start":
            spans[r.get("id")] = [t, None, t, r.get("kind")]
        elif ev == "end" and r.get("id") in spans:
            spans[r["id"]][1] = t
        elif ev == "beat" and isinstance(r.get("ids"), list):
            for sid in r["ids"][:256]:
                sp = spans.setdefault(sid, [t, None, t, None])
                if sp[1] is None:
                    sp[2] = max(sp[2], t)
    return spans


def open_shields(run_dir, now=None):
    """Whether the shields' record says a shield is open now (a value held, or a window on display): an unended one
    whose hub said so within BEAT_GRACE_S. A record that exists but can't be read counts as open."""
    path = os.path.join(run_dir or "", SHIELDS_FILE)
    try:
        spans = _read_shields(path, tail=4000)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    now = time.time() if now is None else now
    return any(b is None and now - last < BEAT_GRACE_S + PREROLL_S for _a, b, last, _k in spans.values())


def intervals(path, started, ended, margin=2.0, extra=()):
    """The time ranges [(from, to)] of a recording (seconds from its start) that a shield covered (a window on display
    or a --begin shield; never the held-values span), from the shields' record and extra ([from, to|None]: the hub's
    own record): each from its start (less margin) to its end (plus margin); an unended one to the recording's end, or
    to BEAT_GRACE_S after the last time its hub said it was open, whichever is first; merged. FileNotFoundError is no
    record; another OSError the caller fails closed on."""
    raw = []
    try:
        for a, b, last, kind in _read_shields(path).values():
            if kind == LIVE_KEY:
                continue
            raw.append((a, b if b is not None else min(ended, last + BEAT_GRACE_S + PREROLL_S)))
    except FileNotFoundError:
        pass
    for x in extra or ():
        try:
            a, b = float(x[0]), (float(x[1]) if x[1] is not None else ended)
        except (TypeError, ValueError, IndexError):
            continue
        raw.append((a, b))
    out = []
    for a, b in raw:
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


def quarantined(run_dir):
    """The quarantined driver recordings' folders (QUARANTINE_FILE), and whether one's folder isn't known: (dirs,
    unknown). A record that exists but can't be read counts as unknown (the caller leaves every recording out)."""
    dirs, unknown = set(), False
    try:
        with open(os.path.join(run_dir or "", QUARANTINE_FILE), encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(r, dict):
                    continue
                ds = r.get("dirs")
                if ds is None:
                    unknown = True
                elif isinstance(ds, list):
                    dirs.update(d for d in ds if isinstance(d, str) and d)
    except FileNotFoundError:
        pass
    except OSError:
        unknown = True
    return sorted(dirs), unknown
