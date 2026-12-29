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
  high-entropy string, known format or not; in a command's output outside the hub (`sh`, `inspect`, `claude`, `task
  verify`: words_ok) while a value is held or shown, the same but a run of words, short numbers and file extensions
  joined by hyphens, underscores, dots or slashes (a file's name, a slug, a version: wordy());
and never by a guess (a label nearby) in the driver's own ids (told by their shape: DRIVER_ID), the host of an address
(https://host/...) or the number in a `name=number` pair the driver writes (window_id=12345678): a `name=value` token
whose name is lowercase words is passed over only when its value is digits alone or a driver id, and otherwise masked
when either its value or the whole token qualifies.
It is a heuristic: a key in a format nobody listed, shown away from any label on a site no rule names, isn't caught
(`secrets capture --begin` first covers that). A value, once found, is hidden wherever it appears in that message and
in every later message from that computer while its handle lives. No field is left out because of its name: only an
image or a sound whose bytes are one (checked) is passed over.

Pixels can't be masked: a window a secret was shown in is "on display" (CaptureState.displays) from the read that found
it until a whole read of that window shows none (its handle's expiry doesn't end it); meanwhile the hub withholds
screenshots of that window and of the whole desktop, and the desktop recording's time range is blanked when it's saved
(lib/recording.py blank, from RUN_DIR/capture-shields.jsonl and the hub's own record).

The action-log relay (lib/actionlog.py), a separate process, uses the stateless form (mask_value with no state):
the same detection, with a fixed mask and no handle; it keeps no free text of the VM's while the hub holds a value.
"""
import base64
import binascii
import bisect
import collections
import contextlib
import copy
import functools
import hashlib
import json
import math
import os
import re
import secrets
import stat
import threading
import time
import urllib.parse
from itertools import compress, count

HERE = os.path.dirname(os.path.abspath(__file__))
FORMATS_FILE = os.path.join(HERE, "secret_formats.json")
OPEN, CLOSE = "⟦", "⟧"                    # a handle's brackets: never left in the VM's own text (neutral())
# The longest body Handle.text() writes: a length of up to 8 digits (a message is at most 64 MiB), " chars, looks
# like ", the longest kind (28: "a key in a connection string") and the longest site (https:// with a 253-character
# host and a port: 267), with the commas: 324, and 21 more in last_of (tests/test_secret_capture.py computes it). Room
# above that.
HANDLE_BODY_MAX = 400
HANDLE_RE = re.compile(r"⟦secret (h[a-z2-7]{6}): [^⟦⟧\n]{1,%d}⟧" % HANDLE_BODY_MAX)
LAST_RE = re.compile(r"⟦secret h[a-z2-7]{6}: the last (\d+) of ")        # (one that stands for its value's end: last_of)
HANDLE_ID_RE = re.compile(r"^h[a-z2-7]{6}$")
MASK = "[secret hidden by metacomputer]"  # the stateless form (the action log): no handle, no value
TTL_S = 300                               # a handle lives this long after its value was last seen in a read
MAX_LIFE_S = 900                          # ...and never longer than this after it was made (one a read finds)
MAX_HANDLES = 64                          # live handles a read found, per computer: past it, the least recently seen go
MAX_STICKY = 16                           # ...and values a --from capture took, a bound of their own (never pushed out
                                          # by found ones)
MAX_RELEASED = 256                        # values the owner released, per computer, for the hub's life (then refused)
MAX_TAKEN = 256                           # values --from captures took that the hub still looks for (then refused)
ROW_WORDS = 32                            # how many of a table row's cells are looked at for a label
MEMO_MAX = 65536                          # one spans() call remembers this many answers (tokens, labels' windows)...
MEMO_TOKEN_MAX = 256                      # ...for tokens up to this long
MAX_DIGESTS = 65536                       # values every window's display keeps digests of (past it: it can't end)
MAX_LABELS = 256                          # the labels its clients give their own sessions that the hub remembers...
MAX_LABEL = 64                            # ...none longer than one can be
PREROLL_S = 15                            # a handle found in a read: the key was on screen before the hub saw it
BEGIN_MAX_S = 1800                        # a --begin shield lasts at most this long (default BEGIN_DEFAULT_S)
BEGIN_DEFAULT_S = 600
BEAT_S = 60                               # the hub says its open shields are still open this often (the record)
BEAT_GRACE_S = 150                        # a shield whose hub stopped saying so ends this long after its last word
MAX_NODES = 2_000_000                     # a message with more values isn't checked: it isn't passed on
MAX_VALUE = 8192                          # a value longer than this is never a handle's (masked all the same); in
                                          # bytes, what the vault stores at most (vault/Capture.swift maxCaptureBytes)
MIN_REGISTERED = 8                        # a --from capture takes a value at least this long (it is masked from then on)
SHIELDS_FILE = "capture-shields.jsonl"    # in the computer's RUN_DIR: when screenshots were withheld (recordings)
SHIELDS_KEEP_S = 2 * 86400                # what's older leaves that record once it's long (SHIELDS_PRUNE bytes)...
SHIELDS_KEEP_MAX_S = 30 * 86400           # ...but what a recording that isn't finished yet needs stays this long
SHIELDS_PRUNE = 256 << 10
NOT_WHOLE = 0                             # its time (mtime) once a write to it failed, until the next one that doesn't
RECORDING_STATE = "manual-recording"      # in RUN_DIR: the desktop recording under way, or not finished yet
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
EVERY_WINDOW_NOTE = ("Every window is shielded: a key was read from no one window (a script's result, the clipboard, a "
                     "batch). It ends after list_windows with no filter, then a whole read of each window it lists "
                     "(get_window_state with no query, no since and max_elements above the window's size) that doesn't "
                     "show the values it saw, then list_windows again; {left}.")
EVERY_WINDOW_OWNER = ("A window that can't be read whole keeps it on: then the owner ends it with `metacomputer secrets "
                      "release --all` in their own terminal (or restarts the hub: `metacomputer hub stop`, then "
                      "`metacomputer hub start`, which drops every value it holds).")
# Why a guest's desktop window's read (site_secrets desktop_blank) didn't count, or no longer does, for every window's
# shield.
DESK_STALE = ("a desktop window whose last list came before the key was read: list every window (list_windows with no "
              "filter), then read it again")
DESK_CHANGED = ("a desktop window that the last list no longer shows as the desktop's (its pid, app, title or shape "
                "changed): read it again")
SECRET_NOTE = ("metacomputer hid {n} secret(s) in this result as handles (⟦secret h…⟧): the value stays in the hub. "
               "Store one with `metacomputer secrets capture HANDLE --as NS/NAME [--to DEST]`; never try to reveal it.")

# The fields of an object that say what it is, and the ones that hold its value (an accessibility node's, a form field's),
# as field_name() gives a field's name: the card masks (lib/cardmask.py) read the same ones.
CUE_KEYS = {"name", "label", "title", "description", "placeholder", "arialabel", "help", "roledescription"}
VALUE_KEYS = {"value", "text", "content", "currentvalue", "valuetext"}
# ...and a row's own words, which can be all it shows (ROW): a label in a row of a list before it counts for them too, as for a
# string that is a row, but not for what reads as a name (reads_as_name). Not its title: a window's or a tab's, whose list is no
# page's rows.
ROW, ROW_KEYS = "row", {"label", "name"}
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
_TOKEN_REST = re.compile(r"[A-Za-z0-9+/=_-]*")
# A token that is a name, '=' and a value (window_id=12345678, pid=1482): when the name is lowercase words joined by
# underscores (each a word: _word_piece), its value is judged first, then the whole token; a value of digits alone or
# a driver id is passed over. Never a random string's own '=' padding.
_NAME_EQ = re.compile(r"([a-z][a-z_]{0,40})=(?=[^=])")
# The pieces of a joined token (wordy()), and what a piece that reads as a word, a short number or an extension is.
_PIECE_SEP = re.compile(r"[-_./]")
_WORD_PIECE = re.compile(r"\d{0,4}([A-Za-z]{2,12})\d{0,4}")
_HEX_PIECE = re.compile(r"[0-9a-fA-F]{8,}")
_TIME_PIECE = re.compile(r"\d{1,4}T\d{1,4}|\d{1,4}Z")      # a date's and a time's joint, a time's zone (02T14, 22Z)
_CONSONANTS4 = re.compile(r"[b-df-hj-np-tv-xz]{4}", re.I)
# The parts of a name (reads_as_name()), the words run together in one (camelCase), and what a word has at least one of.
_NAME_SEP = re.compile(r"[-_/+=]")
_NAME_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_VOWEL = re.compile(r"[aeiouy]", re.I)
_CONSONANTS5 = re.compile(r"[b-df-hj-np-tv-xz]{5}", re.I)
NAME_MAX = 256                            # (a longer token is no name)
LABELLED, RANDOM = "a labelled secret", "a long random string"
GUESS_KINDS = (LABELLED, RANDOM)          # what only a guess finds (not a known format)
# The driver's own ids, told by their shape and never by the field that holds one (a script's result has any fields it
# likes): a snapshot and its elements, a page and its refs, a tab, its browser and a continuation, a capture. Never masked
# as a guess (a known format, or a value found elsewhere, still is).
DRIVER_ID = re.compile(r"^(?:s[0-9a-f]{8}(?::\d+)?|p\d+(?::\d+)?|(?:tab|bt|bc)-[0-9a-f-]{36}|capture_[0-9a-f]{32}_[0-9a-f]{16})$")
# An address: its scheme, right before a token that starts with two slashes, the host that token starts with, and what
# else stands before the address's path. A scheme is a whole word, never the end of a longer one (secret_value://...):
# only a web address may start right after other letters or digits (a terminal's colour code, text with no spaces).
_SCHEME = re.compile(r"(?:(?<![\w+.-])[A-Za-z][A-Za-z0-9+.-]{0,30}|(?<![_+.-])https?):\Z")
_HOST = re.compile(r"//[a-z0-9-]{0,63}(?:/|\Z)")
_AUTHORITY_MAX = 256                      # (a host has at most 253 characters)
_AUTHORITY = re.compile(r"[^\s/?#\"'<>\\]{0,%d}" % _AUTHORITY_MAX)
# A character written as a code, whose letters and digits aren't the text's: a terminal's colour; \n, \u201c or \x9c, as JSON
# text and a program's own printing have them; %3D, as an address has it. A word ends before one, and one starts right after
# it. All of a code but its first character is blanked in what's looked at, one for one, with a character that is no letter,
# digit or space. (A colour's numbers have three digits at most: a longer one is the text's own.)
BLANK = "\ufdd0"
_COLOUR = r"\[[0-9]{0,3}(?:;[0-9]{0,3}){0,15}[A-Za-z]"
_PAINT = re.compile("\x1b" + _COLOUR)
_ENCODED = re.compile(r"%[0-9A-Fa-f]{2}")
# After a backslash: in most texts it can be a code's or the text's own (C:\new), so every one that may start a code is
# looked at both ways (only the one next to the letters counts, however many come before it: a pattern that took them all
# would need the square of their number in steps). What JSON wrote leaves no doubt: there, backslashes go in pairs.
_LETTERS = r"(?:u001[bB]|x1[bB]|033|e)" + _COLOUR + r"|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|[bfnrt]"
_CODES = re.compile(r"\\(?:" + _LETTERS + ")")
_ESCAPES = re.compile(r"\\(?:(" + _LETTERS + r")|[\s\S])")
# Where JSON wrote a part of a text: an object, a list with a string, a list or an object in it (after any numbers and such),
# or a row of the driver's tree (its strings are written as JSON's).
_WRITTEN = re.compile(r'^ *- \[\d{1,7}\] [a-z][a-z ]{0,40}? "(?P<row>.*)|\{(?=\s*")'
                      r'|\[(?=\s*(?:(?:-?\d[\d.eE+-]*|true|false|null)\s*,\s*)*["\[{])', re.M)
_DECODE = json.JSONDecoder().raw_decode
_DIGIT, _LETTER = re.compile("[0-9]"), re.compile("[A-Za-z]")
JSON_TRIES = 16                           # (how many parts that look like JSON and aren't, before a text's others aren't tried)
_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")
_DATA_URL = re.compile(r"data:(image|audio|video)/[a-z0-9.+-]{1,40};base64,", re.I)
# What image and sound files start with: a field is passed over only when its bytes are one of these.
_MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"ID3", b"OggS", b"fLaC", b"\x1aE\xdf\xa3")


class Unfinished(Exception):
    """The check couldn't finish: the caller doesn't pass the message on."""


def own_names(labels):
    """{a token of a label: [(the label, where in it the token starts)]}: how Detector.spans tells the agent's own labels
    (CaptureState.know_labels) in a text."""
    out = {}
    for label in labels:
        for m in _TOKEN.finditer(label):
            out.setdefault(m.group(), []).append((label, m.start()))
    return out


def _blanked(m):
    return m[0][0] + BLANK * (len(m[0]) - 1)


def uncoloured(text):
    """text to look in: a terminal's colours in it blanked, one for one, so every place in it stays the same. The same
    object when it has none."""
    return _PAINT.sub(_blanked, text) if "\x1b" in text else text


def apart(text):
    """The same, with the letters of all that may be a code after a backslash blanked too."""
    return uncoloured(_CODES.sub(_blanked, text) if "\\" in text else text)


def apart_json(text):
    """The same for text that JSON wrote: only what is a code there, and the backslash of a quote."""
    return _ESCAPES.sub(lambda m: _blanked(m) if m[1] else BLANK + '"' if m[0] == '\\"' else m[0], text)


def _apart_too(text):
    """apart, with an address's codes (%3D) blanked too."""
    return _ENCODED.sub(_blanked, apart(text)) if "%" in text else apart(text)


def _json_parts(text):
    """[start, end) of each part of text that JSON wrote: all of it, or what _WRITTEN looks for."""
    if text.lstrip()[:1] == '"':
        with contextlib.suppress(ValueError, RecursionError):
            json.loads(text)
            yield 0, len(text)
            return
    at = failed = 0
    while failed < JSON_TRIES and (m := _WRITTEN.search(text, at)):
        s, at = m.span()
        if m["row"] is None:
            try:
                at = _DECODE(text, s)[1]
            except (ValueError, RecursionError):
                failed += 1
                continue
        yield s, at


class _Codes:
    """The codes in a text. look: the text with all that may be a code's letters blanked. sure: with only those that can't
    be the text's own, and the backslash of a quote in what JSON wrote."""

    def __init__(self, text):
        self.text, self.look = text, _apart_too(text)

    @functools.cached_property
    def sure(self):
        text, out, at = self.text, [], 0
        for s, e in _json_parts(text) if "\\" in text else ():
            out += text[at:s], apart_json(text[s:e])
            at = e
        return _ENCODED.sub(_blanked, uncoloured("".join(out) + text[at:]))


def _last_lines(text):
    return "\n".join(text.rsplit("\n", 3)[-3:])


# --- the detectors (data) ---------------------------------------------------------------------------------------------
class Detector:
    def __init__(self, data):
        self.formats = [(f["kind"], re.compile(f["pattern"])) for f in data["formats"]]
        self.labels = re.compile(data["labels"])
        self.labelled = (int(data["labelled"]["min_len"]), float(data["labelled"]["min_bits"]))
        self.site_wide = (int(data["site_wide"]["min_len"]), float(data["site_wide"]["min_bits"]))

    def known(self, text, codes=None):
        """[(start, end, kind)] of the known formats in text, as it stands and right after a code. None starts in letters
        that can only be a code's, or ends with the backslash of a quote after it; what may start in the text's own letters
        (C:\\npm_...) starts there. codes: the text's _Codes."""
        codes = codes or _Codes(text)
        look, raw = codes.look, self._known(text)
        if "\\" not in text and look == text:
            return raw

        def whole(s, e):
            if look[s] == BLANK or text[e - 1] == "\\":
                while s < e and codes.sure[s] == BLANK:
                    s += 1
                e -= text[e - 1] == "\\" and codes.sure[e - 1] == BLANK
            return s, e
        out = raw if look == text else raw + self._known(look)
        return list(dict.fromkeys((*whole(s, e), kind) for s, e, kind in out))

    def _known(self, text):
        out = []
        for kind, rx in self.formats:
            for m in rx.finditer(text):
                if "v" in rx.groupindex and m.group("v"):
                    out.append((m.start("v"), m.end("v"), kind))
                else:
                    out.append((m.start(), m.end(), kind))
        return out

    def cue_before(self, text, s, memo=None):
        """Whether a label names a key, secret, token or password just before position s: on the same line, or on the
        two lines before it (at most 160 characters back). memo: answers by the text looked at (one spans() call's)."""
        w = text[max(0, s - 160):s]
        if memo is not None and w in memo:
            return memo[w]
        out = bool(self.labels.search(_last_lines(w)))
        if not out:                                     # (JSON text's \n is a line's end here, too)
            look = _apart_too(w.replace("\\n", "\\\n"))
            out = look != w and bool(self.labels.search(_last_lines(look)))
        if memo is not None and len(memo) < MEMO_MAX:
            memo[w] = out
        return out

    def spans(self, text, strong=False, cue=False, words_ok=False, names=None):
        """[(start, end, kind)]: known formats; a long high-entropy token after a label (or anywhere when cue: the
        object or a row before it is labelled so; with ROW, unless it reads as a name); with strong, every long high-entropy
        token (but, with words_ok, a run of words: wordy). A `name=value` token whose name is words is masked when either its value or the whole token
        qualifies (the value alone when it does), and passed over only when its value is digits alone, a driver id or one
        of names (window_id=12345678): the name is never stripped to judge less. A token a known format covers whole (or
        whose value it covers whole) is the known format's; one it covers only in part is still judged. names: the
        agent's own labels (own_names), whole, are passed over as the driver's ids are. A code's letters aren't a token's:
        what follows them is judged. Where they may be the text's own, it's judged both ways, and the longer one counts."""
        if DRIVER_ID.match(text):
            return []                       # (an answer can hold 200,000 of them)
        codes = _Codes(text)
        look = codes.look
        out = self.known(text, codes)
        names = names or {}
        # The known spans by start, with the furthest end reached so far: whether one covers [a, b) is a bisect.
        known = sorted((s, e) for s, e, _k in out)
        starts, reach, far = [s for s, _e in known], [], -1
        for _s, e in known:
            far = max(far, e)
            reach.append(far)

        memo, cues = {}, {}         # (each bounded: MEMO_MAX)

        def covered(a, b):
            i = bisect.bisect_right(starts, a) - 1
            return i >= 0 and reach[i] >= b

        def before_known(a, b):
            """Where in [a, b) a known format starts that goes on past b; b when none does."""
            i = bisect.bisect_right(starts, a)
            while i < len(known) and known[i][0] < b:
                if known[i][1] > b:
                    return known[i][0]
                i += 1
            return b

        def an_id(t, at):
            """Whether t (at in text) is one of the driver's ids, or stands in a label the agent chose itself."""
            return bool(DRIVER_ID.match(t)) or any(at >= n and text.startswith(label, at - n)
                                                    for label, n in names.get(t, ()))

        def value_at(tok):
            """Where the value of a `name=value` token starts when its name is words; 0 for any other token."""
            nv = _NAME_EQ.match(tok)
            return nv.end() if nv and all(_word_piece(p) for p in nv.group(1).split("_") if p) else 0

        def judged(tok, start):
            """(start, end, kind) of what a guess hides of a token; () when it's passed over, None when it's no key's."""
            if len(tok) > MAX_VALUE and media_bytes(tok):
                return ()                   # (a picture's or a sound's own bytes in a text, as in a field of theirs)
            if tok.startswith("//"):
                n = self._address(text, tok, start)
                tok, start = tok[n:], start + n
            # (DB_PASSWORD=value!more: the value a known format covers is masked whole, so only what's before it is judged)
            whole, tok = tok, tok[:before_known(start, start + len(tok)) - start]
            if tok.isdigit() or an_id(tok, start):
                return ()
            cands = [(tok, start, True)]
            if eq := value_at(tok):
                val = tok[eq:]
                if val.isdigit() or an_id(val, start + eq):
                    return ()           # the driver's name=number or name=id (window_id=12345678): no guess
                # The value alone first, then the whole token; the whole token is never a random string when the value
                # is a run of words in a command's output (the name before it doesn't make it random), but it's still
                # a labelled secret next to a label.
                cands = [(val, start + eq, True), (tok, start, not (words_ok and wordy(val)))]
            if any(covered(at, at + len(t)) for t, at, _r in cands):
                return ()               # (a known format already masks it, or its whole value)
            for t, at, random_ok in cands:
                kind = self._guess(text, t, at, strong and random_ok, cue, words_ok, memo, cues)
                if kind:
                    return at, at + len(t), kind
            if len(tok) < len(whole) and entropic(tok, *self.labelled):     # (long enough with what's after it: <a key>=postgres://)
                kind = self._guess(text, whole, start, strong, cue, words_ok, memo, cues)
                return kind and (start, start + len(tok), kind)
            return None
        for m in _TOKEN.finditer(text):
            tok, start = m.group(), m.start()
            own = tok if look is text else look[start:m.end()].lstrip(BLANK)
            after = m.end() - len(own)      # (a token starts with a code's letters, or has none)
            if after == start:
                got = judged(tok, start)
            elif codes.sure[start] == BLANK:
                # What's only too short for a key without the code's letters (it has a digit and a letter of its own, and isn't
                # words) is judged with them, and masked from after them.
                got = judged(tok[after - start:], after)
                if (got is None and _DIGIT.search(own) and _LETTER.search(own)
                        and not (words_ok and wordy(own[value_at(own):])) and (got := judged(tok, start))):
                    least, _bits = self.labelled if got[2] is LABELLED else self.site_wide
                    got = (max(after, got[0]), *got[1:]) if len(own) < least else None
            elif covered(after, m.end()):
                continue                    # (a known format right after a code)
            else:
                got = judged(tok, start)
                if got is None and (got := judged(tok[after - start:], after)) and got[0] == after:
                    got = start, *got[1:]
            if got:
                out.append(got)
        return out

    def _address(self, text, tok, start):
        """How much of a token that starts with two slashes (at start in text) isn't judged: an address's host
        (https://host/...), or the slashes alone when a user's name stands where the host would (an @ comes before the
        address's path: https://name:password@host/) or it isn't a host's shape. 0 when no address's scheme comes before
        it, or a label does ("key://..."): two slashes are base64 like any other two characters."""
        scheme = _SCHEME.search(text, max(0, start - 40), start)
        if scheme is None or self.labels.search(scheme.group()):
            return 0
        host = _HOST.match(tok)
        if host is None:
            return 2
        if host.end() == len(tok) and not host.group().endswith("/"):
            rest = _AUTHORITY.match(text, start + len(tok)).group()
            if "@" in rest or len(rest) >= _AUTHORITY_MAX:
                return 2
        return host.end()

    def _guess(self, text, tok, start, strong, cue, words_ok, memo=None, cues=None):
        """RANDOM or LABELLED when tok (at start in text) is a long random string to mask, else None. A value of digits
        alone is never a labelled secret. memo, cues: one spans() call's answers for a token (up to MEMO_TOKEN_MAX
        characters) and for a label's window, each at most MEMO_MAX of them (a message that repeats itself costs what
        its distinct parts do; one of many distinct parts costs no more memory than MEMO_MAX answers)."""
        key = (tok, strong, words_ok)
        got = memo.get(key) if memo is not None else None
        if got is None:
            lmin, lbits = self.labelled
            smin, sbits = self.site_wide
            got = (RANDOM if strong and entropic(tok, smin, sbits) and not (words_ok and wordy(tok)) else
                   None, not tok.isdigit() and entropic(tok, lmin, lbits))
            if memo is not None and len(tok) <= MEMO_TOKEN_MAX and len(memo) < MEMO_MAX:
                memo[key] = got
        rnd, lab = got
        if rnd:
            return rnd
        if lab and (cue and not (cue == ROW and reads_as_name(tok)) or self.cue_before(text, start, cues)):
            return LABELLED
        return None


def entropic(tok, min_len, min_bits):
    """A long string that looks random: at least min_len characters and min_bits of Shannon entropy per character,
    with letters and digits both (or 32+ characters of mixed case at 4 bits). One longer than MAX_VALUE, padding not
    counted, is judged by its first MAX_VALUE characters."""
    t = tok.strip("=")[:MAX_VALUE]
    if len(t) < min_len:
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
    if sum(1 for p in pieces if p.isdigit() and len(p) >= 4) > 1:
        return False                # (more than one long number: an account's or a recovery code's groups, not a date)
    numbers = [p for p in pieces if p.isdigit()]
    if len(numbers) > 3 or sum(len(p) for p in numbers) > 10:
        return False                # (a code of many short numbers: a date has three, of eight digits; a version three)
    words = [p for p in pieces if _word_piece(p)]
    if not any(not p.isdigit() for p in words) or 3 * len(words) < 2 * len(pieces):
        return False
    # Most of its words have no digit in them (erdos, distance): generated pieces each with a number (Cobalt7-River93)
    # aren't a file's name.
    lettered = [p for p in words if not p.isdigit() and not _TIME_PIECE.fullmatch(p)]
    if 2 * sum(1 for p in lettered if not any(c.isdigit() for c in p)) < len(lettered):
        return False
    return all(len(p) <= 3 for p in pieces if not _word_piece(p))


def reads_as_name(tok):
    """Whether a token reads as a name, as a button, a link or a menu entry has one (a path, a slug, a file's name): each of its
    parts is a number, at most four characters, or words with up to four digits around them; at least one is a word; and they
    aren't three or more of one length (a code in groups). A key's digits and capitals can stand anywhere in it. (wordy() is
    for a command's output, where every token is judged, near a label or not.)"""
    parts = [p for p in _NAME_SEP.split(tok) if p] if len(tok) <= NAME_MAX else []
    if len(parts) > 2 and len(set(map(len, parts))) == 1:
        return False
    named = False
    for p in parts:
        core = p.strip("0123456789")
        word = (core.isalpha() and not _CONSONANTS5.search(core)
                and all(_VOWEL.search(w) or (w.isupper() and len(w) <= 4) for w in _NAME_WORD.findall(core)))
        if core and len(p) > 4 and not (word and len(p) - len(core) <= 4):
            return False
        named = named or (word and len(core) > 2)
    return named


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


# A scheme at an address's start: one further on is of another address, in its path, its query or its fragment.
SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")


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
    if not SCHEME_RE.match(t):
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
        if not isinstance(url, str) and isinstance(sc.get("tabs"), list):
            # A bind read: the url of its one active tab (read here, before anything is masked).
            act = [t for t in sc["tabs"] if isinstance(t, dict) and t.get("active") is True and isinstance(t.get("url"), str)]
            url = act[0]["url"] if len(act) == 1 else None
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


MAX_BROWSERS = 64       # browsers a key a tab call showed can wait on (past it: an unknown one, ended by a restart)


def _browser_ok(p):
    """A browser every window's display can wait on: a guest pid (> 0), or ("w", window id, the pid its reply named or
    None) for one whose window the hub knew but not yet its pid (a later list of every window gives it:
    windows_listed)."""
    if isinstance(p, int) and not isinstance(p, bool):
        return p > 0
    return (isinstance(p, tuple) and len(p) == 3 and p[0] == "w" and isinstance(p[1], int)
            and not isinstance(p[1], bool)
            and (p[2] is None or (isinstance(p[2], int) and not isinstance(p[2], bool) and p[2] > 0)))
TABS_READ = 256        # tabs of a bind read's list whose sites count (a longer list fails closed: tabs_unread)


def tab_sites(res, tool=None):
    """Every site a bind read's list of tabs shows (strength counts them all), read before anything is masked."""
    if tool not in URL_SITE_TOOLS or not isinstance(res, dict) or res.get("isError"):
        return []
    sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
    tabs = sc.get("tabs") if isinstance(sc.get("tabs"), list) else []
    return [s for s in (origin_of(t.get("url")) for t in tabs[:TABS_READ]
                        if isinstance(t, dict) and isinstance(t.get("url"), str)) if s]


def tabs_unread(res, tool=None):
    """Whether a bind read lists more tabs than tab_sites reads: the sites past them are unknown, so the read counts
    as one the hub can't place (strong while any rule or display exists; held in the action log while any rule does)."""
    if tool not in URL_SITE_TOOLS or not isinstance(res, dict):
        return False
    sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
    return isinstance(sc.get("tabs"), list) and len(sc["tabs"]) > TABS_READ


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
class _EverySite(frozenset):
    """rule_sites() when the sites file can't be read: every site is in it (fail-closed), and it's never empty."""
    def __contains__(self, item):
        return True

    def __bool__(self):
        return True


EVERY_SITE = _EverySite()
DIGEST_Q = 8                # every window's display finds a value again by its first 8 characters, then whole
MAX_DIGEST_VALUE = 65536    # ...for a value up to this long (a longer one by its first MAX_VALUE characters when it's one
#                             token, as a guess's is; any other: no read ends it, fail-closed)
FIRST_PART = -MAX_VALUE     # (in place of a length: such a longer one's first characters, not a value of that length)
MAX_LENGTHS = 320           # ...of at most this many lengths (more: likewise; a value takes up to 96: forms())
FORMS_BUDGET = 1 << 23      # characters of forms one message may make for it (more: likewise, and no more are made)
SCAN_MAX = 1 << 25          # characters of one message searched (more: the message isn't passed on: Unfinished)
CHECKS_MAX = 100_000        # whole-value checks in one message (more: likewise)
HASH_MAX = 32 << 20         # bytes hashed by those checks in one message (more: likewise)
FEW_VALUES = 64             # what's found is replaced: up to this many different starts of a value are looked for by one
#                             pattern, more by a look at each place (which costs as much as this many, however many there are)
LOOK_MAX = 1 << 29          # characters looked through for them in one message, each counted once for every such start (up to
#                             FEW_VALUES), with the places checked: about a second (more: likewise)
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_BREAKS = re.compile(r"\r\n|[\r\n\t]")
_UNESCAPE = re.compile(r'\\(u[0-9a-fA-F]{4}|[nrtbf"\\/])')
_UNESCAPED = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", '"': '"', "\\": "\\", "/": "/"}


NO_SITE_READ = ("handle {hid} was read where no site was shown (a filtered read, a page whose address isn't https, "
                "or another tab), and its window shows {site} now: read the window whole (get_window_state with no "
                "query) and capture the handle that read shows")


def _digest(salt, value):
    return hashlib.sha256(salt + value.encode("utf-8", "surrogateescape")).digest()


def _strings(value):
    """Every string in a JSON value (keys too), an image's or a sound's bytes left out (media_fields); bounded."""
    stack, seen = [value], 0
    while stack:
        v = stack.pop()
        seen += 1
        if seen > MAX_NODES:
            raise Unfinished("too many values to check")
        if isinstance(v, str):
            yield v
        elif isinstance(v, dict):
            skip = media_fields(v)
            for k, x in v.items():
                if isinstance(k, str):
                    yield k
                if k not in skip:
                    stack.append(x)
        elif isinstance(v, list):
            stack.extend(v)


def _unescape(value):
    """value with JSON's escapes read back (\\n \\r \\t \\b \\f \\" \\\\ \\/ \\uXXXX, a surrogate pair as one character);
    None when that leaves a lone surrogate."""
    out = _UNESCAPE.sub(lambda m: chr(int(m.group(1)[1:], 16)) if m.group(1)[0] == "u" else _UNESCAPED[m.group(1)],
                        value)
    try:
        return out.encode("utf-16", "surrogatepass").decode("utf-16")
    except UnicodeError:
        return None


def forms(value, known=False):
    """The forms a value can stand in a message, the value as seen first. Its bases: the value; with its CRLF and CR
    line breaks as LF (when it has a return), and with its LF line breaks as CRLF (when it has no return); its JSON
    escapes read back (when it has a backslash: it may have been
    seen escaped); each of those with the hub's handle brackets as a page shows them (neutral(): as find_held reads
    text). Each base as it is, JSON-escaped (\\n, \\", \\\\: as the driver writes text in a markdown row, and as
    JSON does, non-ASCII as is and, when it has any, as \\uXXXX too), with its line breaks and tabs as spaces, and
    that escaped; deduplicated. None when it holds another control character (or reading its escapes back gives one,
    or a lone surrogate), whose forms aren't all known: every window's display can't search for it then (fail-closed).
    known: the ones that are, for such a value too, each also escaped once more (a tree's row inside JSON text, a
    script's result say): for a value no detector finds (a --from capture took it) or the owner releases, which they mask
    from then on."""
    if not known and _CTRL.search(value):
        return None
    bases = [value]
    if "\r" in value:
        bases.append(value.replace("\r\n", "\n").replace("\r", "\n"))
    if "\\" in value:
        u = _unescape(value)
        if not known and (u is None or _CTRL.search(u)):
            return None
        if u not in (None, value):
            bases.append(u)
            if "\r" in u:
                bases.append(u.replace("\r\n", "\n").replace("\r", "\n"))
    for b in list(bases):
        if "\n" in b and "\r" not in b:
            crlf = b.replace("\n", "\r\n")       # (an LF value seen again with CRLF line breaks)
            if crlf not in bases:
                bases.append(crlf)
    for b in list(bases):
        nb = neutral(b)
        if nb != b and nb not in bases:
            bases.append(nb)
    out = {}                            # (a dict: in order, each once)
    for b in bases:
        for x in (b, _BREAKS.sub(" ", b)):
            out.update(dict.fromkeys((x, json.dumps(x, ensure_ascii=False)[1:-1],
                                      json.dumps(x, ensure_ascii=True)[1:-1] if known or not x.isascii() else x)))
    if known:
        for f in list(out):
            out.update(dict.fromkeys((json.dumps(f, ensure_ascii=False)[1:-1], json.dumps(f, ensure_ascii=True)[1:-1])))
    return list(out)


def other_forms(value):
    """The forms a value can stand in besides itself (forms(), the known ones), each long enough to look for."""
    return tuple(f for f in forms(value, known=True) if f != value and len(f) >= MIN_REGISTERED)


def find_held(value, index, salt):
    """(every value every window's display saw that a JSON value shows, in any form it keeps; those of them in the form
    it was seen in): an exact search of every string, as replace_values sees it (neutral()), for every kept form at
    every position. index: (the keyed hash of each form's first DIGEST_Q characters -> its lengths, every form's salted
    digest, the digests of the values as seen). Each position whose first DIGEST_Q characters hash to one of them
    (Python's keyed string hash, at C speed) is checked whole (salted SHA-256): no splitting, so a value inside a path,
    a quoted or escaped string, brackets or a sentence is found. One kept by its first characters (FIRST_PART) is taken
    with the rest of its token. Raises Unfinished past SCAN_MAX characters, CHECKS_MAX checks or HASH_MAX bytes hashed: a
    message it can't search whole isn't passed on."""
    pre, digests, raw = index
    found, found_raw = set(), set()
    if not pre:
        return found, found_raw
    base = hashlib.sha256(salt)
    chars = checks = hashed = 0
    has = pre.__contains__
    for s in _strings(value):
        s = neutral(s)
        if len(s) < DIGEST_Q:
            continue
        chars += len(s)
        if chars > SCAN_MAX:
            raise Unfinished("too much text to search for what every window's shield saw")
        heads = map(hash, map(s.__getitem__, map(slice, count(), range(DIGEST_Q, len(s) + 1))))
        slen, past = len(s), 0
        for i in compress(count(), map(has, heads)):
            for n in pre.get(hash(s[i:i + DIGEST_Q]), ()):
                first = n == FIRST_PART
                if first and i < past:      # (in one found already: hidden with it)
                    continue
                checks += 1                 # (every candidate counts, before anything is cut or hashed)
                if checks > CHECKS_MAX:
                    raise Unfinished("too many places to check for what every window's shield saw")
                n = abs(n)
                if i + n > slen:
                    continue
                data = s[i:i + n].encode("utf-8", "surrogateescape") + b"\0" * first
                hashed += len(data)
                if hashed > HASH_MAX:
                    raise Unfinished("too many places to check for what every window's shield saw")
                h = base.copy()
                h.update(data)
                dg = h.digest()
                if dg in digests:
                    end = i + n
                    if first:
                        end = past = _TOKEN_REST.match(s, end).end()
                    found.add(s[i:end])
                    if dg in raw:
                        found_raw.add(s[i:end])
    return found, found_raw


def read_problem(args, res):
    """Why a get_window_state answer isn't a whole read of its window, in words (None when it is): a whole read has no
    query, diff, depth cap or element cap below the window's whole tree, nothing cut, every element in it (the driver's
    returned_element_count equal to its total_element_count: a read that doesn't say isn't whole), its tree in it. Only
    such a read can show that a window no longer shows a secret; a partial one (max_elements 1 says truncated false,
    1 of 53) can't."""
    if not isinstance(res, dict):
        return "no answer"
    if res.get("isError"):
        return "the read was refused or failed"
    if any(args.get(k) not in (None, "") for k in ("query", "since", "max_depth")) or args.get("display_only"):
        return "read with a query, a diff or a depth cap"
    if args.get("capture_mode") == "vision" or args.get("include_accessibility_tree") is False:
        return "read without its accessibility tree"
    sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
    if sc.get("truncated") is not False or sc.get("elements_complete") is False:
        return "too large to read whole (the driver cut its tree): pass a larger max_elements"
    if sc.get("since") or sc.get("since_status"):
        return "read as a diff"
    got, total = sc.get("returned_element_count"), sc.get("total_element_count")
    if not (isinstance(got, int) and isinstance(total, int) and not isinstance(got, bool) and not isinstance(total, bool)):
        return "the driver didn't say how many elements it has"
    if total <= 0:
        return "no accessibility tree"
    if got != total:
        return f"too large to read whole: {got} of {total} elements (pass max_elements above {total})"
    cap = args.get("max_elements")
    if cap is not None and not (isinstance(cap, int) and not isinstance(cap, bool) and cap > total):
        return f"max_elements isn't above its {total} elements"
    if not (isinstance(sc.get("elements"), list) or bool(isinstance(sc.get("tree_markdown"), str) and sc["tree_markdown"])):
        return "no tree in the answer"
    return None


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


def media_fields(d):
    """The fields of an object that hold an image's or a sound's bytes (checked: media_bytes): never read here, nor by the
    card masks."""
    return {k for k, v in d.items() if isinstance(v, str) and len(v) >= 64 and media_bytes(v)}


_NOT_LETTERS = re.compile(r"[^a-z]+")


def field_name(key):
    """A field's name as CUE_KEYS and VALUE_KEYS hold it: its letters alone, in lower case, so current_value, currentValue
    and current-value are one name."""
    return _NOT_LETTERS.sub("", str(key).lower())


def _row_label(row, det):
    """Whether a row of a list (an object, a string, or a list of strings: a table's) names a key for the rows after it, and
    shows none itself."""
    if isinstance(row, dict):
        words = [y for k, y in row.items() if isinstance(y, str) and field_name(k) in CUE_KEYS | VALUE_KEYS]
        shown = row.values()
    else:
        words = shown = row[:ROW_WORDS] if isinstance(row, list) else (row,)
    if not det.labels.search(" ".join(y for y in words if isinstance(y, str) and len(y) <= 200)):
        return False
    return not any(isinstance(y, str) and _TOKEN.search(y) and entropic(_TOKEN.search(y).group(), 16, 3.0) for y in shown)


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
            skip = media_fields(v)
            labelled = any(isinstance(x, str) and len(x) <= 200 and field_name(kk) in CUE_KEYS and det.labels.search(x)
                           for kk, x in v.items())
            for key in list(v.keys()):
                if isinstance(key, str):
                    yield ("key", v, key, None, False)
                if key in skip:
                    continue
                stack.append((v, key, str(key), cue or (labelled and field_name(key) in VALUE_KEYS)))
        elif isinstance(v, list):
            prev = collections.deque(maxlen=2)
            held = cue and field_name(field or "") in VALUE_KEYS       # (a labelled object's list of values)
            for i, x in enumerate(v):
                after = any(prev)               # (a string that is a row itself has no field)
                stack.append((v, i, None if after and not held else field, cue or after))
                prev.append(isinstance(x, (dict, list, str)) and _row_label(x, det))
        elif isinstance(v, str):
            yield ("value", holder, k, field, cue)
    return root[0]


def find_values(value, strong=False, words_ok=False, names=None):
    """{secret value: kind} in a JSON value (keys and strings at any depth). A value found by a known format anywhere
    is that format's, whatever a guess elsewhere in it said. names: the agent's own labels, never a guess (own_names)."""
    det = detector()
    found = {}
    for where, holder, k, field, cue in list(_walk_strings(value)):
        # (the text as replace_values sees it, the VM's handle brackets taken out: what's found is what gets replaced)
        s = neutral(k if where == "key" else holder[k])
        if not s or len(s) < 8:
            continue
        if cue and field_name(field or "") not in VALUE_KEYS:
            cue = ROW if field is None or field_name(field) in ROW_KEYS else False
        for a, b, kind in det.spans(s, strong=strong, cue=cue, words_ok=words_ok, names=names):
            val = s[a:b]
            if val and (val not in found or (found[val] in GUESS_KINDS and kind not in GUESS_KINDS)):
                found[val] = kind
    return found


def last_of(text, n):
    """A value's handle (or the mask) for where only its last n characters are left: it starts inside the one before it."""
    return text.replace(": ", f": the last {n} of ", 1) if text.startswith(OPEN) else text


def replace_values(value, values, replace, neutralize=True):
    """Every occurrence of each of values (the longest that starts at a place) in every string of a JSON value (keys
    too) replaced by replace(found value) -> text, with nothing of a value left where two run into each other (there the
    second one's handle says so: last_of), and (neutralize) the VM's handle brackets neutralised; in place. Returns how
    many it replaced. Raises Unfinished past LOOK_MAX, before it replaces anything: the caller passes nothing on, and no
    handle was made for it."""
    values = set(filter(None, values))
    q = min([DIGEST_Q, *map(len, values)])
    heads = {}                          # {the first q characters: the lengths of the values that start so}
    for v in values:
        heads.setdefault(v[:q], set()).add(len(v))
    heads = {h: sorted(lengths, reverse=True) for h, lengths in heads.items()}
    few = re.compile("|".join(map(re.escape, heads))) if len(heads) <= FEW_VALUES else None
    done, left = [0], [LOOK_MAX]

    def spend(n):
        left[0] -= n
        if left[0] < 0:
            raise Unfinished("too many values to look for in that much text")

    def places(s):                      # (where one of heads stands, wherever another one does)
        if few is None:
            yield from compress(count(), map(heads.__contains__, map(s.__getitem__, map(slice, count(), range(q, len(s) + 1)))))
            return
        m = few.search(s)
        while m:
            yield m.start()
            m = few.search(s, m.start() + 1)

    where = {}

    def look(s):
        """((start, end) of each value to replace in s, ...), looked for once."""
        if s not in where:
            out, at = [], 0             # (what's done with, up to at)
            for i in places(s):
                for n in heads[s[i:i + q]]:
                    spend(256)          # (what a look at one place costs, in characters looked through)
                    if at < i + n <= len(s):
                        spend(n)
                        if s[i:i + n] in values:
                            at = i + n
                            out.append((i, at))
                            break
            where[s] = tuple(out)
        return where[s]
    if values:
        texts = list(_strings(value))
        spend(sum(map(len, texts)) * min(len(heads), FEW_VALUES))
        for s in texts:
            look(neutral(s) if neutralize else s)

    def sub(s):
        s = neutral(s) if neutralize else s
        out, at = [], 0
        for i, end in look(s) if values else ():
            text = replace(s[i:end])
            out += s[at:i], text if i >= at else last_of(text, end - at)
            done[0] += 1
            at = end
        return "".join(out) + s[at:] if out else s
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
            skip = media_fields(v)
            items = list(v.items())
            v.clear()
            pairs = {}
            for key, x in items:
                nk = sub(key) if isinstance(key, str) else key
                v[nk] = x
                pairs[nk] = key                 # two keys that end up alike: the last one's value stays, looked at once
            stack.extend((v, nk) for nk, key in pairs.items() if key not in skip)
        elif isinstance(v, list):
            for i in range(len(v)):
                stack.append((v, i))
        elif isinstance(v, str):
            holder[k] = sub(v)
    return done[0]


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


def trim_ends(text, start, end):
    """text with what may be part of a secret left out at each end that was cut off elsewhere (trim_cut): CUT_MARK in its
    place at the start, "…" at the end."""
    data = text.encode("utf-8", "replace")
    if end:
        data = trim_cut(data, b"")[0].removesuffix(CUT_MARK) + "…".encode()
    if start:
        data = trim_cut(b"", data)[1]
    return data.decode("utf-8", "replace") if start or end else text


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
    __slots__ = ("hid", "value", "window", "pid", "site", "shown", "kind", "made", "seen", "captured", "sticky", "nowin")

    def __init__(self, hid, value, window, pid, site, kind, now, held=(), sticky=None):
        self.hid, self.value, self.window, self.pid, self.site, self.kind = hid, value, window, pid, site, kind
        self.shown = safe_site(site, [value, *held])   # the site as the handle says it: never one that spells a secret
        self.made = self.seen = now
        self.captured = None
        self.sticky = sticky        # None, or the digest of a value a --from capture took (CaptureState.taken), which
        self.nowin = window is None             # lives while seen, since no detector finds it again

    def drop(self):
        """It holds nothing from now on."""
        self.value = ""

    def expires(self, ttl):
        if self.sticky:
            return self.seen + ttl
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
             "found_by": self.found_by(), "age_s": max(0, int(now - self.made))}
        if self.captured:
            d["captured_as"] = self.captured
        return d

    def held_words(self, ttl, now):
        """One line on what this handle holds, for a refusal: its id, what it looked like, the rule, where and how long
        ago it was found, and that it's held while reads show it (never a value)."""
        where = f"window {self.window}" if self.window is not None else "no one window"
        if self.sticky:
            how = f"held while reads show it (until {_span(ttl)} after the last one)"
        else:
            how = (f"held while reads show it (until {_span(ttl)} after the last one, at most "
                   f"{_span(self.made + max(ttl, MAX_LIFE_S) - now)} more)")
        return f"{self.hid}, {self.kind} ({self.found_by()}) found {_span(now - self.made)} ago in {where}, {how}"


def for_this_computer(text, env=None):
    """text with each command it gives the owner naming this computer (env's, else this process's) when a bare one would
    reach another (lib/handoff.py named)."""
    try:
        import handoff  # noqa: E402  (only when there's something to say: it imports much of lib/)
        return handoff.named(text, env)
    except Exception:       # noqa: BLE001  (the words as they are: a name is extra)
        return text


def _span(seconds):
    """A time span in words: '40 s', '4 min'."""
    s = max(0, int(seconds))
    return f"{s} s" if s < 60 else f"{(s + 30) // 60} min"


OWNER_HINT = ("The owner can list what's held with `metacomputer secrets held` and end a hold with `metacomputer "
              "secrets release HANDLE` (or `--all`) in their own terminal; otherwise it ends as reads stop showing it, "
              "or a whole read of its window shows none.")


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
    of every window no longer has it; a handle's expiry or its being pushed out doesn't end it. A value read from no
    window (a script's result, the clipboard, a batch) puts every window on display, and each window its call names
    too: every window's display ends only once a list of every window was seen after the last such read, and each
    window it listed has since had a whole read that shows none (or is gone from a later list). Screenshots of a
    window on display (and of the desktop while any is) are withheld, and its time is recorded for the desktop
    recording."""

    def __init__(self, vm, run_dir, vault_dir, ttl=TTL_S, clock=time.time):
        self.vm, self.run_dir, self.vault_dir, self.ttl, self.clock = vm, run_dir, vault_dir, ttl, clock
        self.lock = threading.RLock()
        self.handles = collections.OrderedDict()     # handle id -> Handle
        self.window_sites = collections.OrderedDict()  # window id -> (site, when): the last read that showed one
        self.begun = None                            # a --begin shield: {"id", "window_id", "site", "until", "since"}
        self.displays = collections.OrderedDict()    # window (None: every window) -> {"since", "strong"}
        self.open_shields = {}                       # key (a window, None, LIVE_KEY) -> shield id, in SHIELDS_FILE
        self.spans = collections.deque(maxlen=4096)  # [id, key, from, to|None]: the hub's own record (recordings)
        self.record_ok = True                        # False once the shields' record couldn't be written
        self._record_gap = False                     # it couldn't be, and what's in it since doesn't say so yet
        self._record_seen = False                    # this hub has written it (it was there)
        self._prune_at = SHIELDS_PRUNE               # the size it's looked through at for what's old
        self.quarantined = []                        # the driver recordings a shield stopped (QUARANTINE_FILE too)
        self._last_beat = 0.0
        self._sites = (None, frozenset())            # (the sites file's mtime and size, its sites)
        # What the owner released (`metacomputer secrets release`), by the window it was read in and a salted digest of
        # its value (never the value), with what finds it again (_forms_of), for the hub's life: read again in that
        # window, it's masked but makes no new hold or display. Only release() adds to it (a page can't); full, further
        # releases are refused. A key taken on purpose later is held again (_unrelease): in a window by a --begin shield
        # begun there after, everywhere by a capture.
        self.released = {}                           # (window, digest) -> (its forms or None, its turn)
        self._released_in = {}                       # window -> (index for find_held, {a form's digest: its last turn})
        self._turn = 0                               # releases and --begin shields, in order
        # What --from captures took, which no detector finds, by a salted digest of the value (never the value): what finds
        # it again in every form it can stand in, for as long as something needs that (_still_taken).
        self.taken = {}                              # digest -> {"forms" (_forms_of), "of" (their digests), "kind"}
        self._taken_idx = ({}, {}, {})               # (what finds them: _taken_now, replaced whole)
        self._lenders = 0                            # capture requests running (lending)
        self.loans = {}                              # a capture's own read: handle id -> what it stands for (unmask)
        self._lent = {}                              # ...and that -> its handle's text (one each, however often it shows)
        self._seq = 0                                # the last request's number (next_seq)
        self._salt = secrets.token_bytes(32)         # every window's display keeps salted digests of what it saw
        self.listed_ever = collections.OrderedDict()  # window ids a list of every window named (at most 4096)
        self._labels = collections.OrderedDict()     # what the hub's clients call their own sessions (know_labels)...
        self.names = {}                              # ...and what finds them (own_names: replaced whole)

    # -- the shields' record, for recordings (lib/recording.py blank) and the commands outside the hub --
    def _write(self, rec):
        """One line of the shields' record. False when it couldn't be written (the hub's own record then decides:
        what reads the file asks the hub first)."""
        if not self.run_dir:
            return True
        path = os.path.join(self.run_dir, SHIELDS_FILE)
        # Since when it's whole ("whole" lines, recorded_since): from the start in a new one; from now on after a write
        # that failed (an earlier hub's too: NOT_WHOLE), or when the one this hub wrote is gone (the shields open now are
        # begun in it again then).
        whole = self.clock() if self._record_gap else None
        try:
            os.makedirs(self.run_dir, exist_ok=True)
            try:
                st = os.lstat(path)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                    raise OSError("the shields' record isn't a file of this user's")
                if whole is None and st.st_mtime == NOT_WHOLE:
                    whole = self.clock()
                if st.st_size > self._prune_at:
                    self._prune_shields(path)
            except FileNotFoundError:
                if whole is None:
                    whole = self.clock() if self._record_seen else 0.0
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "a") as f:
                size = os.fstat(fd).st_size
                if size and os.pread(fd, 1, size - 1) != b"\n":
                    f.write("\n")                 # a line cut short (the Mac went down): never the start of this one
                if whole is not None:
                    f.write(json.dumps({"event": "whole", "t": round(whole, 3)}) + "\n")
                    for sid, key, since, to in self.spans:
                        if to is None and sid != rec.get("id"):
                            f.write(json.dumps(self._shield_line("start", sid, since, key)) + "\n")
                f.write(json.dumps(rec) + "\n")
                f.flush()
                if rec.get("event") != "beat":
                    # On the disk now: a recording that's finished after the Mac went down is blanked by this record.
                    on_disk(f.fileno())
            self._record_gap, self._record_seen = False, True
            return True
        except OSError:
            self.record_ok = False
            self._record_gap = True
            with contextlib.suppress(OSError):       # (this hub may end before it can say so in a line)
                os.utime(path, (NOT_WHOLE, NOT_WHOLE), follow_symlinks=False)
            return False

    @staticmethod
    def _shield_line(event, sid, when, key):
        rec = {"event": event, "id": sid, "t": round(when, 3), "pid": os.getpid(),
               "window_id": key if isinstance(key, int) and not isinstance(key, bool) else None}
        if key == LIVE_KEY:
            rec["kind"] = LIVE_KEY
        return rec

    def _log_shield(self, event, sid, when, key):
        self._write(self._shield_line(event, sid, when, key))

    def _prune_shields(self, path):
        """Keep the last two days' records, what a recording that isn't finished needs (at most 30 days back), and every
        open shield's: all the lines of a shield that was open at any time since, or that counts as open then (one whose
        hub never closed it: intervals). The file is a record of the hub's own, rewritten whole; what went is said in it
        (a "whole" line: recorded_since)."""
        now = self.clock()
        cut = max(now - SHIELDS_KEEP_MAX_S, min(now - SHIELDS_KEEP_S, recording_since(self.run_dir, now)))
        since, lines, last, ended = min(now, recorded_since(path)), [], {}, set()
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    t, ids = float(r.get("t", 0)), r.get("ids") if r.get("event") == "beat" else [r.get("id")]
                    if r.get("event") == "whole" or not isinstance(ids, list):
                        continue
                    ids = [i for i in ids if isinstance(i, str)]
                except (ValueError, AttributeError, TypeError):
                    continue
                lines.append((t, ids, line))
                for i in ids:
                    last[i] = max(t, last.get(i, t))
                if r.get("event") == "end":
                    ended.update(ids)
        opened = set(self.open_shields.values())
        until = {i: t if i in ended else t + BEAT_GRACE_S + PREROLL_S for i, t in last.items()}
        keep = [line for t, ids, line in lines if t >= cut or any(i in opened or until[i] >= cut for i in ids)]
        if len(keep) < len(lines):
            since = max(since, cut)
        tmp = path + f".tmp-{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps({"event": "whole", "t": round(since, 3)}) + "\n")
            f.writelines(keep)
            f.flush()
            on_disk(f.fileno())
            self._prune_at = os.fstat(f.fileno()).st_size + SHIELDS_PRUNE
        os.replace(tmp, path)

    def _wanted(self):
        """{key: since} of the shields that should be open now."""
        want = {}
        for w, d in self.displays.items():
            want[w] = d["since"]
        if self.begun:
            want.setdefault(self.begun["window_id"], self.begun["since"])
        if any(h.value for h in self.handles.values()):
            want[LIVE_KEY] = min(h.made for h in self.handles.values())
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

    def _display_on(self, window, since, strong, saw=(), own=True):
        """window goes on display, or stays on. saw: the salted digests of the values it showed (a window's; every
        window's display keeps a record of each: _keep_values), kept until a release takes one out (_saw_no_more) or the
        display ends; own: a message about this window alone showed them (False: one about several, or about none)."""
        d = self.displays.get(window)
        if d is None:
            d = self.displays[window] = {"since": since, "strong": bool(strong), "seq": self._seq}
            if window is None:
                # vals: what it saw, each value's record (_keep_values); index, lengths, full, browsers and reads are
                # what those say together (made again from them when one goes: _saw_no_more, _browsers_now)
                d.update(index=({}, set(), set()), lengths=set(), clean=set(), listed=None, last_clean=self._seq, why={},
                         full=False, vals={}, browsers=set(), reads=False, desk={})
            else:
                # more: it saw values it couldn't keep a digest of, so no release can say it saw nothing else
                d.update(saw={}, more=False)
        else:
            d["strong"] = d["strong"] or bool(strong)
        if window is not None:
            for dg in saw:
                if dg in d["saw"] or len(d["saw"]) < MAX_DIGESTS:
                    d["saw"][dg] = d["saw"].get(dg, False) or own
                else:
                    d["more"] = True

    def _saw_no_more(self, window, dgs, own=True):
        """A released value (dgs: its digest and its forms', since the same secret, escaped, may have been seen beside
        it) goes from what a display saw; the display ends when nothing it saw keeps it on. One that saw another value
        stays, whether or not that value has a live handle (expired, pushed out, too long for one, read in a stale
        reply). own False: the display of a window it wasn't released in, which loses only what a message about several
        windows showed, never what a read of that window did."""
        d = self.displays.get(window)
        if d is None:
            return
        if window is not None:
            gone = [dg for dg in dgs if dg in d["saw"] and (own or not d["saw"][dg])]
            for dg in gone:
                del d["saw"][dg]
            if gone and not d["saw"] and not d["more"]:
                self.displays.pop(window)
            return
        gone = [d["vals"].pop(dg, None) for dg in dgs]
        if not any(gone):
            return
        # (all of it made anew from the values left: they share forms and browsers, and readers look the old index up
        # without the lock)
        d.update(index=({}, set(), set()), lengths=set(), full=False, browsers=set(), reads=False)
        for fl, browsers, reads in d["vals"].values():
            self._keep_forms(d, fl)
            d["browsers"] |= browsers
            d["reads"] = d["reads"] or reads
        if not d["browsers"] and not d["reads"]:
            self.displays.pop(None)     # (nothing left, or only what browsers gone since showed: as windows_listed)

    def _make_room(self, sticky, keep=None):
        """Room for one more handle in its pool: the values a --from capture took (sticky: MAX_STICKY) or those reads
        found (MAX_HANDLES), each pool losing its least recently seen first (a handle seen again moves to the end); a
        found value never pushes out a captured one. A dropped handle's window stays on display as it was."""
        cap = MAX_STICKY if sticky else MAX_HANDLES
        pool = [hid for hid, x in self.handles.items() if bool(x.sticky) == bool(sticky) and hid != keep]
        while len(pool) >= cap:
            self.handles.pop(pool.pop(0)).drop()

    # -- state --
    def know_labels(self, labels):
        """The labels the hub's clients give their own driver sessions and cursors, which the driver's answers repeat:
        the agent's own words, so never taken for a secret by a guess (a known format, or a value held, is still masked).
        By their value, whatever field holds one; at most MAX_LABELS, the least recently used going first."""
        those = [x for x in labels if isinstance(x, str) and len(x) <= MAX_LABEL and _TOKEN.search(x)]
        if not those:                                # (a short one is never judged)
            return
        with self.lock:
            new = any(x not in self._labels for x in those)
            for x in those:
                self._labels[x] = True
                self._labels.move_to_end(x)
            while len(self._labels) > MAX_LABELS:
                self._labels.popitem(last=False)
            if new:
                self.names = own_names(self._labels)

    def sweep(self):
        """Expired handles go (their values dropped), a --begin shield past its time ends, the record says what's open.
        No display ends on a clock: each ends only on what reads showed (mask_message, windows_listed)."""
        with self.lock:
            now = self.clock()
            for hid in [h for h, x in self.handles.items() if x.expires(self.ttl) <= now]:
                self.handles.pop(hid).drop()
            if self.begun and self.begun["until"] <= now:
                self.begun = None
            self._sync_shields()
            self._beat()

    def rule_sites(self):
        """The capture rules' sites, from the vault's capture-sites.json (re-read when it changes). No file: no rules.
        A file that can't be read or isn't a list of sites: EVERY_SITE (every site counts as a rule's, fail-closed),
        never cached (read again next time, whatever its time and size)."""
        if not self.vault_dir:
            return frozenset()
        path = os.path.join(self.vault_dir, SITES_FILE)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            self._sites = (None, frozenset())
            return frozenset()
        except OSError:
            self._sites = (None, frozenset())
            return EVERY_SITE
        key = (st.st_mtime_ns, st.st_size, st.st_mode, st.st_ino)     # (a change of mode is read again too)
        if self._sites[0] != key:
            try:
                with open(path, "rb") as f:
                    data = json.loads(f.read(1 << 20).decode("utf-8"))
                listed = data.get("sites") if isinstance(data, dict) else None
                if listed is None and isinstance(data, dict) and "sites" not in data:
                    listed = []
                if not isinstance(listed, list):
                    raise ValueError("not a list of sites")
                sites = frozenset(s for s in listed if isinstance(s, str) and origin_of(s) == s)
            except (OSError, ValueError, AttributeError, TypeError):
                self._sites = (None, frozenset())
                return EVERY_SITE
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

    def saw_site(self, window, site, seq=None):
        """A read of window (its request numbered seq: None, a direct call, numbered now) showed site: a handle of that
        window on another site goes (the page moved on), and so does a --begin shield there begun before that request.
        A reply to a request older than the one that last set the window's site (or began the shield) changes nothing.
        The window stays on display until a whole read of it shows no secret."""
        if window is None or not site:
            return
        if seq is None:
            seq = self.next_seq()
        with self.lock:
            old = self.window_sites.get(window)
            if old is not None and old[2] > seq:
                return
            self.window_sites[window] = (site, self.clock(), seq)
            self.window_sites.move_to_end(window)
            while len(self.window_sites) > 512:
                self.window_sites.popitem(last=False)
            for hid in [h for h, x in self.handles.items() if x.window == window and x.site and x.site != site]:
                self.handles.pop(hid).drop()
            if (self.begun and self.begun["window_id"] == window and self.begun["site"] and self.begun["site"] != site
                    and seq > self.begun.get("seq", 0)):
                self.begun = None
            self._sync_shields()

    def forget_site(self, window, seq=None):
        """A fresh read of window (its request numbered seq) showed no site the hub can trust: what it knew of the
        window's page goes, unless a newer request's reply set it."""
        if seq is None:
            seq = self.next_seq()
        with self.lock:
            old = self.window_sites.get(window)
            if old is not None and old[2] > seq:
                return
            self.window_sites[window] = (None, self.clock(), seq)
            self.window_sites.move_to_end(window)
            while len(self.window_sites) > 512:
                self.window_sites.popitem(last=False)

    def site_for(self, window):
        with self.lock:
            s = self.window_sites.get(window)
            return s[0] if s else None

    def next_seq(self):
        """The next request's number: every request the hub sends gets one before it goes (a reply ends or drains a
        display only when its request was sent after that display went on, or after the list it drains)."""
        with self.lock:
            self._seq += 1
            return self._seq

    def _dig(self, value):
        """A value's salted digest (this hub's own random salt): what every window's display keeps of a value it saw,
        never the value."""
        return _digest(self._salt, value)

    def windows_seen(self, ids):
        """Windows a list showed (any list_windows, a filtered one too, launch_app's answer, the hub's own lists): an
        unfiltered list that no longer names one later takes its display off (windows_listed)."""
        with self.lock:
            for w in ids:
                if isinstance(w, int) and not isinstance(w, bool):
                    self.listed_ever[w] = True
                    self.listed_ever.move_to_end(w)
            while len(self.listed_ever) > 4096:
                self.listed_ever.popitem(last=False)

    def windows_listed(self, ids, seq=None, complete=True, pids=None, desk=None):
        """A list of every window (list_windows with no filter), its request numbered seq. complete: every entry in it
        had a window id the hub can read. A window on display that a list sent after it went on no longer has, and that
        an earlier list had (a popup or popover no list ever shows ends only on its own whole read), is gone, and so is
        what it showed. While every window is on display, a list sent after it (re)started names the windows still to be
        read whole without the values it saw; once one sent after the last such read names none left, it ends. A list
        that names no window, or one the hub can't read whole, says nothing about any window (a desktop with no window
        at all is rare; a filtered or odd answer likelier). pids: {window id: its pid} for every listed window (None
        when an entry has none the hub can read). A browser known only by its window ("w", window id, its reply's pid
        or None) becomes that window's pid here when the list names it; when it doesn't (the window closed), the pid
        its reply named, gone when the list names no window of it, or without one a browser the hub can't tell. A key
        a browser tab's call showed
        keeps every window's display on, whatever reads show, until a list sent after it names no window of that
        browser (its pid from the bind read that minted the tab's target; unknown: never, until the hub restarts): a
        window read shows only its active tab, never a background one. desk: {window id: its record} for each window
        this list shows as one of the guest's own desktop windows (site_secrets desk_key; None: none): a window counted
        as read through that exemption whose record this list no longer gives is read again."""
        if seq is None:
            seq = self.next_seq()       # (a direct call: numbered now)
        ints = {w for w in ids if isinstance(w, int) and not isinstance(w, bool)}
        with self.lock:
            if not complete or not ints:
                return
            for w in [w for w in self.displays if isinstance(w, int) and w not in ints and w in self.listed_ever]:
                if seq is not None and seq > self.displays[w].get("seq", 0):
                    self.displays.pop(w)
            for w in ints:
                self.listed_ever[w] = True
                self.listed_ever.move_to_end(w)
            while len(self.listed_ever) > 4096:
                self.listed_ever.popitem(last=False)
            d = self.displays.get(None)
            if d is not None and seq is not None and seq > d["seq"]:
                if d["browsers"] and pids is None:
                    # (a window it doesn't name closed: its browser is the pid its reply named, or can't be told)
                    self._browsers_now(d, {p: {(p[2] if len(p) > 2 else None) if isinstance(p, tuple)
                                               and p[1] not in ints else p} for p in d["browsers"]})
                if d["browsers"] and pids is not None:
                    now_pids = set(pids.values())
                    still = {}
                    for p in d["browsers"]:
                        got = {p}
                        if isinstance(p, tuple):
                            # (its window's pid, from this list, and the pid its reply named while that has a window; a
                            # window it doesn't name closed, and one given its id later is another: then its browser is
                            # the reply's pid, gone when no window has it, or without one it can't be told)
                            rp = p[2] if len(p) > 2 else None
                            got = ({pids.get(p[1])} if p[1] in ints else set()) | (
                                {rp} if rp is not None and rp in now_pids else set())
                            if not got and rp is None:
                                got = {None}
                        # (a browser gone, quit, drops out)
                        still[p] = {q for q in got if q is None or isinstance(q, tuple) or q in now_pids}
                    self._browsers_now(d, still)
                # A window counted as read through the desktop exemption that this list no longer shows as one of the
                # desktop's windows, with the record it was counted by, is read again.
                for w in [w for w in d["desk"] if w in ints and w in d["clean"]]:
                    if (desk or {}).get(w) != d["desk"][w]:
                        d["clean"].discard(w)
                        d["desk"].pop(w, None)
                        d["why"][w] = DESK_CHANGED
                d["clean"] &= ints      # (a window that left a list and came back, its id reused, is read again)
                d["desk"] = {w: k for w, k in d["desk"].items() if w in d["clean"]}
                d["listed"] = ints
                if d["browsers"]:
                    pass                # (a browser whose tab showed a key is still open, or can't be told)
                elif not d["reads"]:
                    self.displays.pop(None)     # (only tab calls showed its keys, and their browsers are gone)
                elif not ints - d["clean"]:
                    if seq > d["last_clean"]:
                        self.displays.pop(None)
            self._sync_shields()

    @staticmethod
    def _browsers_now(d, now):
        """What a list says each browser of every window's display is now (now: {browser: the ones it is, none when it's
        gone}), in each value's record and so in the display's own (one the list says nothing of stays)."""
        are = {}                        # (once for each set of browsers: values share them)
        for rec in d["vals"].values():
            if rec[1] not in are:
                are[rec[1]] = frozenset().union(*(now.get(p, (p,)) for p in rec[1]))
            rec[1] = are[rec[1]]
        d["browsers"] = set().union(*are.values())

    def stale_reply(self, msg):
        """An answer from a driver connection a reconnect replaced (mcp_hub stale_reply), scanned once with no window,
        pid or site: it can't say which window it came from. Every value found (strongly while any rule or display
        exists, as any message from a window the hub can't place) or kept is masked in it, and when it shows any,
        every window's display starts as for a browser the hub can't tell ({None}), its reads needed too. Returns (how
        many, whether a window newly went on display)."""
        n, _made, newly = self.mask_message(msg, None, None, None, tool_answer=True, unsure=True, tab_pids={None},
                                            tab_only=False)
        return n, newly

    def every_window_words(self, owner=True):
        """While every window is on display: how it ends and what's left, in words for a note or a refusal (never a
        value), with what the owner can do (owner); "" otherwise."""
        with self.lock:
            d = self.displays.get(None)
            if d is None:
                return ""
            if d["browsers"]:
                left = ("a browser tab's call showed a key, and a window read shows only its active tab: it ends when "
                        "a list of every window (list_windows with no filter) shows no window of that browser (quit "
                        "it)" + (", or for a tab whose browser the hub can't tell, only when the hub restarts or the owner "
                                 "releases it"
                                 if None in d["browsers"] else "")
                        + ("; a browser known only by its window is learned from the next list"
                           if any(isinstance(p, tuple) for p in d["browsers"]) else ""))
                if d["reads"]:
                    left += "; then as for any key, a whole read of each window and a list"
            elif d["listed"] is None:
                left = "no list of every window yet since the key was read (list_windows with no filter)"
            else:
                unread = sorted(d["listed"] - d["clean"])
                if unread:
                    left = "still to read whole: " + ", ".join(
                        f"window {w} ({d['why'].get(w, 'not read whole since the key was read')})" for w in unread[:8])
                    if len(unread) > 8:
                        left += f" and {len(unread) - 8} more"
                else:
                    left = ("every window the last list named was read whole without it: list_windows once more (with no "
                            "filter) ends it")
            return EVERY_WINDOW_NOTE.format(left=left) + (" " + for_this_computer(EVERY_WINDOW_OWNER) if owner else "")

    def mask_message(self, msg, window=None, pid=None, site=None, whole=False, bind=None, tool_answer=True, shows=(),
                     seq=None, partial=None, capture=False, unsure=False, shown_site=None, more_sites=(), tab_pids=None,
                     tab_only=False, bind_pids=None, desk_read=None):
        """A message from the driver with every secret found (and every live handle's value) replaced by its handle,
        in place. window: the one window the message is about (None: it may be any window's, like a batch's or a
        script's result); bind: the window a new handle is bound to when window is None (a batch's own window); shows:
        the windows a message from no one window is about (every window its call names: a batch's own, its steps',
        its observation's), each put on display with every window when it shows a secret. seq: its request's number
        (next_seq; 0: no request of the hub's, which ends nothing; None: a direct call, numbered now); partial: why a
        read of window isn't whole; capture: the hub's own read for a capture (a value every window's display saw gets
        a fresh handle there, as inside a --begin shield on that window, rather than the mask); unsure: its call names a
        window the hub can't place (a pid, app or name that matches none it knows), so any could be among its windows.
        site: the site this reply itself shows, given only for a clean read of window (the only site a handle is ever
        bound to: never one the hub remembers for the window, nor a --begin shield's); shown_site: the site the reply
        shows whatever it is (strength only).

        Strength: a read of a window is checked at the strength that window went on display with, and on its rule's
        site or in a --begin shield on it; a message from no one window at the strongest of its windows' (shows, bind),
        and strongly while any --begin shield is on; unsure, strongly while any rule or display exists (fail-closed).
        A reply older than the read that last set its window's site makes no handle for the (stale) site it shows. The
        window is put on display when it showed a secret, or taken off
        when this is a whole read of it (whole: no query, nothing cut), sent after it went on, that shows none.

        Every window's display (a message from no one window that showed a secret) keeps what finds each value it saw
        again, never the value (find_held: an exact search of every string). While it's on, a value it finds in any
        message is masked too (its handle, or MASK), and a whole read of a window, sent after it (re)started and searched
        whole, that shows none of them counts that window as read for it (windows_listed ends it); a read that isn't
        whole leaves a window as it was unless it shows one.

        A value a --from capture took, which no detector finds, is looked for in every form it can stand in while something
        needs it (_still_taken). In another form it's the value's own handle, MASK when none holds it; as it is, it's
        treated as one a detector finds (a fresh handle when none holds it: its own expired, was released in another window,
        or its window shows another site now).

        Returns (how many, whether a new handle was made, whether this message put a window
        on display that wasn't: judged under the lock, as it does). Raises Unfinished when it can't finish.
        tool_answer: the message answers a tool call (not the driver's handshake or its tool list, where every long
        random string isn't masked: they're the driver's own words). tab_pids: for a browser tab's call (tab_id or
        target_id, in a batch too), the pids of the browsers its tabs are in (None for one the hub can't tell; ("w", a
        window id, its reply's pid or None) for one known only by its window): a key it shows keeps every window's
        display on until a list shows none of them (windows_listed); tab_only: the call is a browser tab's call alone
        (no batch, no window named), whose display needs no window reads besides. bind_pids: for a read of a browser
        window that lists its tabs (their urls and titles, which no window read shows), its browser: a key it shows
        puts every window on display too, ended as a tab call's is. desk_read: for a read of window that is one of the
        guest's own desktop windows and shows no text (site_secrets desktop_blank), (the request number of the list
        the hub's record of it came from, that record): read, for every window's display alone (none of its own ends),
        when that list was sent after the display (re)started; the list that ends it checks the record again
        (windows_listed)."""
        self.sweep()
        if seq is None:
            seq = self.next_seq()
        home = window if window is not None else bind
        own_site = site                 # (the only site a handle is bound to: what this clean read itself shows)
        named = {w for w in shows if isinstance(w, int) and not isinstance(w, bool)}
        shows = named if window is None else set()      # (put on display: only for a message from no one window)
        mine = ({home} | named) - {None}
        with self.lock:
            begun = self.begun
            shown_strong = any(self.displays.get(w, {}).get("strong") for w in mine)
            shown_any = bool(self.displays) or self.begun is not None
            every = self.displays.get(None)
            index = every["index"] if every is not None else None     # (only added to: read without the lock)
            freed = self._released_in.get(home)                       # (what the owner released there: replaced whole)
            taken = self._taken_now()                                 # (what --from captures took: likewise)
        # Strength counts every site the call touches: what the reply shows (a clean read's or not), what the hub
        # remembers for each window it names, and a --begin shield's; never only the one a handle may be bound to.
        rules = self.rule_sites()
        # (a --begin shield's site counts for a call that names its window, or names no window and no pid)
        begun_here = begun is not None and (begun["window_id"] is None or begun["window_id"] in mine
                                            or (not mine and pid is None))
        touched = ([own_site, shown_site, begun["site"] if begun_here else None] + [self.site_for(w) for w in mine]
                   + list(more_sites or ()))
        strong = tool_answer and bool(
            shown_strong or self.strong(home, None) or any(s and s in rules for s in touched)
            or any(self.strong(w, None) for w in named) or (window is None and begun is not None)
            or (unsure and (shown_any or bool(rules))))
        found = find_values(msg, strong=strong, names=self.names)
        matched, matched_raw = find_held(msg, index, self._salt) if index else (set(), set())   # (raises past its caps)
        # What the owner released in this window is found again whatever the strength (a random string only full
        # strength finds, a value a --from capture took), in any form it can stand in.
        freed_here, freed_raw = find_held(msg, freed[0], self._salt) if freed else (set(), set())
        took = self._shows_taken(msg, taken)
        # A digest of each value this message may show, made before the lock (only those of live handles inside it),
        # and for a message from no one window each form it could stand in elsewhere.
        digs = {v: _digest(self._salt, v) for v in {*found, *matched, *freed_here, *took}}
        # (only while every window's display has room: what it can still keep, and FORMS_BUDGET characters of forms)
        left = [MAX_DIGESTS - (len(index[1]) if index is not None else 0), FORMS_BUDGET]
        wide = window is None or bind_pids is not None        # (every window's display kept what it shows)
        kept = self._forms_for(set(found) | matched, left, {}, index) if wide else {}
        # A value every window's display saw that no handle holds now is masked; inside a --begin shield on its window
        # or in the hub's own read for a capture, it gets a fresh handle of that window (so it can be captured).
        fresh_ok = capture or bool(begun and begun["window_id"] in (None, home))
        now = self.clock()
        made, seen = [], set()
        with self.lock:
            live = {h.value: h for h in self.handles.values() if h.value}
            # A reply older than the read that last said what its window shows, that shows another site or none of
            # its own: stale. It binds no handle and rebinds none (a value no live handle of the window's current site
            # holds is masked instead).
            rec = self.window_sites.get(home) if home is not None else None
            stale = rec is not None and rec[2] > seq and (own_site is None or rec[0] != own_site)
            if stale:
                site = rec[0]
            again = self._taken_now()
            if again is not taken:      # (a capture or a release while this message was searched: look again)
                took.update(self._shows_taken(msg, again))
            records = {**taken[2], **again[2]}
            holder = {h.sticky: h for h in self.handles.values() if h.sticky}     # (a captured value's digest: its handle)
            values = dict.fromkeys([*live, *took], None)
            values.update(found)
            quiet, decided = [0], {}
            if self._released_in.get(home) is not freed:
                # (a release while this message was searched: what it dropped is no live value any more, so look again)
                freed = self._released_in.get(home)
                freed_here, freed_raw = find_held(msg, freed[0], self._salt) if freed else (set(), set())

            def dig(v):
                if v not in digs:           # (a live handle's value this message showed)
                    digs[v] = _digest(self._salt, v)
                return digs[v]

            def released_here(v):
                here = self._released_in.get(home)      # (as it is now: another form of v may have just ended it)
                if not here:
                    return False
                if v not in decided:        # (once per distinct value in a message)
                    turn = here[1].get(dig(v))
                    if (turn is not None and not stale and begun_there and (v in found or v in freed_raw)
                            and self.begun["turn"] > turn):
                        # a --begin shield begun there since: a key to be captured
                        self._unrelease(v, [home], self.begun["turn"])
                        turn = None
                    decided[v] = turn is not None
                return decided[v]
            begun_there = self.begun is not None and self.begun["window_id"] in (None, home)
            for v in matched | freed_here:
                values.setdefault(v, None)

            def hidden(v):
                """v masked; in the hub's own read for a capture, so that unmask() puts it back as its place shows it."""
                if capture and not stale and len(v) <= MAX_VALUE:
                    return self._lend(v, home, pid, site, values.get(v), now)
                return MASK

            def moved(h):
                """Whether h's own window shows another site now (saw_site drops it once this message is checked)."""
                return window is not None and h.window == window and site and h.site and h.site != site

            def new_handle(value, kind, own=None):
                """A handle for value, read here (own: its digest, when a --from capture took it)."""
                h = Handle(_new_hid(self.handles), value, home, pid, site, kind or "a secret", now, held=live, sticky=own)
                h.nowin = window is None
                self._make_room(own)
                self.handles[h.hid] = live[value] = h
                if own:
                    holder[own] = h
                made.append(h)
                return h

            def handle_for(v):
                of = took.get(v, ())                        # (the captured values it's a form of)
                own = dig(v) if dig(v) in of else None      # (it's one of them as it is)
                # The owner released it in this window: masked, no new hold or display, before any handle is looked at
                # (one read in another window is neither kept alive nor bound here by it).
                if released_here(v):
                    quiet[0] += 1
                    return hidden(v)
                seen.add(v)
                for dg in of:
                    self.taken.setdefault(dg, records[dg])      # (one forgotten while this message was searched)
                h = live.get(v)
                if h is not None and (not h.value or h.hid not in self.handles):
                    live.pop(v, None)       # pushed out earlier in this same message: a fresh handle below
                    h = None
                if of and own is None and h is None and v not in found:
                    # Another form of a value a --from capture took: that value's handle, never one of its own, nor a new
                    # window or site for it (of its window's new site, when that shows another now, as for the value
                    # itself). The hub's own read for a capture gets it back as the page shows it.
                    h = next((x for x in (holder.get(dg) for dg in of) if x is not None and x.hid in self.handles), None)
                    if h is None or stale or capture:
                        return hidden(v)
                    if moved(h):
                        return new_handle(h.value, h.kind, h.sticky).text()
                    h.seen = now
                    h.nowin = h.nowin or window is None
                    self.handles.move_to_end(h.hid)
                    return h.text()
                if stale:
                    # (only a live handle of this window's current site keeps its handle text; nothing is bound)
                    if h is not None and h.window == home and site and h.site == site:
                        return h.text()
                    return MASK
                if h is not None and moved(h):
                    live.pop(v, None)       # a fresh handle of the site this read shows
                    h = None
                if h is not None:
                    h.seen = now
                    h.nowin = h.nowin or window is None
                    self.handles.move_to_end(h.hid)
                    if window is not None and site and not h.site:
                        # A value first read where no page was known, now read in a window whose page is: bound to it.
                        h.window, h.pid, h.site = window, pid, site
                        h.shown = safe_site(site, live)
                    elif window is not None and h.window is None:
                        h.window, h.pid = window, pid       # (one read from no window: now this window's, no site)
                    return h.text()
                if len(v) > MAX_VALUE or (v not in found and own is None and (
                        (v in matched and not (fresh_ok and v in matched_raw)) or (v in freed_here and v not in freed_raw))):
                    return hidden(v)        # (too long for a handle; what every window's display saw, now unheld; or a
                #                             released value's escaped form, say)
                return new_handle(v, values.get(v) or (records[own]["kind"] if own else None), own).text()
            n = replace_values(msg, values, handle_for) - quiet[0]
            mark = self._seq                # (a request sent from now on has a higher number)
            if wide:
                self._forms_for(seen - kept.keys(), left, kept, (self.displays.get(None) or {}).get("index"))
            shown_digs = {dig(v) for v in seen}
            newly = False
            if n:
                on = ([window] + ([None] if bind_pids is not None else []) if window is not None
                      else [None] + sorted(shows))
                newly = any(w not in self.displays for w in on)
                for w in on:
                    self._display_on(w, now - PREROLL_S, strong, shown_digs, own=window is not None)
                    self.displays[w]["seq"] = mark
                if None in on:
                    # Every window's display starts again: the values it saw kept (a keyed hash of their first
                    # characters, their length and a salted digest: never the value), with those it had; every window
                    # to be read again after a list sent from now on.
                    d = self.displays[None]
                    those = set()               # (the browsers whose tabs showed them)
                    if tab_pids is not None or bind_pids is not None:
                        for p in (set(tab_pids or ()) | set(bind_pids or ())) or {None}:
                            if p not in d["browsers"]:
                                if not (_browser_ok(p) and len(d["browsers"]) < MAX_BROWSERS):
                                    p = None
                                d["browsers"].add(p)
                            those.add(p)
                    # (reads must show them gone too, as any key from no one window, unless a tab's call alone or one
                    # window's bind read showed them)
                    reads = not ((tab_pids is not None and tab_only) or (bind_pids is not None and window is not None))
                    self._keep_values(d, seen, kept, digs, frozenset(those), reads)
                    d.update(clean=set(), listed=None, last_clean=mark, why={}, desk={})
            if window is not None:
                dw = self.displays.get(window)
                fresh = dw is not None and seq > dw.get("seq", 0)
                if not n and whole and fresh and (strong or not dw.get("strong")):
                    # A whole read sent after the window went on, that shows nothing at the strength it went on with.
                    self.displays.pop(window)
                every = self.displays.get(None)
                if every is not None and seq > every["seq"]:
                    shown = (any(not released_here(v) for v in matched)
                             or any(dg in every["index"][1] for dg in shown_digs))
                    # (a desktop window's read counts only by a record from a list sent after the display (re)started)
                    desk_ok = desk_read is not None and not n and desk_read[0] > every["seq"]
                    if shown:
                        every["clean"].discard(window)
                        every["desk"].pop(window, None)
                        every["why"][window] = "it showed a value the shield saw"
                    elif (whole or desk_ok) and not every["full"]:
                        # Read whole, none of its values: counts, and the list that ends it must come after this
                        # reply arrived (its number now, not its request's).
                        every["clean"].add(window)
                        every["last_clean"] = max(every["last_clean"], self._seq)
                        every["why"].pop(window, None)
                        if whole:
                            every["desk"].pop(window, None)
                        else:
                            every["desk"][window] = desk_read[1]      # (what the list that ends it must still say)
                    elif window not in every["clean"]:
                        # (a read that isn't whole leaves a window read whole before as it was)
                        every["why"][window] = ("the shield can't search for what it saw (too many, too long, too "
                                                "short or holding a control character)" if every["full"] else
                                                DESK_STALE if desk_read is not None and not n else
                                                partial or "not read whole")
            self._sync_shields()
        return n, bool(made), newly

    def _forms_of(self, value, known=False):
        """[(the keyed hash of its first DIGEST_Q characters, its length, its salted digest)] for each form a value can
        stand in (forms(), known as there), never the form itself; (None, its length, None) for a form outside
        DIGEST_Q..MAX_DIGEST_VALUE (not hashed: it can't be kept); or None (the value can't be searched for). A longer one
        that is one token (a guess's always is) is kept by its first MAX_VALUE characters, with FIRST_PART for a length and a
        digest no value of that length has: find_held takes the rest."""
        if not known and len(value) > MAX_DIGEST_VALUE and _TOKEN.fullmatch(value):
            return [(hash(value[:DIGEST_Q]), FIRST_PART, _digest(self._salt, value[:MAX_VALUE] + "\0"))]
        fl = forms(value, known) if DIGEST_Q <= len(value) <= MAX_DIGEST_VALUE else None
        if fl is None:
            return None
        return [(hash(f[:DIGEST_Q]), len(f), _digest(self._salt, f)) if DIGEST_Q <= len(f) <= MAX_DIGEST_VALUE
                else (None, len(f), None) for f in fl]

    def _forms_for(self, values, left, kept, index=None):
        """Each value's forms (_forms_of) into kept, while left has room: [digests every window's display can still
        keep, characters of forms this message may still make] (FORMS_BUDGET), taken from as they're made: only digests
        the display doesn't hold yet (index) use its room, and every value's characters count, one that can't be
        searched for too. Once either runs out no more are made: a value without them makes the display full
        (_keep_values). Returns kept."""
        dset = index[1] if index is not None else ()
        for v in values:
            if left[0] <= 0 or left[1] <= 0:
                break
            fl = self._forms_of(v)
            kept[v] = fl
            if fl:
                left[0] -= sum(1 for _h, _n, dg in fl if dg is not None and dg not in dset)
                left[1] -= sum(abs(n) for _h, n, _dg in fl)
            else:
                left[1] -= len(v)
        return kept

    def _keep_values(self, d, values, kept, digs=None, browsers=frozenset(), reads=True):
        """Every window's display keeps what it needs to find each value again, in every form it can stand in: the keyed
        hash of the form's first DIGEST_Q characters with its length (pre), its salted digest (digests), and the
        digests of the values as seen (raw). Added to in place, each value in time independent of how many are kept
        (the lengths kept as a set of their own); readers only look things up. A value it can't search for (shorter
        than DIGEST_Q, longer than MAX_DIGEST_VALUE and more than one token, a control character, a form outside those lengths, past MAX_LENGTHS
        lengths or MAX_DIGESTS digests, or one whose forms weren't made: _forms_for) makes it full: no read ends it then
        (fail-closed). kept: each value's forms (_forms_of), never the forms themselves. digs: digests already made.
        Each value has one record (vals), by its digest: [its forms, the browsers whose tabs showed it, whether reads
        must show it gone too], all that keeps the display on for it, so a release takes it out whole (_saw_no_more).
        Past MAX_DIGESTS the rest share one record (None), which no release takes out."""
        vals = d["vals"]
        for v in values:
            fl = kept.get(v)
            dg = fl[0][2] if fl else (digs or {}).get(v) or _digest(self._salt, v)
            rec = vals.get(dg)
            if rec is None:
                room = len(d["index"][1]) < MAX_DIGESTS and len(vals) < MAX_DIGESTS
                rec = vals.setdefault(dg if room else None, [fl if room else None, frozenset(), False])
                self._keep_forms(d, rec[0])
            elif fl and not rec[0]:     # (its forms weren't made before)
                rec[0] = fl
                self._keep_forms(d, fl)
            if not browsers <= rec[1]:
                rec[1] |= browsers
            rec[2] = rec[2] or reads
        d["browsers"] |= browsers
        d["reads"] = d["reads"] or reads

    @staticmethod
    def _keep_forms(d, fl):
        """One value's forms (_forms_of; None: it can't be searched for) into what a display finds values by."""
        pre, dset, raw = d["index"]
        lengths = d["lengths"]
        if not fl:
            d["full"] = True
            return
        for h, n, dg in fl:
            if dg in dset:
                continue
            if dg is None or len(dset) >= MAX_DIGESTS:
                d["full"] = True
                continue
            if n not in lengths:
                if len(lengths) >= MAX_LENGTHS:
                    d["full"] = True
                    continue
                lengths.add(n)
            pre[h] = pre.get(h, frozenset()) | {n}
            dset.add(dg)
        if fl[0][2] is not None and fl[0][2] in dset:
            raw.add(fl[0][2])               # (the value as seen, even when another value's form had that digest)

    def _still_taken(self, dg, of):
        """Whether something still needs a value a --from capture took (dg: its digest; of: its forms') to be found again:
        a handle holds it, a display saw it in any form (a read shows it's gone only when it's looked for), or the owner
        released it in some window (in any other it holds as before). Under the lock."""
        return (any(h.sticky == dg for h in self.handles.values()) or any(x == dg for _w, x in self.released)
                or any(d["more"] or any(f in d["saw"] for f in of) if w is not None else
                       None in d["vals"] or any(f in d["vals"] for f in of) for w, d in self.displays.items()))

    def _taken_now(self):
        """What finds the values --from captures took that something still needs, the rest forgotten: (find_held's index:
        the hashes of their forms' first characters, {a form's digest: the values it's a form of}, {a value's digest: its
        record}). The same object until one comes or goes, and never changed in place (readers use it without the lock)."""
        self.taken = {dg: t for dg, t in self.taken.items() if self._still_taken(dg, t["of"])}
        if self.taken.keys() != self._taken_idx[2].keys():
            pre, forms_of = {}, {}
            for dg, t in self.taken.items():
                for head, n, f in t["forms"]:
                    if f is not None:                   # (None: too short or too long to look for)
                        pre[head] = pre.get(head, frozenset()) | {n}
                        forms_of[f] = forms_of.get(f, ()) + (dg,)
            self._taken_idx = pre, forms_of, dict(self.taken)
        return self._taken_idx

    def _shows_taken(self, obj, idx):
        """{each form obj's text shows of a value a --from capture took: the digests of the values it's a form of}, by what
        _taken_now gave. Raises past find_held's caps."""
        return {v: idx[1][_digest(self._salt, v)] for v in find_held(obj, idx, self._salt)[0]}

    def _holding(self, took):
        """{a form of a captured value: the handle that holds the value}, for those of took (_shows_taken) with one."""
        at = {h.sticky: h for h in self.handles.values() if h.sticky}
        return {v: next(at[dg] for dg in of if dg in at) for v, of in took.items() if any(dg in at for dg in of)}

    def cant_take(self, value):
        """Why a --from capture can't take value, in words, or None: before anything holds it, and in one hold of the lock
        with the register that follows (two captures at once: one gets the last place)."""
        if len(value) < MIN_REGISTERED:
            return f"that value is shorter than {MIN_REGISTERED} characters: not a key a site made (store it yourself)"
        if len(value.encode("utf-8", "surrogateescape")) > MAX_VALUE:
            return f"that value is longer than the {MAX_VALUE} bytes the vault stores: nothing was captured"
        self.sweep()                                # (an expired handle needs no place)
        with self.lock:
            if len(self._taken_now()[2]) >= MAX_TAKEN and _digest(self._salt, value) not in self.taken:
                return for_this_computer(
                    f"the hub already looks for {MAX_TAKEN} captured values (at most that many): nothing was captured. Read "
                    "whole (get_window_state with no query) each window still on display, so those that no longer show can "
                    "go, or restart the hub (`metacomputer hub stop`, then `metacomputer hub start`)")
        return None

    def register(self, value, window, pid, site, kind):
        """A value a --from capture took (a field, the clipboard, the selection), which no detector may find again:
        held as a handle from now on, masked wherever it shows, in every form it can stand in, for as long as something
        needs that (_still_taken), and its window on display. Returns the handle."""
        now = self.clock()
        with self.lock:
            dg, fl = _digest(self._salt, value), self._forms_of(value, known=True) or ()
            self.taken.setdefault(dg, {"forms": fl, "of": self._digests_of(dg, fl), "kind": kind})
            h = next((x for x in self.handles.values() if x.value == value), None)
            if h is not None:
                h.seen, h.sticky = now, dg
                self.handles.move_to_end(h.hid)
                self._make_room(True, keep=h.hid)
            else:
                h = Handle(_new_hid(self.handles), value, window, pid, site, kind, now,
                           held=[x.value for x in self.handles.values()], sticky=dg)
                self._make_room(True)
                self.handles[h.hid] = h
            self._unrelease(value)              # (captured on purpose: held as any captured value)
            self._display_on(window, now - PREROLL_S, True, [dg])
            if window is None:                  # (a direct call: every --from names its window)
                self._keep_values(self.displays[None], [value], {value: self._forms_of(value)})
                self.displays[None].update(clean=set(), listed=None, last_clean=self._seq, why={}, desk={})
            self.displays[window]["seq"] = self._seq
            self._sync_shields()
            return h

    def take(self, hid, window=None):
        """(handle, None) for a capture, or (None, why not). The handle must be live on this computer, from the window
        named (when one is), and its window must still show its site. The handle is a copy, as it was when these were
        checked: a read meanwhile (binding it to a site, another window) changes nothing the capture goes on to use."""
        self.sweep()
        if not isinstance(hid, str) or not HANDLE_ID_RE.match(hid):
            return None, "not a handle (⟦secret h…⟧ shows one, like h7kq2mf)"
        with self.lock:
            h = self.handles.get(hid)
            if h is None or not h.value:
                return None, (f"no live handle {hid} on computer {self.vm}: it expired (a handle lives {self.ttl} s "
                              "after its value was last read), was read on another computer, or the page moved on. "
                              "Read the page again for a fresh one")
            if h.window is None:
                return None, (f"handle {hid} was read in a batch, a script or the clipboard, which ties it to no window "
                              "or site: read the window that shows it whole (get_window_state with no query), then "
                              "capture the handle that read shows")
            if window is not None and h.window is not None and h.window != window:
                return None, f"handle {hid} was read in window {h.window}, not window {window}"
            now_site = self.window_sites.get(h.window, (None, 0))[0] if h.window is not None else None
            if now_site and h.site and now_site != h.site:
                return None, f"handle {hid} was read on {h.shown}, and its window shows {safe_site(now_site)} now"
            if now_site and not h.site:
                return None, NO_SITE_READ.format(hid=hid, site=safe_site(now_site) or "a site not shown")
            return copy.copy(h), None

    def mark_captured(self, hid, name, value):
        """The vault stored value, which handle hid held (it may have expired meanwhile), under name: a key taken on
        purpose, so one released in a window before is held there like any other again."""
        with self.lock:
            h = self.handles.get(hid)
            if h is not None:
                h.captured = name
            self._unrelease(value)

    def unmask(self, text, strict=False):
        """Text the hub itself masked, with its live handles' values put back, each as far as it stood there (last_of): the
        text as it was (the hub's own reads only: a field or the clipboard read for a capture, never anything an agent
        gets). strict: None when a handle in it is no longer live (pushed out, or its page moved on), so it can't be put
        back: the caller refuses, never takes the handle's text for a value."""
        if not isinstance(text, str):
            return text
        with self.lock:
            lost = []

            def back(m):
                h = self.handles.get(m.group(1))
                v = h.value if h is not None and h.value else self.loans.get(m.group(1))
                if not v:
                    lost.append(m.group(1))
                    return m.group()
                last = LAST_RE.match(m.group())
                return v[-int(last.group(1)):] if last else v
            out = HANDLE_RE.sub(back, text)
            return None if strict and lost else out

    def scrub(self, obj):
        """An answer of the hub's own, with every value it holds replaced by that value's handle (MASK for one a --from
        capture took that no handle holds now), in place (its own words, handles included, kept). Returns how many."""
        with self.lock:
            took = self._shows_taken(obj, self._taken_now())
            live = {**self._holding(took), **{h.value: h for h in self.handles.values() if h.value}}
            if not live and not took:
                return 0
            return replace_values(obj, {*live, *took}, lambda v: live[v].text() if v in live else MASK, neutralize=False)

    def mask_texts(self, obj, strong=False, words_ok=True):
        """Text a command outside the hub was given by the VM (`metacomputer sh`'s output, `inspect`'s): every value the
        hub holds as its handle, every other one it looks for (what every window's display saw, what a --from capture
        took) or the detectors find as MASK (with words_ok: a run of words isn't a random string, a command's output being
        full of files' names); in place (no new handle, no window on display). Returns how many."""
        found = find_values(obj, strong=strong, words_ok=words_ok, names=self.names)
        with self.lock:
            every = self.displays.get(None)
            index = every["index"] if every is not None else None
            taken = self._taken_now()
        held, _raw = find_held(obj, index, self._salt) if index else (set(), set())   # (raises past its caps)
        took = self._shows_taken(obj, taken)
        with self.lock:
            again = self._taken_now()
            if again is not taken:      # (a capture or a release while this text was searched: look again)
                took.update(self._shows_taken(obj, again))
            live = {**self._holding({v: of for v, of in took.items() if v not in found}),
                    **{h.value: h for h in self.handles.values() if h.value}}
            values = dict.fromkeys([*found, *held, *took, *live], None)
            return replace_values(obj, values, lambda v: live[v].text() if v in live else MASK)

    def held_values(self):
        with self.lock:
            return [h.value for h in self.handles.values() if h.value]

    def begin(self, window, site, seconds):
        with self.lock:
            now = self.clock()
            secs = max(10, min(int(seconds or BEGIN_DEFAULT_S), BEGIN_MAX_S))
            self.begun = {"id": secrets.token_hex(6), "window_id": window, "site": site, "since": now, "until": now + secs,
                          "turn": self._next_turn(), "seq": self._seq}     # (a reply to a request sent before it doesn't end it: saw_site)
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
                h.drop()
            self.handles.clear()
            self.taken = {}
            self.loans.clear()
            self._lent.clear()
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
        like, the rule that found it, where and how long ago, that it's held while reads show it), the windows still on
        display, a --begin shield, and what the owner can do (OWNER_HINT). Never a value."""
        self.sweep()
        with self.lock:
            now = self.clock()
            live = [h for h in self.handles.values() if h.value]
            parts = [h.held_words(self.ttl, now) for h in live[-4:]]
            if len(live) > 4:
                parts.insert(0, f"{len(live) - 4} more handle(s)")
            held_in = {h.window for h in live}
            shown = [w for w in self.displays if w not in held_in and w is not None]
            if shown:
                parts.append("still on display (until a whole read of it, no query, shows no secret): "
                             + ", ".join(f"window {w}" for w in shown[:8]))
            if None in self.displays:
                w = self.every_window_words().rstrip(".")
                parts.append(w[:1].lower() + w[1:])
            if self.begun:
                w = self.begun["window_id"]
                parts.append(f"a `secrets capture --begin` shield on {'window ' + str(w) if w is not None else 'every window'}"
                             f", ends in {_span(self.begun['until'] - now)} (or at `--end`)")
            if not parts:
                return "Nothing is held now."
            return "What holds it: " + "; ".join(parts) + ". " + for_this_computer(OWNER_HINT)

    def _next_turn(self):
        self._turn += 1
        return self._turn

    @staticmethod
    def _digests_of(dg, fl):
        """A value's digest and those of every form it can stand in (fl: _forms_of)."""
        return {dg} | {f[2] for f in fl or () if f[2] is not None}

    def _released_index(self, window, released):
        """What finds the values released in window (released's) again (find_held), and when each form of one was last
        released there; None when it wouldn't find them all. Made anew each time (readers use it without the lock)."""
        d, turns = {"index": ({}, set(), set()), "lengths": set(), "full": False}, {}
        for (w, dg), (fl, turn) in released.items():
            if w == window:
                self._keep_forms(d, fl)
                for f in self._digests_of(dg, fl):
                    turns[f] = max(turns.get(f, 0), turn)
        return None if d["full"] else (d["index"], turns)

    def _unrelease(self, value, windows=None, before=None):
        """A released value taken on purpose later is held like any other again in windows (None: in every one), and so is
        the same secret released there in another form: one that shares a form with it (its lines were released as one,
        say). before: only what was released before that turn."""
        dgs = self._digests_of(_digest(self._salt, value), self._forms_of(value, known=True))
        for w in list(self._released_in) if windows is None else windows:
            for key in [k for k, (fl, turn) in self.released.items() if k[0] == w and (before is None or turn < before)
                        and dgs & self._digests_of(k[1], fl)]:
                del self.released[key]
                self._released_in[w] = self._released_index(w, self.released)
                if not self._released_in[w][1]:
                    del self._released_in[w]

    def _lend(self, value, window, pid, site, kind, now):
        """A handle's text for what no handle holds just as it shows (released, or another form of a value that is held) in
        the hub's own read for a capture (never passed to a client), which only unmask() puts back: no hold and no display,
        one however often it shows, gone when that capture ends (lending)."""
        if value not in self._lent:
            if not self._lenders or len(self.loans) >= MAX_HANDLES:
                return MASK
            h = Handle(_new_hid({**self.handles, **self.loans}), value, window, pid, site, kind or "a secret", now)
            self.loans[h.hid] = value
            self._lent[value] = h.text()
        return self._lent[value]

    @contextlib.contextmanager
    def lending(self):
        """While a capture request runs: what its reads were lent goes when it ends, and when others run too, with the
        last of them (one ending never takes another's)."""
        with self.lock:
            self._lenders += 1
        try:
            yield
        finally:
            with self.lock:
                self._lenders -= 1
                if not self._lenders:
                    self.loans.clear()
                    self._lent.clear()

    def release(self, hid=None):
        """The owner ends a hold now (`metacomputer secrets release`, at their own terminal: the hub checks): one handle,
        with any other read where it was that holds the same secret in another form (escaped, say), or every one (hid
        None). Its value is dropped and remembered by (its window, a salted digest) for the hub's life (released: read
        again in that window, it's masked but makes no new hold or display; in another window it holds as before). The
        value, in every form, goes from what its window's display saw, from every window's (whichever read showed it) and
        from another window's where only a message about several windows showed it (a read of that window alone holds as
        before); each of them ends only when it saw nothing else, a value with no live handle included. --all takes every
        window off display (a --begin shield stays: `--end` ends it). (released list, the displays ended, None), or ([],
        [], why not) when that would hold more than MAX_RELEASED values (nothing released then: never one evicted), or
        when a later read there couldn't be searched for one of them (nothing either: it would show it in full)."""
        self.sweep()                        # (a handle past its time isn't live)
        with self.lock:
            hs = [h for h in (list(self.handles.values()) if hid is None else [self.handles.get(hid)])
                  if h is not None and h.value]
            keys, known = {}, {}

            def known_as(h):                # its value's digest, its forms and all their digests
                if h.hid not in known:
                    dg, fl = _digest(self._salt, h.value), self._forms_of(h.value, known=True)
                    known[h.hid] = dg, fl, self._digests_of(dg, fl)
                return known[h.hid]
            for h in hs:                    # (it grows: the handles of its other forms, those that share one with it)
                dg, fl, dgs = known_as(h)
                places = {h.window} | ({None} if h.nowin else set())
                keys.update({(w, dg): fl for w in places})
                hs += [x for x in self.handles.values() if x not in hs and x.value and x.window in places
                       and dgs & known_as(x)[2]]
            if len({dg for _w, dg in [*self.released, *keys]}) > MAX_RELEASED:
                kept = len({dg for _w, dg in self.released})
                return [], [], for_this_computer(
                    f"the hub already keeps {kept} released values (at most {MAX_RELEASED}, for its life): nothing was "
                    "released. Restart the hub (`metacomputer hub stop`, then `metacomputer hub start`), which drops "
                    "every value it holds and what it released")
            turn = self._next_turn()
            released = {**self.released, **{k: (fl, turn) for k, fl in keys.items()}}
            index = {w: self._released_index(w, released) for w in {w for w, _dg in keys}}
            if None in index.values():
                return [], [], for_this_computer(
                    "a released value stays masked in its window, and the hub couldn't find "
                    f"{'this one' if hid is not None else 'every one of these'} there again (too long, too short, or "
                    "too many different lengths released there): nothing was released. Restart the hub (`metacomputer "
                    "hub stop`, then `metacomputer hub start`), which drops every value it holds and what it released")
            before = list(self.displays)
            self.released = released
            self._released_in.update(index)
            out = []
            for h in hs:
                self.handles.pop(h.hid, None)
                out.append({"handle": h.hid, "kind": h.kind, "found_by": h.found_by(), "window_id": h.window,
                            **({"same_as": hid} if hid not in (None, h.hid) else {})})
                if hid is not None:
                    for w in list(self.displays):
                        self._saw_no_more(w, known_as(h)[2], own=w == h.window)
                h.drop()
            if hid is None:
                self.displays.clear()
            ended = [w if w is not None else "every window" for w in before if w not in self.displays]
            self._sync_shields()
            return out, ended, None


def on_disk(fd):
    """What was written to fd is on the disk when this returns (F_FULLFSYNC: macOS's plain fsync can leave it in the
    drive's own memory), as far as its file system can say."""
    import fcntl
    try:
        fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
    except (AttributeError, OSError):
        os.fsync(fd)


def recording_since(run_dir, now):
    """Since when the shields' record is still needed for the desktop recording under way, or one that isn't finished
    yet (RUN_DIR's record of it, which bin/metacomputer's record start and stop write): now with none. One whose start
    this Mac doesn't know (started=auto) needs a day before its end (lib/recording.py blank)."""
    said = {}
    try:
        with open(os.path.join(run_dir or "", RECORDING_STATE), encoding="utf-8", errors="replace") as f:
            for line in f.read(65536).splitlines():
                k, _, v = line.partition("=")
                said.setdefault(k, v)
    except OSError:
        return now
    for key, before in (("started", 0), ("ended", 86400)):
        try:
            t = float(said.get(key, ""))
        except ValueError:
            continue
        if math.isfinite(t):
            return t - before - 300          # (the margins, and an end that's off by a little)
    return now


def recorded_since(path):
    """Since when the shields' record holds every shield (a time; 0: since it was begun). Its hub says so in it ("whole"
    lines: at its start, after a write that failed, and when old records leave it). A record of an earlier version has no
    such line, and kept two days whenever it was cut: at least the two days before it was last written, and further back
    as far as it holds an end or a word that a shield was still open (what's cut keeps only the starts of open ones); less
    the time a shield that was never closed counts after its last word, which was cut with the rest. 0 with no record;
    never (inf) while a write that failed is all there is to say. OSError when it can't be read (the caller fails
    closed)."""
    said, oldest, started, orphan = None, None, set(), None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    t, ev = float(r.get("t")), r.get("event")
                except (ValueError, TypeError, AttributeError):
                    continue
                ids = r.get("ids") if ev == "beat" else [r.get("id")]
                ids = {i for i in ids if isinstance(i, str)} if isinstance(ids, list) else set()
                if ev == "whole":
                    said = t if said is None else max(said, t)
                elif ev == "start":
                    started |= ids
                elif ev in ("end", "beat"):
                    oldest = t if oldest is None else min(oldest, t)
                    if ids - started:                  # its start was cut away
                        orphan = t if orphan is None else max(orphan, t)
            written = os.fstat(f.fileno()).st_mtime
    except FileNotFoundError:
        return 0.0
    if written == NOT_WHOLE:
        return math.inf
    if said is not None:
        return said
    since = written - SHIELDS_KEEP_S
    if oldest is not None:
        since = min(since, oldest)
    since += BEAT_GRACE_S + PREROLL_S
    return since if orphan is None else max(since, orphan)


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
