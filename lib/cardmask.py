"""Card details hidden in what an agent reads (SECURITY.md, "Paying for things").

Once the vault has typed a card's parts into a page in the VM, the page shows them: a later window read (Firefox's
accessibility tree holds a field's text), a page's own text, an error message or a progress note would hand them to the
agent, and into its transcript. The hub (lib/mcp_hub.py, on_upstream) passes every message from the driver through
mask_message before anything else sees it (its guards, traces, notes, events and every client), and the action-log relay
(lib/mcp_relay.py) and the hub's own diagnostics (driver stderr, connection errors) use the same masks before they log or
answer: answers, errors and notifications, keys and values, at any depth. A message it can't finish checking isn't
passed on.

Always: a card number. A run of 12-19 digits that starts like a card (2-6) and passes the card check, written whole or in
groups with up to three separators between them (spaces of any kind, dashes, dots, slashes, quotes and commas: so a number
split across a JSON list's strings counts too), standing on its own (no letter or digit right before or after it, so a
hash's or an identifier's digits aren't touched), and a JSON number of that shape (all of it, or what's before its
point), becomes CARD_MASK. (A number run into other digits or letters, or spelled some other way on purpose,
isn't caught: pattern masking can't stop a VM that means to hide one.)

While a purchase is open (the vault's <vault folder>/purchases-active.json, which holds shapes and a fingerprint, never a
part), for the VM it's open on:
- a card number whose parts are apart, divided as a form's fields have it (in fours, or 4-6-5 and 4-6-4 digits): close
  together in one text, or each all of a value in nearby fields and rows; and one divided in any other way into parts right
  beside each other (separators and a short word between them, or neighbours in one object or list). A row's reference ([123]) is no part, and other
  numbers that only add up to a card's (prices, order numbers) stay;
- anything shaped like an expiry (MM/YY, not inside a path or a fraction), and the value of a field named like one
  (expiry, exp_month, expiration_year ...) in the other forms such a field holds one in (2030-11, 112030, 11 30; not a
  whole date), after such a name in text too;
- the security code: a number of its length in a field named like one (cvc, cvv, security_code ...), as the value of an
  object that names one (an accessibility node "Security code" with its value), however deep below either, or in text
  after such a name on the same line;
- each of these three also as all that a row shows (a line of a window's read, an object or a string of a list), when its
  description names it, or when it has no name of its own and one of the four rows before it is a label that names it;
- the postal code: by its shape in such a field or object, after such a name in text, and anywhere in text when its
  shape has letters (UK, Canada);
  (a name counts however it's written: securityCode, security_code, "Security code"; a field or an object that names two
  parts is tried as each. A field's name counts for all that's in the field, whatever the fields inside are called; an
  object's words for its value, and for the value and the text of each node below it, down to one with another name: a
  position or an index stays;)
- words whose salted SHA-256 is the cardholder's name (the same words both sides: letters, apostrophes and hyphens, so
  "J. Example" is "j example").
These are shapes, not values, so masking never confirms a value; the name's fingerprint confirms a guess of it, and no
more. Nothing else is changed: identifiers ("[123]" element refs, ports, words with digits in them) keep their digits,
and an image's or a sound's bytes (base64, or a data: URL) are never touched, so a screenshot stays a screenshot: told by
the bytes themselves (secretmask.media_bytes), never by a field's name or a type beside it, which the VM writes. Its pixels
aren't masked (SECURITY.md says so).

Text sent as base64 (a string that is base64 as a whole and decodes to text) is masked as that text, and encoded again.
Other encoded data (a PDF's bytes: DATA_RUN or more of base64's characters in a row, wherever they stand) spells dates
and postal codes by chance, and a mask would break it: in it, a card number counts when it passes the card check, whole
or in groups of three digits or more, and an expiry or a lettered postal code only after a word that names it.
"""
import base64
import bisect
import collections
import functools
import hashlib
import itertools
import json
import os
import re
import stat
import string
import threading
import time

import wirelimits
from secretmask import (BLANK, CUE_KEYS, DRIVER_ID, ROW_KEYS, VALUE_KEYS, apart, apart_json, field_name, media_bytes,
                        media_fields, uncoloured)

CARD_MASK = "[card number hidden by metacomputer]"
EXP_MASK = "[card expiry hidden by metacomputer]"
CVC_MASK = "[card code hidden by metacomputer]"
ZIP_MASK = "[postal code hidden by metacomputer]"
NAME_MASK = "[cardholder name hidden by metacomputer]"
MAX_NODES = 2_000_000                 # a message with more values than this isn't checked: it isn't passed on
CARD_START = "23456"


class Unfinished(Exception):
    """The check couldn't finish: the caller doesn't pass the message on."""


def luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def is_card(digits):
    return 12 <= len(digits) <= 19 and digits.isdigit() and digits[0] in CARD_START and luhn(digits)


def real_iin(digits):
    """Whether a number starts like a card a network issues (Visa, Mastercard incl. 2221-2720, Amex, Diners, Discover,
    JCB, UnionPay, Maestro): for numbers pieced together from separate groups, where four years in a row ("2021",
    "2022", ...) could pass the card check by chance."""
    d2, d4 = int(digits[:2]), int(digits[:4])
    return (digits[0] == "4" or 51 <= d2 <= 55 or 2221 <= d4 <= 2720 or d2 in (34, 37, 36, 38, 39, 62, 65, 50, 56, 57, 58)
            or 300 <= int(digits[:3]) <= 305 or d4 == 6011 or 644 <= int(digits[:3]) <= 649 or 3528 <= d4 <= 3589 or digits[:2] == "67")


# Encoded data inside a text (a file's bytes): base64's characters, of either alphabet, this many or more in a row. What
# has only a shape says nothing in it (a PDF's bytes spell a "4/55" every few pages), and a mask there breaks the file.
DATA_RUN = 64
_DATA_CHARS = string.ascii_letters + string.digits + "+/_-"
_DATA = re.compile(r"[A-Za-z0-9+/_-]{%d,}" % DATA_RUN)
_GROUP, _DATA_GROUP = re.compile(r"[0-9]+"), re.compile(r"[0-9]{3,}")


def _in_data(text, s, e):
    """Whether text[s:e] stands in encoded data."""
    if text[s:e].strip(_DATA_CHARS):
        return False
    a, b = text[max(0, s - DATA_RUN):s], text[e:e + DATA_RUN]
    return len(a) - len(a.rstrip(_DATA_CHARS)) + e - s + len(b) - len(b.lstrip(_DATA_CHARS)) >= DATA_RUN


def _groups(text):
    """(start, end, digits, whether it's in encoded data) of the runs of digits in text; in encoded data only those of
    three or more (a quiet sound's bytes are one digit after another, with slashes between them)."""
    at = 0
    for run in _DATA.finditer(text) if len(text) >= DATA_RUN else ():
        s, e = run.span()
        yield from ((*m.span(), m.group(), False) for m in _GROUP.finditer(text, at, s))
        yield from ((*m.span(), m.group(), True) for m in _DATA_GROUP.finditer(text, s, e))
        at = e
    yield from ((*m.span(), m.group(), False) for m in _GROUP.finditer(text, at))


GROUPS_AT_ONCE = 50_000                 # how many runs of digits are kept at a time: a message can have millions
GROUPS_AGAIN = 2_000                    # ...and how many of them the next ones start with: more than a card number's parts span


def _in_groups(text, find, groups=()):
    """What find (text, its runs of digits) finds, the runs taken so many at a time (groups: all of them, when it's known)."""
    if groups:
        return find(text, groups)
    spans, some = [], []
    for g in _groups(text):
        some.append(g)
        if len(some) >= GROUPS_AT_ONCE:
            spans += map(tuple, _merged(find(text, some)))
            some = some[-GROUPS_AGAIN:]
    return spans + find(text, some)


def _joinable(gap):
    """Up to three characters between two digit groups that keep them one number: anything but letters and digits (one
    written as a code, or a terminal's colour, is one character)."""
    gap = gap.replace(BLANK, "") or gap
    return 1 <= len(gap) <= 3 and not any(c.isalnum() for c in gap)


def _bounded(text, s, e):
    """A number that stands on its own: no letter or digit right before or after it (so a hash's or base64's digits, or
    an identifier's, aren't read as a card number)."""
    return (s == 0 or not text[s - 1].isalnum()) and (e >= len(text) or not text[e].isalnum())


def _runs(text, groups):
    """The digit groups in runs: each joined to the next by separators."""
    i = 0
    while i < len(groups):
        j = i
        while j + 1 < len(groups) and _joinable(text[groups[j][1]:groups[j + 1][0]]):
            j += 1
        yield groups[i:j + 1]
        i = j + 1


_TWICE = (0, 2, 4, 6, 8, 1, 3, 5, 7, 9)                 # what the card check counts for every second digit


def _card_spans(text, groups, alone=True):
    """[start, end) spans of card numbers: digit groups joined by separators, any run of whole groups of card length,
    standing on its own (alone False: whatever is around it). The card check is taken from sums made once for the run, so a
    text of single digits doesn't take it anew at each of them (but not over a number too long to be part of one)."""
    spans = []
    for run in (list(gs) for r in _runs(text, groups) for long, gs in itertools.groupby(r, lambda g: len(g[2]) > 19) if not long):
        digits = "".join(g[2] for g in run)
        if len(digits) < 12:
            continue
        starts = list(itertools.accumulate((len(g[2]) for g in run), initial=0))
        ends = {at: b for b, at in enumerate(starts[1:])}
        sums = [list(itertools.accumulate((_TWICE[int(d)] if i % 2 == odd else int(d) for i, d in enumerate(digits)), initial=0)) for odd in (0, 1)]
        for a in range(len(run)):
            i = starts[a]
            for j in range(i + 12, min(i + 19, len(digits)) + 1) if digits[i] in CARD_START else ():
                b = ends.get(j)
                if b is not None and (sums[j % 2][j] - sums[j % 2][i]) % 10 == 0 and (not alone or _bounded(text, run[a][0], run[b][1])):
                    spans.append((run[a][0], run[b][1]))
    return spans


# How a card number is divided when its parts are apart, as a form's fields and a card's print have it, in digits: another run of
# numbers (prices, order numbers) is no card's, even where it passes the card check, as one in ten does. Right beside each other
# they are one however it's divided: with nothing but separators and one short word between them in a text, or as neighbours in one
# object or list (its position and size are none).
_DIVIDED = ("4444", "465", "464", "44443")
PARTS_APART = 160                       # how many characters can stand between two of the parts


_BESIDE = re.compile(r"[\W_]*(?:[^\W\d_]{1,3}[\W_]*)?")
BESIDE_MAX = 16                         # ...so many characters at most
_PLACE_KEYS = {"x", "y", "w", "h", "width", "height", "left", "top", "right", "bottom"}


def _beside(parts):
    """The runs of 2 to 6 parts, each right beside the next, that make a card number."""
    for a in range(len(parts) - 1):
        digits = parts[a][2]
        for b in range(a + 1, min(a + 6, len(parts))):
            digits += parts[b][2]
            if len(digits) > 19:
                break
            if is_card(digits) and real_iin(digits):
                yield parts[a:b + 1]


def _divided(parts):
    """The runs of parts (start, end, digits, ...) that make a card number, divided as one is and near each other. A part can show
    more than once (a field's value and its text, a field and the row in it): read as they are, with two or three of the same in
    a row as one, and with all of them as one."""
    same = [list(ps) for _digits, ps in itertools.groupby(parts, lambda p: p[2])]
    for copies in (1, 2, 3, len(parts)) if any(len(ps) > 1 for ps in same) else (1,):
        each = [ps[i:i + copies] for ps in same for i in range(0, len(ps), copies)]
        sizes = "".join(str(len(ps[0][2])) for ps in each)      # (3 to 6 digits each: one character)
        for how in _DIVIDED:
            i = sizes.find(how)
            while i >= 0:
                digits = "".join(ps[0][2] for ps in each[i:i + len(how)])
                run = [p for ps in each[i:i + len(how)] for p in ps] if is_card(digits) and real_iin(digits) else ()
                if run and all(b[0] - a[1] <= PARTS_APART for a, b in zip(run, run[1:])):
                    yield run
                i = sizes.find(how, i + 1)


def _split_card_spans(text, groups):
    """While a purchase is open: the parts of a card number split across fields or rows (never inside encoded data). A row's
    reference ([123]) is none of them, and a row's name and value that say the same are one."""
    small = []
    for g in [g for g in groups if 3 <= len(g[2]) <= 6 and not g[3] and _bounded(text, g[0], g[1])]:
        if small and small[-1][2] == g[2] and text[small[-1][1]:g[0]] == '" value="':
            small[-1] = (small[-1][0], *g[1:])
        elif text[g[0] - 1:g[0]] + text[g[1]:g[1] + 1] != "[]":
            small.append(g)
    alone = [g for g in small if text[g[0] - 1:g[0]] == text[g[1]:g[1] + 1] == '"']       # (all of what a row says or shows)
    spans, near = [(g[0], g[1]) for some in (small, alone) for run in _divided(some) for g in run], []
    for g in [*small, None]:
        if near and (g is None or g[0] - near[-1][1] > BESIDE_MAX or not _BESIDE.fullmatch(text, near[-1][1], g[0])):
            spans += [(p[0], p[1]) for run in _beside(near) for p in run]
            near = []
        near.append(g)
    return spans


def _active_card_spans(text, groups):
    """While a purchase is open on that VM: any run of 12 or more digits, written whole or in groups joined by up to three
    characters that aren't letters or digits, whatever is around it and whether or not it passes the card check (in
    encoded data, only what passes it). Masks more than a card number (a long id, a timestamp) while the purchase is
    open; that's the trade (SECURITY.md)."""
    spans = []
    for run in _runs(text, groups):
        if sum(len(g[2]) for g in run) >= 12:
            spans += _card_spans(text, run, alone=False) if all(g[3] for g in run) else [(run[0][0], run[-1][1])]
    return spans


def _merged(spans):
    """Spans in order, those that touch as one."""
    merged = []
    for s, e in sorted(spans):
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return merged


def _edited(text, edits):
    """text with something else at each of these places: [(start, end, what)], in order, none over another."""
    out, last = [], 0
    for s, e, what in edits:
        out += (text[last:s], what)
        last = e
    return "".join([*out, text[last:]]) if out else text


def _moved(places, edits):
    """Where places [(start, end, what)] of a text are once these edits are made to it, in order: what's left of each."""
    starts, ends = [s for s, _e, _w in edits], [e for _s, e, _w in edits]
    grown, out = list(itertools.accumulate((len(w) - (e - s) for s, e, w in edits), initial=0)), []
    for s, e, what in places:
        i, j = bisect.bisect_right(ends, s), bisect.bisect_left(starts, e)      # (the edits that end before it; that start before its end)
        s = ends[i] if i < j and starts[i] <= s else s
        i, j = bisect.bisect_right(ends, s), bisect.bisect_left(starts, e)
        if i == j and s < e:
            out.append((s + grown[i], e + grown[i], what))
    return out


# An expiry: MM/YY or MM-YYYY, not part of a path (/12/25/), a fraction (1.12/25) or a longer number.
_EXP = re.compile(r"(?<![0-9.,/\-])(?:0?[1-9]|1[0-2])\s{0,2}[/\-]\s{0,2}(?:20)?[0-9]{2}(?![0-9/\-])")
# ...and all that a field for one holds: its month or its year too, and the forms that only a name tells from other numbers
# (the year first, a month picker's; run together; with a dot or a space). Never a whole date.
_YEAR_FIRST = r"20[2-9][0-9]\s?[/\-. ]\s?(?:0?[1-9]|1[0-2])|(?:0[1-9]|1[0-2])20[2-9][0-9]|20[2-9][0-9](?:0[1-9]|1[0-2])"
_EXP_FIELD = r"[0-9]{1,4}|(?:0?[1-9]|1[0-2])\s{0,2}[/\-. ]\s{0,2}(?:20)?[0-9]{2}|" + _YEAR_FIRST
_EXP_VALUE = re.compile(_EXP_FIELD)
# What's one beside a name, not under it: two digits for a month, a year still to come, never an amount (11.30).
_EXP_BESIDE = re.compile(r"(?:0[1-9]|1[0-2])(?:(?:20)?[2-9][0-9])?|(?:20)?[2-9][0-9]|(?:0?[1-9]|1[0-2])\s{0,2}[/\- ]\s{0,2}(?:20)?[2-9][0-9]|" + _YEAR_FIRST)
# The same after a name in a text: what's all of a row's value (entry "Expiry" value="11"), and the forms that stand out.
_EXP_NAMED = re.compile(r'(?<=\bvalue=")\s?(?:' + _EXP_FIELD + r')\s?(?=")'
                        r"|(?<![0-9A-Za-z\[/#.,?&%\-])(?:20[2-9][0-9][/\-.]?(?:0[1-9]|1[0-2])|(?:0[1-9]|1[0-2])20[2-9][0-9])"
                        r"(?![0-9A-Za-z\]%/\-]|[.,:][0-9])")
_WORD = re.compile(r"[^\W\d_]+(?:['’-][^\W\d_]+)*")
# Names that mark a security code or a postal code, in text and in an object's fields.
_CVC_CUE = re.compile(r"\b(cvc2?|cvv2?|csc|cvn|cid|security\s*code|card\s*code|verification\s*(code|number|value))\b", re.I)
_ZIP_CUE = re.compile(r"\b(zip|postal|post\s*code|postcode)\b", re.I)
_EXP_CUE = re.compile(r"\bexp(iry|iration|ires)?\b|\bmm\s*/\s*yy\b", re.I)
_EXP_NAME = re.compile(r"\bexp(iry|iration|ires)?\b(?!\s+in\b)|\bmm\s*/\s*yy\b", re.I)      # (not "expires in 10 minutes")
# Field names (lower-cased, letters and digits only).
_CVC_KEY = re.compile(r"(cvc|cvv|csc|cvn|securitycode|cardcode|verificationcode|verificationvalue)")
_ZIP_KEY = re.compile(r"(zip|postal|postcode)")
_EXP_KEY = re.compile(r"(expiry|expiration|^ccexp|^exp(month|year|mm|yy|yyyy|date)?$|expmonth|expyear)")
# The parts a field or an object can name: in this order, a value gets the mask of the first whose shape it has.
_KINDS = (("cvc", _CVC_KEY, _CVC_CUE), ("zip", _ZIP_KEY, _ZIP_CUE), ("exp", _EXP_KEY, _EXP_NAME))
# The fields of an object that say what it is (secretmask's, and the ones a form's field has for a program to read); and what
# the nodes below it are, too (a title is a window's or a page's: it names none of the fields in it).
_CUE_KEYS = CUE_KEYS | {"id", "autocomplete"}
_BELOW_KEYS = _CUE_KEYS - {"title"}
_JOINT = re.compile(r"[_-]|(?<=[a-z])(?=[A-Z])")


def _spaced(name):
    """A name written for a program (card_cvc, billing-zip, cardCvc) as words, for the cues above."""
    return _JOINT.sub(" ", name)


@functools.lru_cache(maxsize=64)
def _zip_regex(shape, loose=False):
    """A postal code of that shape standing on its own; `loose` (after a cue word): ":" or "=" right before it too."""
    parts = []
    for ch in shape[:12]:
        parts.append({"9": "[0-9]", "A": "[A-Za-z]", " ": r"\s?", "-": "-?"}.get(ch, re.escape(ch)))
    before = r"(?<![A-Za-z0-9\[/#.,?&%])" if loose else r"(?<![A-Za-z0-9\[:/#.,=?&%])"
    return re.compile(before + "".join(parts) + r"(?![A-Za-z0-9\]%])")


def _cued(text, at, cue):
    """Whether a cue word (cue) stands before that place on the same line, at most 40 characters back (a mask there, longer than
    what it hides, counts for none)."""
    if cue.search(_spaced(text[max(0, at - 40):at].rpartition("\n")[2])):
        return True
    line = text[max(0, at - 240):at].rpartition("\n")[2]
    return "hidden by metacomputer]" in line and bool(cue.search(_spaced(_OWN_MASK.sub("", line)[-40:])))


def _cue_spans(text, rx, cue):
    """Matches of rx with a cue word (cue) before them."""
    return [m.span() for m in rx.finditer(text) if _cued(text, m.start(), cue)]


def _shape_spans(text, rx, cue):
    """Matches of rx, a shape that needs no word before it: except in encoded data, where only a cue word (cue) says that
    it's more than data."""
    return [m.span() for m in rx.finditer(text) if not _in_data(text, *m.span()) or _cued(text, m.start(), cue)]


# The masks' own words, which name nothing (a text can come here again).
_OWN_MASK = re.compile("|".join(map(re.escape, (CARD_MASK, EXP_MASK, CVC_MASK, ZIP_MASK, NAME_MASK))))
# A row whose name says nothing (empty, digits, or "Month" and "Year", an expiry's own) and that shows a number, as a window's
# read has it ([13] entry "" value="123"), or a line that is that number alone.
_LETTER = re.compile(r"[^\W\d_]")
_DATE_WORDS = r"[^\w\n\"]*(?i:month|year|mm|yy(?:yy)?)(?:[^\w\n\"]+(?i:mm|yy(?:yy)?))?[^\w\n\"]*"
_DATE_PART = re.compile(_DATE_WORDS)
_SHOWN = r"[^\S\n]?[0-9][0-9 /.\-]{0,20}"
_SHOWN_AT = re.compile('"' + _SHOWN + r'"|^[^\S\n]*' + _SHOWN + r"[^\S\n]*$", re.M)
_NUMBER_ROW = re.compile(r"[^\S\n]*(" + _SHOWN + r")[^\S\n]*")
# A row as the driver writes one (lib/botcheck.py has its forms): an index when it can be acted on, its role, and then any of a
# name, = "what it shows", value="..." and the rest (its actions, a description). + and ~ stand in a read of what changed.
_SAID = r'"((?:[^"\\\n]|\\[^\n])*)"'
_ROW = re.compile(r'[^\S\n]*((?:[-+~] )?(?:\[[0-9]+\] )?)(?:([A-Za-z][A-Za-z0-9 _.\-]{0,60}?)(?= "| = "| value="| \[| \(|[^\S\n]*$) ?)?'
                  "(?:" + _SAID + ")?(?: ?= " + _SAID + ")?(?: ?value=" + _SAID + ")?([^\n]*)")
_ROLE = re.compile(r"[a-z][a-z0-9 _.\-]*|AX\w+|[A-Z][a-z]+[A-Z]\w*")           # (one that stands alone; "- Quantity" is a line's own word)
_DESCRIBED = re.compile(r' \(description "((?:[^"\\\n]|\\[^\n]){1,400})"')
LINE_MAX, LONGER = 2000, "x" * 2000     # a longer line isn't read: it's a sentence, not a field and no label's
DATED = "dated"                         # an expiry's month or year, named as one: a number of one digit is it too
ROWS_AFTER = 4                          # how many rows after a label it still names, as long as they have no name of their own
LABEL_MAX = 80                          # a longer row is a sentence, not a field's label


def _row(text, start, end):
    """The line of a window's read, or of any text, between these places: (its own name, what it says without one, the places of
    the numbers that are all of its name or of what it shows, the description it's given)."""
    line = _NUMBER_ROW.fullmatch(text, start, end)
    if line:
        return "", "", [line.span(1)], ""
    m = _ROW.match(text, start, end)
    mark, role, name, shown, value, rest = m.groups()
    if name is None and shown is None and value is None:
        # (a row that is only its role says nothing: - paragraph, - [3] AXGroup; unless that's a part's name)
        only = mark and role and _ROLE.fullmatch(role) and not any(cue.search(role) for _kind, _rx, cue in _KINDS)
        return "" if only else text[start:end], "", [], ""
    said = [x for x in (name, shown, value) if x]
    described = _DESCRIBED.search(rest)
    return (name if name and _LETTER.search(name) else "", next((x for x in said if _LETTER.search(x)), ""),
            [m.span(g) for g in (3, 4, 5) if m[g] and re.fullmatch(_SHOWN, m[g])], described[1] if described else "")


def _named_by(rows):
    """The card parts that a label in the rows before one (what each says, the nearest last) names for it. DATED is an expiry
    whose "Month" or "Year" stands between the two."""
    dated = False
    for words in reversed(rows):
        words = _OWN_MASK.sub("", words) if "[" in words else words
        if _LETTER.search(words):
            if _DATE_PART.fullmatch(words):
                dated = True
                continue
            words = _spaced(words) if len(words) <= LABEL_MAX else ""
            return tuple(DATED if dated and kind == "exp" else kind for kind, _rx, cue in _KINDS if cue.search(words))
    return ()


def _row_spans(text, active):
    """[(start, end, mask)] of the card parts that are all a row shows: named by its own name or its description, or, when it has
    no name of its own, by the label in a row before it."""
    spans, words, done = [], {}, -1

    def before(at):
        """What each of the rows before this place says, the nearest last."""
        rows = []
        while at > 0 and len(rows) < ROWS_AFTER:
            low = max(0, at - 1 - LINE_MAX)
            start = text.rfind("\n", low, at - 1) + 1 or low
            if start not in words:
                name, said, _shown, _described = _row(text, start, at - 1)
                words[start] = LONGER if start == low > 0 else name or said
            rows.append(words[start])
            at = start if start != low else 0
        return rows[::-1]
    for m in _SHOWN_AT.finditer(text):
        if m.start() < done:
            continue                            # (this row is read already)
        low = max(0, m.start() - LINE_MAX)
        start, end = text.rfind("\n", low, m.start()) + 1 or low, text.find("\n", m.end(), m.end() + LINE_MAX)
        done = end = end if end >= 0 else min(len(text), m.end() + LINE_MAX)
        if start == low > 0:
            continue
        name, _said, shown, described = _row(text, start, end)
        if not shown:
            continue
        own = _LETTER.search(name) and not _DATE_PART.fullmatch(name)
        kinds = _named_by([described]) + (_named_by([name]) if own else ())
        near = () if own else _named_by([*before(start), name])
        for s, e in shown if kinds or near else ():
            how = _field_mask(kinds, text[s:e], active) or _field_mask(near, text[s:e], active, beside=True)
            spans += [(s, e, how)] if how else []
    return spans


def _name_spans(text, names):
    """What in text is one of these names (salt, SHA-256, how many words)."""
    said, spans = [w.lower() for w in _WORD.findall(text)] if names else [], []
    for n in {n for _salt, _want, n in names}:
        runs = [" ".join(words) for words in zip(*(said[k:] for k in range(n)))]
        each = set(runs)                        # (a text has the same words again and again)
        found = {one for salt, want, words in names if words == n for one in each if hashlib.sha256((salt + one).encode()).hexdigest() == want}
        at = [m.span() for m in _WORD.finditer(text)] if found else []
        for i in (i for i, one in enumerate(runs) if one in found):
            # Between the words: spaces and punctuation ("J. Example"), never letters or digits.
            if all(_joinable(text[at[k][1]:at[k + 1][0]]) for k in range(i, i + n - 1)):
                spans.append((at[i][0], at[i + n - 1][1]))
    return spans


@functools.lru_cache(maxsize=4)
def _cvc_rx(n):
    return re.compile(r"(?<![0-9A-Za-z\[/#.,?&%\-])[0-9]{" + str(n) + r"}(?![0-9A-Za-z\]%]|[.,][0-9])")


class _Shapes:
    """What to look for while purchases are open, each shape once: a hub keeps the masks of every purchase it has seen."""

    def __init__(self, active):
        self.exp = any(h.get("exp") for h in active)
        self.codes = [n for n in (3, 4) if any(h.get("cvc_len") == n for h in active)]
        zips = [h.get("zip_shape") for h in active]
        self.zips = list(dict.fromkeys(z for z in zips if isinstance(z, str) and re.fullmatch(r"[9A -]{2,12}", z)))
        self.names = []
        for fp in (h.get("name") for h in active):
            try:
                name = (fp["salt"], fp["sha256"], int(fp["words"]))
            except (KeyError, TypeError, ValueError):
                continue
            if 1 <= name[2] <= 8 and name not in self.names:
                self.names.append(name)


def _shapes(active):
    """The open purchases as mask and mask_value take them (a list of dicts) as _Shapes; () when none is open."""
    return active if isinstance(active, _Shapes) else _Shapes(active) if active else ()


def mask(text, active=(), as_json=False):
    """(text with card details masked, how many). Looked for with the letters of its codes (a line break in JSON text, a
    colour) set apart: a detail can start right after one. In what JSON wrote (as_json) no mask cuts one in two; in other
    text a backslash's letters can be the text's own, so what's found with them or without them is masked."""
    if not isinstance(text, str) or not text or (len(text) < 12 and not active):
        return text, 0                      # (no card number is shorter, and an answer can hold 200,000 short strings)
    active, digits = _shapes(active), sum(map(text.count, string.digits))
    if digits < 12 and not active:
        return text, 0
    looks = [apart_json(text)] if as_json else list(dict.fromkeys((apart(text), uncoloured(text))))
    total, groups = 0, {}

    def found(find, *how):
        return [s for look in looks for s in find(look, *how)]

    def cards(find, look):
        if look not in groups and digits <= 4 * GROUPS_AT_ONCE:     # (once for the text as it is now: a mask in it makes another)
            groups[look] = list(_groups(look))
        return _in_groups(look, find, groups.get(look, ()))

    def put(edits):
        nonlocal text, looks, total, rows
        if edits:
            rows = _moved(rows, edits)
            text, looks = _edited(text, edits), [_edited(look, edits) for look in looks]
            total += len(edits)

    def hide(spans, as_what):
        spans = _merged(spans)
        put([(s, e, as_what) for s, e in (_in_strings(text, spans) if as_json else spans)])
    # (the rows are read before anything is hidden: one label can name the parts in several of them)
    rows = found(_row_spans, active) if active and digits and not as_json and ("\n" in text or '"' in text) else []
    if active and len(looks) > 1 and digits >= 12:      # (digits that may be a code's go with the long number they start: \u4242 4242 ...)
        coded, own = looks
        hide([(s, e) for s, e in cards(_active_card_spans, own) if own[s:e] != coded[s:e]], CARD_MASK)
    if digits >= 12:
        hide([s for look in looks for s in cards(_card_spans, look)], CARD_MASK)
    if active and digits >= 12:
        hide([s for look in looks for s in cards(_active_card_spans, look)], CARD_MASK)
    if active and digits >= 12:
        hide([s for look in looks for s in cards(_split_card_spans, look)], CARD_MASK)
    at = {}
    for s, e, what in rows:                     # (each once, whichever look or name found it)
        at.setdefault((s, e), what)
    put([(s, e, what) for (s, e), what in sorted(at.items())])
    if active and active.exp and digits:
        hide(found(_shape_spans, _EXP, _EXP_CUE), EXP_MASK)
        hide(found(_cue_spans, _EXP_NAMED, _EXP_NAME), EXP_MASK)
    if active:
        hide(found(_name_spans, active.names), NAME_MASK)
        for shape in active.zips:
            hide(found(_shape_spans, _zip_regex(shape), _ZIP_CUE) if "A" in shape
                 else found(_cue_spans, _zip_regex(shape, loose=True), _ZIP_CUE), ZIP_MASK)
        for n in active.codes if digits else ():
            hide(found(_cue_spans, _cvc_rx(n), _CVC_CUE), CVC_MASK)
    return text, total


def _field_mask(kinds, v, active, beside=False):
    """The mask for a scalar value of a field (or an object) that names these card parts, by the first whose shape it has;
    else None. beside: the name isn't its own (it's an object's around it), so of an expiry only what looks like one counts."""
    if isinstance(v, bool) or v is None or not active:
        return None
    s = str(int(v)) if isinstance(v, float) and v.is_integer() else (str(v) if isinstance(v, (int, str)) else None)
    if s is None:
        return None
    s = s.strip().strip("\"'").strip()          # (a value in quotes is that value)
    for kind in kinds:
        if kind == "cvc" and len(s) in active.codes and _GROUP.fullmatch(s):
            return CVC_MASK
        if kind == "zip" and any(_zip_regex(shape).fullmatch(s) for shape in active.zips):
            return ZIP_MASK
        if kind in ("exp", DATED) and active.exp and (_EXP_BESIDE if beside and kind != DATED else _EXP_VALUE).fullmatch(s):
            return EXP_MASK
    return None


def _key_kinds(key):
    """Which card parts a field's name says it holds."""
    return _key_says(key)[0] if isinstance(key, str) and len(key) <= 64 else _key_says.__wrapped__(key)[0]


@functools.lru_cache(maxsize=4096)
def _key_says(key):
    """(the card parts a field's name says it holds, the name as field_name has it): an answer's rows have the same few."""
    k = re.sub(r"[^a-z0-9]", "", str(key).lower())
    return tuple(kind for kind, rx, _cue in _KINDS if rx.search(k)), field_name(key)


def _object_kinds(d, said_in=_CUE_KEYS):
    """Which card parts an object names in its descriptive fields ("Security code", "ZIP", "Expiry")."""
    words = _spaced(" ".join(v for k, v in d.items() if isinstance(v, str) and len(v) <= 200 and field_name(k) in said_in))
    return tuple(kind for kind, _rx, cue in _KINDS if cue.search(words))


def _row_words(row):
    """What a row of a list says: a string itself, an object its name, or what it shows when it has none."""
    if not isinstance(row, dict):
        return row if isinstance(row, str) else ""
    for fields in (ROW_KEYS, VALUE_KEYS):
        words = " ".join(v for k, v in row.items() if isinstance(v, str) and field_name(k) in fields)
        if _LETTER.search(words):
            return words
    return ""


def _around(near, d):
    """Of the card parts named around an object (near), those that still count for it: all, unless it has a name of its own
    (words: what a field holds can be all that a row shows); under an expiry's name, "Month" and "Year" are its parts."""
    names = [v for k, v in d.items() if isinstance(v, str) and field_name(k) in ROW_KEYS and _LETTER.search(v)] if near else ()
    if not names:
        return near, ()
    return (), (DATED,) if ("exp" in near or DATED in near) and all(_DATE_PART.fullmatch(v) for v in names) else ()


# JSON's strings, and the digits outside of them (its numbers). Set aside, digits are characters json.dumps never writes.
_JSON_PIECES = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|[0-9]+')
_ASIDE = {ord(d): 0xE000 + i for i, d in enumerate(string.digits)}
_BACK = {v: k for k, v in _ASIDE.items()}
_ASIDE_CHARS = re.compile("[\ue000-\ue009]")


def _whole_number(digits):
    """A JSON number of digits only. One with thousands of them, which Python doesn't read, stays those digits."""
    try:
        return int(digits) if len(digits) < 4000 else digits
    except ValueError:                          # (how many it reads can be set)
        return digits


def _parsed(s, **hooks):
    """The object or list that a text is as JSON; None for any other text. hooks: json.loads's. One with more values than a
    message can have, or nested deeper than Python reads, is neither read nor taken for plain text, where its fields' names
    wouldn't count: Unfinished."""
    if s.lstrip()[:1] not in ("{", "["):
        return None
    if wirelimits._nodes(s, MAX_NODES) > MAX_NODES:
        raise Unfinished("too many values to check")
    try:
        return json.loads(s, parse_int=_whole_number, **hooks)
    except ValueError:
        return None
    except RecursionError:
        raise Unfinished("nested too deeply to check") from None


def _set_aside(text):
    """JSON text for the masks of text: its strings as they are, but for one of the driver's own ids, an image's bytes and
    JSON text (masked as such already); the digits of these and of a number (an index, a position) set aside."""
    def piece(m):
        s = m.group()
        stays = (s[0] == '"' and not DRIVER_ID.match(s[1:-1]) and not media_bytes(s[1:-1])
                 and (s[1] not in "{[ \\" or _parsed(json.loads(s)) is None))
        return s if stays else s.translate(_ASIDE)
    return _JSON_PIECES.sub(piece, text)


_QUOTE = re.compile('"')


def _in_strings(text, spans):
    """Of JSON text: these places without the quotes between strings that they go over, and what's outside of the strings."""
    out = []
    for s, e in spans:
        for m in _QUOTE.finditer(text, s, e):
            at = before = m.start()
            while text[before - 1] == "\\":
                before -= 1
            if (at - before) % 2 == 0:            # (not a quote of the string's own)
                out.append((s, at))
                s = at + 1
        out.append((s, e))
    return [(s, e) for s, e in out if any(c.isalnum() for c in text[s:e])]


_SMALL_POWER = re.compile(r"([+-]?)0*([0-9]{1,9})")


def _card_in_number(n):
    """Whether a JSON number, as it's written, has a card number in it: before its point, after it or across it, or before
    it once its power is worked out (4.2e15; exactly, since a float keeps only some of the digits)."""
    if len(n) < 12:
        return False
    digits, _, power = n.lower().partition("e")
    before, _, after = digits.lstrip("-").partition(".")
    small = _SMALL_POWER.fullmatch(power)    # (with a larger one, more than the text has digits, it's nothing or endless)
    every, at = before + after, len(before) + (int(small[1] + small[2]) if small else 0)
    whole = (every[:max(at, 0)] + "0" * min(at - len(every), 20)).lstrip("0")
    return any(is_card(d) for d in (before, after, every, whole))


def _json_text(s, active, kinds):
    """_as_json. With no purchase open, text it can't finish is masked as any other text (None)."""
    try:
        return _as_json(s, active, kinds)
    except RecursionError:                      # (written again)
        if active:
            raise Unfinished("nested too deeply to check") from None
    except Unfinished:
        if active:
            raise
    return None


class _Again(str):
    """A field's name that its object has already: a dict keeps both."""
    __slots__ = ()
    __hash__, __eq__ = object.__hash__, object.__eq__


def _every_field(pairs):
    """A JSON object with all of its fields, also those written twice."""
    out = dict(pairs)
    if len(out) < len(pairs):
        out = {}
        for k, v in pairs:
            out[_Again(k) if k in out else k] = v
    return out


def _leaves(value):
    """The names and values of JSON, as its text has them one after another."""
    walk = [iter((value,))]
    while walk:
        for v in walk[-1]:
            if isinstance(v, (dict, list)):
                walk.append(itertools.chain.from_iterable(v.items()) if isinstance(v, dict) else iter(v))
                break
            yield v
        else:
            walk.pop()


# The same in the text, and its numbers with a power, which can have a card number that their digits don't show.
_JSON_LEAF = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|-?(?:[0-9][0-9.eE+\-]*|Infinity)|NaN|true|false|null')
_HAS_POWER = re.compile(r"[0-9][eE][+\-]?[0-9]")
_POWER = re.compile(r"(?<![0-9.])[0-9][0-9.]*[eE][+\-]?[0-9]+")
_CODE = re.compile(r"\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\.|[^\\]")


def _cards_in_json(text, active):
    """[(start, end, what goes there)] of the card numbers in JSON text, which stays JSON: a number that has one goes whole, and
    of one over several numbers and strings what's in each. In a string alone only with no purchase open (else it's masked as a
    text of its own), where JSON text in a string is looked into as well."""
    looks = [apart_json(text)] if active else dict.fromkeys((apart(text), uncoloured(text)))
    spans, edits, i = _merged([s for look in looks for s in _in_groups(look, _card_spans)]), [], 0
    for m in _JSON_LEAF.finditer(text):
        a, b = m.span()
        while i < len(spans) and spans[i][1] <= a:
            i += 1
        hits = spans[i:bisect.bisect_left(spans, [b, 0], i)] if i < len(spans) and spans[i][0] < b else []
        if text[a] in "-0123456789":
            n = text[a:b]
            if hits or (len(n) >= 12 and (_card_in_number(n) or (not n.isdigit() and "I" not in n and _card_in_number(repr(float(n)))))):
                edits.append((a, b, f'"{CARD_MASK}"'))
        elif text[a] == '"':
            over = [(s, e) for s, e in hits if s <= a or e >= b]
            if not active and not over and text[a + 1] in "{[ \\" and (hits or _POWER.search(text, a, b)):
                inner = _cards_inside(text, a, b)
                if inner:
                    edits += inner
                    continue
            places = [(max(s, a + 1), min(e, b - 1)) for s, e in (over if active else hits)]
            edits += [(s, e, CARD_MASK) for s, e in places if any(map(str.isdigit, text[s:e]))]
    return edits


def _cards_inside(text, a, b):
    """The same for the JSON text that a string of JSON text is (from its quote at a), with no purchase open."""
    inner = json.loads(text[a:b])
    try:
        if _parsed(inner) is None:
            return []
        edits = _cards_in_json(inner, ())
    except (Unfinished, RecursionError):
        return []
    at = [m.start() for m in _CODE.finditer(text, a + 1, b - 1)] + [b - 1] if edits else []       # (where each of its characters is)
    return [(at[s], at[e], json.dumps(what)[1:-1]) for s, e, what in edits]


def _as_json(s, active, kinds):
    """Text that is a JSON object or list, masked as JSON (while a purchase is open its fields' names count, and kinds, the
    card parts named above it), and its strings masked as text too (a code can stand in the value after its name); (text, how
    many), or None when it isn't JSON. Only what's hidden is changed in it, so it's still JSON and all else is as it came."""
    if not active:
        if s.lstrip()[:1] not in ("{", "["):
            return None
        plain = mask(s, active)
        if not plain[1] and not (_HAS_POWER.search(s) and any(map(_card_in_number, _POWER.findall(s)))):
            return s, 0
        try:
            edits = _cards_in_json(s, active) if _parsed(s) is not None else ()
        except Unfinished:                      # (it's a text like any other)
            edits = ()
        return (_edited(s, edits), len(edits)) if edits else plain
    obj = _parsed(s, object_pairs_hook=_every_field)
    if obj is None:
        return None
    text = _ASIDE_CHARS.sub(lambda m: json.dumps(m[0])[1:-1], s)
    cards = _cards_in_json(text, active)
    obj, n = mask_value(obj, active, kinds, every=True)
    n += len(cards)
    if n:
        edits, kept, at = [], [], 0             # (what either finds in the text as it came: a mask of some of a number's parts would hide the rest)
        for m, old, new in itertools.zip_longest(_JSON_LEAF.finditer(text), _leaves(_parsed(text, object_pairs_hook=_every_field)), _leaves(obj)):
            if m is None or old is None and m[0] != "null":
                raise Unfinished("its values can't be told apart")
            if isinstance(new, str) and str(new) != str(old):
                s_, e_ = m.span()
                while at < len(cards) and cards[at][0] < s_:
                    kept.append(cards[at])
                    at += 1
                inside = at < len(cards) and cards[at][0] < e_
                while at < len(cards) and cards[at][0] < e_:
                    at += 1
                    n -= 1                      # (counted already)
                new = json.dumps(CARD_MASK if inside else new, ensure_ascii=m[0].isascii())
                edits.append((s_, e_, _ASIDE_CHARS.sub(lambda c: json.dumps(c[0])[1:-1], new)))
        text = _edited(text, sorted(edits + kept + cards[at:]))
    out, more = mask(_set_aside(text), active, as_json=True)
    n += more
    return (out.translate(_BACK), n) if n else (s, 0)


_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _encoded_text(s, active, kinds):
    """A string that is base64 as a whole (a resource's `blob`, say) and decodes to text with something to mask: (that text
    masked and encoded again, how many). None for any other: a file's bytes, or a text with nothing in it."""
    if len(s) % 4 or (len(s) < 16 and not active) or not _BASE64.fullmatch(s):
        return None                             # (the shortest card number is 16 characters of base64)
    try:
        text = base64.b64decode(s, validate=True).decode("utf-8")
    except ValueError:                          # (not base64 after all, or not text)
        return None
    fm = _field_mask(kinds, text, active)
    out, n = (fm, 1) if fm else _mask_string(text, active, kinds)
    if not n:
        return None
    out, more = mask(base64.b64encode(out.encode()).decode())       # (a card number its characters spell, too)
    return out, n + more


def _mask_string(s, active, kinds=()):
    """(a string masked, how many): as JSON when it is JSON (its fields' names count, and its words), as the text it encodes
    when it's base64 of one with something to mask, and else as text. kinds: the card parts named above it."""
    for how in (_json_text, _encoded_text):
        got = how(s, active, kinds)
        if got is not None:
            return got
    return mask(s, active)


def _parts_apart(value):
    """While a purchase is open: where the parts of a card number stand, each all of a string (a form's four fields, as rows),
    near each other as the value is read, or as strings and numbers right beside each other in one object or list: [(what holds
    it, where)]."""
    said, places, passed = [], [], 0            # [(start and end in the strings' characters, digits, its places)]
    walk = [(zip(itertools.repeat([value]), (0,)), [])]
    while walk:
        items, near = walk[-1]                  # (near: the parts right before this one, in the same object or list)
        holder, k = next(items, (None, None))
        v = None if holder is None else holder[k]
        digits = v.replace(" ", "") if isinstance(v, str) and len(v) <= 24 and v.isascii() else ""
        if isinstance(v, int) and 100 <= v <= 999999 and not (isinstance(holder, dict) and field_name(k) in _PLACE_KEYS):
            digits = str(v)
        if 3 <= len(digits) <= 6 and digits.isdigit():
            near.append((holder, k, digits))
        elif near:
            places += [part[:2] for run in _beside(near) for part in run]
            near.clear()
        if holder is None:
            walk.pop()
        elif isinstance(v, (dict, list)):
            walk.append((zip(itertools.repeat(v), v if isinstance(v, dict) else range(len(v))), []))
        elif isinstance(v, str):
            if 3 <= len(digits) <= 6 and digits.isdigit():
                by, at = said[-1][3][-1] if said and said[-1][2] == digits else (None, "")
                if by is holder and (field_name(at) in ROW_KEYS) != (field_name(k) in ROW_KEYS):
                    said[-1][3].append((holder, k))                     # (a row's name and value that say the same are one)
                else:
                    said.append((passed, passed + len(v), digits, [(holder, k)]))
            passed += len(v)
    return places + [place for run in _divided(said) for part in run for place in part[3]]


def mask_value(value, active=(), kinds=(), every=False):
    """A JSON value with card details masked in every string (keys too) and every number shaped like a card number, at
    any depth, without recursion. kinds: the card parts the field it's in names. every: two of an object's names that are
    masked alike both stay (JSON text has them). Returns (value, count); raises
    Unfinished past MAX_NODES."""
    active = _shapes(active)
    count = [0]
    seen = [0]
    known = {}                      # {a short string: what the masks make of it}: an answer has the same ones again and again

    def scalar(v, kinds=(), near=()):
        seen[0] += 1
        if seen[0] > MAX_NODES:
            raise Unfinished("too many values to check")
        if active and (kinds or near):
            fm = _field_mask(kinds, v, active) or (near and _field_mask(near, v, active, beside=True))
            if fm:
                count[0] += 1
                return fm
        if isinstance(v, str):
            got = known.get(v) if not kinds else None
            if got is None:
                got = _mask_string(v, active, kinds)
                if not kinds and len(v) <= 64 and len(known) < 100_000:
                    known[v] = got
            count[0] += got[1]
            return got[0]
        if isinstance(v, int) and not isinstance(v, bool) and is_card(str(abs(v))):
            count[0] += 1
            return CARD_MASK
        if isinstance(v, float) and abs(v) < 1e20 and is_card(str(int(abs(v)))):     # (4242424242424242.5, too)
            count[0] += 1
            return CARD_MASK
        return v

    root = [value]
    for holder, k in _parts_apart(value) if active and isinstance(value, (dict, list)) else ():
        if holder[k] != CARD_MASK:              # (the parts of two numbers that overlap)
            holder[k] = CARD_MASK
            count[0] += 1
    # (what holds a value, where, the card parts named above it: by a field, for all that's in it, or by an object's own
    # words, for all that's in its value's fields; and the parts such words name for the nodes below that object, which
    # count for their values and their names alone, up to a node with a name of its own)
    stack = [(root, 0, tuple(kinds), ())]
    while stack:
        holder, k, kinds, near = stack.pop()
        v = holder[k]
        if isinstance(v, dict):
            skip = media_fields(v)
            own, below = (), ()
            if active:
                near, dated = _around(near, v)
                own = _object_kinds(v)
                below = (own and _object_kinds(v, _BELOW_KEYS)) or near + dated
                own += dated
            items = list(v.items())             # changed in place: whoever holds this object sees the masked keys
            v.clear()
            pairs = {}
            for key, x in items:
                nk = scalar(key) if isinstance(key, str) else key
                nk = _Again(nk) if every and nk in v else nk
                v[nk] = x
                pairs[nk] = key                 # two keys masked alike: the last one's value stays
            for nk, key in pairs.items():
                if key in skip:
                    continue
                if active:                      # (the nearest first; each once, however many objects deep)
                    field, deep = field_name(key), isinstance(v[nk], (dict, list))
                    if field in VALUE_KEYS:
                        named, beside = (own + near, ()) if deep else (own, near)
                    else:
                        named, beside = (), below if deep else near if field in ROW_KEYS else ()
                    stack.append((v, nk, tuple(dict.fromkeys(_key_kinds(key) + named + kinds)), beside))
                else:
                    stack.append((v, nk, (), ()))
        elif isinstance(v, list):
            rows = [_row_words(x) for x in v] if active else ()
            for i in range(len(v)):
                if active and isinstance(v[i], (dict, list, str)):
                    own = _LETTER.search(rows[i]) and not _DATE_PART.fullmatch(rows[i])
                    stack.append((v, i, kinds, near if own else near + _named_by(rows[max(0, i - ROWS_AFTER):i])))
                else:                           # (a number beside others can be a position)
                    stack.append((v, i, kinds, ()))
        else:
            holder[k] = scalar(v, kinds, near)
    return root[0], count[0]


def mask_message(msg, active=()):
    """A JSON-RPC message from the driver (an answer, an error or a notification), masked in place: every key and value
    in it, the top level's keys too, except its id (the hub's own: the client gets the id of its call). Returns how many
    details were hidden; raises Unfinished (or anything else) when it couldn't finish, and the caller then doesn't pass
    it on."""
    if not isinstance(msg, dict):
        raise Unfinished("not a message")
    total, active = 0, _shapes(active)
    items = list(msg.items())
    msg.clear()
    for k, v in items:
        if k == "id":
            msg[k] = v
            continue
        nk, n = mask(k, active) if isinstance(k, str) else (k, 0)
        total += n
        msg[nk], n = mask_value(v, active, _key_kinds(k))
        total += n
    return total


def mask_result(res, active=()):
    """A tool result (content items and structuredContent), masked in place. Returns how many were hidden."""
    if not isinstance(res, dict):
        return 0
    _, n = mask_value(res, active)
    return n


def mask_text(text, active=()):
    """Plain text (a log line, driver stderr, an error the hub writes itself), masked; never raises: text that can't be
    checked is withheld."""
    try:
        return mask(text, active)[0]
    except Exception:
        return "[text withheld: metacomputer couldn't check it for card details]"


def active_purchases(vault_dir, vm=None, now=None):
    """The open purchases' shapes from <vault_dir>/purchases-active.json, for this VM (all VMs when vm is None); [] when
    there are none. What can't be read while the file exists (all of it, or an entry that isn't one the vault writes)
    counts as one purchase with every shape-based mask on, beside those that can."""
    path = os.path.join(vault_dir, "purchases-active.json")
    try:
        with open(path, "rb") as f:
            data = json.loads(f.read(1 << 20).decode("utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError, RecursionError):
        data = None
    listed = data.get("purchases") if isinstance(data, dict) else None
    listed = listed if isinstance(listed, list) else [None]
    known = [p for p in listed if isinstance(p, dict) and type(p.get("until")) in (int, float) and isinstance(p.get("vm"), (str, type(None)))]
    now = time.time() if now is None else now
    out = [p for p in known if not p["until"] < now and (vm is None or p.get("vm") in (None, vm))]
    if len(known) < len(listed):
        out += [{"exp": True, "cvc_len": 3, "unreadable": True}, {"cvc_len": 4, "unreadable": True}]
    return out


STICKY_MAX = 64     # masks of purchases no longer in the file a process keeps (StickyHints); beyond that the oldest go


def hint_key(h):
    """What names one purchase's masks (its shapes and fingerprint on its VM): not its time, ack id or parts filled."""
    return json.dumps({k: v for k, v in h.items() if k not in ("until", "ack", "filled")}, sort_keys=True, default=str)


class StickyHints:
    """The open purchases' masks as this process has read them: once read, a purchase's masks stay for the rest of the
    process's life, whatever the file's window or the clock says later. The file's window only adds; its expiry never
    removes what's loaded (what a fill made a page show may come back long after). Every purchase still in the file is
    kept, however many; only of those no longer in it are at most STICKY_MAX kept, the oldest dropped first, and none at
    all on a read that failed (it can't tell what's gone). A file that can't be read adds every shape-based mask for
    that read only."""

    def __init__(self, limit=STICKY_MAX):
        self.limit = limit
        self.lock = threading.Lock()
        self.seen = collections.OrderedDict()

    def update(self, fresh):
        """`fresh`: what active_purchases read now. Returns every mask this process holds, those included."""
        return self.update_kept(fresh)[0]

    def update_kept(self, fresh):
        """update(), and which of `fresh` it holds now (all of them: what's in the file is never let go), for an ack that
        names only what's kept."""
        once = [h for h in fresh if h.get("unreadable")]
        with self.lock:
            now = set()
            for h in fresh:
                if h.get("unreadable"):
                    continue
                k = hint_key(h)
                self.seen[k] = h
                self.seen.move_to_end(k)
                now.add(k)
            if not once:                # a read that failed says nothing about what's gone: nothing is let go then
                gone = [k for k in self.seen if k not in now]       # oldest first
                for k in gone[:max(0, len(gone) - self.limit)]:
                    del self.seen[k]
            kept = [h for h in fresh if not h.get("unreadable") and hint_key(h) in self.seen]
            return list(self.seen.values()) + once, kept


_STICKY = {}                # (vault folder, VM) -> StickyHints, for hints_for (the action-log relay)
_STICKY_LOCK = threading.Lock()


def process_start(pid):
    """When a process started, as [seconds, microseconds] (macOS proc_pidinfo), with its user id: ([s, us], uid), or None.
    With the pid, it names one process: a pid used again later has another start."""
    try:
        import ctypes
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        buf = ctypes.create_string_buffer(136)                  # struct proc_bsdinfo
        if libc.proc_pidinfo(ctypes.c_int(pid), ctypes.c_int(3), ctypes.c_uint64(0), buf, ctypes.c_int(136)) != 136:
            return None                                         # (3: PROC_PIDTBSDINFO)
        raw = buf.raw
        uid = int.from_bytes(raw[20:24], "little")
        return [int.from_bytes(raw[120:128], "little"), int.from_bytes(raw[128:136], "little")], uid
    except (OSError, AttributeError, ValueError):
        return None


def ack_dir(vault_dir):
    """The folder (0700, this user's) where hubs say which open purchases they've seen."""
    return os.path.join(vault_dir, "hub-acks")


def ack_path(vault_dir, vm):
    """Where a hub says which open purchases on its VM it has seen (and so masks for): the vault waits for it before a
    card's first part leaves (vault/PaymentServer.swift, hubAckProblem)."""
    return os.path.join(ack_dir(vault_dir), re.sub(r"[^A-Za-z0-9._-]", "_", vm or "-") + ".json")


def _private_ack_dir(vault_dir):
    """The ack folder, made 0700 if it isn't there; None when the vault folder isn't (yet) or the ack folder isn't a
    folder of this user's (a link, someone else's)."""
    if not os.path.isdir(vault_dir):
        return None
    d = ack_dir(vault_dir)
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        pass
    except OSError:
        return None
    try:
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            return None
        if st.st_mode & 0o077:
            os.chmod(d, 0o700)
    except OSError:
        return None
    return d


def ack_purchases(vault_dir, vm, last=None, lock=None, start=None, hints=None):
    """What a hub does for its VM, many times a second: read the open purchases fresh and, when the set changes, write
    which it has seen (0600, replaced whole, in the 0700 ack folder), with its pid, that process's start time and its
    lock (RUN_DIR/hub/hub.pid, which it holds): the vault checks all three. No lock, no ack (a client without the hub
    doesn't say it masks). `hints`: what the hub has just loaded (StickyHints), so it never acknowledges a purchase it
    hasn't loaded; else read now. Returns the set written (or `last`, unchanged)."""
    if not lock:
        return last
    d = _private_ack_dir(vault_dir)
    if d is None:
        return last
    fresh = active_purchases(vault_dir, vm) if hints is None else hints
    seen = sorted(str(h["ack"]) for h in fresh if isinstance(h.get("ack"), str))
    path = ack_path(vault_dir, vm)
    if last is not None and seen == last and os.path.exists(path):
        return last
    if start is None:
        ps = process_start(os.getpid())
        start = ps[0] if ps else None
    if start is None:
        return last
    tmp = path + f".tmp-{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"v": 2, "vm": vm, "pid": os.getpid(), "start": list(start), "lock": os.path.realpath(lock),
                       "seen": seen, "t": time.time()}, f)
        os.replace(tmp, path)
    except OSError:
        return last
    return seen


def vault_dir_for(env):
    """The vault folder whose open purchases apply here: MCOMP_VAULT_DIR, the VM's own (MCOMP_VM_VAULT_DIR), or the
    default one."""
    return (env.get("MCOMP_VAULT_DIR") or env.get("MCOMP_VM_VAULT_DIR")
            or os.path.join(os.path.expanduser("~"), "Library", "Application Support", "metacomputer"))


def hints_for(env):
    """The masks for this process's VM (MCOMP_VM_NAME or VM_NAME; every VM's when it isn't known): the open purchases read
    now, and every one this process has read before (StickyHints: they stay for its life)."""
    vm = env.get("MCOMP_VM_NAME") or env.get("VM_NAME") or None
    vd = vault_dir_for(env)
    with _STICKY_LOCK:
        st = _STICKY.setdefault((vd, vm), StickyHints())
    return st.update(active_purchases(vd, vm))
