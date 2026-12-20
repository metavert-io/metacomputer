#!/usr/bin/env python3
"""Human checks on screen (CAPTCHAs, Cloudflare's interstitial, press-and-hold), for the hub (BOT_CHECK).

The hub looks at what a window read returns (the accessibility tree's rows, the window's title) for the marks the
common human checks leave: their widgets' accessible names and their pages' fixed wording. When one is there, it
tells the agent to hand the computer to the user (`metacomputer handoff --why captcha`), sends `needs_you.captcha`,
and (BOT_CHECK=on) refuses acting calls aimed at that window until a fresh read of it no longer shows the check.
A page that only talks about CAPTCHAs (an article, docs) carries none of these marks.

Only fixed wording is matched, and only the kind found leaves this module for anything outside the hub: never page
text. The hub keeps, in memory, the short texts the marks matched (scan: at most MAX_MATCHES of MATCH_MAX characters)
and which rows of a read are the check's widget (widget_rows), to tell whether a check the person handled is still the
one they handled. The check is for the agent's sake (not flailing at a check it mustn't pass), not a security
boundary: a page can hide or fake the marks.
"""
import json
import re
import time

MAX_SCAN = 400_000                      # characters of a read's text looked at: a read with more isn't checked whole
MAX_BLOCKS = 256                        # content parts looked at: likewise
MAX_MATCHES = 8                         # distinct texts the marks matched that scan reports (more: it says so)
MATCH_MAX = 120                         # characters kept of each
MAX_WIDGET_ROWS = 1024                  # rows a widget can have (widget_rows): more, and its rows aren't told apart
MAX_WIDGET_MATCHES = 64                 # rows a mark matches that widget_rows walks from: likewise

# (kind, what it is for a person, pattern). Matched case-insensitively against each tree row and the title.
# The rows look like `- [12] check box "I'm not a robot" [actions=[...]]`; names are in double quotes. A challenge's
# domain or product name counts only as the name of a frame or document (where its widget sits), never in a page's
# ordinary text, so a page that links to or writes about one isn't marked.
MARKS = [
    ("cloudflare", "Cloudflare's \"Verify you are human\" check",
     r"verify you are human by completing the action below|checking if the site connection is secure|"
     r"needs to review the security of your connection before proceeding|"
     r"widget containing a cloudflare security challenge|" + r'(?:frame|document web) "[^"\n]{0,200}challenges\.cloudflare\.com'),
    ("turnstile", "a Cloudflare Turnstile check", r'(?:frame|document web) "[^"\n]{0,200}turnstile[^"\n]{0,40}security challenge'),
    ("hcaptcha", "an hCaptcha check",
     r'widget containing checkbox for hcaptcha security challenge|(?:frame|document web) "[^"\n]{0,200}hcaptcha'),
    ("recaptcha", "a reCAPTCHA check",
     r"\"i'm not a robot\"|\"i am not a robot\"|title=\"recaptcha\"|\brecaptcha challenge expires\b|"
     r"(?:frame|iframe|document|section|panel)[^\n]{0,20}\"recaptcha\""),
    ("press_and_hold", "a press-and-hold check", r"press (?:&|and) hold(?: the button)? to confirm you are a human"),
    ("datadome", "a DataDome check", r'(?:frame|document web) "[^"\n]{0,200}captcha-delivery\.com'),
    ("arkose", "an Arkose (FunCaptcha) check", r'(?:frame|document web) "[^"\n]{0,200}(?:funcaptcha|arkoselabs\.com)'),
    ("google_sorry", "Google's \"unusual traffic\" check",
     r"our systems have detected unusual traffic from your computer network"),
    ("generic", "a human check",
     r"\"(?:please )?verify (?:that )?you(?:'re| are) (?:a )?human\"|\"are you a robot\??\"|"
     r"\"confirm you are not a robot\""),
]
_RX = [(k, label, re.compile(p, re.I)) for k, label, p in MARKS]
TITLE_RX = re.compile(r"^\s*just a moment\.{0,3}\s*$|^\s*attention required!? \| cloudflare\s*$", re.I)
KINDS = {k for k, _l, _p in MARKS} | {"cloudflare_title"}
LABEL = {k: label for k, label, _p in MARKS}
LABEL["cloudflare_title"] = "Cloudflare's \"Just a moment\" page"


def _texts(res):
    """(texts, whole): the text a window read hands back (the text parts, and the structured tree, markdown or a diff),
    and whether every part that holds it is in a read's shape and will be looked at. whole is False for content that
    isn't a list or has more than MAX_BLOCKS parts (the rest aren't looked at), an item of it that isn't an object or a
    text part without text, a structured part that isn't an object, or a tree or title that isn't text: what such a
    part holds can't be looked at."""
    out, whole = [], True
    if not isinstance(res, dict):
        return out, False
    content = res.get("content")
    if isinstance(content, list):
        if len(content) > MAX_BLOCKS:
            whole = False
        for c in content[:MAX_BLOCKS]:
            if not isinstance(c, dict):
                whole = False
            elif c.get("type") == "text":
                if isinstance(c.get("text"), str):
                    out.append(c["text"])
                else:
                    whole = False
    elif content is not None:
        whole = False
    sc = res.get("structuredContent")
    if isinstance(sc, dict):
        for k in ("tree_markdown", "tree_diff", "window_title"):
            if isinstance(sc.get(k), str):
                if k != "window_title":
                    out.append(sc[k])
            elif sc.get(k) is not None:
                whole = False
    elif sc is not None:
        whole = False
    return out, whole


def title_of(res):
    sc = res.get("structuredContent") if isinstance(res, dict) and isinstance(res.get("structuredContent"), dict) else {}
    t = sc.get("window_title")
    return t[:500] if isinstance(t, str) else ""


def scan(res):
    """(kind, checked, matches): the kind of human check a window read shows, or None, whether the whole read was
    looked at, and the texts the marks matched in it. checked is False when a part that holds its text isn't in a
    read's shape or isn't looked at (_texts), when the read holds no text at all (no text part, no tree: nothing of
    the window to look at), when its text runs past MAX_SCAN (what's past it isn't looked at), or when the scan failed:
    then None means "couldn't tell", never "nothing there" (a kind found in what was looked at still counts). The kind
    is the first one found, in the read's order and then MARKS's. matches: every distinct text a mark (the title's
    included) matched, each cut to MATCH_MAX characters, in the order found, () when none did; None when there were
    more than MAX_MATCHES, or when not all of the read was looked at, so it's never taken for all there is. An error
    result is checked and shows none. Never raises."""
    try:
        if not isinstance(res, dict):
            return None, False, None
        if res.get("isError"):
            return None, True, ()
        texts, whole = _texts(res)
        found, over = [], False

        def add(text):
            nonlocal over
            text = text[:MATCH_MAX]
            if text not in found:
                if len(found) >= MAX_MATCHES:
                    over = True
                else:
                    found.append(text)
        kind = None
        m = TITLE_RX.search(title_of(res))
        if m:
            kind = "cloudflare_title"
            add(m.group(0).strip())
        if not any(texts):
            return (None, False, None) if kind is None else (kind, whole, tuple(found) if whole else None)
        budget, cut = MAX_SCAN, False
        for i, t in enumerate(texts):
            chunk = t[:budget]
            budget -= len(chunk)
            for k, _label, rx in _RX:
                for hit in rx.finditer(chunk):
                    kind = kind or k            # the first kind found, as it always was
                    add(hit.group(0))
                    if over:
                        break
                if over:
                    break
            if over:
                break
            if len(chunk) < len(t) or (budget <= 0 and any(texts[i + 1:])):
                if kind is None:
                    return None, False, None
                cut = True
                break
        if kind is None:
            return None, whole, () if whole else None
        return kind, whole, (tuple(found) if whole and not cut and not over else None)
    except Exception:
        return None, False, None


def detect(res):
    """The kind of human check a window read shows, or None (also when it couldn't be checked: scan tells the two
    apart). Never raises."""
    return scan(res)[0]


# A tree row as Cua Driver writes it: indentation, "- ", "[N] " when it can be acted on, the role, then its name and the
# rest (`- [184] check box "I'm not a robot" value="..." [actions=[click]]`, `- internal frame = "reCAPTCHA"`).
ROW_LINE = re.compile(r"( *)- (?:\[(\d{1,9})\] )?([a-z][a-z ]{0,40}?)(?: = \"| \"| \[|$)[^\n]*")
FRAME_ROLES = re.compile(r"(?:internal )?frame|iframe|document(?: [a-z]+)?")


def widget_rows(tree):
    """The rows of a read's whole tree (tree_markdown) that are a human check's widget, by their [N]: each row a mark
    matches, every row inside one, and the rows one sits in up to the nearest frame, document or internal-frame row
    (that row included: the widget's own frame or document). frozenset() when no row matches; None when the tree
    can't be read row by row (not text, more than MAX_SCAN characters, a line that isn't a row), a mark matches more
    than MAX_WIDGET_MATCHES rows or the widget has more than MAX_WIDGET_ROWS rows: then no row of it can be told apart
    from the widget. Each matched row's walk is bounded by the tree, so the whole costs at most MAX_WIDGET_MATCHES
    passes over it. Never raises."""
    try:
        if not isinstance(tree, str) or len(tree) > MAX_SCAN:
            return None
        rows = []                                    # (indent, [N] or None, role, the line)
        for line in tree.split("\n"):
            if not line.strip():
                continue
            m = ROW_LINE.fullmatch(line)
            if not m:
                return None
            rows.append((len(m.group(1)), int(m.group(2)) if m.group(2) else None, m.group(3).strip(), line))
        out, hits = set(), 0
        for i, (depth, n, _role, line) in enumerate(rows):
            if not any(rx.search(line) for _k, _l, rx in _RX):
                continue
            hits += 1
            if hits > MAX_WIDGET_MATCHES:
                return None
            out.add(n)
            j = i + 1
            while j < len(rows) and rows[j][0] > depth:      # the rows inside it
                out.add(rows[j][1])
                j += 1
            level, j = depth, i - 1
            while j >= 0 and level > 0:                      # the rows it sits in, up to its frame or document
                d2, n2, r2, _l2 = rows[j]
                if d2 < level:
                    out.add(n2)
                    level = d2
                    if FRAME_ROLES.fullmatch(r2):
                        break
                j -= 1
            if len(out) > MAX_WIDGET_ROWS + 1:
                return None
        out.discard(None)
        return frozenset(out) if len(out) <= MAX_WIDGET_ROWS else None
    except Exception:
        return None


# For a client whose agent has no shell on the Mac (the hub's host "no-shell": lib/mcp_hub.py words_for): the same
# notes and refusals, with the user's live view in place of a handoff it can't open. Only the words differ.
NO_SHELL_STEP = ("there's no handoff from here (no shell on the Mac): tell the user what it asks and where, and ask them "
                 "to do that step in the live view (`metacomputer view --open` in Terminal on the Mac), then to tell "
                 "you when they're done")


def note(kind, window_id, refusing, host="shell"):
    what = LABEL.get(kind, "a human check")
    where = f"window {window_id}" if isinstance(window_id, int) else "this window"
    tail = (f" Until a fresh read of {where} no longer shows it, the hub refuses acting calls aimed there"
            " (BOT_CHECK=on); reads still work." if refusing else "")
    if host == "no-shell":
        return (f"metacomputer hub: bot check: {where} shows {what}. Don't try to pass it, retry it or switch browsers, "
                "modes or profiles to get around it: " + NO_SHELL_STEP + "." + tail)
    return (f"metacomputer hub: bot check: {where} shows {what}. Don't try to pass it, retry it or switch browsers, "
            "modes or profiles to get around it: hand it to the user now with `metacomputer handoff --why captcha "
            "--say \"<what to do, and where>\"` (SKILL.md, \"When a step is the user's\")." + tail)


def unchecked_note(window_id, held=None, host="shell"):
    """The note on a window read the bot check couldn't look at in full (scan: checked False). held: the kind
    window_id is still marked for (BOT_CHECK=on): its mark stays."""
    where = f"window {window_id}" if isinstance(window_id, int) else "this window"
    step = (NO_SHELL_STEP if host == "no-shell" else
            "hand it to the user with `metacomputer handoff --why captcha --say \"<what to do, and where>\"`")
    text = ("metacomputer hub: the hub couldn't check all of this read for a human check (a CAPTCHA or bot check): its "
            "check failed, or the read was too large, held no text or wasn't in a read's shape. "
            f"If {where} shows one, it's the user's: {step}.")
    if held:
        text += (f" {where[0].upper() + where[1:]} still counts as showing {LABEL.get(held, 'a human check')} "
                 "(BOT_CHECK=on): acting calls aimed there stay refused until a whole read of it that the hub can "
                 "check in full (after a handoff, any read it can) no longer shows it.")
    return text


REFUSED = ("Refused by the metacomputer hub (bot check): {where} showed {what} at its last read. A person has to do "
           "that: run `metacomputer handoff --why captcha --say \"<what to do>\"` and wait for it; when it returns, "
           "read the window again (a read without the check lifts this). Nothing was sent.")
REFUSED_NO_SHELL = ("Refused by the metacomputer hub (bot check): {where} showed {what} at its last read. A person has to "
                    "do that: " + NO_SHELL_STEP + "; then read the window again (a read without the check lifts this). "
                    "Nothing was sent.")


def refusal(kind, window_id, host="shell"):
    return (REFUSED_NO_SHELL if host == "no-shell" else REFUSED).format(
        where=f"window {window_id}" if isinstance(window_id, int) else "the window", what=LABEL.get(kind, "a human check"))


# A check the person handled: they ended a `handoff --why captcha` with Hand back or `handoff done` while the window
# showed it, and its widget is still on the page (a form's built-in check stays whether it's ticked or not). The hub
# keeps refusing the widget and pixel input there (lib/hubguards/human_checks.py cleared_why) and says so here.
HAND_BACK = "hand the computer back to them with `metacomputer handoff --why captcha --say \"<what to do, and where>\"`"


def clock(at):
    """A hand-back's time as this Mac shows it (HH:MM), or "?" when it isn't one."""
    try:
        return time.strftime("%H:%M", time.localtime(at))
    except (TypeError, ValueError, OverflowError, OSError):
        return "?"


def cleared_note(kind, window_id, at, host="shell"):
    """The note on a read of a window whose check the person handled at `at`, and which still shows the same check."""
    what = LABEL.get(kind, "a human check")
    where = f"window {window_id}" if isinstance(window_id, int) else "this window"
    step = NO_SHELL_STEP if host == "no-shell" else HAND_BACK
    return (f"metacomputer hub: bot check: {where} shows {what} that the person handled at {clock(at)} (they handed the "
            "computer back). Its widget is still on the page: don't click, tick or type into it. The rest of the window "
            "is yours: act through element tokens from a whole read of it (no query, no since); the widget's own rows "
            "and pixel input aimed there stay refused (the hub can't tell where the widget is), and scrolling works. "
            f"When the site needs the check ticked again, or for the final submit, {step}. Checked: the check's kind, "
            "the window's title and site, and the check's wording are what they were at the hand-back; a change marks "
            "the window again.")


CLEARED_REFUSED = {
    "widget": ("Refused by the metacomputer hub (bot check): this call's element is part of {what} in {where}, which "
               "the person handled at {at}; its widget is still on the page. Don't click, tick or type into it: when the "
               "site needs it ticked again, or for the final submit, {step}. Nothing was sent."),
    "pixels": ("Refused by the metacomputer hub (bot check): {where} still shows {what}, which the person handled at "
               "{at}, and the hub can't tell where its widget is, so pixel input aimed there is refused. Act through "
               "element tokens from a whole read of the window (no query, no since); scrolling works. Nothing was "
               "sent."),
    "unclear": ("Refused by the metacomputer hub (bot check): {where} still shows {what}, which the person handled at "
                "{at}, and the hub can't tell whether this call reaches its widget (an element token from a read it "
                "didn't see whole, a target by role, name or page ref, or a step it can't resolve). Read the window "
                "whole (no query, no since) and act through an element token from that read. Nothing was sent."),
}


def cleared_refusal(kind, window_id, at, why, host="shell"):
    """What an acting call gets on a window whose check the person handled: why is "widget", "pixels" or "unclear"."""
    return CLEARED_REFUSED.get(why, CLEARED_REFUSED["unclear"]).format(
        where=f"window {window_id}" if isinstance(window_id, int) else "the window", what=LABEL.get(kind, "a human check"),
        at=clock(at), step=NO_SHELL_STEP if host == "no-shell" else HAND_BACK)


def event_of(kind, host=None):
    """needs_you.captcha: fixed words and the kind only."""
    return (f"Claude is stopped at {LABEL.get(kind, 'a human check')}: it needs you to complete it",
            {"kind": kind if kind in KINDS else "generic"})


if __name__ == "__main__":
    import sys
    if sys.argv[1:]:             # no arguments (it reads a page's JSON on stdin): -h says so; anything else is refused
        print("usage: botcheck.py < PAGE.json", file=sys.stdout if sys.argv[1:] in (["-h"], ["--help"]) else sys.stderr)
        sys.exit(0 if sys.argv[1:] in (["-h"], ["--help"]) else 2)
    import os
    if os.environ.get("MCOMP_PARSE_ONLY") == "1":   # tests/test_help.py's valid forms: taken, nothing done
        print("parse-only: botcheck.py: taken " + json.dumps({"flags": [], "values": [], "words": 0, "max_words": 0}))
        sys.exit(99)        # parse only: nothing was done (never 0: a check run this way refuses)
    print(json.dumps({"kind": detect(json.load(sys.stdin))}))
