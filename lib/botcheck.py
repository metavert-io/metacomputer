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
import collections
import json
import re
import time

from browserkit import manifests as browsers    # browsers/<name>/manifest.json: how their windows' titles end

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
# A browser's window is titled with the page's title, then the browser's name, and what it adds in a private window.
ENDING_RX = re.compile(r"\s+[\u2014\u2013-]\s+(?:" + "|".join(map(re.escape, browsers.title_endings()))
                       + r")(?:\s+private browsing|\s+\([^()]*\))?\s*$", re.I)
# A read of what changed, as the driver writes it: this first line, then a row after "+ " for what came, "~ " for what
# changed and "- " for what went, in that order. A row whose text has several lines goes on until the next row.
DIFF_HEAD = re.compile(r"since \S{1,64}: \d{1,9} added, \d{1,9} changed, (\d{1,9}) removed\.")
GONE_RX = re.compile(r"^- .*(?:\n(?![-+~] |[ \t\r]*$).*)*", re.M)
KINDS = {k for k, _l, _p in MARKS} | {"cloudflare_title"}
LABEL = {k: label for k, label, _p in MARKS}
LABEL["cloudflare_title"] = "Cloudflare's \"Just a moment\" page"


def _listed(rows):
    """(text, whole): an element list (a read asked for with tree_format "elements") as the tree shows its rows, one a
    line: the role, the label in quotes, the value. whole is False when an item isn't an object or text, when one of
    the three isn't text, a number or nothing, or when rows are left once there are MAX_SCAN characters (scan looks at
    no more)."""
    lines, size, whole = [], 0, True
    for e in rows:
        if size > MAX_SCAN:
            whole = False
            break
        if isinstance(e, dict):
            said = [e.get(k) for k in ("role", "label", "value")]
            whole = whole and not any(isinstance(v, (dict, list)) for v in said)
            role, label, value = (v if isinstance(v, str) else "" for v in said)
            e = f'{role} "{label}"' + (f' value="{value}"' if value else "")
        elif not isinstance(e, str):
            whole = False
            continue
        lines.append(e)
        size += len(e) + 1
    return "\n".join(lines), whole


def _texts(res):
    """(texts, whole): the text a window read hands back (the text parts, and the structured tree, markdown or a diff,
    or its element list when there is no tree), and whether every part that holds it is in a read's shape and will be
    looked at. whole is False for content that isn't a list or has more than MAX_BLOCKS parts (the rest aren't looked
    at), an item of it that isn't an object or a text part without text, a structured part that isn't an object, a tree
    or title that isn't text, or an element list that isn't one (or an item of it: _listed): what such a part holds
    can't be looked at."""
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
        rows = sc.get("elements")
        if rows is not None and sc.get("tree_markdown") is None and sc.get("tree_diff") is None:
            text, seen = _listed(rows) if isinstance(rows, list) else ("", False)
            out.append(text)
            whole = whole and seen
    elif sc is not None:
        whole = False
    return out, whole


def title_of(res):
    sc = res.get("structuredContent") if isinstance(res, dict) and isinstance(res.get("structuredContent"), dict) else {}
    t = sc.get("window_title")
    return t[:500] if isinstance(t, str) else ""


def _shown(text, head, gone):
    """What a read of what changed says is in the window: its text without the rows that went. Those are the last `gone`
    ones after "- " (its first line, head, says how many, and they come last): any other line that starts like one is in
    the text of a row that's shown. All of the text when it doesn't list that many."""
    at = text.find(head)
    rows = [m.span() for m in GONE_RX.finditer(text, at)] if gone and at >= 0 else []
    if not rows or len(rows) < gone:
        return text
    kept, end = [], 0
    for start, stop in rows[-gone:]:
        kept.append(text[end:start])
        end = stop
    return "".join(kept) + text[end:]


def scan(res, bare=False):
    """(kind, checked, matches): the kind of human check a window read shows, or None, whether the whole read was
    looked at, and the texts the marks matched in it. checked is False when a part that holds its text isn't in a
    read's shape or isn't looked at (_texts), when the read holds no text at all (no text part, no tree: nothing of
    the window to look at; bare: a window's state alone, which has no text part, so an empty tree or element list is a
    read that found nothing), when its text runs past MAX_SCAN (what's past it isn't looked at), or when the scan failed:
    then None means "couldn't tell", never "nothing there" (a kind found in what was looked at still counts). The kind
    is the first one found, in the read's order and then MARKS's; a row that a read of what changed lists as gone shows
    none. matches: every distinct text a mark (the title's included) matched, each cut to MATCH_MAX characters, in the
    order found, () when none did; None when there were more than MAX_MATCHES, or when not all of the read was looked
    at, so it's never taken for all there is. An error result is checked and shows none. Never raises."""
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
        m = TITLE_RX.search(ENDING_RX.sub("", title_of(res)))
        if m:
            kind = "cloudflare_title"
            add(m.group(0).strip())
        sc = res.get("structuredContent")
        if not any(texts) and not (bare and texts and (sc.get("tree_markdown") == "" or sc.get("elements") == [])):
            return (None, False, None) if kind is None else (kind, whole, tuple(found) if whole else None)
        budget, cut = MAX_SCAN, False
        diff = sc.get("tree_diff") if isinstance(sc, dict) and sc.get("tree_markdown") is None else None
        head = DIFF_HEAD.match(diff) if isinstance(diff, str) else None
        for i, t in enumerate(texts):
            chunk = t[:budget]
            budget -= len(chunk)
            # (cut off, it may end before the rows that went, which come last: then every row in it is looked at)
            shown = _shown(chunk, head.group(0), int(head.group(1))) if head and len(chunk) == len(t) else chunk
            for k, _label, rx in _RX:
                for hit in rx.finditer(shown):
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
# rest. The role is the driver's role name for the system: lowercase words (`check box`, `document web`, `heading 2`),
# or one word with a prefix (`AXCheckBox`, `AXWebArea`). After it: ` "name"`, ` = "value"`, ` value="..."`,
# ` [id=...]`, ` [actions=[...]]`, ` (...)` or nothing (`- [184] check box "I'm not a robot" value="..." [actions=[click]]`,
# `- internal frame = "reCAPTCHA"`, `- [5] AXTextArea = "text"`, `- [8] entry value="x"`).
ROW_LINE = re.compile(r"( *)- (?:\[(\d{1,9})\] )?([A-Za-z][A-Za-z0-9 _.-]{0,60}?)(?= \"| = | value=| \[| \(|$)[^\n]*")
ROW_NUMBER = re.compile(r"\[(\d{1,9})\]")                  # an [N] anywhere in a line that isn't a row (unknown_rows)
DOC_ROLES = re.compile(r"document(?: [a-z]+)?|AXWebArea")   # a page's document, or a frame's own inside it
FRAME_ROLES = re.compile(r"(?:internal )?frame|iframe|AXWindow|" + DOC_ROLES.pattern)
MAX_UNKNOWN_ROWS = 4096                 # rows of a read that can't be told apart (a line that isn't a row): more, None
WidgetRows = collections.namedtuple("WidgetRows", "widget unknown top")


def widget_rows(tree):
    """Which rows of a read's whole tree (tree_markdown) are a human check's widget, by their [N]: WidgetRows(widget,
    unknown, top). For each row a mark matches:
    - the row and every row inside it;
    - every row it sits in, up to and including the page's own document (the outermost document row; with none, up to
      the nearest frame), so a token on a container whose middle could be the widget is never taken for a field;
    - when the row is itself a frame or document (the widget's own frame, matched by its name), nothing more: its rows
      are the widget's, and the page's form around it isn't;
    - else, when it sits in a frame or document inside the page (the widget's own frame), every row of that frame;
    - otherwise every row of its nearest container below the page's document (its parent, unless that is the page's
      document or the window): a check drawn in the page itself, beside the parts the marks don't match.
    The page's own fields outside those stay outside the widget. unknown: the rows the tree can't place, whose tokens
    can't be told apart from the widget: each line that isn't a row as ROW_LINE reads it, with the [N]s in it and every
    row under it; an [N] on two lines; and an [N] up to the highest one (top) that no line has. A token past top is
    unknown too (row_verdict). widget is frozenset() when no row matches. None when no row can be told apart: the tree
    isn't text or is more than MAX_SCAN characters, a mark matches more than MAX_WIDGET_MATCHES rows, the widget has
    more than MAX_WIDGET_ROWS rows, or more than MAX_UNKNOWN_ROWS rows are unknown. Each matched row's walk is bounded by
    the tree, so the whole costs at most MAX_WIDGET_MATCHES passes over it. Never raises."""
    try:
        if not isinstance(tree, str) or len(tree) > MAX_SCAN:
            return None
        rows = []                                    # (indent, [N]s, role or None (a line that isn't a row), the line)
        for line in tree.split("\n"):
            if not line.strip():
                continue
            m = ROW_LINE.fullmatch(line)
            if m:
                rows.append((len(m.group(1)), [int(m.group(2))] if m.group(2) else [], m.group(3).strip(), line))
            else:
                rows.append((len(line) - len(line.lstrip(" ")), [int(x) for x in ROW_NUMBER.findall(line)], None, line))
        count = len(rows)
        parent, end, stack = [-1] * count, [count] * count, []
        for i, row in enumerate(rows):               # rows are in tree order: each row's parent and where its rows end
            while stack and rows[stack[-1]][0] >= row[0]:
                end[stack.pop()] = i
            parent[i] = stack[-1] if stack else -1
            stack.append(i)
        unknown, seen, until = set(), set(), -1
        for i, (_d, ns, role, _l) in enumerate(rows):
            if role is None:
                until = max(until, end[i])           # a line that isn't a row: it and every row under it
            for n in ns:
                if n in seen or i < until:
                    unknown.add(n)
                seen.add(n)
        top = max(seen) if seen else -1
        if len(unknown) + (top + 1 - len(seen)) > MAX_UNKNOWN_ROWS:
            return None
        unknown |= set(range(top + 1)) - seen        # (bounded just above)

        def rows_of(first, last):
            return {n for k in range(first, last) for n in rows[k][1]}
        widget, hits = set(), 0
        for i, (_d, ns, _role, line) in enumerate(rows):
            if not any(rx.search(line) for _k, _l, rx in _RX):
                continue
            hits += 1
            if hits > MAX_WIDGET_MATCHES or end[i] - i > MAX_WIDGET_ROWS:
                return None
            widget |= rows_of(i, end[i])
            chain, j = [], parent[i]
            while j >= 0:                            # the rows it sits in, nearest first
                chain.append(j)
                j = parent[j]
            docs = [k for k, j in enumerate(chain) if DOC_ROLES.fullmatch(rows[j][2] or "")]
            frames = [k for k, j in enumerate(chain) if FRAME_ROLES.fullmatch(rows[j][2] or "")]
            stop = docs[-1] if docs else frames[0] if frames else len(chain) - 1
            for j in chain[:stop + 1]:
                widget.update(rows[j][1])
            if FRAME_ROLES.fullmatch(rows[i][2] or ""):
                pass                                 # the row is the widget's own frame or document: all of it, above
            elif frames and docs and frames[0] < docs[-1]:
                inner = chain[frames[0]]             # the widget's own frame, inside the page: all of it
                if end[inner] - inner > MAX_WIDGET_ROWS:
                    return None
                widget |= rows_of(inner, end[inner])
            elif chain and not FRAME_ROLES.fullmatch(rows[chain[0]][2] or "x"):
                box = chain[0]                       # its container below the page's document: all of it
                if end[box] - box > MAX_WIDGET_ROWS:
                    return None
                widget |= rows_of(box, end[box])
            if len(widget) > MAX_WIDGET_ROWS:
                return None
        return WidgetRows(frozenset(widget), frozenset(unknown - widget), top)
    except Exception:
        return None


def row_verdict(rows, n):
    """What a read's widget rows (widget_rows) say about its row n: "widget", "unclear" (a row the tree can't place,
    or one past its highest), or None (a row outside the widget)."""
    if n in rows.widget:
        return "widget"
    if n in rows.unknown or n > rows.top or n < 0:
        return "unclear"
    return None


# For a client whose agent has no shell on the Mac (the hub's host "no-shell": lib/mcp_hub.py words_for): the same
# notes and refusals, with the user's live view in place of a handoff it can't open. Only the words differ.
NO_SHELL_STEP = ("there's no handoff from here (no shell on the Mac): tell the user what it asks and where, and ask them "
                 "to do that step in the live view (`metacomputer view --open` in Terminal on the Mac), then to tell "
                 "you when they're done")


def note(kind, window_id, refusing, host="shell", unseen=False, missed_at=None):
    """The note on a read that shows a human check. unseen: the hub hasn't seen all of it in a whole read of the window
    (a query or since read), which a hand-back needs to clear it. missed_at: a hand-back at that time didn't clear it,
    for that reason; with unseen, the hub still hasn't."""
    what = LABEL.get(kind, "a human check")
    where = f"window {window_id}" if isinstance(window_id, int) else "this window"
    tail = (f" Until a fresh read of {where} no longer shows it, the hub refuses acting calls aimed there"
            " (BOT_CHECK=on); reads still work." if refusing else "")
    if refusing and missed_at is not None:
        tail += (f" The person's hand-back at {clock(missed_at)} didn't clear it: the hub hadn't seen all of the check "
                 f"in a whole read of {where} (no query, no since) before then. "
                 + (f"It still hasn't: read {where} whole, then hand it over again." if unseen
                    else "It has now: hand it over again."))
    elif refusing and unseen:
        tail += (" A hand-back clears a check like this only once the hub has seen all of it in a whole read of the "
                 "window (no query, no since): read it whole before you hand it over.")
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


def cut_note(window_id, held):
    """The note on a read of a marked window (held: the kind it's marked for) that shows no check, but isn't of all of the
    window: the mark stays."""
    return (f"metacomputer hub: bot check: this read shows no human check, but it stops short of all of window {window_id} "
            f"(the driver cut it, or a cap did), so the window still counts as showing {LABEL.get(held, 'a human check')} "
            "(BOT_CHECK=on) and acting calls aimed there stay refused. Read it again with a larger max_elements (and "
            "timeout_ms): a read of all of it without the check lifts this.")


REFUSED = ("Refused by the metacomputer hub (bot check): {where} showed {what} at its last read. A person has to do "
           "that: run `metacomputer handoff --why captcha --say \"<what to do>\"` and wait for it; when it returns, "
           "read the window again (a read without the check lifts this). Nothing was sent.")
REFUSED_NO_SHELL = ("Refused by the metacomputer hub (bot check): {where} showed {what} at its last read. A person has to "
                    "do that: " + NO_SHELL_STEP + "; then read the window again (a read without the check lifts this). "
                    "Nothing was sent.")


UNAIMED = (" This call isn't aimed at one window, so it could land there: to work in another one, name it (window_id) and "
           "use its own coordinates.")


def refusal(kind, window_id, host="shell", unaimed=False):
    """What an acting call gets that could reach a window showing a human check. unaimed: it's input on the desktop, or it
    names no window."""
    return (REFUSED_NO_SHELL if host == "no-shell" else REFUSED).format(
        where=f"window {window_id}" if isinstance(window_id, int) else "the window",
        what=LABEL.get(kind, "a human check")) + (UNAIMED if unaimed else "")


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
                "didn't see whole or a row it couldn't place, a target by role, name or page ref, a page tool's input, "
                "a script, or a step it can't resolve). Read the window whole (no query, no since) and act through an "
                "element token from that read. Nothing was sent."),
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
