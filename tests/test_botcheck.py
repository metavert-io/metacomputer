#!/usr/bin/env python3
"""lib/botcheck.py, no VM: each common human check is recognised from the marks it leaves in a window read (tree rows
and the title), and pages that only talk about CAPTCHAs aren't. The hub's use of it is in tests/test_hub.py."""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
import botcheck  # noqa: E402
from browserkit import manifests as browsers  # noqa: E402

results = []


def check(label, cond, detail=""):
    results.append(bool(cond))
    print(("PASS  " if cond else "FAIL  ") + label + ("" if cond else f"   [{detail}]"))


def read(tree="", title=None, err=False):
    sc = {"tree_markdown": tree}
    if title is not None:
        sc["window_title"] = title
    return {"content": [{"type": "text", "text": tree}], "structuredContent": sc, "isError": err}


SEEN = [
    ("recaptcha", read('- [3] check box "I\'m not a robot" [actions=[press]]')),
    ("recaptcha", read('- [1] frame "reCAPTCHA" [actions=[]]')),
    ("hcaptcha", read('- [2] frame "Widget containing checkbox for hCaptcha security challenge" [actions=[]]')),
    ("cloudflare", read('- [4] frame "Widget containing a Cloudflare security challenge" [actions=[]]')),
    ("cloudflare", read('- [5] text "Verify you are human by completing the action below." [actions=[]]')),
    ("cloudflare", read('- [6] text "www.example.com needs to review the security of your connection before proceeding."')),
    ("cloudflare_title", read('- [0] document "Just a moment..."', title="Just a moment...")),
    ("press_and_hold", read('- [7] text "Press & Hold to confirm you are a human (and not a bot)."')),
    ("datadome", read('- [8] frame "https://geo.captcha-delivery.com/captcha/?initialCid=x"')),
    ("arkose", read('- [9] internal frame "https://client-api.arkoselabs.com/fc/gc/?token=x" [actions=[]]')),
    ("cloudflare", read('- [4] internal frame "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/x" [actions=[]]')),
    ("google_sorry", read('- [1] text "Our systems have detected unusual traffic from your computer network."')),
    ("generic", read('- [2] heading "Verify you are human" [actions=[]]')),
]
for kind, res in SEEN:
    check(f"recognised: {kind}", botcheck.detect(res) == kind, botcheck.detect(res))

NOT = [
    ("an article about CAPTCHAs", read('- [0] heading "How reCAPTCHA and hCaptcha work"\n- [1] text "A CAPTCHA asks '
                                        'whether you are a robot. Cloudflare Turnstile is another."')),
    ("docs that name FunCaptcha", read('- [1] text "Documentation for FunCaptcha integration" [actions=[]]')),
    ("a link to Cloudflare's challenge domain", read('- [2] link "https://challenges.cloudflare.com" [actions=[jump]]')),
    ("an article mentioning hcaptcha.com", read('- [3] paragraph "See hcaptcha.com/ for pricing" [actions=[]]')),
    ("a robots.txt guide", read('- [0] heading "Are robots allowed?" [actions=[]]\n- [1] text "robots.txt tells robots"')),
    ("a title that only starts like the interstitial", read("", title="Just a moment of your time - Blog")),
    ("an error result", read('- [3] check box "I\'m not a robot"', err=True)),
    ("no result at all", None),
]
for label, res in NOT:
    check(f"not marked: {label}", botcheck.detect(res) is None, botcheck.detect(res))

check("a huge tree is read only so far (MAX_SCAN), without failing",
      botcheck.detect(read("x" * (botcheck.MAX_SCAN + 10) + '\n- [3] check box "I\'m not a robot"')) is None)
msg, data = botcheck.event_of("recaptcha")
check("the event carries the kind and fixed words only", data == {"kind": "recaptcha"} and "reCAPTCHA" in msg)
check("…and an unknown kind is reported as generic", botcheck.event_of("<script>")[1] == {"kind": "generic"})
n = botcheck.note("cloudflare", 7, True)
check("the note names the handoff and the refusal", "metacomputer handoff --why captcha" in n and "refuses acting calls" in n)
check("…and with BOT_CHECK=note it doesn't mention a refusal", "refuses" not in botcheck.note("cloudflare", 7, False))

# A read it can't look at is told apart from one it looked at and found nothing in (botcheck.scan).
tree = '- [3] check box "I\'m not a robot" [actions=[press]]'
check("scan: a read it looked at, nothing there: (None, checked)",
      botcheck.scan(read("- [1] text \"hello\""))[:2] == (None, True))
check("scan: a check found: (kind, checked)", botcheck.scan(read(tree))[:2] == ("recaptcha", True))
check("scan: an error result is checked and shows none", botcheck.scan(read(tree, err=True))[:2] == (None, True))
for label, res in (("content that isn't a list",
                    {"content": {"bad": "shape"}, "structuredContent": {"tree_markdown": ""}}),
                   ("a content item that isn't an object", {"content": ["x"]}),
                   ("a text part without text", {"content": [{"type": "text", "text": 5}]}),
                   ("a structured part that isn't an object", {"content": [], "structuredContent": [1]}),
                   ("a tree that isn't text", {"content": [], "structuredContent": {"tree_markdown": ["x"]}}),
                   ("a title that isn't text", {"content": [], "structuredContent": {"window_title": 5}}),
                   ("not an object at all", ["x"])):
    check(f"scan: {label}: couldn't check (None, unchecked), never 'nothing there'",
          botcheck.scan(res)[:2] == (None, False), botcheck.scan(res))
    check(f"…detect still says None for it ({label})", botcheck.detect(res) is None)
check("scan: content it can't read beside a tree that shows a check: the check counts (kind, unchecked)",
      botcheck.scan({"content": {"bad": "shape"}, "structuredContent": {"tree_markdown": tree}})[:2]
      == ("recaptcha", False))
# What it didn't look at in full isn't checked either: a read whose text runs past MAX_SCAN, content with more than
# MAX_BLOCKS parts (the challenge just past each limit), and a read with no text at all (only its window id).
past = "x" * botcheck.MAX_SCAN + '\ncheck box "I am not a robot"'
check("scan: a read whose text runs past MAX_SCAN, the challenge after it: unchecked, never 'nothing there'",
      botcheck.scan({"content": [{"type": "text", "text": past}]})[:2] == (None, False))
check("…the same when the budget runs out in one part and the challenge is in the next",
      botcheck.scan({"content": [{"type": "text", "text": "x" * botcheck.MAX_SCAN}], "structuredContent":
                     {"tree_markdown": tree}})[:2] == (None, False))
plain = {"type": "text", "text": '- [1] text "hello"'}
check("scan: content past MAX_BLOCKS parts, the challenge in the next one: unchecked",
      botcheck.scan({"content": [plain] * botcheck.MAX_BLOCKS + [{"type": "text", "text": tree}]})[:2] == (None, False))
check("scan: a read with no text at all (only its window id): unchecked",
      botcheck.scan({"structuredContent": {"window_id": 7}})[:2] == (None, False)
      and botcheck.scan({"content": [], "structuredContent": {"window_id": 7, "tree_markdown": ""}})[:2] == (None, False))
# A window's state alone, as a script returns one, has no text part: an empty tree (a search nothing matched) is a read
# with nothing there. Without a tree, or with one that isn't text, there was nothing to look at.
state = {"window_id": 7, "window_title": "Sign in"}
check("scan: a window's state alone whose tree is empty: checked, nothing there; a title it shows still counts",
      botcheck.scan({"structuredContent": dict(state, tree_markdown="")}, bare=True) == (None, True, ())
      and botcheck.scan({"structuredContent": dict(state, tree_markdown="", window_title="Just a moment...")}, bare=True)
      == ("cloudflare_title", True, ("Just a moment...",)))
check("…with no tree, or one that isn't text: unchecked",
      [botcheck.scan({"structuredContent": s}, bare=True)[:2] for s in
       (state, dict(state, tree_markdown=None), dict(state, tree_markdown=5), dict(state, tree_markdown=[""]))]
      == [(None, False)] * 4)
# A read asked for as an element list (tree_format "elements") has no tree: its elements are its rows.
link = {"element_index": 1, "element_token": "s00000001:1", "role": "link", "label": "Terms", "value": None, "enabled": True}


def listed(*elements, **sc):
    return {"content": [{"type": "text", "text": f"window_id=7 pid=50 elements={len(elements)} snapshot_id=s00000001"}],
            "structuredContent": dict({"window_id": 7, "window_title": "Sign in", "elements": list(elements)}, **sc)}


found = [botcheck.scan(listed(link, dict(link, role=role, label=label, value=value))) for role, label, value in (
    ("check box", "I'm not a robot", None), ("document web", "reCAPTCHA", None), ("frame", "Widget containing checkbox for "
     "hCaptcha security challenge", None), ("section", None, "Press & Hold to confirm you are a human"))]
check("scan: an element list without a tree is looked at row by row, role, label and value", [f[:2] for f in found] == [
    ("recaptcha", True), ("recaptcha", True), ("hcaptcha", True), ("press_and_hold", True)]
      and found[0][2] == ('"I\'m not a robot"',), found)
check("…one with no check in it is checked, nothing there", botcheck.scan(listed(link, dict(link, value=5), "Terms"))
      == (None, True, ()), botcheck.scan(listed(link, dict(link, value=5), "Terms")))
odd = [listed(elements={"0": link}), listed(link, 5), listed(link, dict(link, label=["I'm not a robot"])),
       listed(dict(link, label="x" * botcheck.MAX_SCAN), dict(link, role="check box", label="I'm not a robot"))]
check("…and one it can't look at isn't: not a list, an item that isn't an object, a label that isn't text, or past "
      "MAX_SCAN characters", [botcheck.scan(r)[:2] for r in odd] == [(None, False)] * 4, [botcheck.scan(r) for r in odd])
check("…a window's state alone with an empty list: checked, nothing there", botcheck.scan(
    {"structuredContent": dict(state, elements=[])}, bare=True) == (None, True, ()))
full = dict(link, label="x" * (botcheck.MAX_SCAN - len('link ""')))
got = [botcheck.scan({"structuredContent": dict(state, elements=rows)}, bare=True) for rows in ([full], [full, link], [full, 5])]
check("…one whose rows fill MAX_SCAN exactly: checked when that's all of them, not when more follow",
      got == [(None, True, ()), (None, False, None), (None, False, None)], got)
check("…and a read right at those limits, not past them, is checked",
      botcheck.scan({"content": [{"type": "text", "text": "x" * botcheck.MAX_SCAN}]})[:2] == (None, True)
      and botcheck.scan({"content": [plain] * botcheck.MAX_BLOCKS})[:2] == (None, True))
u = botcheck.unchecked_note(7, "recaptcha")
check("the unchecked note says the check couldn't look at all of the read, names the handoff, and that the window's "
      "mark stays", u.startswith("metacomputer hub: the hub couldn't check all of this read for a human check")
      and "too large" in u and "failed" in u
      and "metacomputer handoff --why captcha" in u and "Window 7 still counts as showing a reCAPTCHA check" in u
      and not u.startswith("metacomputer hub: bot check:"), u)
check("…without a mark it says nothing of one, and a host without a shell gets the live view instead",
      "still counts" not in botcheck.unchecked_note(7)
      and "metacomputer view --open" in botcheck.unchecked_note(7, host="no-shell"))

# What the marks matched (scan's third part): what the hub compares when the person has handled a check.
FORM = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "bot_check", "form-with-check.md"),
            encoding="utf-8").read()
kind, checked, matches = botcheck.scan(read(FORM, title="Join the Garden Club"))
check("scan: the texts the marks matched, each once, in the order found (a form's built-in check)",
      (kind, checked) == ("recaptcha", True)
      and matches == ('frame = "reCAPTCHA"', 'document web "reCAPTCHA"', '"I\'m not a robot"'), matches)
check("…the image challenge's frame is a new match beside them",
      'recaptcha challenge expires' in botcheck.scan(read(FORM + '- [192] internal frame "recaptcha challenge expires in '
                                                     'two minutes"\n'))[2])
check("scan: nothing matched in a whole read: (None, checked, ())", botcheck.scan(read('- [1] text "hello"'))[2] == ())
def frames(n):
    """n rows, each a frame named "reCAPTCHA" written with a different gap: n distinct texts the marks match."""
    return "\n".join(f'- [{i}] frame{" " * (i + 1)}"reCAPTCHA" [actions=[]]' for i in range(n))


over = botcheck.scan(read(frames(botcheck.MAX_MATCHES + 1)))
check("scan: more than MAX_MATCHES distinct texts: matches is None (never taken for all there is), the kind still "
      "counts", over[:2] == ("recaptcha", True) and over[2] is None, over)
check("…exactly MAX_MATCHES of them are all reported",
      len(botcheck.scan(read(frames(botcheck.MAX_MATCHES)))[2] or ()) == botcheck.MAX_MATCHES)
long_name = '- [1] frame "' + "a" * 150 + 'challenges.cloudflare.com" [actions=[]]'
got = botcheck.scan(read(long_name))[2] or ()
check("scan: each match is cut to MATCH_MAX characters",
      len(got) == 1 and len(got[0]) == botcheck.MATCH_MAX and got[0].startswith('frame "aaa'), got)
check("scan: a read not looked at in full: matches is None even when a check is found",
      botcheck.scan({"content": {"bad": "shape"}, "structuredContent": {"tree_markdown": tree}})[2] is None
      and botcheck.scan(read("x" * botcheck.MAX_SCAN + "\n" + FORM))[2] is None)
check("scan: a check shown by the title alone is matched too",
      botcheck.scan(read("- [0] document web \"Just a moment...\"", title="Just a moment..."))[2]
      == ("Just a moment...",))
# A browser's window is titled with the page's title and then the browser's name (every manifest's endings), with a
# word more in a private window.
ENDINGS = [f" {dash} {name}{private}" for name in browsers.title_endings() for dash in ("—", "-")
           for private in ("", " Private Browsing", " (Incognito)")]


def by_title(title):
    return botcheck.scan(read('- [0] frame "" [actions=[]]', title=title))


for page in ("Just a moment...", "Attention Required! | Cloudflare"):
    missed = [t for t in [page] + [page + end for end in ENDINGS] if by_title(t) != ("cloudflare_title", True, (page,))]
    check(f"scan: a page titled {page!r} is recognised in each browser's window, a private one too, by its own title alone",
          len(ENDINGS) >= 12 and not missed, missed)
only_words = ["Just a moment of your time", "Not just a moment...", "Just a moment... - a film from 1953",
              "Just a moment..." + ENDINGS[0] + " tips"]
wrong = [t for t in [w + end for w in only_words for end in ENDINGS] if by_title(t) != (None, True, ())]
check("…a page whose title only has those words in it isn't, in any of them", not wrong, wrong)


# What changed since an earlier read: how many rows came (+), changed (~) and went (-), then those rows, the ones that
# went last, as the driver writes them. A row's text can run over several lines.
def changed(rows, gone=None):
    """gone: how many of these rows went, when the lines after "- " aren't just those."""
    n = [len(re.findall(rf"^{re.escape(sign)} ", rows, re.M)) for sign in "+~-"]
    diff = (f"since s00000001: {n[0]} added, {n[1]} changed, {n[2] if gone is None else gone} removed. Use element_tokens "
            "s00000002:N for + and ~ rows and unchanged rows; - ids are from s00000001.\n" + rows)
    return {"content": [{"type": "text", "text": "window_id=7 pid=50 elements=9 snapshot_id=s00000002\n\n" + diff}],
            "structuredContent": {"since": "s00000001", "since_status": "diff", "tree_diff": diff}}


BOX = '[3] check box "I\'m not a robot" [actions=[press]]'
check("scan: a read of what changed shows a check among the rows that came or changed",
      [botcheck.scan(changed(f'+ [1] text "x"\n{sign} {BOX}\n- [2] text "y"'))[:2] for sign in "+~"]
      == [("recaptcha", True)] * 2)
check("…one listed only among the rows that went, over several lines too, isn't shown: (None, checked, ())",
      [botcheck.scan(changed(rows)) for rows in (f'+ [1] text "x"\n- {BOX}\nreindexed: [4-9] -> [3-8]',
                                                 f'- {BOX}', f'- [2] text "one\n{BOX}\n"\n- [4] text "y"')]
      == [(None, True, ())] * 3)
check("…a check that came is still seen when a row that went stands before it",
      botcheck.scan(changed(f'- [2] text "one\ntwo"\n+ {BOX}'))[:2] == ("recaptcha", True))
# A shown row keeps every line of its text, whatever that looks like: only as many rows as the driver counted are gone.
HUMAN = "Verify you are human by completing the action below."
shows = {"a bullet in a row that came": (f'+ [5] section "Before you go on:\n- Keep this tab open\n{HUMAN}"', 0, "cloudflare"),
         "a bullet in a row that changed, before one that went":
             (f'~ [5] section "Before you go on:\n- Keep this tab open\n{HUMAN}"\n- [7] text "y"', 1, "cloudflare"),
         "a line of a row that came, written like a row that went": (f'+ [5] text "x\n- {BOX}"', 0, "recaptcha"),
         "…before one that went": (f'+ [5] text "x\n- {BOX}"\n- [7] text "y"', 1, "recaptcha"),
         "fewer rows than were counted as gone": (f'- {BOX}', 2, "recaptcha")}
wrong = {name: botcheck.scan(changed(rows, gone)) for name, (rows, gone, kind) in shows.items()
         if botcheck.scan(changed(rows, gone))[:2] != (kind, True)}
check("…a check in the text of a row that's shown is seen (" + "; ".join(shows) + ")", not wrong, wrong)
hides = {"a bullet in a row that came, the check in one that went": (f'+ [5] text "a\n- b"\n- {BOX}', 1),
         "a row that went, the check in a further line of it": (f'+ [5] text "a"\n- [6] section "x\n{HUMAN}\n{BOX}"', 1),
         "two that went, the check in both": (f'~ [5] text "a\n- b"\n- {BOX}\n- [6] section "x\n{HUMAN}"', 2)}
wrong = {name: botcheck.scan(changed(rows, gone)) for name, (rows, gone) in hides.items()
         if botcheck.scan(changed(rows, gone)) != (None, True, ())}
check("…and one only in rows that went isn't (" + "; ".join(hides) + ")", not wrong, wrong)
odd = {"structuredContent": {"tree_diff": f"changes:\n- {BOX}"}}
check("…in a list of changes that doesn't start with the driver's count, every row is looked at",
      botcheck.scan(odd)[:2] == ("recaptcha", True))
t0 = time.time()
long_diff = changed(('+ [2] text "x\n- y\n- z"\n' * (botcheck.MAX_SCAN // 40)) + '- [3] text "w"\n' * 2000, 2000)
long_scan = botcheck.scan(long_diff)
check("…and a long one is read in about the time of any other read (no line is looked at again for each row)",
      long_scan[0] is None and time.time() - t0 < 5, (long_scan, round(time.time() - t0, 2)))
cut = changed(f'+ [5] section "Before you go on:\n- {HUMAN}"\n+ [6] text "{"x" * botcheck.MAX_SCAN}"\n- [7] text "y"', 1)
check("…a check in the text of a row that came is seen when the list is cut off before the row that went",
      botcheck.scan(cut)[::2] == ("cloudflare", None), botcheck.scan(cut))
check("…and a list of changes longer than MAX_SCAN isn't checked whole, whatever its rows are",
      botcheck.scan(changed('- [2] text "x"\n' * (botcheck.MAX_SCAN // 15 + 1)))[:2] == (None, False))

# Which rows of a whole tree are the check's widget (widget_rows): the matched rows and the rows inside them, the rows
# they sit in up to the page's own document, and all of the widget's own frame (or, for a check drawn in the page, its
# nearest container); unknown: the rows the tree can't place.
got = botcheck.widget_rows(FORM)
rows = got.widget if got is not None else frozenset()
check("widget_rows: the check box, the row inside it and the rows it sits in up to its own document",
      got is not None and {184, 185, 183, 182, 181, 180, 178} <= rows, sorted(rows))
check("…the frame's own rows and the rows the frame sits in, up to the page's document",
      {177, 176, 8, 7, 6, 5, 3} <= rows and not {0, 1, 2, 4} & rows, sorted(rows))
check("…every row of the widget's own frame, beside the matched row too",
      set(range(177, 189)) <= rows, sorted(rows))
check("…the form's other fields, the newsletter box beside the check and the submit button aren't the widget",
      not {9, 10, 11, 12, 13, 14, 15, 173, 174, 175, 189, 190, 191} & rows, sorted(rows))
check("…and a tree whose every line is a row has no unknown rows (top: its highest row)",
      got.unknown == frozenset() and got.top == 191, (sorted(got.unknown), got.top))
none = botcheck.widget_rows('- [1] text "hello"')
check("widget_rows: a tree without a check has no widget rows", none is not None and none.widget == frozenset(), none)
check("widget_rows: a tree too long, or not text: None (no row can be told apart)",
      botcheck.widget_rows(["x"]) is None and botcheck.widget_rows("x" * (botcheck.MAX_SCAN + 1)) is None)
huge = '- [0] document web "reCAPTCHA" [actions=[]]\n' + "".join(
    f'  - [{i}] section "" [actions=[]]\n' for i in range(1, botcheck.MAX_WIDGET_ROWS + 2))
check("widget_rows: a widget of more than MAX_WIDGET_ROWS rows: None", botcheck.widget_rows(huge) is None)
boxes = "".join(f'- [{i}] check box "I\'m not a robot" [actions=[click]]\n' for i in range(botcheck.MAX_WIDGET_MATCHES + 1))
fewer = botcheck.widget_rows(boxes.split("\n", 1)[1])
check("widget_rows: more than MAX_WIDGET_MATCHES rows a mark matches: None (its walks stay bounded)",
      botcheck.widget_rows(boxes) is None
      and fewer is not None and fewer.widget == frozenset(range(1, botcheck.MAX_WIDGET_MATCHES + 1)))

# A check drawn in the page itself (no frame of its own): its nearest container below the page's document is the widget.
HOLD = ('- [0] frame "Sign up" [actions=[]]\n'
        '  - [1] document web "Sign up" [actions=[]]\n'
        '    - [2] form "" [actions=[]]\n'
        '      - [3] heading "Press & Hold to confirm you are a human" [actions=[]]\n'
        '      - [4] push button "Press & Hold" [actions=[press]]\n'
        '      - [5] heading "Please verify you are human" [actions=[]]\n'
        '      - [6] check box "" [actions=[click]]\n'
        '    - [7] entry "Email" [actions=[click]]\n'
        '    - [8] push button "Sign up" [actions=[press]]\n')
got = botcheck.widget_rows(HOLD)
check("widget_rows: a press-and-hold check drawn in the page: its button and check box beside the matched headings are "
      "the widget (their container), the page's own fields aren't",
      got is not None and got.widget == frozenset({1, 2, 3, 4, 5, 6}), got)

# The driver's row grammar on each system, and what a line that isn't a row makes unknown.
MAC = ('- [0] AXWindow "Join"\n'
       '  - [1] AXWebArea "Join"\n'
       '    - [2] AXTextField "Your name" [id=name]\n'
       '    - [3] AXGroup\n'
       '      - [4] AXWebArea "reCAPTCHA"\n'
       '        - [5] AXCheckBox "I\'m not a robot"\n'
       '        - [6] AXStaticText = "Privacy - Terms"\n'
       '    - [7] AXButton "Join" [id=submit]\n')
got = botcheck.widget_rows(MAC)
check("widget_rows: a tree with prefixed role names (AXCheckBox, AXWebArea) is read row by row: the widget's frame "
      "inside the page is the widget, the page's fields aren't, nothing unknown",
      got is not None and got.widget == frozenset({1, 3, 4, 5, 6}) and got.unknown == frozenset(), got)
MIXED = ('- [0] frame "Join" [actions=[]]\n'
         '  - [1] document web "Join" [actions=[]]\n'
         '    - [2] heading 2 "Join us" [actions=[]]\n'
         '    - [3] entry value="ada" [actions=[click]]\n'
         '    ~~ not a row [4] ~~\n'
         '      - [5] push button "Hidden" [actions=[press]]\n'
         '    - [6] section "" [actions=[]]\n'
         '      - internal frame = "reCAPTCHA"\n'
         '        - [7] document web "reCAPTCHA" [actions=[]]\n'
         '          - [8] check box "I\'m not a robot" [actions=[click]]\n'
         '    - [10] push button "Join" [actions=[press]]\n')
got = botcheck.widget_rows(MIXED)
verdicts = {n: botcheck.row_verdict(got, n) for n in range(12)} if got is not None else {}
check("widget_rows: a role with a digit and a row with a value and no name are rows; a line that isn't one makes only "
      "its own rows and those under it unknown, not the tree",
      verdicts.get(2) is None and verdicts.get(3) is None and verdicts.get(10) is None
      and verdicts.get(4) == "unclear" and verdicts.get(5) == "unclear", verdicts)
check("…a row number no line has, or one past the highest, is unknown too; the widget is the widget",
      verdicts.get(9) == "unclear" and verdicts.get(11) == "unclear" and verdicts.get(8) == "widget"
      and verdicts.get(6) == "widget", verdicts)
# A matched row that is itself the check's frame (its name is the check's): that frame is the widget, never the form
# around it.
for name in ("Widget containing a Cloudflare security challenge",
             "Widget containing checkbox for hCaptcha security challenge", "reCAPTCHA"):
    framed = ('- [1] document web "Sign up" [actions=[]]\n'
              '  - [2] form "" [actions=[]]\n'
              '    - [3] entry "Email" [actions=[click]]\n'
              f'    - [4] internal frame "{name}" [actions=[]]\n'
              '      - [5] document web "" [actions=[]]\n'
              '        - [6] check box "" [actions=[click]]\n'
              '    - [7] push button "Submit" [actions=[press]]\n')
    got = botcheck.widget_rows(framed)
    check(f"widget_rows: a matched row that is the check's own frame ({name[:30]}...) is the widget with its rows and "
          "the rows it sits in; the form's entry and submit button beside it aren't",
          got is not None and got.widget == frozenset({1, 2, 4, 5, 6}) and botcheck.row_verdict(got, 3) is None
          and botcheck.row_verdict(got, 7) is None, got)
FRAMED = ('- [1] document web "Sign up" [actions=[]]\n'
          '  - [2] form "" [actions=[]]\n'
          '    - [3] entry "Email" [actions=[click]]\n'
          '    - internal frame = "reCAPTCHA"\n'
          '      - [5] document web "reCAPTCHA" [actions=[]]\n'
          '        - [6] check box "" [actions=[click]]\n'
          '    - [7] push button "Submit" [actions=[press]]\n')
got = botcheck.widget_rows(FRAMED)
check("…and so is a frame row without a number, with its document matched too: the entry and submit button stay usable",
      got is not None and got.widget == frozenset({1, 2, 5, 6}) and botcheck.row_verdict(got, 3) is None
      and botcheck.row_verdict(got, 7) is None, got)
dup = botcheck.widget_rows(MIXED + '    - [2] push button "Again" [actions=[press]]\n')
check("…a row number on two lines is unknown", dup is not None and botcheck.row_verdict(dup, 2) == "unclear", dup)
gap = "".join(f'- [{i}] text "x" [actions=[]]\n' for i in (0, botcheck.MAX_UNKNOWN_ROWS + 2))
check("widget_rows: more than MAX_UNKNOWN_ROWS rows it can't place: None", botcheck.widget_rows(gap) is None)

# The words for a check the person handled (the hub's note and refusals: tests/test_hub.py has the rest).
at = 1766250000.0
cn = botcheck.cleared_note("recaptcha", 7, at)
check("the cleared note says the person handled it and when, the widget is still there, what stays refused, and to "
      "hand back for the check and the submit", cn.startswith("metacomputer hub: bot check: window 7 shows a reCAPTCHA "
                                                              "check that the person handled at " + botcheck.clock(at))
      and "don't click, tick or type into it" in cn and "final submit" in cn and "metacomputer handoff --why captcha" in cn
      and "scrolling works" in cn and "Checked:" in cn, cn)
check("…a host without a shell gets the live view instead of the handoff",
      "metacomputer view --open" in botcheck.cleared_note("recaptcha", 7, at, "no-shell")
      and "handoff --why" not in botcheck.cleared_note("recaptcha", 7, at, "no-shell"))
for why in ("widget", "pixels", "unclear"):
    t = botcheck.cleared_refusal("recaptcha", 7, at, why)
    check(f"the cleared refusal ({why}) says nothing was sent and names the time it was handled",
          t.startswith("Refused by the metacomputer hub (bot check):") and t.endswith("Nothing was sent.")
          and botcheck.clock(at) in t, t)
check("…an unknown reason gets the 'can't tell' words", botcheck.cleared_refusal("recaptcha", 7, at, "?")
      == botcheck.cleared_refusal("recaptcha", 7, at, "unclear"))
check("clock: a time that isn't one reads '?'", botcheck.clock("x") == "?" and botcheck.clock(float("nan")) == "?")

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
