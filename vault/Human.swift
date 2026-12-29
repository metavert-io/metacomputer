// mcomp-vault: human-mode fills (SECURITY.md, "Human-mode fills: the address bar instead of DevTools").
//
// Page-mode fills go to the fill account's secret-fill, which asks Chrome's DevTools for each frame's site and types
// into the element it checked. A human-mode browser (the VM's regular Firefox, or a Chrome started normally) has no
// DevTools port, so a human-mode fill works from what the browser tells the accessibility tree instead:
//  - the site comes from the browser's own address bar (its toolbar entry, never the page's title or text), and must
//    agree with the address the browser reports for the page's document (AT-SPI's DocURL), so an address typed into the
//    bar but not opened doesn't count;
//  - the field is the focused element, which must sit in that top document (not in a frame, whose site the bar doesn't
//    show, and not in the browser's own controls) and be the expected kind: a password text for `password`, an entry
//    for `username` and `otp` (or a spin button for a numeric code);
//  - the value is typed as real foreground keystrokes through Cua Driver (`type_text`, delivery_mode foreground), then
//    the same field must still have the focus and hold that many characters.
// It runs in the VM as the desktop account (the key sealed sessions use), not the fill account, which can't reach the
// desktop's accessibility bus or keyboard: code running as the desktop user can see a human-mode fill on its way (see
// SECURITY.md). The script is part of this binary, sent on the ssh command line; the request, the value included, goes
// only to its stdin. Its answer is held to the same fixed form as a page-mode fill's, and nothing it says is passed on.
import Darwin
import Foundation

/// The VM side of a human-mode fill. Python 3 standard library plus python3-dbus (Ubuntu's, in the VM image), run with
/// `python3 -I` as the desktop user. Request on stdin (one JSON line): {"mode": "check" | "fill", "field": "password" |
/// "username" | "otp" | "card", "origins": [...], "window_id": N or null, "value": "..." (fill only)}. Answer on stdout (one line):
/// {"ok": true, "mode", "field", "origin", "chars", "route": "keyboard"} or {"ok": false, "denied": bool, "reason"}.
/// A purchase's total (PaymentServer.swift): {"mode": "total", "origins": [...], "label": "Total", "window_id": N or null} answers
/// {"ok": true, "mode": "total", "origin", "texts": [...], "befores": [...], "cuts": [...], "cut": bool}: for every line
/// that mentions the total, "total" or "due" (at most 10), at most 120 characters of the page's showing text from its
/// start and 40 before it, whether that slice stopped short of the page's text (cuts), and whether the page's text
/// itself was cut where it was read (a node's text at 4,096 characters, the page's at 65,536, the walk at its node or
/// depth limit: cut). The vault reads each line whole (Payments.swift parsePageTotal): it must be the label or a part of
/// the price, with its amount, and exactly one may be the label; a cut page is refused outright.
let humanFillScript = #"""
# mcomp-human-fill: a human-mode fill, the VM side (vault/Human.swift). Runs as the desktop user.
import json, os, re, select, signal, subprocess, sys, time, unicodedata, urllib.parse

FIELD_ROLES = {"password": {"password text"}, "username": {"entry"}, "otp": {"entry", "spin button"},
               "card": {"entry", "spin button", "password text"}}
BROWSERS = {"firefox", "google chrome", "google-chrome", "chrome", "chromium", "chromium-browser"}
BAR_NAMES = ("search with", "or enter address", "search or enter address", "address and search bar", "address bar")
DOC_ROLES = {"document web", "document frame"}
# What a name may stand in for when nothing visible stands there (an icon button, an image, a closed widget); never a
# container's name (a section, a landmark, a form, a panel), which isn't shown.
STAND_IN_ROLES = {"push button", "toggle button", "link", "image", "icon", "image map", "canvas", "diagram", "combo box",
                  "menu item", "check menu item", "radio menu item", "option", "page tab"}
ITEM_ROLES = {"menu item", "check menu item", "radio menu item", "list item", "option"}     # a select's items
LIST_ROLES = {"menu", "list box", "list"}     # what holds a select's items (option groups sit inside one: GROUP_ROLES)
# What Payments.swift counts as blank (its amountSpaces) and the ASCII whitespace: a line of only these is no line.
BLANK = " \t\n\r\x0b\x0c\u00a0\u202f\u2009"
# Letters that draw nothing (Hangul fillers, the blank Braille pattern): with whitespace, U+FFFC, controls and format
# characters (zero-width ones, the soft hyphen, bidi marks) they don't count as something shown.
BLANK_LETTERS = "\u115f\u1160\u3164\uffa0\u2800"
# Unicode's Default_Ignorable_Code_Point (Swift's isDefaultIgnorableCodePoint): characters that draw nothing, the
# combining grapheme joiner and the variation selectors among them.
IGNORABLE = ((0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
             (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
             (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
GROUP_ROLES = {"grouping", "group", "panel"}    # an option group (both browsers report an <optgroup> as a panel)
TEXT_LEAF_ROLES = {"static", "text"}    # a text leaf: it runs on inline with the text around it
ACTIVE, EDITABLE, FOCUSED, SHOWING, READ_ONLY = 1, 7, 12, 25, 43     # AT-SPI state bits
MAX_NODES = 6000
LINE_BREAKS = "\n\r\x0b\x0c\x85\u2028\u2029"     # every break the vault splits a total's text at
DRIVER = "/usr/local/bin/cua-driver"
POLICY = "/etc/metacomputer/driver-policy"
DEADLINE = 40                    # seconds for all of it


MISSING_INTERFACE = ("org.freedesktop.DBus.Error.UnknownInterface", "org.freedesktop.DBus.Error.UnknownMethod")
MAX_LINKS = 2000                 # the links an element may have; more is a cut and refuses the page


class TooManyLinks(Exception):
    """More links than are read: a cut, which refuses the page."""


class LinkReadFailed(Exception):
    """A Hypertext link that couldn't be read after GetNLinks answered: never "no Hypertext"."""


def missing_interface(e):
    """Whether a D-Bus error says the object has no such interface or method (and so no text of that kind), not that
    reading it failed."""
    name = getattr(e, "get_dbus_name", None)
    try:
        return callable(name) and name() in MISSING_INTERFACE
    except Exception:
        return False


class Refused(Exception):
    """A check refused it: nothing was typed."""


class Failed(Exception):
    """It couldn't be done."""


class OutOfTime(BaseException):
    """The time is up. Not an Exception, so that no question the browser leaves unanswered takes it for a failure of its
    own and goes on to type: only main ends with it."""


def parse_origin(url):
    """'https://Example.com:443/a?b' -> 'https://example.com'; None without an http(s) origin."""
    if not isinstance(url, str):
        return None
    try:
        u = urllib.parse.urlsplit(url.strip())
        port = u.port
    except ValueError:
        return None
    scheme, host = u.scheme.lower(), (u.hostname or "").lower()
    if scheme not in ("http", "https") or not host or u.username is not None or u.password is not None:
        return None
    default = 443 if scheme == "https" else 80
    return scheme + "://" + host + ("" if port in (None, default) else ":" + str(port))


def bar_origin(text, doc_url):
    """The site, from the address bar's text checked against the page's own address (DocURL). The bar is the browser's
    toolbar, not the page; DocURL is the browser's address for the document. A bar showing something else (an address
    typed but not opened, a search) refuses. Firefox and Chrome leave out https:// for a secure page."""
    t = (text or "").strip()
    doc = parse_origin(doc_url or "")
    if not doc:
        raise Refused("the address bar can't be checked: the page reports no http(s) address")
    if not t or any(c.isspace() for c in t) or len(t) > 4096:
        raise Refused("the address bar shows no address (is it being edited?)")
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", t):      # a scheme at its start: a path or query may hold another address
        o = parse_origin(t)
        if not o:
            raise Refused("the address bar doesn't show an http(s) address")
    else:
        host = re.split(r"[/?#]", t, maxsplit=1)[0].lower()
        if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?", host):
            raise Refused("the address bar doesn't show a site")
        if not doc.startswith("https://"):
            raise Refused("the address bar shows no scheme, and the page isn't https")
        o = parse_origin("https://" + host)
    if o != doc:
        raise Refused("the page's address and the address bar disagree")
    return o


def field_fits(field, role, states):
    if role not in FIELD_ROLES.get(field, ()):
        raise Refused("the focused element is a " + (role or "nothing") + ", not a " + field + " field")
    if not (states >> EDITABLE) & 1 or (states >> READ_ONLY) & 1:
        raise Refused("the focused field is read-only or disabled")


# --- the browser's accessibility tree (AT-SPI over D-Bus) ---------------------------------
class Tree:
    """AT-SPI through python3-dbus: the accessibility bus of the desktop session."""

    def __init__(self):
        import dbus
        self.dbus = dbus
        sb = dbus.SessionBus()
        addr = sb.get_object("org.a11y.Bus", "/org/a11y/bus").GetAddress(dbus_interface="org.a11y.Bus")
        self.bus = dbus.bus.BusConnection(addr)
        self.daemon = self.bus.get_object("org.freedesktop.DBus", "/org/freedesktop/DBus")

    def _o(self, ref):
        return self.bus.get_object(ref[0], ref[1], introspect=False)

    def apps(self):
        out = []
        for a, b in self._o(("org.a11y.atspi.Registry", "/org/a11y/atspi/accessible/root")).GetChildren(dbus_interface="org.a11y.atspi.Accessible"):
            ref = (str(a), str(b))
            try:
                pid = int(self.daemon.GetConnectionUnixProcessID(ref[0], dbus_interface="org.freedesktop.DBus"))
            except Exception:
                pid = -1
            out.append((ref, pid))
        return out

    def role(self, ref):
        return str(self._o(ref).GetRoleName(dbus_interface="org.a11y.atspi.Accessible"))

    def name(self, ref):
        return str(self._o(ref).Get("org.a11y.atspi.Accessible", "Name", dbus_interface="org.freedesktop.DBus.Properties"))

    def states(self, ref):
        s = self._o(ref).GetState(dbus_interface="org.a11y.atspi.Accessible")
        return int(s[0]) | (int(s[1]) << 32)

    def children(self, ref):
        return [(str(a), str(b)) for a, b in self._o(ref).GetChildren(dbus_interface="org.a11y.atspi.Accessible")]

    def links(self, ref):
        """[(child ref, its U+FFFC's offset in the element's text)] for the element's embedded objects (AT-SPI Hypertext:
        each link's object and its start)."""
        o = self._o(ref)
        n = int(o.GetNLinks(dbus_interface="org.a11y.atspi.Hypertext"))    # (only this error can mean "no Hypertext")
        if n < 0:
            raise LinkReadFailed("GetNLinks said %d" % n)                   # (AT-SPI's -1: a failure, not none)
        if n > MAX_LINKS:
            raise TooManyLinks()                                            # (before anything is read or kept)
        out = []
        try:
            for i in range(n):
                a, b = o.GetLink(i, dbus_interface="org.a11y.atspi.Hypertext")
                h = self.bus.get_object(str(a), str(b), introspect=False)
                start = int(h.Get("org.a11y.atspi.Hyperlink", "StartIndex", dbus_interface="org.freedesktop.DBus.Properties"))
                c, d = h.GetObject(0, dbus_interface="org.a11y.atspi.Hyperlink")
                out.append(((str(c), str(d)), start))
        except Exception as e:
            raise LinkReadFailed(str(e)[:200]) from None                    # (Hypertext is there, so this is a failure)
        return out

    def text(self, ref):
        # To the end (-1): an end past the text's length gives nothing back in Firefox. Capped here.
        return str(self._o(ref).GetText(0, -1, dbus_interface="org.a11y.atspi.Text"))[:4096]

    def char_count(self, ref):
        return int(self._o(ref).Get("org.a11y.atspi.Text", "CharacterCount", dbus_interface="org.freedesktop.DBus.Properties"))

    def doc_url(self, ref):
        return str(self._o(ref).GetAttributeValue("DocURL", dbus_interface="org.a11y.atspi.Document"))

    def extents(self, ref):
        """(x, y, width, height) on the screen, as the browser reports its window."""
        try:
            e = self._o(ref).GetExtents(self.dbus.UInt32(0), dbus_interface="org.a11y.atspi.Component")
            return tuple(int(v) for v in e)
        except Exception:
            return None


def pick_frame(tree, frames, title, geom):
    """The accessibility frame of the X window: the one at its place and size on the screen (a browser's windows can
    share a title), else the one with its title, else the one active window; anything unclear refuses."""
    if geom:
        at = [f for f in frames if (lambda e: e is not None and all(abs(a - b) <= 2 for a, b in zip(e, geom)))(tree.extents(f))]
        if len(at) == 1:
            return at[0]
        if at:
            frames = at
    named = [f for f in frames if title and tree.name(f) == title]
    if len(named) == 1:
        return named[0]
    active = [f for f in (named or frames) if (tree.states(f) >> ACTIVE) & 1]
    if len(active) == 1:
        return active[0]
    raise Refused("no browser window is active (click into the field in the browser first)")


def page_text(tree, pid, title, origins, label, geom=None):
    """(origin, texts, befores, cuts, cut): the site from the address bar (as inspect checks it) and, for each line that
    mentions the total (at most 10), up to 120 characters of the page's text from its start, 40 before it and whether the 120 stopped short of
    the text's end (a purchase's total); and whether the page's text was cut where it was read (a node's text at its 4,096
    cap, the page's at 65,536, or the walk stopped at its node or depth limit). Only the top document's showing text, in
    order; nothing is focused."""
    apps = [ref for ref, p in tree.apps() if p == pid]
    if not apps:
        raise Refused("no accessibility tree for that browser (is it a Firefox or a Chrome started normally?)")
    app = apps[0]
    if tree.name(app).lower() not in BROWSERS:
        raise Refused("the window isn't a browser (Firefox, or a Chrome started normally)")
    firefox = tree.name(app).lower() == "firefox"
    frame = pick_frame(tree, [f for f in tree.children(app) if tree.role(f) == "frame"], title, geom)
    bars, docs, texts = [], [], []
    seen = [0]
    cut = [False]
    unclear = [None]

    def line(t):
        """One node line: text with only spaces and plain line breaks off its ends (a control character stays)."""
        if sum(len(x) for x in texts) >= 65536:
            cut[0] = True
            return
        t = t.strip(BLANK)
        if t:
            texts.append(t)

    def walk(ref, depth, in_toolbar, in_doc, in_box=False):
        seen[0] += 1
        if seen[0] > MAX_NODES or depth > 60:
            cut[0] = True
            return
        role, st = tree.role(ref), tree.states(ref)
        if depth > 1 and not (st >> SHOWING) & 1:
            return
        if role in DOC_ROLES:
            if in_doc:
                return                      # a frame's document: not the page whose site the bar shows
            docs.append(ref)
            in_doc = True
        if in_toolbar and not in_doc and role in ("combo box", "entry") and (st >> EDITABLE) & 1:
            bars.append(ref)
        kids = tree.children(ref)
        nxt = in_toolbar or role == "tool bar"
        # Inside a list box: its children, and theirs through option groups (a plain list never passes it on). Both
        # browsers report an <optgroup> as a panel (seen live); role=group as a grouping.
        box = role == "list box" or (in_box and role in GROUP_ROLES)
        if not in_doc:
            for c in kids:
                walk(c, depth + 1, nxt, in_doc, box)
            return
        # In the page, a person sees each element's visible text, and that is what's read, once, in document order:
        # the element's own text, with its embedded children in place of their U+FFFC (AT-SPI's hypertext contract: the
        # Hypertext links say which child is at which U+FFFC, so "Total " U+FFFC " GBP" with a child "$12.34" reads
        # "Total", "$12.34", "GBP"), and the children's text. An accessible name is read only as a stand-in where nothing
        # visible stands: an element (not a container) with no text of its own, outside its U+FFFC, whose whole subtree
        # says nothing (an icon button, an image, a closed widget). A name that differs from the visible text isn't what
        # a person sees, so it isn't read. Any error reading the tree but a missing interface refuses the page.
        def failed(e):
            if missing_interface(e):
                return False
            unclear[0] = unclear[0] or "the page's text couldn't be read"
            return True

        order = "an element's text doesn't place its children one way only, so its order can't be told"

        def checked(t):
            """The read's caps and characters: a text at 4,096 (any unit) is a cut; a control character or an unusual
            break refuses the page."""
            if len(t) >= 4096 or len(t.encode("utf-16-le")) // 2 >= 4096:
                cut[0] = True               # (the text read is capped at 4,096: what's past it is unread)
            if any((ord(c) < 0x20 and c not in "\t\n\r") or ord(c) == 0x7F or c in LINE_BREAKS and c not in "\n\r" for c in t):
                unclear[0] = unclear[0] or "the page's text has a control character or a line break this doesn't read"

        def inked(t):
            """What of the text shows: without U+FFFC, whitespace of any kind, controls and format characters (zero-width
            ones, the soft hyphen, bidi marks) and the letters that draw nothing. The one test for whether something is
            shown, wherever a name may stand in or a select is decided. (A line keeps all of them, for the vault to judge
            near a total; far from one they're still nothing shown, so a name stands in.)"""
            return "".join(c for c in t if c != "￼" and not c.isspace() and c not in BLANK_LETTERS
                           and unicodedata.category(c) not in ("Cc", "Cf", "Zs", "Zl", "Zp")
                           and not any(a <= ord(c) <= b for a, b in IGNORABLE))

        def shown_since(n0):
            """Whether anything that shows was read since line n0."""
            return any(inked(x) for x in texts[n0:])

        def lines_of(t):
            """Each line with runs of spaces and tabs as one space, trimmed; empty lines left out."""
            out = []
            for x in t.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
                x = re.sub(r"[ \t]+", " ", x).strip(" ")
                if x:
                    out.append(x)
            return out

        def said(c):
            """What a child says (its walk's lines), kept apart for comparing."""
            n0 = len(texts)
            walk(c, depth + 1, nxt, in_doc, box)
            out = texts[n0:]
            del texts[n0:]
            return out

        def stand_in():
            """The element's name, where nothing visible stands (never a container's or a document's)."""
            if role not in STAND_IN_ROLES and not (role == "list item" and in_box):
                return                      # (a list box's option shows its label; a list's item, an <li>, isn't one)
            try:
                name = tree.name(ref) or ""
            except Exception as e:
                failed(e)
                return
            if name:
                checked(name)
                if "￼" in name:
                    unclear[0] = unclear[0] or order
                    return
                line(name)

        def select_choice(select):
            """Every combo box: what shows under a hidden part of it (Chrome hides a closed select's menu but marks the
            chosen item showing) is never left to a walk that would skip it. A select (select: a non-editable combo box
            with no visible text of its own) holding only menus or lists and their items shows its one chosen item, the
            item marked showing (Firefox shows the menu): the item's text, else its name; nothing else, not the select's
            name. Anything else under such a structure (several items showing, an item with text under it, other content
            beside them, no item at all under a menu) refuses the page, unless nothing shows and the combo box's own name
            stands in for it. False: walked as any element is (a combo box with text of its own, or a widget, with nothing
            showing under a hidden part and no list of choices beside other content)."""
            # (each entry: node, depth, under a hidden part, in a list, its parent's role, its parent has no Text)
            todo, items = [(c, depth + 1, False, False, role, raw is None) for c in kids], []
            other = hidden_shows = menus = item_kids = group_text = heading = False
            while todo:
                c, d, under_hidden, in_list, up, up_no_text = todo.pop(0)
                seen[0] += 1
                if seen[0] > MAX_NODES or d > 60:
                    cut[0] = True
                    unclear[0] = unclear[0] or "a list on the page has more items than can be read"
                    return True
                r, showing = tree.role(c), (tree.states(c) >> SHOWING) & 1
                if r in DOC_ROLES:
                    if showing:                     # (a frame: never looked into; a hidden one is nothing)
                        other = True
                        hidden_shows = hidden_shows or under_hidden
                    continue
                ck = tree.children(c)
                t = ""
                if showing:
                    hidden_shows = hidden_shows or under_hidden
                    try:
                        t = tree.text(c)
                    except Exception as e:
                        if failed(e):
                            return True
                        t = None
                    if t:
                        checked(t)
                    if r in ITEM_ROLES:
                        items.append(c)
                        item_kids = item_kids or bool(ck)
                    elif r in GROUP_ROLES and in_list:
                        # An option group is part of the list; text of its own is content, except Firefox's heading in a
                        # native select: neither the select nor its menu has a Text interface, and the panel's text is
                        # U+200B, its own name (its label, drawn as a heading) and one U+FFFC per child; its items are
                        # checked below. Panels from page markup (a tab panel, a figure) don't take that shape.
                        if t and inked(t):
                            try:
                                n = tree.name(c) or ""
                            except Exception as e:
                                if failed(e):
                                    return True
                                n = ""
                            if n:
                                checked(n)
                            if (firefox and raw is None and r == "panel" and up == "menu" and up_no_text and ck and n
                                    and t == "\u200b" + n + "￼" * len(ck)):
                                heading = True
                            else:
                                other = group_text = True
                    elif r not in LIST_ROLES or (t and inked(t)):
                        other = True
                if r in LIST_ROLES:
                    menus = True
                inner = r in LIST_ROLES or (in_list and r in GROUP_ROLES)
                todo += [(x, d + 1, under_hidden or not showing, inner, r, showing and t is None) for x in ck]
            if unclear[0]:
                return True
            if not select:
                if hidden_shows:
                    unclear[0] = "a list on the page doesn't show one choice"     # (a walk would skip what shows)
                    return True
                return False
            if items and item_kids:
                unclear[0] = "a list on the page doesn't show one choice"     # (an item with more under it)
                return True
            if heading and not group_text:
                # (Firefox's heading stands only beside its native items: menu items with no text of their own)
                for x in items:
                    try:
                        xt = tree.text(x)
                    except Exception as e:
                        if failed(e):
                            return True
                        xt = None
                    if tree.role(x) != "menu item" or (xt and inked(xt)):
                        group_text = True
            if group_text or (heading and not items):
                unclear[0] = "a list on the page doesn't show one choice"     # (an option group with text of its own)
                return True
            if other:
                if hidden_shows or items:
                    # (a list of choices beside other content isn't read, nor what shows under a hidden part)
                    unclear[0] = unclear[0] or "a list on the page doesn't show one choice"
                    return True
                return False
            if not items:
                if not menus:
                    return False                    # (no list at all: a widget, walked as any element)
                if hidden_shows:
                    unclear[0] = "a list on the page doesn't show one choice"     # (something shows under a hidden part)
                    return True
                stand_in()
                if not unclear[0] and not shown_since(n0):
                    unclear[0] = "a list on the page doesn't show one choice"
                return True
            if len(items) != 1:
                unclear[0] = unclear[0] or "a list on the page doesn't show one choice"
                return True
            try:
                t = tree.text(items[0])
            except Exception as e:
                if failed(e):
                    return True
                t = None
            try:
                n = tree.name(items[0]) or ""
            except Exception as e:
                if failed(e):
                    return True
                n = ""
            for x in (t or "", n):
                if x:
                    checked(x)
                    if "￼" in x:
                        unclear[0] = unclear[0] or order
                        return True
            if unclear[0]:
                return True
            tv, nv = inked(t or ""), inked(n)
            if tv and nv and " ".join(t.split()) != " ".join(n.split()):
                unclear[0] = unclear[0] or "a list's chosen item has a name that differs from its text"
                return True
            if not firefox and t is not None and not tv and nv:
                # (Chrome gives every item its text; one with none but a name has had its name set in place of what it
                # shows, which isn't in the tree. Firefox gives items no text, so there the name is all there is.)
                unclear[0] = unclear[0] or "a list's chosen item shows a text that can't be read"
                return True
            if not tv and not nv:
                unclear[0] = unclear[0] or "a list on the page doesn't show one choice"
                return True
            line(t if tv else n)
            return True

        try:
            raw = tree.text(ref)
        except Exception as e:
            if failed(e):
                return
            raw = None
        if raw:
            checked(raw)
        own = raw or ""
        n0 = len(texts)
        if role == "combo box" and select_choice(not (st >> EDITABLE) & 1 and not inked(own)):
            return
        if raw is None or not own.strip(BLANK):
            # No text of its own: its children in order, then its name if they say nothing.
            for c in kids:
                walk(c, depth + 1, nxt, in_doc, box)
            if not shown_since(n0) and not unclear[0]:
                stand_in()
            return
        if not kids:
            if "￼" in own:
                unclear[0] = unclear[0] or order
                return
            line(own)
            if not inked(own) and not unclear[0]:
                stand_in()                          # (its text shows nothing: whitespace, a zero-width character)
            return
        # Which child is at which U+FFFC: the element's Hypertext links; with no Hypertext interface, its children in order
        # when there are exactly as many U+FFFC as children, or none embedded when there's no U+FFFC.
        marks = [i for i, ch in enumerate(own) if ch == "￼"]
        try:
            links = tree.links(ref)
        except TooManyLinks:
            cut[0] = True
            unclear[0] = unclear[0] or "an element has more links than can be read"
            return
        except Exception as e:
            if failed(e):
                return
            links = None
        if links is None:
            if not marks:
                links = []
            elif len(marks) == len(kids):
                links = list(zip(kids, marks))
            else:
                unclear[0] = unclear[0] or order
                return
        if len(links) > MAX_LINKS:
            cut[0] = True
            unclear[0] = unclear[0] or "an element has more links than can be read"
            return
        placed = {}
        for child, at in links:
            if child not in kids or child in placed or at not in marks or at in placed.values():
                unclear[0] = unclear[0] or order
                return
            placed[child] = at
        if len(placed) != len(marks):
            unclear[0] = unclear[0] or order
            return
        # The embedded children come in the element's child order as their U+FFFC do in its text, so every other child
        # sits between two of them, in one segment. What those children show must be that segment, line for line: a text
        # leaf (Chrome's "static") runs on inline, so "To" and "tal $1.00" make "Total $1.00"; any other child is a block
        # of lines of its own. Runs of spaces and tabs count as one; anything else that differs refuses the page.
        if [placed[c] for c in kids if c in placed] != sorted(placed.values()):
            unclear[0] = unclear[0] or order
            return
        bounds = sorted(placed.values())
        segments = [own[a + 1 if a >= 0 else 0:b] for a, b in zip([-1] + bounds, bounds + [len(own)])]
        between, j = {}, 0
        for c in kids:
            if c in placed:
                j += 1
            else:
                between.setdefault(j, []).append(c)
        at_child = {at: c for c, at in placed.items()}
        for j, seg in enumerate(segments):
            shown, says = "", False
            for c in between.get(j, []):
                got = said(c)
                if unclear[0]:
                    return
                says = says or bool(got)
                if tree.role(c) in TEXT_LEAF_ROLES and not tree.children(c):
                    # (as it is, spaces and all: Chrome's leaf " " between "Total" and "$1.00" is part of what's shown)
                    try:
                        shown += (tree.text(c) or "") if (tree.states(c) >> SHOWING) & 1 else ""
                    except Exception as e:
                        if failed(e):
                            return
                elif got:
                    shown += "\n" + "\n".join(got) + "\n"     # (a child that shows nothing adds nothing)
            if says and lines_of(shown) != lines_of(seg):
                unclear[0] = unclear[0] or order
                return
            line(seg)
            if j < len(bounds):
                walk(at_child[bounds[j]], depth + 1, nxt, in_doc, box)
        if not shown_since(n0) and not inked(own) and not unclear[0]:
            stand_in()

    walk(frame, 0, False, False)
    if len(bars) > 1:
        bars = [b for b in bars if any(n in tree.name(b).lower() for n in BAR_NAMES)] or bars
    if len(bars) != 1 or len(docs) != 1:
        raise Refused("the address bar can't be matched to one page")
    origin = bar_origin(tree.text(bars[0]), tree.doc_url(docs[0]))
    if origin not in origins:
        raise Refused("the human-mode site is " + origin + ", which isn't allowed here")
    if unclear[0]:
        raise Refused(unclear[0])
    whole = " \n ".join(texts)
    # Every line that mentions the total ("total" or "due" anywhere, in any case, once anything that isn't ASCII is taken
    # out: the vault reads each such line whole, Payments.swift parsePageTotal), from its start.
    hits, i = [], 0
    while i <= len(whole):
        j = next((k for k in range(i, len(whole)) if whole[k] in LINE_BREAKS), len(whole))
        plain = "".join(c for c in whole[i:j] if 0x20 <= ord(c) < 0x7F).lower()
        if "total" in plain or "due" in plain:
            if j - i > 120:
                raise Refused("a line that says \"total\" or \"due\" is longer than can be read")
            hits.append(i)
        i = j + 1
    if not hits:
        raise Refused("the page shows no line with \"" + label + "\"")
    if len(hits) > 10:
        raise Refused("the page shows \"total\" or \"due\" on more than 10 lines")
    return (origin, [whole[h:h + 120] for h in hits], [whole[max(0, h - 40):h] for h in hits], [len(whole) > h + 120 for h in hits],
            cut[0])


def inspect(tree, pid, title, field, origins, geom=None):
    """(origin, focused ref, its path, its character count) for the browser window of `pid`, or Refused."""
    apps = [ref for ref, p in tree.apps() if p == pid]
    if not apps:
        raise Refused("no accessibility tree for that browser (is it a Firefox or a Chrome started normally?)")
    app = apps[0]
    if tree.name(app).lower() not in BROWSERS:
        raise Refused("the window isn't a browser (Firefox, or a Chrome started normally)")
    frame = pick_frame(tree, [f for f in tree.children(app) if tree.role(f) == "frame"], title, geom)
    bars, docs, focused = [], [], []
    seen = [0]

    def walk(ref, depth, path, in_toolbar, doc_path):
        seen[0] += 1
        if seen[0] > MAX_NODES or depth > 60:
            return
        role, st = tree.role(ref), tree.states(ref)
        if depth > 1 and not (st >> SHOWING) & 1:
            return
        here_doc = doc_path
        if role in DOC_ROLES:
            if doc_path is None:
                docs.append((ref, path))
            here_doc = path if doc_path is None else doc_path
        if (st >> FOCUSED) & 1:
            focused.append((ref, path, role, st, doc_path, role in DOC_ROLES))
        if in_toolbar and doc_path is None and role in ("combo box", "entry") and (st >> EDITABLE) & 1:
            bars.append((ref, st))
        for i, c in enumerate(tree.children(ref)):
            walk(c, depth + 1, path + [i], in_toolbar or role == "tool bar", here_doc)

    walk(frame, 0, [], False, None)
    if len(bars) > 1:
        bars = [b for b in bars if any(n in tree.name(b[0]).lower() for n in BAR_NAMES)] or bars
    if len(bars) != 1:
        raise Refused("the address bar can't be found in the browser's toolbar")
    bar, bar_st = bars[0]
    if (bar_st >> FOCUSED) & 1:
        raise Refused("the focused element is in the browser's own controls (its address bar), not the page")
    if len(docs) != 1:
        raise Refused("the address bar can't be matched to one page (" + str(len(docs)) + " documents showing)")
    doc, doc_path = docs[0]
    origin = bar_origin(tree.text(bar), tree.doc_url(doc))
    if origin not in origins:
        raise Refused("the human-mode site is " + origin + ", which isn't allowed here")
    if not focused:
        raise Refused("no field is focused in the page; click into the field first")
    ref, path, role, st, in_doc, is_doc = focused[-1]
    if in_doc is None and not is_doc:
        raise Refused("the focused element is in the browser's own controls, not the page")
    if is_doc and path == doc_path:
        raise Refused("no field is focused in the page; click into the field first")
    # A document (an internal frame's) between the page and the field: a frame, whose site the bar doesn't show.
    node, inner = doc, path[len(doc_path):]
    for i in inner[:-1]:
        node = tree.children(node)[i]
        if tree.role(node) in DOC_ROLES or tree.role(node) == "internal frame":
            raise Refused("the field is inside a frame, whose site the address bar doesn't show")
    if is_doc:
        raise Refused("the field is inside a frame, whose site the address bar doesn't show")
    field_fits(field, role, st)
    try:
        count = tree.char_count(ref)
    except Exception:
        count = 0
    return origin, ref, path, count


# --- the window and the driver ---------------------------------------------------------------
def session_env():
    env = {"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~"), "LANG": "C.UTF-8"}
    try:
        with open("/run/user/%d/metacomputer/session.env" % os.getuid()) as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                if re.fullmatch(r"[A-Z_][A-Z0-9_]*", k):
                    env[k] = v
    except OSError:
        raise Failed("the desktop session isn't up")
    env.update(CUA_DRIVER_RS_TELEMETRY_ENABLED="0", CUA_TELEMETRY_ENABLED="0", CUA_DRIVER_RS_UPDATE_CHECK="0")
    return env


def xprop(env, args):
    r = subprocess.run(["/usr/bin/xprop"] + args, env=env, capture_output=True, text=True, timeout=5)
    return r.stdout if r.returncode == 0 else ""


def window_info(env, window_id):
    """(window id, pid, title, (x, y, width, height)) of the given window, or of the active one."""
    if window_id is None:
        m = re.search(r"window id # (0x[0-9a-fA-F]+)", xprop(env, ["-root", "_NET_ACTIVE_WINDOW"]))
        if not m or int(m.group(1), 16) == 0:
            raise Refused("no browser window is active (click into the field in the browser first)")
        window_id = int(m.group(1), 16)
    out = xprop(env, ["-id", str(window_id), "_NET_WM_PID", "_NET_WM_NAME"])
    m = re.search(r"_NET_WM_PID\(CARDINAL\) = (\d+)", out)
    if not m:
        raise Refused("no browser window is active (click into the field in the browser first)")
    t = re.search(r'_NET_WM_NAME\(UTF8_STRING\) = "(.*)"\s*$', out, re.M)
    geo = None
    r = subprocess.run(["/usr/bin/xwininfo", "-id", str(window_id)], env=env, capture_output=True, text=True, timeout=5)
    g = [re.search(p + r":\s+(-?\d+)", r.stdout) for p in ("Absolute upper-left X", "Absolute upper-left Y", "Width", "Height")]
    if r.returncode == 0 and all(g):
        geo = tuple(int(x.group(1)) for x in g)
    return (window_id, int(m.group(1)), (t.group(1).encode("latin-1", "backslashreplace").decode("unicode_escape", "replace") if t else None), geo)


class Driver:
    """Cua Driver's MCP server over stdio, as driver-mcp starts it (standard mode only: a VM whose driver policy is
    bounded refuses). Nothing it answers is printed."""

    def __init__(self, env):
        try:
            with open(POLICY) as f:
                if any(line.strip() == "bounded" for line in f):
                    raise Failed("human-mode fills need a standard driver session, and this VM takes only bounded ones")
        except OSError:
            pass
        self.p = subprocess.Popen([DRIVER, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        self.n = 0
        self.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "mcomp-human-fill", "version": "1"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _send(self, o):
        self.p.stdin.write((json.dumps(o) + "\n").encode())
        self.p.stdin.flush()

    def call(self, method, params, timeout=20):
        self.n += 1
        mid = self.n
        self._send({"jsonrpc": "2.0", "id": mid, "method": method, "params": params})
        end = time.time() + timeout
        while time.time() < end:
            if not select.select([self.p.stdout], [], [], max(0.05, end - time.time()))[0]:
                break
            line = self.p.stdout.readline(4 << 20)
            if not line:
                break
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if isinstance(m, dict) and m.get("id") == mid:
                if "error" in m or (m.get("result") or {}).get("isError"):
                    raise Failed("human-mode typing failed")
                return m.get("result") or {}
        raise Failed("human-mode typing failed (no answer from the driver)")

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(5)
        except Exception:
            pass
        finally:
            if self.p.poll() is None:
                self.p.kill()


def run(req, tree=None, env=None, info=None, driver=None):
    mode, field = req.get("mode"), req.get("field")
    origins = [o for o in (parse_origin(x) for x in req.get("origins") or []) if o]
    if mode == "total":
        label = req.get("label")
        wid = req.get("window_id")
        if not isinstance(label, str) or not 0 < len(label) <= 40 or not origins or (wid is not None and (not isinstance(wid, int) or isinstance(wid, bool) or wid <= 0)):
            raise Failed("bad request")
        env = env if env is not None else session_env()
        if tree is None:
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = env.get("DBUS_SESSION_BUS_ADDRESS", "")
            try:
                tree = Tree()
            except Exception:
                raise Failed("no accessibility bus in the desktop session")
        window_id, pid, title, geom = info if info is not None else window_info(env, wid)
        origin, texts, befores, cuts, cut = page_text(tree, pid, title, origins, label, geom)
        return {"ok": True, "mode": "total", "origin": origin, "texts": texts, "befores": befores, "cuts": cuts, "cut": cut}
    if mode not in ("check", "fill") or field not in FIELD_ROLES or not origins:
        raise Failed("bad request")
    value = req.get("value") if mode == "fill" else None
    if mode == "fill" and (not isinstance(value, str) or not value or "\n" in value or "\r" in value):
        raise Failed("bad request")
    wid = req.get("window_id")
    if wid is not None and (not isinstance(wid, int) or isinstance(wid, bool) or wid <= 0):
        raise Failed("bad request")
    env = env if env is not None else session_env()
    if tree is None:
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = env.get("DBUS_SESSION_BUS_ADDRESS", "")
        try:
            tree = Tree()
        except Exception:
            raise Failed("no accessibility bus in the desktop session")
    window_id, pid, title, geom = info if info is not None else window_info(env, wid)
    origin, ref, path, count = inspect(tree, pid, title, field, origins, geom)
    if mode == "check":
        return {"ok": True, "mode": "check", "field": field, "origin": origin}
    d = driver if driver is not None else Driver(env)
    try:
        target = {"pid": pid, "window_id": window_id, "delivery_mode": "foreground"}
        if count > 0:      # a field that already holds text: select it, so the value replaces it
            d.call("tools/call", {"name": "hotkey", "arguments": dict(target, keys=["ctrl", "a"])})
        d.call("tools/call", {"name": "type_text", "arguments": dict(target, text=value)}, timeout=10 + len(value) // 10)
    finally:
        d.close()
    time.sleep(0.3)
    try:
        origin2, ref2, path2, count2 = inspect(tree, pid, title, field, origins, geom)
    except Refused:
        return {"ok": False, "denied": False, "origin": origin,
                "reason": "the page changed during the fill; the value may have gone elsewhere (check the page)"}
    # The same field: the same accessible object, or the same place in the tree (a browser's own autocomplete list can
    # appear while typing and move the field's place without moving the focus).
    if origin2 != origin or (path2 != path and ref2 != ref):
        return {"ok": False, "denied": False, "origin": origin,
                "reason": "the focus moved while filling; the text may have gone to another field (check the page)"}
    if count2 != len(value):
        return {"ok": False, "denied": False, "origin": origin, "reason": "the field holds " + str(count2) + " characters"}
    return {"ok": True, "mode": "fill", "field": field, "origin": origin, "chars": len(value), "route": "keyboard"}


def out_of_time(signum, frame):
    raise OutOfTime


def main():
    value = None
    req = None
    try:
        try:
            signal.signal(signal.SIGALRM, out_of_time)
            signal.setitimer(signal.ITIMER_REAL, DEADLINE, 5)       # (again while the driver is still being closed)
            req = json.loads(sys.stdin.buffer.read(1 << 16).decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError
            value = req.get("value")
            out = run(req)
        except Refused as e:
            out = {"ok": False, "denied": True, "reason": str(e)}
        except Failed as e:
            out = {"ok": False, "denied": False, "reason": str(e)}
        except (ValueError, UnicodeDecodeError):
            out = {"ok": False, "denied": False, "reason": "bad request"}
        except Exception as e:  # noqa: BLE001 - never a traceback (it could hold the value)
            out = {"ok": False, "denied": False, "reason": "guest error: " + type(e).__name__}
        signal.setitimer(signal.ITIMER_REAL, 0)
    except OutOfTime:
        signal.setitimer(signal.ITIMER_REAL, 0)
        out = {"ok": False, "denied": False, "reason": "ran out of time"}
    # (A card's short part, like a month or a security code, can be in a site's address by chance: the vault cuts the answer
    # to fixed forms anyway, so those aren't withheld here.)
    short_card = isinstance(req, dict) and req.get("field") == "card" and isinstance(value, str) and len(value) < 6
    if isinstance(value, str) and value and not short_card and any(isinstance(v, str) and value in v for v in out.values()):
        out = {"ok": False, "denied": False, "reason": "result withheld (it contained the value)"}
    sys.stdout.write(json.dumps(out, ensure_ascii=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
"""#

/// What `human` runs in the VM, as the desktop account: the script above, by value (nothing in the VM decides what runs).
func humanFillRemote() -> String { "exec /usr/bin/python3 -I -c " + shellQuote(humanFillScript) + " mcomp-human-fill" }

extension GuestRunner {
    /// One human-mode request (check, or fill with the value on ssh's stdin), as the desktop account. The answer is
    /// held to the form a page-mode fill's is (GuestRunner.fill), with the same rules: nothing the VM chose goes on.
    func human(_ t: GuestTarget, request: [String: Any], value: [UInt8]?, timeout: TimeInterval, deadline: Moment? = nil, minWithhold: Int = 1,
               release: (() -> String?)? = nil) throws -> [String: Any] {
        var req = request
        var valueString: String?
        if let v = value { valueString = String(decoding: v, as: UTF8.self); req["value"] = valueString }
        guard var encoded = try? JSONSerialization.data(withJSONObject: req) else { throw VaultError("cannot encode the request", code: Exit.error) }
        req["value"] = nil
        var inputBytes = Array(encoded) + [0x0A]
        wipe(&encoded)
        defer { wipe(&inputBytes) }
        let r = try opsSSH(t, remote: humanFillRemote(), input: inputBytes, timeout: timeout, deadline: deadline, release: release)
        var stderr = String(decoding: r.stderr, as: UTF8.self)
        if let v = valueString, !v.isEmpty { stderr = stderr.replacingOccurrences(of: v, with: "[redacted]") }
        if r.cancelled { return ["ok": false, "status": "cancelled", "reason": requesterLeftReason] }
        if r.interrupted { return ["ok": false, "status": "error", "reason": "interrupted (the vault is locking)"] }
        if r.timedOut { return ["ok": false, "status": "error", "reason": "the VM didn't answer in time"] }
        if r.status == 255 && stderr.contains("Permission denied") {
            return ["ok": false, "status": "error",
                    "reason": "the VM refused the desktop account's key, which human-mode fills use: they need SSH_AUTH=key for now (as sealed sessions do), or bind again if its keys changed"]
        }
        let last = String(decoding: r.stdout, as: UTF8.self).split(separator: "\n").last.map(String.init) ?? ""
        guard let raw = parseJSONObject(Array(last.utf8)), raw["ok"] is Bool else {
            return ["ok": false, "status": "error", "reason": "the VM side failed (its own output isn't passed on)"]
        }
        if let v = valueString, !v.isEmpty, v.count >= minWithhold, containsString(raw, v) {
            return ["ok": false, "status": "error", "reason": "result withheld (it contained the value)"]
        }
        guard var out = fillResultSchema(raw) else {
            return ["ok": false, "status": "error", "reason": "the VM side answered in an unexpected form"]
        }
        let ok = out["ok"] as? Bool ?? false
        out["status"] = ok ? "ok" : ((out["denied"] as? Bool ?? false) ? "denied" : "error")
        out["denied"] = nil
        if let reason = out["reason"] as? String { out["reason"] = fillReason(reason) }
        let allowed = request["origins"] as? [String] ?? []
        out["origin"] = (out["origin"] as? String).flatMap { o in allowed.first { $0 == o } }
        out["chars"] = (ok && valueString != nil) ? valueString!.utf16.count : nil
        out["mode"] = request["mode"] as? String
        out["field"] = request["field"] as? String
        out["route"] = ok && valueString != nil ? "keyboard" : nil
        out = out.filter { ["ok", "status", "reason", "origin", "chars", "mode", "field", "route"].contains($0.key) }
        return out
    }
}

extension GuestRunner {
    /// A purchase's total in a human-mode browser: the site from its address bar, the page's text from each place the label
    /// is and the words before it, whether each place's text stops at its 120-character slice (the helper says so, or the
    /// text reaches 120 in characters, UTF-16 units or scalars), whether the page's text was cut where it was read, and why
    /// not. The text is untrusted, kept in memory only for the amount it holds.
    func humanTotal(_ t: GuestTarget, origins: [String], label: String, windowID: Int?, timeout: TimeInterval)
        -> (origin: String?, texts: [String]?, befores: [String]?, cuts: [Bool], cut: Bool, why: String?) {
        func no(_ o: String?, _ why: String) -> (origin: String?, texts: [String]?, befores: [String]?, cuts: [Bool], cut: Bool, why: String?) {
            (o, nil, nil, [], true, why)
        }
        var req: [String: Any] = ["mode": "total", "origins": origins, "label": label]
        if let w = windowID { req["window_id"] = w }
        let r: ProcResult
        do {
            let encoded = try JSONSerialization.data(withJSONObject: req)
            r = try opsSSH(t, remote: humanFillRemote(), input: Array(encoded) + [0x0A], timeout: timeout, maxStdout: 64 << 10)
        } catch { return no(nil, (error as? VaultError)?.message ?? "the VM couldn't be reached") }
        if r.cancelled { return no(nil, requesterLeftReason) }
        if r.timedOut || r.interrupted { return no(nil, "the VM didn't answer in time") }
        if r.status == 255 && String(decoding: r.stderr, as: UTF8.self).contains("Permission denied") {
            return no(nil, "the VM refused the desktop account's key, which human-mode browsers need (SSH_AUTH=key)")
        }
        let last = String(decoding: r.stdout, as: UTF8.self).split(separator: "\n").last.map(String.init) ?? ""
        guard let raw = parseJSONObject(Array(last.utf8)), let okN = raw["ok"] as? NSNumber, CFGetTypeID(okN) == CFBooleanGetTypeID() else {
            return no(nil, "the VM side failed (its own output isn't passed on)")
        }
        guard okN.boolValue else { return no(nil, (raw["reason"] as? String).map(fillReason) ?? "the VM couldn't read the page") }
        let origin = (raw["origin"] as? String).flatMap { o in origins.first { $0 == o } }
        func flag(_ v: Any?) -> Bool? { (v as? NSNumber).flatMap { CFGetTypeID($0) == CFBooleanGetTypeID() ? $0.boolValue : nil } }
        guard let arr = raw["texts"] as? [Any], !arr.isEmpty, arr.count <= 10, arr.allSatisfy({ $0 is String }),
              let bs = raw["befores"] as? [Any], bs.count == arr.count, bs.allSatisfy({ $0 is String }),
              let cs = raw["cuts"] as? [Any], cs.count == arr.count, cs.allSatisfy({ flag($0) != nil }), let cut = flag(raw["cut"]) else {
            return no(origin, "the VM side answered in an unexpected form")
        }
        let texts = arr.compactMap { $0 as? String }
        let cuts = zip(texts, cs).map { flag($0.1) == true || reachesCap($0.0, 120) }
        return (origin, texts.map { String($0.prefix(120)) }, bs.compactMap { ($0 as? String).map { String($0.suffix(40)) } }, cuts, cut,
                origin == nil ? "the page isn't on the purchase's site" : nil)
    }
}
