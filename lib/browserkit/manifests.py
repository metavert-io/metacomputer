"""What shared code needs from each browser, read from its manifest (browsers/<name>/manifest.json), so no shared program
names one: its modes, the guards its windows get, its profiles, how it's launched and known in each guest OS, what
`metacomputer web` does with it.

A manifest is a JSON object, checked by check():
    label          its name in messages and docs ("Chrome")
    about          what it is in the VM, in a line (docs/browsers.md)
    docs           its page for people: docs/<page>.md, skills/metacomputer/<PAGE>.md (and a #section of either), or its
                   folder's README.md
    owners         who reviews its folder (.github/CODEOWNERS)
    words          other names it goes by ("Google Chrome"): tests/test_browsers.py looks for them, its folder's name
                   and its label in shared code
    optional       true when the VM may be built without it (BROWSERS, config/defaults.env, leaves it out): bounded mode
                   then lists it only when BROWSERS has its name (default false)
    modes          the ways an agent drives it (skills/metacomputer/BROWSER.md): human (its window, like a person),
                   page (Cua Driver's browser tools on a profile the driver owns), hybrid (both); none: only
                   `metacomputer web` uses it
    agent_default  whether `metacomputer browser default` may make it the agent's browser (default false)
    guards         the hub's guards its windows get besides every window's (lib/mcp_hub.py): foreground_input,
                   set_value_refused, run_script_refused and input_reset are the one guard (the Chrome guard) for a
                   browser that ignores the driver's virtual devices, so a browser has all four or none
    pacing         whether human pacing (BROWSER_PACING, lib/pacing.py) applies to its windows (default false)
    profiles       kinds: the profiles it's used with (default: its own, as a person's browser keeps it; kept: one of
                   ours per site, `metacomputer browser profiles --new`; isolated_new and isolated_named: the driver's,
                   for page mode; never existing_profile, the user's own); store: the folder those of ours or the
                   driver's live in, under the desktop user's home; flags: how its command line names a profile folder
    guest          per guest OS, by its folder in guests/ ({"<os>": {...}}): apps, a pattern the driver's app names
                   for its windows match (any case); launch, the name launch_app opens it by; bounded, its entry in
                   bounded mode's manifest (names, path, executables: lib/driver_profiles.py); titles, how its windows'
                   titles end; whole_titles, a title that is all of one of its windows'
    learn          how `metacomputer learn` counts its windows (lib/learn_mine.py): notes (the skill file with its notes),
                   fragments (lowercase pieces of the driver's app names), titles (lowercase title endings)
    web            commands: the `metacomputer web` commands it takes part in; default_for: those whose --browser it is
                   when none is given (one browser each)
    quirks         what's different about it, a line each (docs/browsers.md)
Only lib/browserkit, the programs that ask it for their tables and scripts/gen-browsers.py read it. A manifest is a
contributor's input (a pull request may touch its folder only), and its values reach the hub's patterns, bounded mode's
manifest (YAML), generated shell, argparse choices, CODEOWNERS and the docs: check() holds each to a whitelist of its own
(lib/gensafe.py) and to the security floor (lib/browserkit/floor.py: the guards and pacing a browser's windows must get,
its pinned app names and label, whether it may take page mode, the only bounded-mode entries it may name; a browser
the floor doesn't name is refused), and the tables are made only from manifests that pass, so the hub doesn't start
with one that doesn't.
Works under any python3 (macOS's 3.9 included)."""
import os
import re

from . import registry

KEYS = {"label", "about", "docs", "owners", "words", "optional", "modes", "agent_default", "guards", "pacing",
        "profiles", "guest", "learn", "web", "quirks"}
REQUIRED = ("label", "about", "docs", "owners")
NAME = re.compile(r"[a-z][a-z0-9]{0,31}")             # a browser's name: its folder, its registry line, a BROWSERS word
OS = re.compile(r"[a-z][a-z0-9]{0,31}")               # a guest OS's name (its folder in guests/)
MODES = ("human", "page", "hybrid")
# The Chrome guard: one guard in the hub, for the windows of a browser that ignores the driver's virtual devices.
GUARD = ("foreground_input", "set_value_refused", "run_script_refused", "input_reset")
PROFILE_KINDS = ("default", "kept", "isolated_new", "isolated_named")
NEVER_PROFILES = ("existing_profile",)
# `metacomputer web` commands (lib/browser_tools.py): devices is `responsive --device`
WEB = ("compare", "responsive", "devices", "a11y", "open-untrusted", "gpu", "debug", "read", "page")
WEB_CHOOSE = ("responsive", "a11y", "gpu", "debug", "read", "page")   # the ones with --browser
WEB_COUNT = {"compare": 2, "open-untrusted": 1}     # the ones that use so many browsers, whichever take part
GUEST_KEYS = {"apps", "launch", "bounded", "titles", "whole_titles"}
BOUNDED_KEYS = {"names", "path", "executables"}
PROFILE_KEYS = {"kinds", "store", "flags"}
LEARN_KEYS = {"notes", "fragments", "titles"}
WEB_KEYS = {"commands", "default_for"}
# A pattern for app names: lowercase letters, digits, - and space, grouped with ( | ); searched in any case. No
# wildcards, anchors, classes, repeats or escapes, so the patterns' union (joined with |) matches exactly what each one
# does, and each matches only the names it spells out.
APPS = re.compile(r"[a-z0-9 ()|-]{1,80}")
TITLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .-]{0,39}")
APP_NAME = re.compile(r"[a-z0-9][a-z0-9 ._-]{0,39}")       # a name launch_app or bounded mode takes, a learn fragment
PATH = re.compile(r"/(?:[A-Za-z0-9_][A-Za-z0-9._-]*/)*[A-Za-z0-9_][A-Za-z0-9._-]*")
STORE = re.compile(r"(?:[A-Za-z0-9_.][A-Za-z0-9._-]*/)*[A-Za-z0-9_][A-Za-z0-9._-]*")
FLAG = re.compile(r"--?[a-z][a-z-]{0,30}")
NOTES = re.compile(r"[A-Z][A-Z0-9-]{0,30}\.md")
DOCS = r"(docs/[a-z0-9_-]+\.md|skills/metacomputer/[A-Z][A-Z0-9-]{0,30}\.md)(#[a-z0-9-]+)?"
TEXT = {"label": 40, "about": 240}
WORD_TEXT = 40
QUIRK_TEXT = 240


class ManifestError(ValueError):
    pass


def manifest(name):
    """The browser's manifest with its defaults filled in."""
    raw = registry.data(name)
    out = dict(raw)
    out["owners"] = tuple(raw.get("owners") or ())
    out["words"] = tuple(raw.get("words") or ())
    out["optional"] = raw.get("optional", False)
    out["modes"] = tuple(raw.get("modes") or ())
    out["agent_default"] = raw.get("agent_default", False)
    out["guards"] = tuple(raw.get("guards") or ())
    out["pacing"] = raw.get("pacing", False)
    p = raw.get("profiles") or {}
    out["profiles"] = {"kinds": tuple(p.get("kinds") or ()), "store": p.get("store"), "flags": tuple(p.get("flags") or ())}
    out["guest"] = {os_: dict(g) for os_, g in (raw.get("guest") or {}).items()}
    out["learn"] = dict(raw["learn"]) if raw.get("learn") else None
    w = raw.get("web") or {}
    out["web"] = {"commands": tuple(w.get("commands") or ()), "default_for": tuple(w.get("default_for") or ())}
    out["quirks"] = tuple(raw.get("quirks") or ())
    return out


def _texts(raw, key, limit, gensafe):
    v = raw.get(key, [])
    if not isinstance(v, list) or not all(isinstance(x, str) and not gensafe.text(x, limit) for x in v):
        return [f"{key!r} isn't a list of one-line texts (at most {limit} characters each)"]
    return []


def _list_of(raw, key, allowed, what):
    v = raw.get(key, [])
    if not isinstance(v, list) or not all(isinstance(x, str) and x in allowed for x in v) or len(set(v)) != len(v):
        return [f"{key!r} isn't a list of {what} (each once): {', '.join(allowed)}"]
    return []


def _guest(name, os_, g):
    where = f"guest.{os_}"
    if not isinstance(g, dict):
        return [f"{where} isn't an object"]
    bad = [f"unknown key {where}.{k}" for k in sorted(set(g) - GUEST_KEYS)]
    if "apps" not in g:
        bad.append(f"{where}.apps is missing")
    elif not (isinstance(g["apps"], str) and APPS.fullmatch(g["apps"]) and _pattern(g["apps"])):
        bad.append(f"{where}.apps isn't a pattern of lowercase letters, digits, - and spaces, grouped with ( | ), that "
                   "compiles and never matches an empty name")
    if "launch" in g and not (isinstance(g["launch"], str) and APP_NAME.fullmatch(g["launch"])):
        bad.append(f"{where}.launch isn't an app's name (lowercase letters, digits, space . _ -)")
    b = g.get("bounded")
    if b is not None:
        if not isinstance(b, dict) or set(b) != BOUNDED_KEYS:
            bad.append(f"{where}.bounded isn't {{\"names\": [...], \"path\": PATH, \"executables\": [PATH, ...]}}")
        else:
            if not (isinstance(b["names"], list) and b["names"]
                    and all(isinstance(n, str) and APP_NAME.fullmatch(n) for n in b["names"])):
                bad.append(f"{where}.bounded.names isn't a list of the names people use for it (lowercase)")
            if not (isinstance(b["path"], str) and PATH.fullmatch(b["path"]) and ".." not in b["path"]):
                bad.append(f"{where}.bounded.path isn't an absolute path (letters, digits, . _ -)")
            if not (isinstance(b["executables"], list) and b["executables"]
                    and all(isinstance(e, str) and PATH.fullmatch(e) and ".." not in e for e in b["executables"])):
                bad.append(f"{where}.bounded.executables isn't a list of absolute paths (letters, digits, . _ -)")
    for k in ("titles", "whole_titles"):
        v = g.get(k, [])
        if not (isinstance(v, list) and all(isinstance(t, str) and TITLE.fullmatch(t) for t in v)):
            bad.append(f"{where}.{k} isn't a list of titles (letters, digits, spaces, . and -)")
    return bad


def _pattern(p):
    try:
        rx = re.compile(p, re.I)
    except re.error:
        return False
    return rx.search("") is None and "()" not in p and "||" not in p and not p.startswith("|") and not p.endswith("|")


def check(name):
    """What's wrong with a browser's manifest and folder: [str] (empty: nothing). Each problem names its field."""
    import gensafe              # lib/gensafe.py: only checks need it
    if not (isinstance(name, str) and NAME.fullmatch(name)):
        return [f"the browser's name {name!r} isn't a lowercase word (a letter, then letters and digits)"]
    try:
        raw = registry.data(name)
    except (OSError, ValueError) as e:
        return [f"browsers/{name}/manifest.json can't be read ({type(e).__name__})"]
    if not isinstance(raw, dict):
        return [f"browsers/{name}/manifest.json isn't an object"]
    bad = [f"unknown key {k!r}" for k in sorted(set(raw) - KEYS)]
    bad += [f"{k!r} is missing" for k in REQUIRED if not raw.get(k)]
    for k in ("label", "about", "docs"):
        if k in raw and not (isinstance(raw[k], str) and raw[k].strip()):
            bad.append(f"{k!r} isn't text")
        elif k in raw and k in TEXT and gensafe.text(raw[k], TEXT[k]):
            bad.append(f"{k!r} isn't {gensafe.text(raw[k], TEXT[k])}")
    if isinstance(raw.get("docs"), str) and not (re.fullmatch(DOCS, raw["docs"])
                                                 or raw["docs"] == f"browsers/{name}/README.md"):
        bad.append(f"its docs aren't a page under docs/ or skills/metacomputer/ (and a section of it), or "
                   f"browsers/{name}/README.md")
    if not isinstance(raw.get("owners"), list) or gensafe.owners(raw["owners"]):
        bad.append(f"'owners' isn't {gensafe.owners(None)}")
    bad += _texts(raw, "words", WORD_TEXT, gensafe) + _texts(raw, "quirks", QUIRK_TEXT, gensafe)
    for k in ("optional", "agent_default", "pacing"):
        if k in raw and not isinstance(raw[k], bool):
            bad.append(f"{k!r} isn't true or false")
    bad += _list_of(raw, "modes", MODES, "modes")
    bad += _list_of(raw, "guards", GUARD, "the Chrome guard's parts")
    g = raw.get("guards", [])
    if isinstance(g, list) and g and all(isinstance(x, str) for x in g) and set(g) != set(GUARD):
        bad.append("'guards' are one guard in the hub: all of " + ", ".join(GUARD) + ", or none")
    p = raw.get("profiles", {})
    if not isinstance(p, dict) or set(p) - PROFILE_KEYS:
        bad.append("'profiles' isn't {\"kinds\": [...], \"store\": FOLDER, \"flags\": [...]}")
    else:
        kinds = p.get("kinds", [])
        if isinstance(kinds, list) and any(k in NEVER_PROFILES for k in kinds):
            bad.append("profiles.kinds has existing_profile: the user's own profile is never driven from the VM's "
                       "browsers")
        elif not isinstance(kinds, list) or not all(isinstance(k, str) and k in PROFILE_KINDS for k in kinds) \
                or len(set(kinds)) != len(kinds):
            bad.append("profiles.kinds isn't a list of " + ", ".join(PROFILE_KINDS) + " (each once)")
        if "store" in p and not (isinstance(p["store"], str) and STORE.fullmatch(p["store"]) and ".." not in p["store"]):
            bad.append("profiles.store isn't a folder under the desktop user's home (letters, digits, . _ - and /)")
        fl = p.get("flags", [])
        if not (isinstance(fl, list) and all(isinstance(f, str) and FLAG.fullmatch(f) for f in fl)):
            bad.append("profiles.flags isn't a list of command-line options (-x or --xx)")
    gs = raw.get("guest")
    if not isinstance(gs, dict) or not gs:
        bad.append("'guest' isn't an object of at least one guest OS")
    else:
        from guestkit import registry as guests     # lib/guestkit: the guest OSes this checkout has
        for os_ in gs:
            if not (isinstance(os_, str) and OS.fullmatch(os_)):
                bad.append(f"guest {os_!r} isn't a guest OS's name (a lowercase word)")
            elif os_ not in guests.GUESTS:
                bad.append(f"guest {os_!r} isn't a guest OS this checkout has (lib/guestkit/registry.py: "
                           f"{', '.join(guests.GUESTS)})")
            else:
                bad += _guest(name, os_, gs[os_])
    ln = raw.get("learn")
    if ln is not None:
        if not isinstance(ln, dict) or set(ln) != LEARN_KEYS:
            bad.append("'learn' isn't {\"notes\": FILE.md, \"fragments\": [...], \"titles\": [...]}")
        else:
            if not (isinstance(ln["notes"], str) and NOTES.fullmatch(ln["notes"])):
                bad.append("learn.notes isn't a skill file's name (BROWSER.md)")
            if not (isinstance(ln["fragments"], list) and ln["fragments"]
                    and all(isinstance(f, str) and APP_NAME.fullmatch(f) for f in ln["fragments"])):
                bad.append("learn.fragments isn't a list of lowercase pieces of app names")
            if not (isinstance(ln["titles"], list)
                    and all(isinstance(t, str) and TITLE.fullmatch(t) and t == t.lower() for t in ln["titles"])):
                bad.append("learn.titles isn't a list of lowercase title endings")
    w = raw.get("web", {})
    if not isinstance(w, dict) or set(w) - WEB_KEYS:
        bad.append("'web' isn't {\"commands\": [...], \"default_for\": [...]}")
    else:
        bad += [f"web.{e}" for e in _list_of(w, "commands", WEB, "`metacomputer web` commands")]
        bad += [f"web.{e}" for e in _list_of(w, "default_for", WEB_CHOOSE, "`metacomputer web` commands with --browser")]
        if isinstance(w.get("default_for"), list) and isinstance(w.get("commands"), list) \
                and all(isinstance(c, str) for c in w["default_for"] + w["commands"]) \
                and set(w["default_for"]) - set(w["commands"]):
            bad.append("web.default_for has a command that isn't in web.commands")
    return bad + below_floor(name, raw)


def below_floor(name, raw):
    """What a browser's manifest gives less of than its security floor (lib/browserkit/floor.py): [str]."""
    from . import floor
    f, where = floor.of(name), "the security floor (lib/browserkit/floor.py)"
    if f is None:
        return [f"it isn't in {where}: every registered browser needs its entry there (its guards, pacing, its pinned "
                "app names, page mode, its bounded-mode entries), which only that file's reviewers give"]
    out = []
    g = raw.get("guards", [])
    if not set(f["guards"]) <= set(x for x in (g if isinstance(g, list) else []) if isinstance(x, str)):
        out.append(f"'guards' must keep {', '.join(f['guards'])}: {where}")
    if f["pacing"] and raw.get("pacing") is not True:
        out.append(f"'pacing' must be true: {where}")
    if (raw.get("pacing") is True or (isinstance(g, list) and g)) and (f.get("apps") is None or f.get("label") is None):
        out.append(f"'guards' and 'pacing' need its app names and label pinned in {where}, which this entry doesn't")
    gs = raw.get("guest") if isinstance(raw.get("guest"), dict) else {}
    apps = [g_.get("apps") for g_ in gs.values() if isinstance(g_, dict)]
    if f["apps"] is not None and (not all(isinstance(a, str) for a in apps) or set(apps) != set(f["apps"])):
        out.append(f"guest.<os>.apps must be {' and '.join(f['apps'])}, exactly: {where}")
    if f["label"] is not None and raw.get("label") != f["label"]:
        out.append(f"'label' (the guard's messages call it so) must be {f['label']!r}: {where}")
    modes = raw.get("modes", [])
    if not f["page"] and set(m for m in (modes if isinstance(modes, list) else []) if isinstance(m, str)) \
            & {"page", "hybrid"}:
        out.append(f"'modes' can't have page or hybrid (Cua Driver's browser tools) for it: {where}")
    if f["optional"] is not None and raw.get("optional", False) is not f["optional"]:
        out.append(f"'optional' must be {str(f['optional']).lower()} (bounded mode lists it by that): {where}")
    for os_, g_ in gs.items():
        b = g_.get("bounded") if isinstance(g_, dict) else None
        if b is None:
            continue
        entry = (tuple(b.get("names") or ()), b.get("path"), tuple(b.get("executables") or ())) \
            if isinstance(b, dict) and isinstance(b.get("names"), list) and isinstance(b.get("executables"), list) \
            else None
        if entry not in f["bounded"]:
            out.append(f"guest.{os_}.bounded isn't an entry bounded mode may list for it (names, path and executables "
                       f"exactly as the floor has them, or none): {where}")
    return out


def conflicts():
    """What's wrong across the browsers: two claiming a label or a word, a `metacomputer web` command with --browser
    that no browser takes part in or that hasn't exactly one default among those that do, or one that uses a set number
    of browsers (WEB_COUNT) with another number taking part (none included): [str]. `web` builds its command line from
    these, so each must have its browsers."""
    out, seen = [], {}
    for n in registry.BROWSERS:
        m = manifest(n)
        for w in (n, m["label"]) + m["words"]:
            k = str(w).lower()
            if k in seen and seen[k] != n:
                out.append(f"{n} and {seen[k]} both go by {w!r}")
            seen.setdefault(k, n)
    for cmd in WEB_CHOOSE:
        takers = [n for n in registry.BROWSERS if cmd in manifest(n)["web"]["commands"]]
        defaults = [n for n in registry.BROWSERS if cmd in manifest(n)["web"]["default_for"]]
        if not takers:
            out.append(f"`metacomputer web {cmd}` has no browser that takes part in it (web.commands)")
        elif len(defaults) != 1:
            out.append(f"`metacomputer web {cmd}` needs one default browser, not {len(defaults)} ({', '.join(defaults)})")
    for cmd, n in WEB_COUNT.items():
        takers = [b for b in registry.BROWSERS if cmd in manifest(b)["web"]["commands"]]
        if len(takers) != n:
            out.append(f"`metacomputer web {cmd}` uses {n} browser(s), not {len(takers)} ({', '.join(takers)})")
    from . import floor
    out += [f"{n}: the security floor (lib/browserkit/floor.py) gives its windows a guard or pacing, so it stays "
            "registered" for n in floor.required() if n not in registry.BROWSERS]
    for b in registry.BROWSERS:
        if "open-untrusted" in manifest(b)["web"]["commands"] and "page" not in manifest(b)["modes"]:
            out.append(f"{b}: `metacomputer web open-untrusted` drives its page through the driver's page tools, which "
                       "needs page mode")
    return out


def checked():
    """Every registered browser's manifest, once each passes check() and none conflict; ManifestError naming the browser
    and the field otherwise. The tables below are made only from these."""
    bad = [f"browsers/{n}: {p}" for n in registry.BROWSERS for p in check(n)]
    if not bad:
        bad = conflicts()
    if bad:
        raise ManifestError("; ".join(bad))
    return {n: manifest(n) for n in registry.BROWSERS}


def in_words(words, last="and"):
    """"A, B, C and D"."""
    words = list(words)
    return ", ".join(words) if len(words) < 2 else ", ".join(words[:-1]) + f" {last} " + words[-1]


# --- the tables shared code reads -----------------------------------------------------------------------------------
def apps(names):
    """One pattern for the windows of the browsers `names` (their app-name patterns in every guest OS, joined with |, in
    the registry's order): searched in any case. A pattern no app name matches when names is empty."""
    ms = checked()
    parts = [ms[n]["guest"][os_]["apps"] for n in registry.BROWSERS if n in names for os_ in ms[n]["guest"]]
    return "|".join(parts) if parts else "(?!)"


def guarded():
    """The browsers whose windows get the Chrome guard (lib/mcp_hub.py), in the registry's order."""
    return tuple(n for n, m in checked().items() if m["guards"])


def paced():
    """The browsers whose windows get human pacing (lib/pacing.py), in the registry's order."""
    return tuple(n for n, m in checked().items() if m["pacing"])


def labels(names, last="or"):
    """The browsers' labels, as messages name them together ("Chrome", "Chrome or Edge")."""
    ms = checked()
    return in_words([ms[n]["label"] for n in registry.BROWSERS if n in names], last)


def with_mode(mode, os_=None):
    """The browsers that take a mode (human, page, hybrid), in the registry's order; with os_ (a guest OS's name), only
    those its computers have (their manifest's guest entry for it)."""
    return tuple(n for n, m in checked().items() if mode in m["modes"] and (os_ is None or os_ in m["guest"]))


def agent_defaults(os_=None):
    """The browsers `metacomputer browser default` may make the agent's; with os_ (a guest OS's name), only those its
    computers have, in the registry's order (the first is that OS's default browser)."""
    return tuple(n for n, m in checked().items() if m["agent_default"] and (os_ is None or os_ in m["guest"]))


def web_takers(cmd):
    """The browsers that take part in a `metacomputer web` command, in the registry's order."""
    return tuple(n for n, m in checked().items() if cmd in m["web"]["commands"])


def web_default(cmd):
    """The browser a `metacomputer web` command with --browser uses when none is given."""
    return next(n for n, m in checked().items() if cmd in m["web"]["default_for"])


def web_choices(cmd):
    """A `metacomputer web` command's --browser choices: its default first, then the others that take part in it, in the
    registry's order."""
    d = web_default(cmd)
    return (d,) + tuple(n for n in web_takers(cmd) if n != d)


def bounded_apps(os_=None):
    """[(names, launch path, executables, need)] of the browsers with an entry in bounded mode's manifest in a guest OS
    (every guest OS's when os_ is None: shared code names none) (lib/driver_profiles.py APPS): need is the browser's
    name when the VM may be built without it, else None."""
    out = []
    for n, m in checked().items():
        for g in ([m["guest"].get(os_) or {}] if os_ else m["guest"].values()):
            b = g.get("bounded")
            if b:
                out.append((tuple(b["names"]), b["path"], list(b["executables"]), n if m["optional"] else None))
    return out


def title_endings():
    """Every browser's window-title endings in every guest OS, in the registry's order (each once)."""
    out = []
    for m in checked().values():
        for g in m["guest"].values():
            out += [t for t in g.get("titles") or () if t not in out]
    return out


def whole_titles():
    """Titles that are all of a browser's window's, in the registry's order (each once)."""
    out = []
    for m in checked().values():
        for g in m["guest"].values():
            out += [t for t in g.get("whole_titles") or () if t not in out]
    return out


def learn_apps():
    """[(label, notes, fragments)] of the browsers `metacomputer learn` counts (lib/learn_mine.py APPS), in order."""
    return [(m["label"], m["learn"]["notes"], tuple(m["learn"]["fragments"])) for m in checked().values() if m["learn"]]


def learn_titles():
    """[(lowercase title ending, label)] for `metacomputer learn` (lib/learn_mine.py TITLE_ENDINGS), in order."""
    return [(t, m["label"]) for m in checked().values() if m["learn"] for t in m["learn"]["titles"]]


def docs_page(name):
    """The browser's docs page (its path, without a #section)."""
    return manifest(name)["docs"].partition("#")[0]


def folder_rel(name):
    return os.path.relpath(registry.folder(name), os.path.dirname(registry.ROOT))
