#!/usr/bin/env python3
"""Where metacomputer's computers are, and which one a request means: one resolver for the CLI (--vm, --on), the
listings and anything else that has to turn "the one on my Mac" into a computer.

Every computer has a name, a place and an operating system. The places: `local`, this Mac (`mac`, its former name,
still means it everywhere a place is taken, and in settings), the providers' places, which `cloud` stands for as a
group: `server` (your own server) and each provider's place, from the adapters lib/cloud/ registers (docs/providers.md
lists them), and the Mac hosts this Mac controls, each by its own name (config/hosts/NAME.env, `metacomputer host add`;
docs/hosts.md): not part of `cloud`. A computer's place is its settings' PLACE (config/vms/NAME.env; local unless it says otherwise); its
operating system is its settings' GUEST (lib/guestkit; the default guest unless it says otherwise).

resolve(names_and_places, said, default) picks a computer from (name, place) pairs, in this order:
  1. a computer's name: that computer;
  2. a provider's name: its one computer; with several there, the default if it's one of them, else refused,
     listing them;
  3. a place (local, cloud): the default if it's there, else the one computer there, else refused, listing them;
  4. nothing: the default (with none, the one computer, else refused, listing them);
  5. a place with no computer, or a word that's none of these: refused, saying what there is.
Refusals are Unclear (more than one fits: say which) or NotFound (none does), with words for the person; nothing is
ever guessed. resolve_flags() is the CLI's form: --on takes a place, and with --vm too both must agree.

resolve_os(...) picks a computer by its operating system (the CLI's --os OS, scripts/lib.sh): that OS's own default
(config/default-vm-OS) when there is one; else the default computer when it runs that OS; else the one computer that
does; else refused, listing every computer with its OS (with --on too, only the computers at that place count).

    placement.py resolve [--vm NAME] [--on PLACE] [--default NAME] --computer NAME=PLACE ...
        the computer's name on stdout; a refusal on stderr, exit 1 (bin/metacomputer's --on)
    placement.py resolve-os --os OS [--on PLACE] [--os-default NAME] [--default NAME] --computer NAME=PLACE ...
                            [--guest NAME=OS ...] [--run-dir NAME=DIR ...]
        the computer's name, then how it was chosen (os-default, default, only), a line each on stdout; a refusal on
        stdout, exit 1 (scripts/lib.sh's --os: a computer without --guest runs the default guest)
    placement.py places [--json]
        the places, and the providers that make up cloud
    placement.py name-ok NAME
        exit 1, saying why, when NAME is a place's name (local, mac, cloud, a provider's): `vm create` refuses those
    placement.py os-ok --on PLACE --os OS [--size SIZE]
        exit 1, saying why on stdout, when PLACE doesn't offer computers of OS (naming the places that do), or SIZE
        isn't one of that OS's sizes there: `vm create --on PLACE --os OS` asks it before anything is written
    placement.py oses [--json]
        each place and the operating systems its computers can run, with what differs for each (its manifest's `os`:
        sizes, billing, a minimum rental, input, egress): `metacomputer cloud status` with no provider. Read from the
        manifests only: no provider is asked anything

Which operating systems a place offers is its adapter's manifest's `os` (lib/cloud/capabilities.py): this Mac's, your
own server's, each provider's. A Mac host you control runs its computers as this Mac does (Lume VMs on a Mac), so it
offers what this Mac does.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cloud  # noqa: E402
from cloud import capabilities  # noqa: E402

LOCAL = "local"
MAC = LOCAL                 # (the constant's old name: this Mac's place, now called local)
ALIASES = {"mac": LOCAL}    # the place's former name, still taken everywhere a place is (--on mac, PLACE=mac)
CLOUD = "cloud"
PLACES = {LOCAL: "this Mac"}
# The providers' places, which `cloud` is the group of: place -> how it's shown, from the registered adapters
# (lib/cloud providers(): neither this Mac's nor the tests' stand-in).
PROVIDERS = cloud.providers()
# The Mac hosts this checkout controls: place (the host's name) -> how it's shown. Never one of the words above.
from hostkit import hosts as _hosts  # noqa: E402
HOSTS = {n: f"the host {n}" for n in _hosts.names() if n not in (LOCAL, CLOUD, *ALIASES) and n not in PROVIDERS}
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}")
NO_CLOUD = "this metacomputer has no cloud computers set up; every computer it has is on this Mac (metacomputer list)"
WORDS = (LOCAL, *ALIASES)   # the words for this Mac's place, as messages list them


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import strictargs  # noqa: E402  (argparse that refuses what a command wouldn't use)


class Refused(ValueError):
    pass


class Unclear(Refused):
    """More than one computer fits what was said."""


class NotFound(Refused):
    """No computer fits what was said."""


def normal(place):
    """A place as it's kept: `local` for this Mac's (its former name `mac`, and none: settings that name no place);
    any other word as it is, lowercase."""
    w = (place or "").strip().lower() if isinstance(place, str) else ""
    return ALIASES.get(w, w) or LOCAL


def label(place, providers=None):
    """How a place is shown: "this Mac", a provider's own name, "the cloud" or "the host NAME"."""
    providers = PROVIDERS if providers is None else providers
    place = normal(place) if isinstance(place, str) and place.strip().lower() in (LOCAL, *ALIASES) else place
    if place in PLACES:
        return PLACES[place]
    if place == CLOUD:
        return "the cloud"
    return providers.get(place) or HOSTS.get(place) or place


def on_place(place, providers=None):
    """"on this Mac", "in the cloud", "on <provider>"."""
    return "in the cloud" if place == CLOUD else "on " + label(place, providers)


def is_place(word, providers=None, hosts=None):
    providers = PROVIDERS if providers is None else providers
    hosts = HOSTS if hosts is None else hosts
    return word in (LOCAL, CLOUD, *ALIASES) or word in providers or word in hosts


def at(place, where):
    """Is a computer whose place is `place` at `where` (local, cloud, a provider's name or a host's)? cloud is any
    place but this Mac's and the hosts'."""
    place = normal(place)
    return (place != LOCAL and place not in HOSTS) if where == CLOUD else place == normal(where)


def computers(names_and_places):
    """{name: place} from (name, place) pairs; the first pair for a name counts."""
    out = {}
    for name, place in names_and_places:
        if isinstance(name, str) and isinstance(place, str) and name:
            out.setdefault(name, normal(place))
    return out


def _listing(names):
    return ", ".join(sorted(names))


def nothing_at(word, providers=None):
    """What to say when no computer is at `word`: a place with none there, or a word that's no place."""
    providers = PROVIDERS if providers is None else providers
    w = (word or "").strip().lower()
    w = ALIASES.get(w, w)
    if w == LOCAL:
        return "there's no computer on this Mac yet (metacomputer setup makes one)"
    if w == CLOUD:
        return NO_CLOUD
    if w in providers:
        return f"there's no computer {on_place(w, providers)} yet"
    if w in HOSTS:
        return f"there's no computer on the host {w} yet (metacomputer vm create NAME --on {w})"
    if not providers and not HOSTS:
        return (f"this metacomputer has no cloud computers set up, so nothing is on {word!r}; every computer it has "
                "is on this Mac (metacomputer list)")
    return (f"there's no place called {word!r} here (the places: "
            f"{', '.join([LOCAL, CLOUD, *sorted(providers), *sorted(HOSTS)])})")


def _pick(there, default, where, providers):
    """The default if it's among `there`, else the only one; refused when there are none or several."""
    if default in there:
        return default
    if len(there) == 1:
        return there[0]
    if there:
        why = "your default computer isn't one of them" if default else "there's no default computer"
        raise Unclear(f"more than one computer is {on_place(where, providers)} ({_listing(there)}) and {why}: say "
                      "which, with --vm NAME")
    raise NotFound(nothing_at(where, providers))


def place_name(name, providers=None, hosts=None):
    """The reason a computer can't be called `name` (it's a place's: mac, cloud, a provider's or a host's), else None."""
    providers = PROVIDERS if providers is None else providers
    hosts = HOSTS if hosts is None else hosts
    if isinstance(name, str) and is_place(name.strip().lower(), providers, hosts):
        return (f"{name!r} is a place's name ({', '.join([*WORDS, CLOUD, *sorted(providers), *sorted(hosts)])}), so "
                "it can't be a computer's: --on would mean the place, and a request could mean either")
    return None


def _check_default(comps, default):
    if default is not None and default not in comps:
        raise NotFound(f"your default computer, {default}, isn't one of the computers here "
                       f"({_listing(comps) or 'none'}); metacomputer default NAME chooses another")


def resolve(names_and_places, said=None, default=None, providers=None):
    """The computer `said` means (module docstring); Unclear or NotFound when that isn't one computer. A default
    that isn't one of the computers refuses wherever it would count: it's never replaced by another computer. A
    computer whose name is a place's (made by hand: vm create refuses such names) is never taken for the place:
    saying that word is refused as unclear."""
    providers = PROVIDERS if providers is None else providers
    comps = computers(names_and_places)
    word = (said or "").strip()
    if word and word in comps:
        if place_name(word, providers):
            raise Unclear(f"{word!r} is both a computer's name and a place: for the computer, --vm {word}; for the "
                          f"place, --on {word.lower()}")
        return word
    _check_default(comps, default)
    if not word:
        if default is not None:
            return default
        if len(comps) == 1:
            return next(iter(comps))
        if not comps:
            raise NotFound("there's no computer yet (metacomputer setup makes one)")
        raise Unclear(f"there's more than one computer ({_listing(comps)}) and no default: say which, with --vm NAME "
                      "(metacomputer default NAME makes one the default)")
    w = word.lower()
    if not is_place(w, providers):
        others = sorted({p for p in comps.values() if p != LOCAL})
        if not others:
            raise NotFound(f"nothing here is called {word!r}, and {NO_CLOUD}")
        raise NotFound(f"nothing here is called {word!r}: the computers are {_listing(comps)}, and the places "
                       f"{', '.join([LOCAL, CLOUD] + others)}")
    w = normal(w) if w in ALIASES else w
    return _pick(sorted(n for n, p in comps.items() if at(p, w)), default, w, providers)


def resolve_flags(names_and_places, vm=None, on=None, default=None, providers=None):
    """bin/metacomputer's --vm NAME and --on PLACE: --on takes a place (a computer's name goes with --vm), and with a
    VM named too, that VM must be at the place. The computer's name, or Refused."""
    providers = PROVIDERS if providers is None else providers
    comps = computers(names_and_places)
    where = None
    if on is not None:
        where = on.strip().lower()
        if not where:
            raise Refused("--on needs a place: local (this Mac) or cloud")
        if not is_place(where, providers):
            if on in comps:
                raise Refused(f"--on takes a place (local, cloud or a host's name), not a computer's name: for the computer {on}, "
                              f"use --vm {on}")
            raise NotFound(nothing_at(on, providers))
        where = ALIASES.get(where, where)
    if vm:
        if vm not in comps:
            raise NotFound(f"this checkout has no computer named {vm} (metacomputer list)")
        if where is not None and not at(comps[vm], where):
            extra = f", and {NO_CLOUD}" if where != LOCAL and not any(p != LOCAL for p in comps.values()) else ""
            raise Refused(f"--vm {vm} and --on {on} disagree: {vm} is on {label(comps[vm], providers)}{extra}")
        return vm
    if where is None:
        return resolve(names_and_places, None, default, providers)
    # A place, matched against places only: a computer named like the place (cloud, mac) is never taken for it.
    _check_default(comps, default)
    return _pick(sorted(n for n, p in comps.items() if at(p, where)), default, where, providers)


# --- by operating system (the CLI's --os) ---------------------------------------------------------------------------
def _os_listing(names, about):
    """"a (LABEL VERSION), b (LABEL VERSION)": computers with what they run (lib/guestkit/about.py words)."""
    return ", ".join(f"{n} ({about[n]})" if about.get(n) else n for n in sorted(names))


def resolve_os(names_and_places, os_, os_default=None, default=None, guests=None, about=None, on=None,
               providers=None, os_label=None, default_guest=None):
    """The computer --os OS means (module docstring): (name, how), how "os-default", "default" or "only". guests:
    {name: its guest} (a computer not in it runs default_guest); about: {name: "macOS 27.2.1"}, for the refusals'
    listings; on: a place too (only the computers there count). The OS's own default must be one of the computers and
    run that OS, else it's refused: never replaced by another computer. Unclear or NotFound otherwise."""
    providers = PROVIDERS if providers is None else providers
    comps = computers(names_and_places)
    guests = dict(guests or {})
    about = dict(about or {})
    os_label = os_label or os_
    of = {n: guests.get(n) or default_guest for n in comps}
    everyone = _os_listing(comps, about) or "none"
    if os_default is not None:
        if os_default not in comps:
            raise NotFound(f"your default {os_label} computer, {os_default} (config/default-vm-{os_}), isn't one of the "
                           f"computers here ({everyone}); metacomputer default --os {os_} NAME chooses another")
        if of[os_default] != os_:
            raise Refused(f"your default {os_label} computer, {os_default} (config/default-vm-{os_}), runs "
                          f"{about.get(os_default) or of[os_default]}, not {os_label}; metacomputer default --os {os_} "
                          "NAME chooses another")
        if on is not None and not at(comps[os_default], on):
            raise Refused(f"your default {os_label} computer, {os_default}, is on {label(comps[os_default], providers)}, "
                          f"not {label(on, providers)} (--on {on}); say which, with --vm NAME")
        return os_default, "os-default"
    there = sorted(n for n, g in of.items() if g == os_ and (on is None or at(comps[n], on)))
    where = f" {on_place(on, providers)}" if on is not None else ""
    if default in there:
        return default, "default"
    if len(there) == 1:
        return there[0], "only"
    if there:
        raise Unclear(f"more than one {os_label} computer{where} ({_os_listing(there, about)}) and no {os_label} "
                      f"default: say which, with --vm NAME, or choose one: metacomputer default --os {os_} NAME")
    raise NotFound(f"there's no {os_label} computer{where} here (the computers: {everyone}); metacomputer vm create "
                   f"NAME --os {os_} makes one")


# --- which operating systems each place offers (its manifest's `os`) -----------------------------------------------
def _manifest_of(place):
    """The manifest of the adapter whose computers are at `place` (this Mac's for a Mac host: it runs them as this Mac
    does), or None for a word that's no place."""
    place = normal(place)
    if place in HOSTS:
        place = LOCAL
    try:
        return cloud.by_place(place).manifest
    except KeyError:
        return None


def offered(place):
    """The guest operating systems a place's computers can run, in its manifest's order (() for no place)."""
    m = _manifest_of(place)
    return capabilities.oses(m) if m else ()


def _os_label(guest):
    from guestkit import manifests as _gm      # the guests' words
    return _gm.label(guest)


def _cap(text):
    return text[:1].upper() + text[1:]


def _place_words(place):
    """How a list of places says one: "this Mac (--on local)", "your own server (--on server)"."""
    return f"{label(place)} (--on {place})"


def places_offering(guest):
    """Where computers of `guest` can be, as a list of words: this Mac, your own server, each provider (in the
    registry's order), then the Mac hosts (each by name; none yet: how to add one)."""
    out = [_place_words(p) for p in (LOCAL, *PROVIDERS) if guest in offered(p)]
    if guest in offered(LOCAL):
        out.append(f"a Mac host you control ({', '.join('--on ' + h for h in sorted(HOSTS))})" if HOSTS
                   else "a Mac host you control (--on HOST, once metacomputer host add has added one)")
    return out


def os_refusal(place, guest, size=None):
    """None when `place` offers computers of `guest` (and `size`, when given, is one of that guest's sizes there); else
    why not, naming where computers of that guest can be or the sizes there are. NotFound for a word that's no place."""
    from guestkit import registry as _guests
    if guest not in _guests.GUESTS:
        return f"--os takes an operating system: {', '.join(_guests.GUESTS)}; not {str(guest)[:40]!r}"
    m = _manifest_of(place)
    if m is None:
        raise NotFound(nothing_at(place))
    if guest not in capabilities.oses(m):
        where = places_offering(guest)
        has = ", ".join(_os_label(g) for g in capabilities.oses(m)) or "none"
        return (f"{_cap(label(normal(place)))} doesn't offer {_os_label(guest)} computers (it offers: {has}). "
                + (f"{_os_label(guest)} computers can be on: {'; '.join(where)}" if where else
                   f"no place here offers {_os_label(guest)} computers"))
    sizes = capabilities.for_os(m, guest)["sizes"]
    if size and sizes and size not in sizes:
        return (f"--size {str(size)[:64]}: {_cap(label(normal(place)))}'s {_os_label(guest)} computers come in "
                f"{', '.join(sizes)}")
    return None


def os_table():
    """Each place and what its computers can run: [{place, label, group, os: [{os, label, sizes, minimum_rental,
    billing_stopped, background_input, egress, outside}]}], this Mac first, then each provider, then the Mac hosts
    (which offer what this Mac does)."""
    rows = []
    for place, group in ([(LOCAL, None)] + [(p, CLOUD) for p in PROVIDERS] + [(h, None) for h in sorted(HOSTS)]):
        m = _manifest_of(place)
        oses = []
        for g in capabilities.oses(m):
            mg = capabilities.for_os(m, g)
            oe = mg["outside_egress"]
            oses.append({"os": g, "label": _os_label(g), "sizes": list(mg["sizes"]),
                         "minimum_rental": mg["minimum_rental"], "billing_stopped": mg["billing"]["stopped"],
                         "background_input": mg["input"]["background"], "egress": mg["egress"]["model"],
                         "outside": [k for k in ("private_ranges", "metadata", "off") if oe[k]]})
        rows.append({"place": place, "label": label(place), "group": group, "os": oses})
    return rows


def _main_oses(a):
    rows = os_table()
    if a.json:
        print(json.dumps({"places": rows}, sort_keys=True))
        return 0
    for r in rows:
        parts = []
        for o in r["os"]:
            extra = [f"sizes {', '.join(o['sizes'])}"] if o["sizes"] and len(r["os"]) > 1 else []
            if o["minimum_rental"]:
                extra.append(f"billed for at least {o['minimum_rental']['hours']:g} h")
            parts.append(o["label"] + (f" ({'; '.join(extra)})" if extra else ""))
        print(f"{r['place']:<13} {r['label']}: {', '.join(parts) or 'none'}")
    if not HOSTS:
        print(f"{'(a Mac host)':<13} what this Mac offers, once metacomputer host add has added one")
    return 0


def _pairs(specs, what="PLACE"):
    out = []
    for s in specs or []:
        name, sep, place = s.partition("=")
        if not sep or not NAME.fullmatch(name) or not place:
            raise Refused(f"--computer takes NAME={what}, not {s!r}")
        out.append((name, place))
    return out


def main(argv=None):
    ap = strictargs.Parser(prog="placement.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("resolve")
    p.add_argument("--vm")
    p.add_argument("--on")
    p.add_argument("--default")
    p.add_argument("--computer", action="append", default=[])
    p = sub.add_parser("resolve-os")
    p.add_argument("--os", required=True)
    p.add_argument("--on")
    p.add_argument("--os-default")
    p.add_argument("--default")
    p.add_argument("--computer", action="append", default=[])
    p.add_argument("--guest", action="append", default=[])
    p.add_argument("--run-dir", action="append", default=[])
    p = sub.add_parser("places")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("name-ok")
    p.add_argument("name")
    p = sub.add_parser("os-ok")
    p.add_argument("--on", required=True)
    p.add_argument("--os", required=True)
    p.add_argument("--size")
    p = sub.add_parser("oses")
    p.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "oses":
        return _main_oses(a)
    if a.cmd == "os-ok":
        from guestkit import about as _about
        try:
            why = os_refusal(a.on.strip().lower(), _about.os_word(a.os) or a.os, a.size or None)
        except NotFound as e:
            print(e)
            return 3
        if why:
            print(why)
            return 1
        return 0
    if a.cmd == "resolve-os":
        return _main_os(a)
    if a.cmd == "name-ok":
        why = place_name(a.name)
        if why:
            print(why)
            return 1
        return 0
    if a.cmd == "places":
        places = [{"place": LOCAL, "label": PLACES[LOCAL], "group": None, "aliases": sorted(ALIASES)}]
        places += [{"place": k, "label": v, "group": CLOUD, "aliases": []} for k, v in sorted(PROVIDERS.items())]
        places += [{"place": k, "label": v, "group": None, "aliases": []} for k, v in sorted(HOSTS.items())]
        if a.json:
            print(json.dumps({"places": places, "cloud": sorted(PROVIDERS), "hosts": sorted(HOSTS)}))
        else:
            for pl in places:
                print(f"{pl['place']:<12} {pl['label']}" + (f" (also: {', '.join(pl['aliases'])})" if pl["aliases"] else ""))
            if not PROVIDERS:
                print(f"{CLOUD:<12} (none: {NO_CLOUD})")
        return 0
    try:
        print(resolve_flags(_pairs(a.computer), vm=a.vm, on=a.on, default=a.default or None))
    except Refused as e:
        print(f"metacomputer: {e}; nothing was done", file=sys.stderr)
        return 1
    return 0


def _main_os(a):
    """placement.py resolve-os: the name and how, a line each; a refusal on stdout (its caller says it), exit 1."""
    from guestkit import about as _about, manifests as _gm, registry as _guests     # only this needs the guests
    try:
        os_ = _about.os_word(a.os)
        if os_ is None:
            raise Refused(f"--os takes an operating system: {', '.join(_guests.GUESTS)}; not {a.os!r}")
        pairs = _pairs(a.computer)
        guests = dict(_pairs(a.guest, "OS"))
        runs = dict(_pairs(a.run_dir, "DIR"))
        places = computers(pairs)
        about = {}
        for n in places:
            g = guests.get(n) or _guests.DEFAULT
            if g not in _guests.GUESTS:
                # A GUEST this checkout doesn't have (scripts/lib.sh mc_file_guest says "?"): that computer runs no OS
                # --os can mean, so it matches none (as a computer at an unknown place matches no --on), and every load
                # of it refuses on its own; `list` reports it.
                guests[n] = "?"
                about[n] = "a GUEST this checkout doesn't have"
                continue
            try:
                about[n] = _about.words(_about.of(g, runs.get(n), places[n]))
            except (KeyError, ValueError, OSError):
                about[n] = None
        on = None
        if a.on is not None:
            on = a.on.strip().lower()
            if not is_place(on):
                raise NotFound(nothing_at(a.on))
            on = ALIASES.get(on, on)
        name, how = resolve_os(pairs, os_, a.os_default or None, a.default or None, guests, about, on,
                               os_label=_gm.label(os_), default_guest=_guests.DEFAULT)
    except Refused as e:
        print(str(e))
        return 1
    print(name)
    print(how)
    return 0


if __name__ == "__main__":
    sys.exit(main())
