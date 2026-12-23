"""What shared code needs from each guest operating system, read from its manifest (guests/<name>/manifest.json), so no
shared program names one: its words, its accounts, what the build checks, where its parts are and what it provides.

A manifest is a JSON object, checked by check():
    label          its name in messages ("Ubuntu")
    version        the release it's built from ("24.04"), as messages say it
    codename       the release's codename, when it has one (a word that names it, for the lint)
    family         the kind of system it is: "linux" or "macos" (what a provider's or a host's support is said in)
    article        "a" or "an": how a message says "a computer of this guest" ("an Ubuntu VM")
    arch           the architectures it's set up on ("arm64", "x86_64"); the first is this Mac's
    lume_os        the Lume runner's --os for its VMs on this Mac
    desktop        its desktop's name in messages ("XFCE session ready")
    display        its display server's name in messages
    accessibility  its accessibility service's name in messages
    first_boot     what runs the setup at a new computer's first boot, in messages
    package_tool   its package manager's name in messages
    package_name   the pattern an EXTRA_PACKAGES name must match (its package names)
    setup_time     how long its setup over SSH takes, as the build says it
    arch_command   the command, in the guest, that prints its architecture (its own words: arm64, amd64)
    shell          the shell its accounts and its scripts run
    accounts       {"desktop": the desktop user (no sudo), "admin": the setup and maintenance account, "after_setup":
                   what the admin account may still do once the setup ends, "ssh": how SSH signs in}: words for the docs
    health         {"program": the guest's status program (its JSON's "ready" says whether the desktop is), "build":
                   the status keys a build prints before it checks "ready", "watch": the ones the event watcher's
                   health check reports (yes or no each, besides "ready"), "desktop", "accessibility", "live_view":
                   metacomputer status's rows (each [KEY, LABEL]), "not_ready": what an event says isn't ready}
    parts          where its parts are in its folder: "provision" (the folder that is the payload, copied as it is),
                   "entry" and "finalize" (in the payload: the setup, run as root at the first boot or over SSH, and
                   its last step, run by the build), "remote" (optional: the folder a computer elsewhere also gets),
                   "bootstrap" and "firewall" (optional: a computer elsewhere's first step and its own firewall),
                   "inspect" (the snapshot program `metacomputer inspect` sends the guest and renders here),
                   "live_view_reset" (optional: the program lib/live_view_reset.py sends the guest the same way, which
                   restarts a live view server that has fallen behind on its viewers' input before a person takes over;
                   a guest whose live view isn't a VNC server in the guest has none),
                   "compiled" (optional: a folder of sources the build compiles into the payload, which count in what a
                   VM's guest is built from, lib/update.py guest_digest), "read_only_confine" (optional: the program
                   the shell channel's VM half runs a `metacomputer sh --read-only` script through, sent with every
                   run, so a computer built before it gets it with no rebuild; standard library Python 3, run with
                   `python3 -I` (lib/vm_shell_guest.py says how). A guest without one runs --read-only unconfined, and
                   an agent's is refused while the user has the computer); each a path in the guest's folder
    settings       the settings (config/defaults.env) the build puts in a guest of this kind, besides every guest's:
                   they count in what a VM's guest is built from (lib/update.py guest_digest)
    provides       {"recorder", "input_reset", "fill_reader", "live_view", "guest_firewall", "marking": {"kind": a word,
                   "program": its path in the guest (optional), "about": a line}}: what it brings for each
    quirks         words for what the desktop does differently (each a lowercase word), for the skills and docs
    words          more words that name it (its desktop's programs, its tools), besides the ones above: shared code may
                   use none of them (the lint)
    host_words     optional: those of its words that also name this Mac's own system (its folder's name and label, in
                   any case), which shared code says about the Mac itself: the lint leaves them out of the guest's words
    homes          the folder its accounts' homes are in ("/home"): where the desktop user's run folder is
    boot_id        the command, in the guest, that prints what changes at every boot (the build waits for a reboot by it)
    session_ready  the command, run as the desktop user over SSH, that succeeds once its desktop session is up
    max_running    optional: how many VMs of this guest may run on one Mac at once (the system's own limit; the start
                   says so before it tries one more)
    features       what its computers take part in beyond the desktop ("storage": volumes and Mac folders, "secrets":
                   the vault's fill and proxy accounts, "guest_vnc": a live view in the guest, given the live-view
                   password, "runner_vnc": a live view the VM runner serves on the Mac's 127.0.0.1:VNC_PORT only (mcomp-vm's
                   `run --vnc loopback`), given the live-view password in the VM's own file, "admin_password": its setup
                   admin has a typeable password its build takes from SSH_DIR/admin-password when one is there (a
                   controlling Mac makes it for a VM on a Mac host, so its approvals can be typed from there),
                   "desktop_record": `metacomputer record`, "agent_terminal": a coding agent's terminal in the
                   computer, `metacomputer claude`, "desktop_restart": `metacomputer desktop-restart`, its desktop
                   session logged out and in again, "browser_profiles": `browser profiles --new/--delete`, browser
                   profiles made and deleted in its home, "desktop_shot": `metacomputer shot`, a screenshot taken in
                   its session)
    not_copied     optional: settings a new computer of it doesn't take from this checkout's own (`vm create` copies
                   the Mac's choices into its file): the ones it can't run, or that its own setup decides. Each is left
                   out, saying so; its computers have the default.
    copy_keys      optional: the chord that copies the selection on its desktop (["ctrl", "c"] when left out: two to three
                   lowercase key names), which `secrets capture --from selection` sends (lib/mcp_hub.py)
    health_note    optional: one line the hub adds to health_report's answer on its computers (what an agent should
                   know there)
    handoff        optional: {"live_view": a line, "action": a line, "approval": {"steps": [1-3 lines], "action": a
                   line} (optional)}: what a handoff on its computers tells the user (lib/handoff.py): how to reach its
                   live view (instead of the shared words, which are a guest VNC live view's: Screen Sharing with its
                   password, the SSH tunnel from another device), and the needs_you event's action (at most 300
                   characters); "approval": the steps and action of the handoff its own approval command opens from
                   an agent (handoff.py --for approval), which ends that handoff itself. A command in backticks that
                   starts `metacomputer ` gets the computer's name when it isn't the default (handoff.py cli_words).
                   Without it, the shared words.
    desktop_apps   optional: the apps that make up its own desktop, each {"app": its name as list_windows gives it
                   (app_name, matched whole and case-insensitively), "titles": its windows' exact titles, "kind":
                   "desktop" (the only window of its app, under every other, at 0,0 and the largest) or "panel" (counts
                   only for a strip at most 8 px high or wide)}: a window of one whose read shows no text counts as
                   read for every window's shield (lib/hubguards/site_secrets.py desktop_blank). The hub trusts these
                   windows by what a list says of them (app name, title, place, stacking), which a program in the guest
                   sets for itself: SECURITY.md "Keys a site makes (capture)" puts one posing as the desktop out of
                   scope
    owners         who reviews its folder (.github/CODEOWNERS)
Only lib/guestkit and scripts/gen-guests.py read it; bash reads it through lib/guestkit/guests.sh (generated). A
manifest is a contributor's input (a pull request may touch its folder only), and its values reach generated shell,
CODEOWNERS and docs: check() holds each to a whitelist of its own (lib/gensafe.py). Works under any python3 (macOS's 3.9
included)."""
import os
import re

from . import registry

KEYS = {"label", "version", "codename", "family", "article", "arch", "lume_os", "desktop", "display", "accessibility",
        "first_boot", "package_tool", "package_name", "setup_time", "arch_command", "shell", "accounts", "health",
        "parts", "settings", "provides", "quirks", "words", "owners", "host_words", "homes", "boot_id",
        "session_ready", "max_running", "features", "health_note", "not_copied", "handoff", "copy_keys", "desktop_apps"}
REQUIRED = ("label", "version", "family", "article", "arch", "lume_os", "desktop", "display", "accessibility",
            "first_boot", "package_tool", "package_name", "setup_time", "arch_command", "shell", "accounts", "health",
            "parts", "settings", "provides", "words", "owners", "homes", "boot_id", "session_ready", "features")
FEATURES = ("storage", "secrets", "guest_vnc", "runner_vnc", "admin_password", "desktop_record", "agent_terminal",
            "desktop_restart", "browser_profiles", "desktop_shot")
ACCOUNT_KEYS = ("desktop", "admin", "after_setup", "ssh")
HEALTH_KEYS = {"program", "build", "watch", "desktop", "accessibility", "live_view", "not_ready"}
PART_KEYS = {"provision", "entry", "finalize", "remote", "bootstrap", "firewall", "inspect", "live_view_reset",
             "compiled", "read_only_confine"}
PART_REQUIRED = ("provision", "entry", "finalize", "inspect")
PROVIDES = ("recorder", "input_reset", "fill_reader", "live_view", "guest_firewall", "marking")
FAMILIES = ("linux", "macos")
ARCHES = ("arm64", "x86_64")
# Each field's whitelist: (pattern, what it is, its longest), or an int: one line of text at most that long.
WORD = (r"[a-z][a-z0-9_-]*", "a lowercase word (letters, digits, _ and -)", 40)
NAME_WORD = (r"[A-Za-z][A-Za-z0-9.+-]*", "a word (letters, then letters, digits and . + -)", 40)
# A name in messages that may be two or three words ("Setup Assistant"): each word as NAME_WORD, one space between.
NAME_WORDS = (r"[A-Za-z][A-Za-z0-9.+-]*(?: [A-Za-z0-9][A-Za-z0-9.+-]*){0,2}",
              "a name of one to three words (each letters, then letters, digits and . + -; one space between)", 40)
# A command the guest runs as it is (boot_id, session_ready): letters, digits, spaces and . / _ - $ ( ), no quote,
# no ; | & < > or backtick, so it's one simple command (with at most a $(...) of its own) wherever it's sent.
GUEST_COMMAND = (r"[A-Za-z0-9 ./_$()-]+", "a command (letters, digits, spaces and . / _ - $ ( ); no quotes, ; | & < > "
                 "or backticks)", 120)
FIELDS = {
    "label": (r"[A-Za-z][A-Za-z0-9 .-]*", "a name (letters, digits, spaces and . -)", 40),
    "version": (r"[0-9][0-9.]*", "a version (digits and .)", 20),
    "codename": WORD,
    "lume_os": WORD,
    "desktop": NAME_WORDS, "display": NAME_WORDS, "accessibility": NAME_WORDS, "first_boot": NAME_WORDS,
    "package_tool": NAME_WORDS,
    "homes": (r"/[A-Za-z][A-Za-z0-9._-]*", "a folder at the top of the guest's disk (/home)", 32),
    "boot_id": GUEST_COMMAND, "session_ready": GUEST_COMMAND,
    "setup_time": 80,
    "arch_command": (r"[a-z][a-z0-9 ./_-]*", "a command (lowercase letters, digits, spaces and . / _ -)", 80),
    "shell": (r"/[a-z0-9/._-]+", "an absolute path", 64),
}
# A part's path in its folder: relative, no .. and nothing but letters, digits and . _ - /.
PART_PATH = (r"[A-Za-z0-9_][A-Za-z0-9._-]*(?:/[A-Za-z0-9_][A-Za-z0-9._-]*)*", "a path in its folder (letters, digits "
             "and . _ - /, no ..)", 160)
GUEST_PATH = (r"(?:/[A-Za-z0-9_][A-Za-z0-9._-]*)+", "an absolute path in the guest (letters, digits and . _ -)", 160)
STATUS_KEY = (r"[a-z][a-z0-9_]*", "a status key (lowercase letters, digits and _)", 64)
SETTING = (r"[A-Z][A-Z0-9_]*", "a setting's name (capitals, digits and _)", 64)


def manifest(name):
    """The guest's manifest with its defaults filled in."""
    raw = dict(registry.data(name))
    out = dict(raw)
    out["owners"] = tuple(raw.get("owners") or ())
    out["arch"] = tuple(raw.get("arch") or ())
    out["settings"] = tuple(raw.get("settings") or ())
    out["quirks"] = tuple(raw.get("quirks") or ())
    out["words"] = tuple(raw.get("words") or ())
    out["host_words"] = tuple(raw.get("host_words") or ())
    out["features"] = tuple(raw.get("features") or ())
    out["not_copied"] = tuple(raw.get("not_copied") or ())
    out["codename"] = raw.get("codename") or ""
    out["max_running"] = raw.get("max_running") or 0     # 0: no limit of the system's own
    out["copy_keys"] = tuple(raw.get("copy_keys") or ("ctrl", "c"))
    out["desktop_apps"] = tuple(dict(a) for a in raw.get("desktop_apps") or () if isinstance(a, dict))
    return out


def _handoff_ok(ho):
    import gensafe

    def line(v):
        return not gensafe.text(v, 300) and "{" not in v and "}" not in v
    if not (isinstance(ho, dict) and {"live_view", "action"} <= set(ho) <= {"live_view", "action", "approval"}
            and line(ho["live_view"]) and line(ho["action"])):
        return False
    ap = ho.get("approval", {"steps": ["x"], "action": "x"})
    return (isinstance(ap, dict) and set(ap) == {"steps", "action"} and line(ap["action"])
            and isinstance(ap["steps"], list) and 1 <= len(ap["steps"]) <= 3 and all(line(x) for x in ap["steps"]))


def handoff_words(name):
    """What a handoff on the guest's computers says of its live view and in its event ({"live_view", "action"}), or
    None: the shared words."""
    ho = registry.data(name).get("handoff")
    return dict(ho) if isinstance(ho, dict) else None


def has(name, feature):
    """Whether the guest's computers take part in FEATURE (its manifest's features)."""
    return feature in manifest(name)["features"]


def label(name):
    return manifest(name)["label"]


def vm_words(name, version=False):
    """How a message says a computer of this guest: "an Ubuntu VM" (version: "an Ubuntu 24.04 VM")."""
    m = manifest(name)
    return f"{m['article']} {m['label']} " + (f"{m['version']} " if version else "") + "VM"


def described(name):
    """The guest of this Mac's VMs, as the hub's instructions and the usage say it: "Ubuntu 24.04 ARM64 XFCE"."""
    m = manifest(name)
    return f"{m['label']} {m['version']} {m['arch'][0].upper()} {m['desktop']}"


def part(name, key):
    """A part's path (manifest "parts"), absolute, or None when the guest has none."""
    rel = manifest(name)["parts"].get(key)
    return registry.path(name, *rel.split("/")) if rel else None


def words(name):
    """Every word that names the guest: its folder's name, label, codename, desktop, display, accessibility service,
    first-boot program and package tool, and its "words" (the lint finds them in shared code)."""
    m = manifest(name)
    out = [name, m["label"], m["desktop"], m["display"], m["accessibility"], m["first_boot"], m["package_tool"]]
    out += ([m["codename"]] if m["codename"] else []) + list(m["words"])
    host = {w.lower() for w in m["host_words"]}
    seen, uniq = set(), []
    for w in out:
        if w.lower() not in seen and w.lower() not in host:
            seen.add(w.lower())
            uniq.append(w)
    return uniq


def _field(v, rule):
    """None when v passes rule (FIELDS' form), else what it should be."""
    import gensafe              # lib/gensafe.py: only checks need it
    return gensafe.text(v, rule) if isinstance(rule, int) else gensafe.matches(v, rule[0], rule[1], rule[2])


def _desktop_apps_ok(da):
    """Whether desktop_apps is a list of {"app", "titles", "kind"} (see the module's words)."""
    if not (isinstance(da, list) and 1 <= len(da) <= 16 and all(isinstance(a, dict) for a in da)):
        return False
    if len({str(a.get("app", "")).lower() for a in da}) != len(da):
        return False
    for a in da:
        t = a.get("titles")
        if (set(a) != {"app", "titles", "kind"} or _field(a["app"], NAME_WORD) or a["kind"] not in ("desktop", "panel")
                or not (isinstance(t, list) and 1 <= len(t) <= 4) or any(_field(x, NAME_WORDS) for x in t)):
            return False
    return True


def _rows(v, empty=False):
    """[KEY, LABEL] rows: None when v is a list of them (empty only where `empty` allows), else what it should be."""
    if (isinstance(v, list) and (0 if empty else 1) <= len(v) <= 8 and all(isinstance(r, list) and len(r) == 2 for r in v)
            and not any(_field(k, STATUS_KEY) or _field(lab, 40) for k, lab in v)):
        return None
    return f"a list of [KEY, LABEL] rows ({STATUS_KEY[1]}; one line of text)"


def check(name):
    """What's wrong with a guest's manifest: [str] (empty: nothing). Each problem names its field."""
    import gensafe
    if not (isinstance(name, str) and registry.NAME.fullmatch(name)):
        return [f"the guest's name {name!r} isn't a lowercase word (a letter, then letters and digits)"]
    try:
        raw = registry.data(name)
    except (OSError, ValueError) as e:
        return [f"guests/{name}/manifest.json can't be read ({type(e).__name__})"]
    if not isinstance(raw, dict):
        return [f"guests/{name}/manifest.json isn't an object"]
    bad = [f"unknown key {k!r}" for k in sorted(set(raw) - KEYS)]
    bad += [f"{k!r} is missing" for k in REQUIRED if k not in raw]
    for k, rule in FIELDS.items():
        if k in raw and _field(raw[k], rule):
            bad.append(f"{k!r} isn't {_field(raw[k], rule)}")
    if "family" in raw and raw["family"] not in FAMILIES:
        bad.append(f"'family' isn't one of {', '.join(FAMILIES)}")
    if "article" in raw and raw["article"] not in ("a", "an"):
        bad.append("'article' isn't a or an")
    arch = raw.get("arch")
    if "arch" in raw and not (isinstance(arch, list) and arch and len(set(arch)) == len(arch)
                              and all(a in ARCHES for a in arch)):
        bad.append(f"'arch' isn't a list of {', '.join(ARCHES)}")
    pn = raw.get("package_name")
    if "package_name" in raw:
        ok = isinstance(pn, str) and len(pn) <= 80 and pn.startswith("^") and pn.endswith("$") and pn.isprintable()
        if ok:
            try:
                re.compile(pn)
            except re.error:
                ok = False
        if not ok or "'" in pn or "`" in pn or "$(" in pn:
            bad.append("'package_name' isn't a pattern (^...$, at most 80 characters, no ' ` or $( )")
    acc = raw.get("accounts")
    if "accounts" in raw and not (isinstance(acc, dict) and set(acc) == set(ACCOUNT_KEYS)
                                  and not any(gensafe.text(acc[k]) for k in ACCOUNT_KEYS)):
        bad.append(f"'accounts' isn't {{{', '.join(ACCOUNT_KEYS)}}}, each one line of text")
    h = raw.get("health")
    if "health" in raw:
        if not isinstance(h, dict) or set(h) != HEALTH_KEYS:
            bad.append(f"'health' isn't {{{', '.join(sorted(HEALTH_KEYS))}}}")
        else:
            if _field(h["program"], GUEST_PATH):
                bad.append(f"health.program isn't {GUEST_PATH[1]}")
            for k in ("build", "watch"):
                if not (isinstance(h[k], list) and h[k] and not any(_field(x, STATUS_KEY) or x == "ready" for x in h[k])):
                    bad.append(f"health.{k} isn't a list, each {STATUS_KEY[1]} (not ready)")
            for k in ("desktop", "accessibility", "live_view"):
                if _rows(h[k], empty=(k == "live_view")):
                    bad.append(f"health.{k} isn't {_rows(h[k], empty=(k == 'live_view'))}")
            if gensafe.text(h["not_ready"], 80) or "{" in h["not_ready"] or "}" in h["not_ready"]:
                bad.append(f"health.not_ready isn't {gensafe.text(h['not_ready'], 80) or 'text without { or }'}")
    parts = raw.get("parts")
    if "parts" in raw:
        if not isinstance(parts, dict) or set(parts) - PART_KEYS or any(k not in parts for k in PART_REQUIRED):
            bad.append(f"'parts' isn't {{{', '.join(sorted(PART_KEYS))}}} ({', '.join(PART_REQUIRED)} at least)")
        else:
            for k, v in sorted(parts.items()):
                if _field(v, PART_PATH) or ".." in v.split("/"):
                    bad.append(f"parts.{k} isn't {PART_PATH[1]}")
    st = raw.get("settings")
    if "settings" in raw and not (isinstance(st, list) and not any(_field(s, SETTING) for s in st)):
        bad.append(f"'settings' isn't a list, each {SETTING[1]}")
    prov = raw.get("provides")
    if "provides" in raw:
        if not isinstance(prov, dict) or set(prov) != set(PROVIDES):
            bad.append(f"'provides' isn't {{{', '.join(PROVIDES)}}}")
        else:
            for k in PROVIDES:
                p = prov[k]
                if (not isinstance(p, dict) or set(p) - {"kind", "program", "about"} or _field(p.get("kind"), WORD)
                        or gensafe.text(p.get("about"))
                        or ("program" in p and _field(p["program"], GUEST_PATH))):
                    bad.append(f"provides.{k} isn't {{\"kind\": {WORD[1]}, \"program\": {GUEST_PATH[1]} (optional), "
                               "\"about\": one line of text}")
    for k, rule in (("quirks", WORD), ("words", NAME_WORDS), ("host_words", NAME_WORD)):
        v = raw.get(k, [])
        if not isinstance(v, list) or any(_field(w, rule) for w in v):
            bad.append(f"{k!r} isn't a list, each {rule[1]}")
    hw = raw.get("host_words", [])
    if isinstance(hw, list) and any(isinstance(w, str) and w.lower() not in (name, str(raw.get("label", "")).lower())
                                    for w in hw):
        bad.append("'host_words' may hold only its folder's name and its label (the words that also name this Mac's "
                   "own system): any other word stays one the lint looks for")
    if "health_note" in raw and (gensafe.text(raw["health_note"], 300) or "`" in raw["health_note"]):
        bad.append(f"'health_note' isn't {gensafe.text(raw['health_note'], 300) or 'text without backticks'}")
    if "handoff" in raw and not _handoff_ok(raw.get("handoff")):
        bad.append("'handoff' isn't {\"live_view\": one line, \"action\": one line, \"approval\": {\"steps\": one to "
                   "three lines, \"action\": one line} (optional)} (each line at most 300 characters, without { or })")
    ck = raw.get("copy_keys")
    if "copy_keys" in raw and not (isinstance(ck, list) and 2 <= len(ck) <= 3
                                   and all(isinstance(k, str) and re.fullmatch(r"[a-z][a-z0-9]{0,11}", k) for k in ck)):
        bad.append("'copy_keys' isn't a list of two or three key names (lowercase letters and digits)")
    if "desktop_apps" in raw and not _desktop_apps_ok(raw.get("desktop_apps")):
        bad.append("'desktop_apps' isn't a list of one to sixteen {\"app\": an app name (each once, in any case), "
                   "\"titles\": one to four window titles (each a name of one to three words), \"kind\": \"desktop\" "
                   "or \"panel\"}")
    if "max_running" in raw and gensafe.number(raw["max_running"], 1, 64):
        bad.append(f"'max_running' isn't {gensafe.number(raw['max_running'], 1, 64)}")
    nc = raw.get("not_copied")
    if "not_copied" in raw and not (isinstance(nc, list) and len(set(nc)) == len(nc) and len(nc) <= 64
                                    and all(isinstance(k, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", k) for k in nc)):
        bad.append("'not_copied' isn't a list of setting names (A-Z, digits, _; each once)")
    ft = raw.get("features")
    if "features" in raw and not (isinstance(ft, list) and len(set(ft)) == len(ft) and all(f in FEATURES for f in ft)):
        bad.append(f"'features' isn't a list of {', '.join(FEATURES)} (each once)")
    if not isinstance(raw.get("owners"), list) or gensafe.owners(raw["owners"]):
        bad.append(f"'owners' isn't {gensafe.owners(None)}")
    return bad


def missing_parts(name):
    """The parts its manifest names that aren't in its folder, and the programs it says it provides that its payload
    doesn't put in the guest: [str]."""
    m = manifest(name)
    out = []
    for k, rel in sorted(m["parts"].items()):
        p = registry.path(name, *rel.split("/"))
        if not (os.path.isdir(p) if k in ("provision", "remote", "compiled") else os.path.isfile(p)):
            out.append(f"parts.{k}: guests/{name}/{rel} isn't there")
    for k in ("entry", "finalize"):
        if not m["parts"][k].startswith(m["parts"]["provision"] + "/"):
            out.append(f"parts.{k}: guests/{name}/{m['parts'][k]} isn't in its payload ({m['parts']['provision']}/)")
    roots = [m["parts"]["provision"] + "/rootfs"] + ([m["parts"]["remote"] + "/rootfs"] if m["parts"].get("remote") else [])
    progs = [("health.program", m["health"]["program"])]
    progs += [(f"provides.{k}", m["provides"][k]["program"]) for k in PROVIDES if m["provides"][k].get("program")]
    for what, prog in progs:
        if not any(os.path.isfile(registry.path(name, *r.split("/"), *prog.strip("/").split("/"))) for r in roots):
            out.append(f"{what}: {prog} isn't in its payload's rootfs")
    return out


def conflicts():
    """Words two guests both claim (a label, a codename): [str]."""
    out, seen = [], {}
    for n in registry.GUESTS:
        m = manifest(n)
        for k in ("label", "codename"):
            v = (k, (m.get(k) or "").lower())
            if not v[1]:
                continue
            if v in seen:
                out.append(f"{n} and {seen[v]} both have {k} {m.get(k)!r}")
            seen[v] = n
    return out
