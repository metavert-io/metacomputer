"""metacomputer's listing words, one source for every channel: coding-agents/listing.json, for any agent (it names
none). Each agent's channel (coding-agents/<name>/channel.py) takes them through words() and adds only what its own
channel needs (the MCP Bundle's lines for a host with no shell, the skills-only package's line about where metacomputer
itself comes from), never a second copy; scripts/sync-plugin.py writes the channels' files from them, and
scripts/build-mcpb.py and scripts/build-openai-plugin.py build their packages from them.

The source's keys, each one line of text:
    oses         how the listings name the computers' systems (a few words): summary, description and long say it,
                 and so must every hand-written listing text (KEPT, and a channel's KEPT_TEXTS)
    tagline      the one-line pitch, a sentence
    summary      one line for registries and marketplaces (the MCP Registry takes at most 100 characters)
    short        a label of at most 30 characters (Codex's and OpenAI's shortDescription)
    description  a plugin manifest's description, followed by needs
    needs        what it needs on the Mac
    long         the long description (a paragraph)
    about        what the file is, for people (no channel shows it)

A hand-written listing text is one an agent's loader or a directory shows but that isn't made here: the skills'
descriptions (KEPT) and a channel's own pages (its channel.py KEPT_TEXTS: a README's or a context file's opening
paragraph). problems() says which of them doesn't name the computers as oses does, so changing the words here (macOS in
the cloud, a third system) can't leave one behind: sync-plugin.py --check fails until each is rewritten.

Works under any python3 (macOS's 3.9 included)."""
import json
import os
import re
import stat

from . import manifests, registry

LAB = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOURCE = "coding-agents/listing.json"
LIMITS = {"about": 1200, "oses": 40, "tagline": 72, "summary": 100, "short": 30, "description": 600, "needs": 300,
          "long": 1500}
CARRY = ("summary", "description", "long")          # each names the computers as oses does
INSTALL_FIRST = " Install metacomputer first."      # what the MCP Bundle adds to the tagline (its 100 characters)
# The hand-written listing texts every channel carries: (file, part). "description" is a SKILL.md's front-matter
# description; "opening" a Markdown page's first paragraph under its title.
KEPT = [("skills/metacomputer/SKILL.md", "description"), (".claude/skills/cua-driver/SKILL.md", "description")]
GENERIC = {"Code", "CLI", "Agent"}                  # words of a label that name no agent by themselves


def agent_names():
    """The words that name an agent: its folder, its flag and its label's words but the generic ones (its command too,
    unless that is a word the listing needs: Cursor's `cursor-agent` is named by "cursor" already)."""
    out = set()
    for n in registry.AGENTS:
        m = manifests.manifest(n)
        out |= {n, m["flag"]} | {w for w in m["label"].split() if w not in GENERIC}
    return sorted(out, key=str.lower)


def check(d):
    """What's wrong with the source's words d: [str] (empty: nothing)."""
    if not isinstance(d, dict):
        return [f"{SOURCE} isn't a JSON object"]
    out = [f"{SOURCE}: no {k!r}" for k in LIMITS if k not in d]
    out += [f"{SOURCE}: an unknown key {k!r}" for k in d if k not in LIMITS]
    for k, limit in LIMITS.items():
        v = d.get(k)
        if k not in d:
            continue
        if not isinstance(v, str) or not v.strip():
            out.append(f"{SOURCE}: {k} isn't text")
            continue
        if len(v) > limit:
            out.append(f"{SOURCE}: {k} is longer than {limit} characters ({len(v)})")
        if any(ord(c) < 32 or ord(c) == 127 for c in v) or v != v.strip():
            out.append(f"{SOURCE}: {k} isn't one line of text (a control character, or space at an end)")
        if k != "about" and ('"' in v or "\\" in v):
            out.append(f"{SOURCE}: {k} has a double quote or a backslash (it's written into JSON and YAML strings)")
        for name in agent_names():
            if re.search(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", v, re.I):
                out.append(f"{SOURCE}: {k} names an agent ({name}): the words are for any agent")
    if isinstance(d.get("oses"), str):
        out += [f"{SOURCE}: {k} doesn't name the computers as oses does ({d['oses']!r})"
                for k in CARRY if isinstance(d.get(k), str) and d["oses"] not in d[k]]
    if isinstance(d.get("tagline"), str) and len(d["tagline"] + INSTALL_FIRST) > 100:
        out.append(f"{SOURCE}: tagline is too long for the MCP Bundle's description (with{INSTALL_FIRST!r}, 100 at most)")
    if isinstance(d.get("description"), str) and isinstance(d.get("needs"), str) and \
            len(d["description"] + " " + d["needs"]) > 1024:
        out.append(f"{SOURCE}: description and needs are longer than 1,024 characters together (OpenAI's limit)")
    return out


def read_regular(rel, lab=None):
    """The bytes of the regular file rel in lab (default: this checkout), read with no link anywhere on its way: a
    ValueError naming it when it, or a folder on its way from lab, is a link, when it isn't a regular file, or when it
    can't be read. The one reader for the listing's inputs (the words, the plugin's listing fields, the channel files a
    writer keeps parts of): scripts/sync-plugin.py, scripts/build-openai-plugin.py (through it) and
    scripts/build-mcpb.py use it, so a link there is refused, never followed into another file's words."""
    lab = lab or LAB
    p = lab
    for part in rel.split("/"):
        p = os.path.join(p, part)
        if os.path.islink(p):
            raise ValueError(f"{rel} is a link (or a folder on its way is); the channels take regular files only")
    try:
        with open(p, "rb", opener=lambda f, flags: os.open(f, flags | os.O_NOFOLLOW)) as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise ValueError(f"{rel} isn't a regular file")
            return fh.read()
    except OSError as e:
        raise ValueError(f"{rel} can't be read ({e.strerror or e})") from None


def load(read=None):
    """The source's words, checked: ValueError naming the source and every problem, a file that can't be read or is
    a link included. read(rel) -> bytes reads the file; the default is read_regular in this checkout."""
    try:
        raw = read(SOURCE) if read else read_regular(SOURCE)
    except OSError as e:
        raise ValueError(f"{SOURCE} can't be read ({e.strerror or e})") from None
    try:
        d = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    except ValueError as e:
        raise ValueError(f"{SOURCE} isn't JSON ({e})") from None
    bad = check(d)
    if bad:
        raise ValueError("; ".join(bad))
    return d


def words():
    return load()


def front_description(text):
    """A SKILL.md's front-matter description (its quoted or plain value), or None."""
    if not text.startswith("---\n"):
        return None
    end = text.find("\n---", 4)
    m = re.search(r"^description:\s?(.*)$", text[4:end if end > 0 else len(text)], re.M)
    if not m:
        return None
    v = m.group(1).strip()
    if v.startswith('"'):
        try:
            return json.loads(v)
        except ValueError:
            return v.strip('"')
    return v.strip("'")


def opening(text):
    """A Markdown page's first paragraph of prose under its title (headings, code and blank lines skipped)."""
    para, fence = [], False
    for line in text.splitlines():
        if line.startswith("```"):
            fence = not fence
            continue
        if fence or line.startswith("#"):
            if para:
                break
            continue
        if not line.strip():
            if para:
                break
            continue
        para.append(line.strip())
    return " ".join(para)


def part(text, which):
    return front_description(text) if which == "description" else opening(text)


def kept_texts():
    """[(file, part)]: KEPT, then each registered agent's channel's KEPT_TEXTS, in the registry's order."""
    out = list(KEPT)
    for n in registry.AGENTS:
        if registry.has(n, "channel.py"):
            out += [tuple(t) for t in getattr(registry.module(n, "channel"), "KEPT_TEXTS", ())]
    return out


def problems(lab=None, d=None):
    """[str]: what in the listings doesn't follow the source: the source's own problems (check(), on the words d when
    they're given, else on lab's file), then each hand-written listing text that is missing or doesn't name the
    computers as oses does."""
    lab = lab or LAB
    if d is not None:
        bad = check(d)
        if bad:
            return bad
    else:
        try:
            d = load(lambda rel: read_regular(rel, lab))
        except ValueError as e:
            return [str(e)]
    out = []
    for rel, which in kept_texts():
        p = os.path.join(lab, rel)
        if os.path.islink(p) or not os.path.isfile(p):
            out.append(f"{rel}: missing (a listing text, {which})")
            continue
        got = part(open(p, encoding="utf-8").read(), which)
        if not got or d["oses"] not in got:
            out.append(f"{rel}: its {'description' if which == 'description' else 'opening paragraph'} doesn't name "
                       f"the computers as {SOURCE}'s oses does ({d['oses']!r}): rewrite it with the listing's words")
    return out
