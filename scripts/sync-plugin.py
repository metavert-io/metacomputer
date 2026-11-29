#!/usr/bin/env python3
"""Keep every channel's files the same as what the repository's own files make: the copies the plugins carry (the Claude
Code plugin, plugin/, which is Codex's plugin too; the Agent Plugins package, agent-plugin/, what Hermes Agent installs;
Cursor's cursor-plugin/), and the channels' manifests, written with the listing's words.

    python3 scripts/sync-plugin.py           # copy and write what changed
    python3 scripts/sync-plugin.py --check   # change nothing; exit 1 and list what differs

The listing's words come from one source, coding-agents/listing.json (lib/agentkit/listing.py), for any agent: each
channel's writers take them (S.words()) and add only their own channel's lines. The manifests written with them: the
Claude Code plugin's and its marketplace (.claude-plugin/marketplace.json), server.json (the MCP Registry's entry; its
version and package stay as scripts/release.sh writes them), Codex's (.codex-plugin) and its marketplace, the Agent
Plugins package's, Cursor's and its marketplace, and gemini-extension.json (its version stays the release's). The
listing texts written by hand (the skills' descriptions, a channel's README or context file: listing.kept_texts()) are
checked too: each must name the computers as the source's "oses" does, or --check fails, so a change of the words can't
leave one behind.

Anthropic's plugin directory takes regular files only (no symbolic links), and a plugin installed from GitHub gets
the plugin folder alone, so plugin/ holds copies of the files it carries: the metacomputer skill, Cua Driver's skill
pack, get.sh (what `metacomputer setup` runs before there's a checkout), the license and the third-party notices.
They are laid out as in the repository, so the driver pack's ../../../skills/metacomputer/ links resolve in both.

Codex installs the same plugin/ folder from the repository's marketplace (`codex plugin marketplace add
metavert-io/metacomputer`): .agents/plugins/marketplace.json and plugin/.codex-plugin/plugin.json are written here from
the Claude Code plugin's manifest (Codex reads its own manifest first; a declared skills list replaces its default
skills/ folder, so both skill folders are named). scripts/build-openai-plugin.py packages the same files for OpenAI's
plugin directory.

agent-plugin/ is the portable Agent Plugins 1.0.0 package (https://agent-plugins.org/specification): plugin.json and
mcp.json (written here), the two skills one level under skills/ as the format wants (the driver pack's links to
../../../skills/metacomputer/ become ../metacomputer/ in its copy), the license and the notices. Its own files are
README.md and bin/metacomputer (the launcher its MCP server runs; gemini-extension.json runs it too).

The repository's files are the ones to edit; run this after changing them (tests/test_plugin.py runs --check).
It never deletes a folder. A file in a copy that its source no longer has is reported, for `git rm`.
Works under any python3 (macOS's 3.9 included).
"""
import json
import os
import shutil
import sys
import types

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER_LINK, AGENT_DRIVER_LINK = "../../../skills/metacomputer/", "../metacomputer/"


def relink(data):
    """The driver pack's links to the metacomputer skill, as agent-plugin/skills/cua-driver/ reaches it."""
    return data.replace(DRIVER_LINK.encode(), AGENT_DRIVER_LINK.encode())


def regular_json(rel):
    """This checkout's channel file rel as JSON, read with lib/agentkit/listing.py's reader (no link anywhere on its
    way: a link there would bring another file's words into every manifest); one that is a link, isn't a regular
    file, can't be read or isn't JSON ends the run (exit 1) naming it, before anything is written."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from agentkit import listing as words_source
    try:
        return json.loads(words_source.read_regular(rel, LAB).decode("utf-8"))
    except ValueError as e:
        raise SystemExit(f"sync-plugin: {e}") from None


def listing():
    """The plugin's listing fields (name, author, homepage, license, keywords...), kept in the plugin folder's own
    manifest: every channel's manifest takes them from it."""
    return regular_json("plugin/.claude-plugin/plugin.json")


def channels():
    """[(COPIES, WRITTEN, LINK_TOPS)] of every registered agent's distribution files (coding-agents/<name>/channel.py,
    whose writers are called with S: LAB, listing, relink), in the registry's order: COPIES (source in the repository, copy, how the copy's
    bytes come from the source's: None = as they are, "relink" = relink), WRITTEN (path, what writes it), LINK_TOPS
    (its folders, which hold regular files only)."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from agentkit import registry
    out = []
    for n in registry.AGENTS:
        if registry.has(n, "channel.py"):
            ch = registry.module(n, "channel")
            out.append((list(ch.COPIES), [(p, (lambda m: lambda: m(S))(m)) for p, m in ch.WRITTEN], tuple(ch.LINK_TOPS)))
    return out


def words():
    """The listing's words (coding-agents/listing.json), checked (lib/agentkit/listing.py); a source that's missing,
    unreadable or wrong ends the run (exit 1) naming it, never with a traceback: a program that calls the writers
    (scripts/build-openai-plugin.py) stops cleanly too."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from agentkit import listing as words_source
    try:
        return words_source.load(lambda rel: words_source.read_regular(rel, LAB))
    except ValueError as e:
        raise SystemExit(f"sync-plugin: {e}") from None


def kept(rel):
    """A channel file as it is (JSON), for the parts of it its writer keeps: the version and the package that
    scripts/release.sh writes at a release. A link, a missing file or one that isn't JSON is refused (regular_json)."""
    return regular_json(rel)


S = types.SimpleNamespace(LAB=LAB, listing=listing, relink=relink, words=words, kept=kept)  # what a channel's writers use
HOW = {None: None, "relink": relink}
COPIES = [(s, d, HOW[h] if not callable(h) else h) for c, _, _ in channels() for s, d, h in c]
WRITTEN = [w for _, ws, _ in channels() for w in ws]
LINK_TOPS = [t for _, _, ts in channels() for t in ts]


def files_under(path):
    """Relative names of the regular files under path (a file: just its own name); links are refused."""
    if os.path.islink(path):
        raise SystemExit(f"sync-plugin: {os.path.relpath(path, LAB)} is a link; the plugins take regular files only")
    if os.path.isfile(path):
        return [""]
    out = []
    for d, dirs, names in os.walk(path):
        for n in dirs + names:
            p = os.path.join(d, n)
            if os.path.islink(p):
                raise SystemExit(f"sync-plugin: {os.path.relpath(p, LAB)} is a link; the plugins take regular files only")
        dirs.sort()
        out += [os.path.relpath(os.path.join(d, n), path) for n in sorted(names) if n != ".DS_Store"]
    return out


def links_in(top):
    """Every link at or under the repository's folder top (itself, a folder or a file in it): plugin/ and agent-plugin/
    hold regular files only, their own files (the icon, the learn skill, README.md) as much as the copies."""
    path = os.path.join(LAB, top)
    if os.path.islink(path):
        return [path]
    out = []
    for d, dirs, names in os.walk(path):
        dirs.sort()
        out += [os.path.join(d, n) for n in sorted(dirs + names) if os.path.islink(os.path.join(d, n))]
    return out


def wanted(s, how):
    data = open(s, "rb").read()
    return how(data) if how and s.endswith(".md") else data


def differences():
    """[(kind, copy path, source path or None, bytes it should hold)]: kind is 'missing', 'differs', 'mode', 'extra'
    or 'link': a link in plugin/, agent-plugin/ or .agents/, in one copied or written file's place (it holds the bytes
    the file should, and sync puts the file there) or anywhere else (a folder, or a file of the plugin's own: None, which
    sync can't mend)."""
    out = []
    for src_rel, dst_rel, how in COPIES:
        src, dst = os.path.join(LAB, src_rel), os.path.join(LAB, dst_rel)
        names = files_under(src)
        for n in names:
            s, d = (src, dst) if n == "" else (os.path.join(src, n), os.path.join(dst, n))
            want = wanted(s, how)
            if os.path.islink(d):
                out.append(("link", d, s, want))
            elif not os.path.isfile(d):
                out.append(("missing", d, s, want))
            elif open(d, "rb").read() != want:
                out.append(("differs", d, s, want))
            elif (os.stat(s).st_mode & 0o111) != (os.stat(d).st_mode & 0o111):
                out.append(("mode", d, s, want))
        if os.path.isdir(dst) and not os.path.islink(dst):
            for n in files_under(dst):
                if n not in names:
                    out.append(("extra", os.path.join(dst, n), None, None))
    for dst_rel, make in WRITTEN:
        d = os.path.join(LAB, dst_rel)
        want = make()
        if os.path.islink(d):
            out.append(("link", d, None, want))
        elif not os.path.isfile(d):
            out.append(("missing", d, None, want))
        elif open(d, "rb").read() != want:
            out.append(("differs", d, None, want))
    seen = {d for _, d, _, _ in out}
    for top in LINK_TOPS:
        out += [("link", p, None, None) for p in links_in(top) if p not in seen]
    return out


def listing_problems():
    """What in the listings doesn't follow coding-agents/listing.json (lib/agentkit/listing.py problems): the source's
    own problems, and each hand-written listing text that doesn't name the computers as its oses does."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from agentkit import listing as words_source
    return words_source.problems(LAB)


def main(argv):
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import strictargs           # anything but [--check] (-hx, --bogus, a word) is refused before anything is copied
    check = bool(strictargs.expect(argv, ["[--check]"], prog="sync-plugin.py", usage=__doc__).opts.get("--check"))
    texts = listing_problems()
    for t in texts:
        print(f"listing: {t}")
    if texts and any(t.startswith("coding-agents/listing.json") for t in texts):
        return 1                    # the words themselves: nothing is written from them
    if not check:
        for _, dst_rel, _ in COPIES:    # an older layout's link in place of a copy: the link itself goes, never a folder
            dst = os.path.join(LAB, dst_rel)
            if os.path.islink(dst):
                os.unlink(dst)
                print(f"removed the link {dst_rel}")
    diffs = differences()
    if check:
        for kind, d, s, _ in diffs:
            what = {"missing": "missing", "differs": "differs from", "mode": "has another mode than",
                    "extra": "isn't in the source", "link": "is a link; the plugins take regular files only"}[kind]
            src = os.path.relpath(s, LAB) if s else "what scripts/sync-plugin.py writes"
            print(f"{'plugin copy' if s else 'channel file'} {os.path.relpath(d, LAB)} {what}"
                  + (f" {src}" if kind not in ("missing", "extra", "link") else ""))
        if diffs:
            print("run: python3 scripts/sync-plugin.py")
        return 1 if diffs or texts else 0
    links = [d for kind, d, _, want in diffs if kind == "link" and want is None]
    if links:                       # a linked folder (or a file of the plugin's own): nothing is written through it
        print("these are links; the plugins take regular files only, so nothing was written: replace each with what it "
              "points to: " + " ".join(os.path.relpath(d, LAB) for d in links))
        return 1
    extra = [d for kind, d, _, _ in diffs if kind == "extra"]
    for kind, d, s, want in diffs:
        if kind == "extra":
            continue
        if os.path.islink(d):
            os.unlink(d)            # a link in place of one copied file: the link only
        os.makedirs(os.path.dirname(d), exist_ok=True)
        with open(d, "wb") as f:
            f.write(want)
        if s:
            shutil.copymode(s, d)
        print(f"wrote {os.path.relpath(d, LAB)}" + (f" from {os.path.relpath(s, LAB)}" if s else ""))
    if extra:
        print("these copies have no source any more; remove them: git rm " + " ".join(os.path.relpath(d, LAB) for d in extra))
        return 1
    if not diffs:
        print("the channels' files are up to date")
    return 1 if texts else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
