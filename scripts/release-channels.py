#!/usr/bin/env python3
"""Print what to refresh in every channel after a release's tag: scripts/release.sh --tag runs it from the tagged
commit's own files (and in its dry run), after its generator checks of those files.

    python3 scripts/release-channels.py VERSION COMMIT REPO

VERSION is the release (X.Y.Z, tag vX.Y.Z), COMMIT the tagged commit (40 hex digits), REPO its GitHub repository
(owner/name). It reads, in the registry's order (lib/agentkit/registry.py), each agent's channel
(coding-agents/<name>/channel.py):
    VERSIONED  its files at the repository's root that carry the release's version, which channels read from the
               repository (server.json, for the MCP Registry's workflow, among them): each is checked here against
               VERSION, in this checkout's files
    RELEASE    [{"channel": its name, "when": a condition (optional: "once it's listed"), "steps": what to do, each an
               exact command or a step in words, "check": how to see the channel has it}], each line with {VERSION},
               {TAG}, {COMMIT}, {REPO}, {SUMMARY} and {DESCRIPTION} (the listing's words: lib/agentkit/listing.py)
               filled in
So a new channel adds its own lines in its own folder. Nothing is run, published or uploaded here: the steps are the
owner's (accounts, portals, pull requests elsewhere). Exit 0 when every versioned file says VERSION, 1 when one
doesn't (printed either way), 2 for a usage error. Works under any python3 (macOS's 3.9 included).
"""
import json
import os
import re
import sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
import strictargs  # noqa: E402

FIELDS = ("channel", "when", "steps", "check")
PLACE = re.compile(r"\{(VERSION|TAG|COMMIT|REPO|SUMMARY|DESCRIPTION)\}")


def fill(line, values):
    out = PLACE.sub(lambda m: values[m.group(1)], line)
    if re.search(r"\{[A-Z]+\}", out):
        raise ValueError(f"an unknown placeholder in {line!r}")
    return out


def printable(v):
    return isinstance(v, str) and v.strip() and not any(ord(c) < 32 or ord(c) == 127 for c in v) and len(v) <= 600


def channel_parts():
    """[(agent, VERSIONED, RELEASE)] of the registered agents with a channel, in the registry's order; a malformed entry
    is a ValueError naming its agent."""
    from agentkit import registry
    out = []
    for n in registry.AGENTS:
        if not registry.has(n, "channel.py"):
            continue
        ch = registry.module(n, "channel")
        versioned, release = tuple(getattr(ch, "VERSIONED", ())), list(getattr(ch, "RELEASE", ()))
        for f in versioned:
            if not (isinstance(f, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json", f)):
                raise ValueError(f"coding-agents/{n}/channel.py: VERSIONED names {f!r}, not a JSON file at the root")
        for r in release:
            if not isinstance(r, dict) or set(r) - set(FIELDS) or not printable(r.get("channel")) \
                    or not (r.get("steps") or r.get("check")) \
                    or not all(isinstance(r.get(k, []), list) and all(printable(x) for x in r.get(k, []))
                               for k in ("steps", "check")) \
                    or ("when" in r and not printable(r["when"])):
                raise ValueError(f"coding-agents/{n}/channel.py: a RELEASE entry isn't {{channel, when?, steps, check}} "
                                 f"of one-line texts: {r!r}"[:400])
        out.append((n, versioned, release))
    return out


def version_of(rel):
    """The top-level "version" of the checkout's file rel, or why there's none."""
    p = os.path.join(LAB, rel)
    if os.path.islink(p) or not os.path.isfile(p):
        return None, "missing"
    try:
        v = json.load(open(p, encoding="utf-8")).get("version")
    except (ValueError, AttributeError):
        return None, "not a JSON object"
    return (v, None) if isinstance(v, str) else (None, "no version")


def lines(version, commit, repo):
    """(the checklist's lines, whether every versioned file says version)."""
    from agentkit import listing
    w = listing.words()
    values = {"VERSION": version, "TAG": "v" + version, "COMMIT": commit, "REPO": repo, "SUMMARY": w["summary"],
              "DESCRIPTION": f"{w['description']} {w['needs']}"}
    parts = channel_parts()
    out, good = ["From each agent's channel (coding-agents/<name>/channel.py), in the registry's order.", "",
                 "Read from this repository (the files at the tag):"], True
    for _n, versioned, _r in parts:
        for f in versioned:
            got, why = version_of(f)
            if got == version:
                out.append(f"  ✓ {f} says {version}")
            else:
                good = False
                out.append(f"  ✗ {f} says {got if got else why}, not {version}: the channels that read it show another version")
    k = 0
    for _n, _v, release in parts:
        for r in release:
            k += 1
            out += ["", f"{k}. {fill(r['channel'], values)}"]
            if r.get("when"):
                out.append(f"   when: {fill(r['when'], values)}")
            out += [f"   {fill(s, values)}" for s in r.get("steps", [])]
            if r.get("check"):
                out += ["   check:"] + [f"     {fill(c, values)}" for c in r["check"]]
    return out, good


def main(argv):
    p = strictargs.expect(argv, ["VERSION COMMIT REPO"], prog="release-channels.py", usage=__doc__, defer=True)
    version, commit, repo = p.words
    bad = [w for w, ok in (("VERSION (X.Y.Z)", re.fullmatch(r"\d+\.\d+\.\d+", version)),
                           ("COMMIT (40 hex digits)", re.fullmatch(r"[0-9a-f]{40}", commit)),
                           ("REPO (owner/name)", re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo))) if not ok]
    if bad:
        print("release-channels.py: not a " + ", ".join(bad) + " (see --help)", file=sys.stderr)
        return 2
    strictargs.parsed("release-channels.py", p.info)
    try:
        out, good = lines(version, commit, repo)
    except ValueError as e:
        print(f"release-channels.py: {e}", file=sys.stderr)
        return 1
    print("\n".join(out))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
