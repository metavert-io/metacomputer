#!/usr/bin/env python3
"""Package metacomputer for OpenAI's plugin directory (ChatGPT and Codex): a skills-only plugin that needs this Mac,
as a ZIP to upload (nothing is uploaded or submitted here), or with --mcp the same plugin with metacomputer's MCP
server declared as a local (stdio) server, for publishers OpenAI has approved for local MCP servers.

    python3 scripts/build-openai-plugin.py [--mcp] [--version X.Y.Z] [--out FILE.zip]   # build it (default: results/)
    python3 scripts/build-openai-plugin.py --check [--mcp]                              # build in memory, check it

It is made from the same files as the plugin (plugin/, which scripts/sync-plugin.py keeps equal to the
repository's own files): the skills metacomputer and learn (plugin/skills/) and Cua Driver's pack
(plugin/.claude/skills/cua-driver/, its links to ../../../skills/metacomputer/ pointed at ../metacomputer/, as
agent-plugin/ has them), the icon, the license and the notices. The manifest is the OpenAI channel's (an agent's channel.py OPENAI)
with what the directory adds: a version (the release's: the release_file's, which scripts/release.sh sets), the
skills folder as one path, the icon under assets/, and "requires_local_executor": true, which makes the plugin
"Desktop only" (installed from the ChatGPT desktop app, used in threads that run on the Mac). No MCP server, hooks,
commands, launcher or scripts: the skills run the metacomputer installed on the Mac (~/.local/bin/metacomputer), and say
how to install it when it isn't.

The layout (one folder, metacomputer/, nothing beside it):
    .codex-plugin/plugin.json   skills/metacomputer/   skills/learn/   skills/cua-driver/   assets/icon.png
    LICENSE   THIRD_PARTY_NOTICES.md

The MCP variant (--mcp, metacomputer-VERSION-mcp.zip; the channel's OPENAI "mcp") adds two files and one manifest key:
.mcp.json, the server as a local stdio entry ({"type": "stdio", "command": "./bin/metacomputer", "args": ["mcp-lazy"],
"cwd": "."}), which the manifest names ("mcpServers": "./.mcp.json"); and bin/metacomputer, the package's own launcher,
agent-plugin's byte for byte, which runs the metacomputer installed on the Mac or says how to set it up. Its
description and long description say what it brings: the listing's words (coding-agents/listing.json) with the
variant's own lines (the channel's "words"). The skills-only ZIP stays what it was, byte for byte.

Its sources are regular files only: a skill folder, a file it takes, or a folder on their way that is a link is
refused (it would bring in what it points to). Entries are in a fixed order, dated 1980-01-01, with fixed modes (0644;
the launcher 0755, whatever the checkout's), so the same sources make the same ZIP. Stdlib only.

--check (tests/test_plugin.py runs it) checks what OpenAI's documentation says the directory refuses, as far as a
ZIP can show it (its pages "plugins/deploy/submission", "submission-errors", "desktop-only" and "build/plugins",
read 2026-11-29): the archive (a ZIP of at most 100 MB, 5,000 entries and 512 MiB unpacked, each entry at most 100
MiB, readable, unencrypted, stored or deflated; paths relative, with / only, no empty or .. segment, no outer
whitespace, at most 20 segments, unique, also after case and Unicode folding, none both a file and a folder); one
plugin folder with nothing beside it and one manifest in it; the manifest's fields (name, version, description,
author, homepage, keywords, the skills path, requires_local_executor, no apps, hooks or commands, nothing named
test_credentials, reviewer_instructions or clientSecret; the OpenAI extension's onboarding skill, review cases'
fields, countries and translations, when given) and the listing's (the names and descriptions with their
lengths and supported text, the category from the 13, capabilities, starter prompts, the four https listing URLs,
brand colors, the icons: ./ paths to files in the package, PNG, JPEG, WebP or SVG, at most 5 MiB, square, 48 to 4096
px); no .app.json and no hooks/; each skill an immediate child of skills/, not hidden, with a SKILL.md in UTF-8 whose
front matter has a name (unique, the folder's) and a description of at most 1,024 characters, a body, plugin:skill
names of at most 64 characters; and that every relative link in a skill's Markdown names a file in the package.
For --mcp, .mcp.json too: JSON with one server in mcpServers, a stdio entry whose command is a ./ path to the
package's executable launcher, whose cwd is ".", with no placeholders, URL, headers or environment, and the four
listing URLs given. Warnings (what the portal ignores or adjusts) are printed, and don't fail it. NOT_CHECKED lists
what it can't check; --check prints it.
"""
import argparse
import io
import json
import math
import os
import re
import stat
import struct
import sys
import unicodedata
import xml.etree.ElementTree as ET
import zipfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "scripts"))
ROOT = "metacomputer"
DRIVER_LINK, PACKAGE_DRIVER_LINK = "../../../skills/metacomputer/", "../metacomputer/"
DATE = (1980, 1, 1, 0, 0, 0)
MAX_ENTRIES, MAX_DESCRIPTION, MAX_SKILL_NAME, MAX_LABEL = 5000, 1024, 64, 30
LINK = re.compile(r"\]\(([^)\s#]+)(?:#[^)]*)?\)")
# The documented limits (submission-errors, "Final directory submission" and the error tables): the archive's
MAX_ZIP, MAX_MEMBER, MAX_UNPACKED, MAX_SEGMENTS = 100 * 1000 * 1000, 100 << 20, 512 << 20, 20
# ... the manifest's and the listing's
MAX_NAME, MAX_VERSION, MAX_AUTHOR, MAX_EMAIL, MAX_URL, MAX_LISTING_URL = 64, 64, 120, 320, 2048, 1024
MAX_LONG, MAX_DEVELOPER, MAX_CAPABILITIES, MAX_CAPABILITY, MAX_PROMPTS, MAX_PROMPT, MAX_KEYWORDS = (
    4000, 80, 20, 120, 3, 128, 25)
MAX_IMAGE, MIN_ICON, MAX_ICON = 5 << 20, 48, 4096
CATEGORIES = ("Productivity", "Creativity", "Developer Tools", "Business & Operations", "Data & Analytics",
              "Communication", "Education & Research", "Security", "Finance", "Healthcare", "Travel", "Entertainment",
              "Other")
LISTING_URLS = ("websiteURL", "supportURL", "privacyPolicyURL", "termsOfServiceURL")
ICONS, DARK_ICONS = ("composerIcon", "logo"), ("composerIconDark", "logoDark")
# Manifests the portal reads besides the one this package has: one of them in it would be read instead, or as well
OTHER_MANIFESTS = ("plugin.json", ".agent-plugin/plugin.json", ".claude-plugin/plugin.json")
FORBIDDEN_KEYS = ("test_credentials", "reviewer_instructions", "clientSecret")   # never in a package (credentials)
SEMVER = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                    r"(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?"
                    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
HTTPS = re.compile(r"https://([^/?#\s]+)([/?#][^\s]*)?")
# What --check can't see in a ZIP: the portal's own records and scans, and limits its documents don't give
NOT_CHECKED = (
    "whether the submitting organization is approved for local MCP servers (without it the portal drops the MCP "
    "configuration: mcp_configuration_excluded), and whether it takes skills-only uploads at the time",
    "the verified developer identity, the policy attestations and the developer name the portal sets from that identity",
    "the skills' safety and security scans, and the size limit of a skill's bundle (the error gives it, the docs don't)",
    "the path-length limit (not given), and that an image decodes in full (only its header is read)",
    "the front matter as YAML (read here by a line rule: top-level `key: value` lines)",
    "that the listing URLs answer and name the same publisher",
    "a name or version against the portal's existing plugin (plugin_name_mismatch, plugin_version_unchanged)",
    "the MCP review material, kept outside the package: five positive and three negative test cases, a demo "
    "recording, release notes, and the tool annotations a remote server needs",
    "how the ChatGPT desktop app starts the local server (OpenAI's coding CLI was tried by hand: see the docs)",
)


sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
import strictargs  # noqa: E402  (argparse that refuses what a command wouldn't use)


def _package():
    """The package's description, an agent's channel's OPENAI (coding-agents/<name>/channel.py): its manifest's path in
    the package and the channel file it's made from, its skills and its other files, (source, path in the package),
    and its MCP variant's ("mcp": the server's name, its arguments, its launcher (source, path), and "words", which
    makes its description and long description from the listing's words: called with sync-plugin's S)."""
    from agentkit import registry
    for n in registry.AGENTS:
        if registry.has(n, "channel.py") and getattr(registry.module(n, "channel"), "OPENAI", None):
            return registry.module(n, "channel").OPENAI
    raise SystemExit("build-openai-plugin: no agent's channel describes the package")


PACKAGE = _package()
SKILLS, FILES, MANIFEST = PACKAGE["skills"], PACKAGE["files"], PACKAGE["manifest"]
MCP = PACKAGE.get("mcp")


def sync_plugin():
    import importlib.util
    spec = importlib.util.spec_from_file_location("sync_plugin", os.path.join(LAB, "scripts", "sync-plugin.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def release_file():
    """The channel file that carries the release's version (an agent's manifest's "release_file")."""
    from agentkit import manifests
    return manifests.release_file()


def release_version():
    """The release's version: the one its channel file carries (an agent's manifest's "release_file"), which
    scripts/release.sh sets."""
    return json.load(open(os.path.join(LAB, release_file()), encoding="utf-8"))["version"]


def no_link(rel):
    """The repository's path rel (a skill folder, or a file the package takes) as an absolute path, refused when it or a
    folder on its way from the repository's root is a link (a linked skill folder or icon would bring in what it
    points to)."""
    p = LAB
    for part in rel.split("/"):
        p = os.path.join(p, part)
        if os.path.islink(p):
            raise SystemExit(f"build-openai-plugin: {os.path.relpath(p, LAB)} is a link; the package takes regular "
                             "files only")
    return p


def regular_file(rel):
    """The bytes of the repository's regular file rel (no_link; opened without following a link)."""
    path = no_link(rel)
    try:
        with open(path, "rb", opener=lambda f, flags: os.open(f, flags | os.O_NOFOLLOW)) as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise SystemExit(f"build-openai-plugin: {rel} isn't a regular file")
            return fh.read()
    except OSError as e:
        raise SystemExit(f"build-openai-plugin: {rel} can't be read ({e.strerror})") from None


def regular_files(src):
    """(relative name, absolute path) of every regular file under src, sorted; src a link, or a link anywhere under
    it, is refused."""
    if os.path.islink(src) or not os.path.isdir(src):
        raise SystemExit(f"build-openai-plugin: {os.path.relpath(src, LAB)} is a link or isn't a folder; the package "
                         "takes regular files only")
    out = []
    for d, dirs, names in os.walk(src):
        dirs.sort()
        for n in dirs + names:
            p = os.path.join(d, n)
            if os.path.islink(p):
                raise SystemExit(f"build-openai-plugin: {os.path.relpath(p, LAB)} is a link; the package takes regular "
                                 "files only")
        out += [(os.path.relpath(os.path.join(d, n), src), os.path.join(d, n)) for n in sorted(names) if n != ".DS_Store"]
    return out


def manifest(version, mcp=False):
    """The package's manifest (MANIFEST): the channel file it's made from (sync-plugin.py writes it) for the
    directory; with mcp, naming .mcp.json and with the MCP variant's description and long description."""
    d = json.loads(dict(sync_plugin().WRITTEN)[PACKAGE["from"]]())
    d["version"] = version
    d["skills"] = "./skills/"
    d["requires_local_executor"] = True
    d["interface"]["composerIcon"] = d["interface"]["logo"] = "./assets/icon.png"
    order = ["name", "version", "description", "author", "homepage", "repository", "license", "keywords", "skills",
             "requires_local_executor", "interface"]
    if mcp:
        d["mcpServers"] = "./" + MCP["config"]
        sync = sync_plugin()
        d["description"], d["interface"]["longDescription"] = MCP["words"](sync.S)
        order.insert(order.index("skills") + 1, "mcpServers")
    return (json.dumps({k: d[k] for k in order}, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def mcp_config():
    """.mcp.json: metacomputer's MCP server as one local stdio entry, the package's launcher run in its own folder."""
    d = {"mcpServers": {MCP["server"]: {"type": "stdio", "command": "./" + MCP["launcher"][1], "args": list(MCP["args"]),
                                        "cwd": "."}}}
    return (json.dumps(d, indent=2) + "\n").encode("utf-8")


def contents(version, mcp=False):
    """[(path in the package, bytes, mode)] in order: the manifest, the skills, the other files; with mcp, .mcp.json
    after the manifest and the launcher last."""
    out = [(MANIFEST, manifest(version, mcp), 0o644)]
    if mcp:
        out.append((MCP["config"], mcp_config(), 0o644))
    for src_rel, dst_rel in SKILLS:
        for rel, path in regular_files(no_link(src_rel)):
            data = regular_file(os.path.relpath(path, LAB))
            if rel.endswith(".md") and dst_rel == "skills/cua-driver":
                data = data.replace(DRIVER_LINK.encode(), PACKAGE_DRIVER_LINK.encode())
            out.append((f"{dst_rel}/{rel}", data, 0o644))
    for src_rel, dst_rel in FILES:
        out.append((dst_rel, regular_file(src_rel), 0o644))
    if mcp:
        src_rel, dst_rel = MCP["launcher"]
        out.append((dst_rel, regular_file(src_rel), 0o755))
    return out


def build(version, mcp=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data, mode in contents(version, mcp):
            info = zipfile.ZipInfo(f"{ROOT}/{name}", DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100000 | mode) << 16
            info.create_system = 3
            z.writestr(info, data)
    return buf.getvalue()


def front_matter(text):
    """(dict of its top-level keys -> raw values, body) of a SKILL.md, or (None, text) when it has none."""
    if not text.startswith("---\n"):
        return None, text
    end = text.find("\n---", 4)
    if end < 0:
        return None, text
    keys = {}
    for line in text[4:end].splitlines():
        m = re.match(r"^([A-Za-z][\w-]*):\s?(.*)$", line)
        if m:
            keys[m.group(1)] = m.group(2)
    return keys, text[end + 4:].lstrip("\n")


def scalar(v):
    v = v.strip()
    if v.startswith('"'):
        return json.loads(v)
    return v.strip("'")


def png_size(data):
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        return None
    return struct.unpack(">II", data[16:24])


def jpeg_size(data):
    """(width, height) from a JPEG's first frame header, or None. A marker may follow any number of 0xFF fill bytes."""
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            return None
        while i + 1 < len(data) and data[i + 1] == 0xFF:      # fill bytes before the marker
            i += 1
        if i + 9 >= len(data):
            return None
        marker = data[i + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        size = struct.unpack(">H", data[i + 2:i + 4])[0]
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            h, w = struct.unpack(">HH", data[i + 5:i + 9])
            return w, h
        i += 2 + size
    return None


def webp_size(data):
    """(width, height) from a WebP's first chunk (VP8X, VP8 or VP8L), or None."""
    chunk = data[12:16]
    if chunk == b"VP8X" and len(data) >= 30:
        return 1 + int.from_bytes(data[24:27], "little"), 1 + int.from_bytes(data[27:30], "little")
    if chunk == b"VP8 " and len(data) >= 30 and data[23:26] == b"\x9d\x01\x2a":
        w, h = struct.unpack("<HH", data[26:30])
        return w & 0x3FFF, h & 0x3FFF
    if chunk == b"VP8L" and len(data) >= 25 and data[20] == 0x2F:
        b = int.from_bytes(data[21:25], "little")
        return (b & 0x3FFF) + 1, ((b >> 14) & 0x3FFF) + 1
    return None


def svg_size(data):
    """(width, height) of an SVG, or a problem (str): its width and height when it gives both (plain numbers, no units
    or percentages: the size it's drawn at, whatever its viewBox), else its numeric viewBox's."""
    try:
        root = ET.fromstring(data.decode("utf-8"))
    except (UnicodeDecodeError, ET.ParseError):
        return "isn't valid UTF-8 XML"
    if root.tag.rsplit("}", 1)[-1] != "svg":
        return "doesn't have <svg> as its root"
    num = re.compile(r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
    box = re.split(r"[\s,]+", (root.get("viewBox") or "").strip())
    if root.get("width") is not None and root.get("height") is not None:
        if not (num.fullmatch(root.get("width").strip()) and num.fullmatch(root.get("height").strip())):
            return "has dimensions that aren't plain numbers (no units or percentages)"
        w, h = float(root.get("width")), float(root.get("height"))
    elif len(box) == 4 and all(num.fullmatch(x) for x in box):
        w, h = float(box[2]), float(box[3])
    else:
        return "has no numeric viewBox, or width and height"
    if not (math.isfinite(w) and math.isfinite(h) and w > 0 and h > 0):
        return "has dimensions that aren't positive finite numbers"
    return w, h


def image_problem(name, data):
    """What's wrong with a listing image (its path name, its bytes) by the documented rules, or None."""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if len(data) > MAX_IMAGE:
        return "is larger than 5 MiB"
    if ext not in ("png", "jpg", "jpeg", "webp", "svg"):
        return "isn't a .png, .jpg, .jpeg, .webp or .svg file"
    if ext == "svg":
        size = svg_size(data)
        if isinstance(size, str):
            return size
        w, h = size
    else:
        kind = ("png" if data[:8] == b"\x89PNG\r\n\x1a\n" else "jpeg" if data[:3] == b"\xff\xd8\xff"
                else "webp" if data[:4] == b"RIFF" and data[8:12] == b"WEBP" else None)
        if kind != {"jpg": "jpeg"}.get(ext, ext):
            return "isn't the format its extension names"
        size = {"png": png_size, "jpeg": jpeg_size, "webp": webp_size}[kind](data)
        if not size:
            return "has a header that can't be read"
        w, h = size
    if w != h:
        return "isn't square"
    if w < MIN_ICON:
        return "is smaller than 48 px"
    if w > MAX_ICON:
        return "is larger than 4096 px"
    return None


def bad_text(v, lines=False):
    """Whether a text holds what the directory doesn't support: control characters (a line break only where lines are
    allowed), Unicode line or paragraph separators, invisible formatting characters."""
    return any(not (lines and ch == "\n") and unicodedata.category(ch) in ("Cc", "Zl", "Zp", "Cf") for ch in v)


def text_problem(v, limit, lines=False, required=True):
    """What's wrong with a listing text (a string of at most limit characters, more than whitespace, of supported
    text, one line unless lines), or None."""
    if v is None and not required:
        return None
    if not isinstance(v, str):
        return "isn't a string" if v is not None else "is missing"
    if not v.strip():
        return "is empty"
    if len(v) > limit:
        return f"is longer than {limit:,} characters"
    if not lines and "\n" in v:
        return "isn't one line"
    if bad_text(v, lines):
        return "holds characters the directory doesn't support (control or invisible formatting characters)"
    return None


def url_problem(v, limit):
    """What's wrong with an https URL (with a host, no credentials or whitespace, at most limit characters), or None."""
    if not isinstance(v, str) or not v:
        return "isn't a URL"
    m = HTTPS.fullmatch(v)
    if not m:
        return "isn't an https URL"
    if "@" in m.group(1) or not m.group(1).split(":")[0]:
        return "has credentials in it, or no host"
    if len(v) > limit:
        return f"is longer than {limit:,} characters"
    if bad_text(v):
        return "holds unsupported characters"
    return None


def contrast(hex1, hex2):
    def lum(h):
        rgb = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
    a, b = sorted((lum(hex1), lum(hex2)), reverse=True)
    return (a + 0.05) / (b + 0.05)


def asset_problem(p, files):
    """What's wrong with an asset path from the listing (./ and inside the package, a file in it), or None."""
    if not isinstance(p, str) or not p:
        return "isn't a path"
    if p != p.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in p):
        return "has outer whitespace or a control character"
    if not p.startswith("./"):
        return "doesn't start with ./"
    rel = p[2:]
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel) or ".." in rel.split("/") or "\\" in rel:
        return "leaves the package"
    if rel not in files:
        return "isn't a file in the package"
    return None


def keys_named(value, names, where=""):
    """Every path (a.b.c) in a JSON value where a key in names appears."""
    out = []
    if isinstance(value, dict):
        for k, v in value.items():
            here = f"{where}.{k}" if where else k
            if k in names:
                out.append(here)
            out += keys_named(v, names, here)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out += keys_named(v, names, f"{where}[{i}]")
    return out


def extension_problems(openai, files, out):
    """The OpenAI extension's fields, when given (out gets each problem): review (an object: its test_cases an object or
    null, each side a list of cases with their fields; commerce true or false), onboardingSkill (a skill in the
    package), publication (an object: countries uppercase codes; translations an object or null, each locale's an
    object with a one-line subtitle of at most 30 characters and a description of at most 4,000)."""
    review = openai.get("review")
    if review is not None and not isinstance(review, dict):
        out.append("review isn't an object")
    elif isinstance(review, dict):
        cases = review.get("test_cases")
        if cases is not None and not isinstance(cases, dict):
            out.append("review.test_cases isn't an object")
        elif isinstance(cases, dict):
            for side in ("positive", "negative"):
                listed = cases.get(side)
                if listed is None:
                    continue
                if not isinstance(listed, list):
                    out.append(f"review.test_cases.{side} isn't a list")
                    continue
                need = ("description", "prompt") + (("tools_triggered", "expected_behavior") if side == "positive" else ())
                for j, case in enumerate(listed):
                    if not isinstance(case, dict) or any(not isinstance(case.get(f), str) or not case[f].strip()
                                                         for f in need):
                        out.append(f"review test case {side}[{j}] lacks one of {', '.join(need)}")
        if "commerce" in review and not isinstance(review["commerce"], bool):
            out.append("review.commerce isn't true or false")
    onboarding = openai.get("onboardingSkill")
    if onboarding is not None and not (isinstance(onboarding, str) and re.fullmatch(r"\./skills/[^/]+/SKILL\.md", onboarding)
                                       and onboarding[2:] in files):
        out.append("onboardingSkill isn't ./skills/<skill>/SKILL.md of a skill in the package")
    pub = openai.get("publication")
    if pub is not None and not isinstance(pub, dict):
        out.append("publication isn't an object")
        return
    pub = pub or {}
    countries = pub.get("countries")
    if countries is not None and not (isinstance(countries, list)
                                      and all(isinstance(c, str) and re.fullmatch(r"[A-Z]{2}", c) for c in countries)):
        out.append("publication.countries isn't a list of uppercase country codes")
    translations = pub.get("translations")
    if translations is not None and not isinstance(translations, dict):
        out.append("publication.translations isn't an object")
        return
    for loc, tr in (translations or {}).items():
        if not loc.strip() or not isinstance(tr, dict):
            out.append(f"publication.translations.{loc!r} isn't a locale with an object")
        elif (text_problem(tr.get("subtitle"), MAX_LABEL, required=False)
              or text_problem(tr.get("description"), MAX_LONG, lines=True, required=False)):
            out.append(f"publication.translations.{loc}: a subtitle that isn't one line of at most 30 characters, a "
                       "description over 4,000, or unsupported text")


def findings(zbytes, mcp=False):
    """(problems, warnings) of this ZIP by what OpenAI's directory is documented to refuse (problems) or ignore and
    adjust (warnings), and links that lead nowhere; with mcp, as the MCP variant: [str], [str] (empty: none)."""
    out, warn = [], []
    if not zbytes:
        return ["the archive is empty"], warn
    if len(zbytes) > MAX_ZIP:
        out.append("larger than 100 MB")
    try:
        z = zipfile.ZipFile(io.BytesIO(zbytes))
        infos = z.infolist()
    except (zipfile.BadZipFile, OSError, ValueError):
        return ["not a readable ZIP"], warn
    if not infos:
        return ["the archive is empty"], warn
    if len(infos) > MAX_ENTRIES:
        out.append(f"more than {MAX_ENTRIES} entries")
    if sum(i.file_size for i in infos) > MAX_UNPACKED:
        return out + ["more than 512 MiB unpacked (nothing in it was read)"], warn
    names = [i.filename for i in infos]
    tops = {n.split("/", 1)[0] for n in names}
    if tops != {ROOT}:
        out.append(f"not one top-level folder: {sorted(tops)}")
    seen, folded = set(), {}
    for n in names:
        if n in seen:
            out.append(f"an entry twice: {n}")
        seen.add(n)
        k = unicodedata.normalize("NFKC", n).casefold()
        if k in folded and folded[k] != n:
            out.append(f"two entries that are one after case and Unicode folding: {folded[k]}, {n}")
        folded.setdefault(k, n)
    files, modes = {}, {}
    for i in infos:
        n = i.filename
        segs = n.split("/")
        if (not n or n != n.strip() or n.startswith("/") or "\\" in n or ".." in segs or "" in segs[:-1]
                or re.match(r"^[A-Za-z]:", n) or len(segs) > MAX_SEGMENTS):
            out.append(f"a path that leaves the package, is malformed or is too deep: {n!r}")
        kind = (i.external_attr >> 16) & 0o170000
        if kind not in (0, 0o100000) or n.endswith("/"):
            out.append(f"not a regular file: {n}")
            continue
        if i.flag_bits & 0x1 or i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            out.append(f"encrypted, or compressed in a way the directory doesn't read: {n}")
            continue
        if i.file_size > MAX_MEMBER:
            out.append(f"an entry over 100 MiB: {n} (not read)")
            continue
        try:
            data = z.read(i)
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
            out.append(f"an entry that can't be read: {n}")
            continue
        rel = n.split("/", 1)[1] if "/" in n else ""
        files[rel] = data
        modes[rel] = (i.external_attr >> 16) & 0o7777
    for rel in files:
        parts = rel.split("/")
        clash = next(("/".join(parts[:j]) for j in range(1, len(parts)) if "/".join(parts[:j]) in files), None)
        if clash:
            out.append(f"a path that is a file and a folder: {clash}")
    for other in OTHER_MANIFESTS:
        if other in files:
            out.append(f"a second manifest, {other} (the package has one: {MANIFEST})")
    try:
        m = json.loads(files[MANIFEST].decode("utf-8"))
    except (KeyError, ValueError, UnicodeDecodeError):
        return out + [f"no readable {MANIFEST}"], warn
    if not isinstance(m, dict):
        return out + [f"{MANIFEST} isn't a JSON object"], warn
    # The manifest: identity and components
    name = m.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):
        out.append("the plugin's name isn't 1-64 letters, digits, - or _")
    elif not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
        out.append("the plugin's name isn't lowercase letters, digits and single hyphens (as a submitted one must be)")
    if "id" in m and (not isinstance(m["id"], str) or not m["id"]):
        out.append("id isn't a non-empty string")
    version = m.get("version")
    if not isinstance(version, str) or not SEMVER.fullmatch(version) or len(version) > MAX_VERSION:
        out.append("no semantic version (of at most 64 characters)")
    p = text_problem(m.get("description"), MAX_DESCRIPTION, lines=True)
    if p:
        out.append(f"the plugin's description {p} (at most 1,024 characters)")
    author = m.get("author")
    if not isinstance(author, dict):
        out.append("author isn't an object with a name")
    else:
        p = text_problem(author.get("name"), MAX_AUTHOR)
        if p:
            out.append(f"author.name {p}")
        p = text_problem(author.get("email"), MAX_EMAIL, required=False)
        if p:
            out.append(f"author.email {p}")
        if "url" in author:
            p = url_problem(author["url"], MAX_URL)
            if p:
                out.append(f"author.url {p}")
    if "homepage" in m:
        p = url_problem(m["homepage"], MAX_URL)
        if p:
            out.append(f"homepage {p}")
    kw = m.get("keywords", [])
    if not isinstance(kw, list) or not all(isinstance(k, str) and k.strip() for k in kw) or len(kw) > MAX_KEYWORDS:
        out.append(f"keywords isn't a list of at most {MAX_KEYWORDS} words")
    if m.get("requires_local_executor") is not True:
        out.append("requires_local_executor isn't true")
    if m.get("skills") != "./skills/":
        out.append("skills isn't ./skills/")
    for k in ("mcpServers", "apps", "hooks", "commands"):
        if k in m and not (mcp and k == "mcpServers"):
            out.append(f"the manifest declares {k} (a skills-only package doesn't)" if k == "mcpServers"
                       else f"the manifest declares {k} (the directory takes no apps or hooks, and this package no "
                            "commands)")
    if ".app.json" in files:
        out.append("an .app.json (the directory takes no apps)")
    if any(f.startswith("hooks/") for f in files):
        out.append("a hooks/ folder (the directory takes no lifecycle hooks; hooks/hooks.json is read by default)")
    ext = m.get("extensions")
    if ext is not None and not (isinstance(ext, dict) and isinstance(ext.get("com.openai", {}), dict)):
        out.append("extensions (and its com.openai) isn't an object")
    for where in keys_named(m, FORBIDDEN_KEYS):
        out.append(f"the manifest holds {where} (credentials and reviewer instructions go in the portal, never the "
                   "package)")
    openai = ext.get("com.openai") if isinstance(ext, dict) else None
    if isinstance(openai, dict):
        extension_problems(openai, files, out)
    # The listing
    it = m.get("interface")
    if not isinstance(it, dict):
        return out + ["interface isn't an object"], warn
    for k, limit, lines in (("displayName", MAX_LABEL, False), ("shortDescription", MAX_LABEL, False),
                            ("longDescription", MAX_LONG, True), ("developerName", MAX_DEVELOPER, False)):
        p = text_problem(it.get(k), limit, lines)
        if p:
            out.append(f"interface.{k} {p}")
    if it.get("category") not in CATEGORIES:
        out.append(f"interface.category isn't one of the directory's {len(CATEGORIES)}")
    caps = it.get("capabilities")
    if not isinstance(caps, list) or len(caps) > MAX_CAPABILITIES or any(text_problem(c, MAX_CAPABILITY) for c in caps):
        out.append(f"interface.capabilities isn't a list of at most {MAX_CAPABILITIES} one-line texts of at most "
                   f"{MAX_CAPABILITY} characters")
    prompts = it.get("defaultPrompt")
    if prompts is not None:
        prompts = [prompts] if isinstance(prompts, str) else prompts
        norm = [re.sub(r"\s+", " ", unicodedata.normalize("NFKC", x)).strip().casefold() for x in prompts
                if isinstance(x, str)] if isinstance(prompts, list) else []
        if (not isinstance(prompts, list) or len(prompts) > MAX_PROMPTS or any(text_problem(x, MAX_PROMPT) for x in prompts)
                or len(set(norm)) != len(prompts) or any(re.search(r"(?:^|\s)@\S", x) for x in norm)):
            out.append("interface.defaultPrompt isn't at most 3 different one-line prompts of at most 128 characters "
                       "with no @mention")
    for k in LISTING_URLS:
        if k in it:
            p = url_problem(it[k], MAX_LISTING_URL)
            if p:
                out.append(f"interface.{k} {p}")
        elif mcp:
            out.append(f"interface.{k} is missing (a plugin with an MCP server needs all four listing URLs)")
    for k, against in (("brandColor", "#FFFFFF"), ("brandColorDark", "#212121")):
        if k in it:
            v = it[k]
            if not isinstance(v, str) or not re.fullmatch(r"#[0-9A-Fa-f]{6}", v):
                out.append(f"interface.{k} isn't a six-digit hex color")
            elif contrast(v, against) < 2:
                out.append(f"interface.{k} has less than 2:1 contrast against {against}")
    for k in ICONS + DARK_ICONS:
        if k not in it and k in DARK_ICONS:
            continue
        p = asset_problem(it.get(k), files) if k in it else "is missing"
        if not p:
            p = image_problem(it[k], files[it[k][2:]])
        if p:
            out.append(f"interface.{k} {p}")
    # The skills
    skills = sorted({n.split("/")[1] for n in files if n.startswith("skills/") and n.count("/") >= 2})
    if not skills and not mcp:
        out.append("no skill")
    for n in files:
        if n.startswith("skills/") and n.count("/") == 1:
            warn.append(f"{n} is directly under skills/ (not imported: a skill is a folder with a SKILL.md)")
        if n.startswith("skills/") and n.endswith("/SKILL.md") and n.count("/") > 2:
            out.append(f"{n}: a skill nested below another (each is an immediate child of skills/)")
        if re.fullmatch(r"skills/[^/]+/agents/openai\.yaml", n):
            out.append(f"{n}: a skill's own interface, which this check can't read (no YAML reader)")
    seen_names = {}
    for s in skills:
        if s.startswith("."):
            out.append(f"a hidden skill folder: {s}")
        text = files.get(f"skills/{s}/SKILL.md")
        if text is None:
            out.append(f"skills/{s} has no SKILL.md")
            continue
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            out.append(f"skills/{s}/SKILL.md isn't UTF-8")
            continue
        fm, body = front_matter(text)
        if fm is None:
            out.append(f"skills/{s}/SKILL.md has no front matter")
            continue
        try:
            name, desc = scalar(fm.get("name", "")), scalar(fm.get("description", ""))
        except ValueError:
            out.append(f"skills/{s}/SKILL.md: its name or description can't be read")
            continue
        if name != s:
            out.append(f"skills/{s}/SKILL.md is named {name!r}, not its folder's name")
        if name in seen_names:
            out.append(f"skills/{s}: its name is skills/{seen_names[name]}'s too")
        seen_names.setdefault(name, s)
        if not desc or len(desc) > MAX_DESCRIPTION:
            out.append(f"skills/{s}: its description is empty or longer than 1,024 characters ({len(desc)})")
        if bad_text(name) or bad_text(desc):
            out.append(f"skills/{s}: its name or description holds characters the directory doesn't support")
        if len(f"{m.get('name')}:{name}") > MAX_SKILL_NAME:
            out.append(f"skills/{s}: plugin:skill is longer than {MAX_SKILL_NAME} characters")
        if not body.strip():
            out.append(f"skills/{s}/SKILL.md has no body")
        if desc != re.sub(r"\s+", " ", desc).strip() or name != name.strip():
            warn.append(f"skills/{s}: its name or description has whitespace the portal trims or collapses")
        if "metadata" in fm:
            warn.append(f"skills/{s}/SKILL.md: its front matter's metadata configures nothing in the directory "
                        "(skill_metadata_ignored)")
    for n, data in files.items():
        if not (n.startswith("skills/") and n.endswith(".md")):
            continue
        for target in LINK.findall(data.decode("utf-8", "replace")):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("<"):
                continue
            path = os.path.normpath(os.path.join(os.path.dirname(n), target))
            if path.startswith("..") or not (path in files or any(f.startswith(path.rstrip("/") + "/") for f in files)):
                out.append(f"{n}: a link to {target} leads to nothing in the package")
    # The MCP server, and the entries' modes
    launchers = set()
    if not mcp:
        for n in ("mcp.json", ".mcp.json"):
            if n in files:
                out.append(f"an {n} in a skills-only package")
    else:
        # the package's launcher (the spec's) at 0755 even when .mcp.json can't be read, and any command it declares
        launchers = {MCP["launcher"][1]} | mcp_problems(m, files, modes, out)
    for n, mode in modes.items():
        if mode != (0o755 if n in launchers else 0o644):
            out.append(f"{n}: its mode is {mode:o}, not {'755' if n in launchers else '644'}")
    return out, warn


def mcp_problems(m, files, modes, out):
    """The MCP variant's rules (out gets each problem): the manifest names .mcp.json; it's JSON with one server in
    mcpServers, a local stdio entry whose command is a ./ path to an executable script in the package and whose cwd is
    "." (no placeholders: they aren't expanded in this file), with no URL, headers, environment or other settings.
    Returns the commands' paths in the package (their mode is 0755)."""
    cfg = "./" + MCP["config"]
    if m.get("mcpServers") != cfg:
        out.append(f"the manifest's mcpServers isn't {cfg}")
    if "mcp.json" in files:
        out.append("a root mcp.json (a portable package's; this one declares .mcp.json)")
    try:
        d = json.loads(files[MCP["config"]].decode("utf-8"))
    except KeyError:
        out.append(f"no {MCP['config']}")
        return set()
    except (ValueError, UnicodeDecodeError):
        out.append(f"{MCP['config']} isn't JSON in UTF-8")
        return set()
    servers = d.get("mcpServers") if isinstance(d, dict) else None
    if not isinstance(servers, dict) or not servers:
        out.append(f"{MCP['config']} has no mcpServers object with a server in it")
        return set()
    if len(servers) != 1:
        out.append(f"{MCP['config']} declares {len(servers)} servers (a plugin connects one)")
    for where in keys_named(d, FORBIDDEN_KEYS):
        out.append(f"{MCP['config']} holds {where} (secrets go in the portal, never the package)")
    launchers = set()
    for name, entry in servers.items():
        if not name.strip() or not isinstance(entry, dict):
            out.append(f"{MCP['config']}: a server with an empty name or an entry that isn't an object")
            continue
        extra = sorted(set(entry) - {"type", "command", "args", "cwd"})
        if extra:
            out.append(f"{MCP['config']}: server {name} has {', '.join(extra)} (a local stdio entry here takes type, "
                       "command, args and cwd only: no URL, headers, environment or keys)")
        if entry.get("type", "stdio") != "stdio":
            out.append(f"{MCP['config']}: server {name} isn't a stdio server")
        if "${" in json.dumps(entry):
            out.append(f"{MCP['config']}: server {name} has a ${{...}} placeholder (not expanded in this file)")
        args = entry.get("args", [])
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            out.append(f"{MCP['config']}: server {name}'s args isn't a list of strings")
        if entry.get("cwd") != ".":
            out.append(f"{MCP['config']}: server {name}'s cwd isn't \".\" (the plugin's folder)")
        cmd = entry.get("command")
        rel = cmd[2:] if isinstance(cmd, str) and cmd.startswith("./") else None
        if rel is None or not rel or ".." in rel.split("/") or "\\" in rel or rel.startswith("/"):
            out.append(f"{MCP['config']}: server {name}'s command isn't a ./ path inside the package")
        elif rel not in files:
            out.append(f"{MCP['config']}: server {name}'s command {cmd} isn't a file in the package")
        else:
            launchers.add(rel)
            if not files[rel].startswith(b"#!"):
                out.append(f"{cmd} isn't a script (no #! line)")
    return launchers


def problems(zbytes, mcp=False):
    """What OpenAI's directory is documented to refuse in this ZIP, and links that lead nowhere: [str] (empty: none)."""
    return findings(zbytes, mcp)[0]


def main(argv):
    ap = strictargs.Parser(description="Package metacomputer's skills for OpenAI's plugin directory.")
    ap.add_argument("--mcp", action="store_true", help="the variant with metacomputer's MCP server, a local stdio "
                    "server (for publishers OpenAI approved for local MCP servers)")
    ap.add_argument("--version", default=None, help=f"the package's version (default: {release_file()}'s)")
    ap.add_argument("--out", default=None, help="the ZIP to write (default: results/openai-plugin/metacomputer-VERSION"
                                                ".zip, or metacomputer-VERSION-mcp.zip)")
    ap.add_argument("--check", action="store_true", help="build in memory and check it; write nothing")
    a = ap.parse_args(argv)
    if a.check and a.out:                   # --check writes nothing: an --out would be left unread
        ap.error("--check writes nothing: --out goes with a build")
    if a.mcp and not MCP:
        ap.error("no agent's channel describes the package's MCP variant")
    sync = sync_plugin()
    stale = sync.differences()
    for kind, d, _, _ in stale:
        if kind == "link":
            print(f"build-openai-plugin: {os.path.relpath(d, LAB)} is a link; the package takes regular files only",
                  file=sys.stderr)
    if any(kind != "link" for kind, _, _, _ in stale):
        print("build-openai-plugin: plugin/ isn't what the sources make; run python3 scripts/sync-plugin.py first",
              file=sys.stderr)
    if stale:
        return 1
    version = a.version or release_version()
    data = build(version, a.mcp)
    found, warned = findings(data, a.mcp)
    for w in warned:
        print(f"build-openai-plugin: warning (the portal ignores or adjusts this; it doesn't block): {w}", file=sys.stderr)
    if found:
        for p in found:
            print(f"build-openai-plugin: {p}", file=sys.stderr)
        return 1
    what = "the OpenAI MCP package" if a.mcp else "the OpenAI package"
    if a.check:
        print(f"{what} ({len(zipfile.ZipFile(io.BytesIO(data)).infolist())} files, {len(data) // 1024} KB, "
              f"version {version}) builds and passes its checks")
        print("not checked here: " + "; ".join(NOT_CHECKED))
        return 0
    out = a.out or os.path.join(LAB, "results", "openai-plugin", f"metacomputer-{version}{'-mcp' if a.mcp else ''}.zip")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    tmp = out + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, out)
    print(f"wrote {out} ({len(data) // 1024} KB, version {version}); upload it in OpenAI's plugin portal yourself")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
