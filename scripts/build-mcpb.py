#!/usr/bin/env python3
"""Package metacomputer as an MCP Bundle (a .mcpb: https://github.com/modelcontextprotocol/mcpb, manifest 0.3), for
hosts that install bundles: one click from a GitHub release, the official MCP Registry's mcpb package, and apps that
import bundles. Nothing is uploaded or submitted here.

    python3 scripts/build-mcpb.py [--version X.Y.Z] [--out FILE.mcpb]   # build it (default: results/mcpb/)
    python3 scripts/build-mcpb.py --check                               # build in memory, check, write nothing

The bundle is a ZIP of four files, described by an agent's channel (its channel.py MCPB): manifest.json (written here,
from the listing's words, coding-agents/listing.json, with the channel's own lines, and the plugin's listing fields), the channel's small Node entry (server/index.cjs, which runs
the metacomputer installed on the Mac, or says how to set it up), the icon and the license. It carries no VM, settings,
keys or third-party files. The version is the release's (an agent's manifest's "release_file", which
scripts/release.sh sets), unless --version names another.

It is reproducible: entries stored (no compression, whose bytes would depend on the zlib build), sorted, dated
1980-01-01, with fixed modes and nothing else that varies, so the same sources make the same bytes on any Mac or
runner (scripts/release.sh pins its SHA-256 in server.json, and the registry workflow rebuilds it to compare). Its
sources are regular files only: one that is a link, or a folder on its way that is, is refused.

--check (tests/test_mcpb.py runs it) checks the manifest against a copy of the format's strict 0.3 schema (every key
known, with its type; required keys; enums and patterns) and the rules hosts apply that the schema doesn't: the entry
in the bundle at 0755, run as `node ${__dirname}/ENTRY`; MCOMP_HOST=no-shell in its environment; macOS only; a
square PNG icon of at least 256 px; https URLs; the install line in the long description; every optional setting
with a default (a host passes an unset one's placeholder through as text); the version the release's; and the
bundle's files byte for byte their sources, as exactly these entries. Every input (the files it packs, the
listing fields, the listing's words, the release file) is a regular file reached with no link on its way. Stdlib only.
"""
import io
import json
import os
import re
import stat
import struct
import sys
import zipfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
import strictargs  # noqa: E402  (argparse that refuses what a command wouldn't use)

DATE = (1980, 1, 1, 0, 0, 0)
MANIFEST = "manifest.json"
MAX_BYTES, MAX_SHORT, MIN_ICON = 5 << 20, 100, 256
VERSION = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?")


def _package():
    """The bundle's description, an agent's channel's MCPB (coding-agents/<name>/channel.py): its Node entry and other
    files, (source, path in the bundle); the environment its server gets; the install line; the manifest's maker."""
    from agentkit import registry
    for n in registry.AGENTS:
        if registry.has(n, "channel.py") and getattr(registry.module(n, "channel"), "MCPB", None):
            return registry.module(n, "channel").MCPB
    raise SystemExit("build-mcpb: no agent's channel describes the bundle")


PACKAGE = _package()
ENTRY_SRC, ENTRY = PACKAGE["entry"]


LISTING = "plugin/.claude-plugin/plugin.json"    # the plugin's listing fields, which every channel's manifest takes


def read_json(rel):
    """The repository's regular file rel (regular_file: no link on its way) as JSON."""
    try:
        return json.loads(regular_file(rel).decode("utf-8"))
    except ValueError as e:
        raise SystemExit(f"build-mcpb: {rel} isn't JSON ({e})") from None


def listing_words():
    """The listing's words (coding-agents/listing.json, checked by lib/agentkit/listing.py), read as every other input
    is."""
    from agentkit import listing
    try:
        return listing.load(read=lambda rel: listing.read_regular(rel, LAB))
    except ValueError as e:
        raise SystemExit(f"build-mcpb: {e}") from None


def inputs():
    """What the channel's manifest is made from, each read with the regular-file, no-link rule: the plugin's listing
    fields and the listing's words."""
    import types
    return types.SimpleNamespace(LAB=LAB, listing=lambda: read_json(LISTING), words=listing_words)


def release_version():
    """The release's version: the one its channel file carries (an agent's manifest's "release_file")."""
    from agentkit import manifests
    return read_json(manifests.release_file())["version"]


def regular_file(rel):
    """The bytes of the repository's regular file rel, refused when it or a folder on its way is a link."""
    p = LAB
    for part in rel.split("/"):
        p = os.path.join(p, part)
        if os.path.islink(p):
            raise SystemExit(f"build-mcpb: {os.path.relpath(p, LAB)} is a link; the bundle takes regular files only")
    try:
        with open(p, "rb", opener=lambda f, flags: os.open(f, flags | os.O_NOFOLLOW)) as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise SystemExit(f"build-mcpb: {rel} isn't a regular file")
            return fh.read()
    except OSError as e:
        raise SystemExit(f"build-mcpb: {rel} can't be read ({e.strerror})") from None


def manifest(version):
    """manifest.json's bytes: the channel's manifest for VERSION (its keys in their order), as JSON."""
    d = PACKAGE["manifest"](inputs(), version)
    return (json.dumps(d, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def contents(version):
    """{path in the bundle: (bytes, mode)}: the manifest, the Node entry (0755) and the channel's other files."""
    out = {MANIFEST: (manifest(version), 0o644), ENTRY: (regular_file(ENTRY_SRC), 0o755)}
    for src, dst in PACKAGE["files"]:
        out[dst] = (regular_file(src), 0o644)
    return out


def build(version):
    """The bundle's bytes: every entry stored, in sorted order, dated 1980-01-01, a regular file of its mode."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name, (data, mode) in sorted(contents(version).items()):
            info = zipfile.ZipInfo(name, DATE)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | mode) << 16
            z.writestr(info, data)
    return buf.getvalue()


# --- the format's strict 0.3 schema (mcpb-manifest-v0.3.schema.json in @anthropic-ai/mcpb 2.1.2), mirrored -----------
# A spec is a type (str, bool, NUMBER, ANY, URI), [spec] (a list of those), {key: spec} (an object with no other key),
# (object spec, required keys), or EACH(spec) (an object whose every value is spec). Enums and patterns are below.
NUMBER, ANY, URI = "number", "any", "uri"


class EACH:
    def __init__(self, spec):
        self.spec = spec


ARGS, ENV = [str], EACH(str)
MCP_CONFIG = ({"command": str, "args": ARGS, "env": ENV,
               "platform_overrides": EACH({"command": str, "args": ARGS, "env": ENV})}, ["command"])
SCHEMA = ({
    "$schema": str, "dxt_version": str, "manifest_version": str, "name": str, "display_name": str, "version": str,
    "description": str, "long_description": str,
    "author": ({"name": str, "email": str, "url": URI}, ["name"]),
    "repository": ({"type": str, "url": URI}, ["type", "url"]),
    "homepage": URI, "documentation": URI, "support": URI, "icon": str,
    "icons": [({"src": str, "size": str, "theme": str}, ["src", "size"])],
    "screenshots": [str],
    "localization": ({"resources": str, "default_locale": str}, ["resources", "default_locale"]),
    "server": ({"type": str, "entry_point": str, "mcp_config": MCP_CONFIG}, ["type", "entry_point", "mcp_config"]),
    "tools": [({"name": str, "description": str}, ["name"])],
    "tools_generated": bool,
    "prompts": [({"name": str, "description": str, "arguments": [str], "text": str}, ["name", "text"])],
    "prompts_generated": bool,
    "keywords": [str], "license": str, "privacy_policies": [URI],
    "compatibility": ({"claude_desktop": str, "platforms": [str], "runtimes": ({"python": str, "node": str}, [])}, []),
    "user_config": EACH(({"type": str, "title": str, "description": str, "required": bool, "default": ANY,
                          "multiple": bool, "sensitive": bool, "min": NUMBER, "max": NUMBER},
                         ["type", "title", "description"])),
    "_meta": EACH(EACH(ANY)),
}, ["name", "version", "description", "author", "server"])
ENUMS = {"manifest_version": ("0.3",), "dxt_version": ("0.3",), "server.type": ("python", "node", "binary"),
         "compatibility.platforms[]": ("darwin", "win32", "linux"),
         "user_config.*.type": ("string", "number", "boolean", "directory", "file")}
PATTERNS = {"icons[].size": r"\d+x\d+", "localization.default_locale": r"[A-Za-z0-9]{2,8}(?:-[A-Za-z0-9]{1,8})*"}


def schema_problems(v, spec, where=""):
    """What in v doesn't fit spec (the mirrored schema), each with its place: [str]."""
    out = []
    here = where or "the manifest"
    if isinstance(spec, tuple):
        fields, required = spec
        if not isinstance(v, dict):
            return [f"{here} isn't an object"]
        out += [f"{here}: an unknown key {k!r} (the 0.3 schema takes no other)" for k in v if k not in fields]
        out += [f"{here}: {k!r} is missing" for k in required if k not in v]
        for k, sub in fields.items():
            if k in v:
                out += schema_problems(v[k], sub, f"{where}.{k}" if where else k)
    elif isinstance(spec, dict):
        return schema_problems(v, (spec, []), where)
    elif isinstance(spec, EACH):
        if not isinstance(v, dict):
            return [f"{here} isn't an object"]
        for k, x in v.items():
            out += schema_problems(x, spec.spec, f"{where}.{k}")
    elif isinstance(spec, list):
        if not isinstance(v, list):
            return [f"{here} isn't a list"]
        for x in v:
            out += schema_problems(x, spec[0], where + "[]")
    elif spec is str and not isinstance(v, str):
        out.append(f"{here} isn't a string")
    elif spec is bool and not isinstance(v, bool):
        out.append(f"{here} isn't true or false")
    elif spec == NUMBER and (isinstance(v, bool) or not isinstance(v, (int, float))):
        out.append(f"{here} isn't a number")
    elif spec == URI and not (isinstance(v, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*:[^\s]+", v)):
        out.append(f"{here} isn't a URI")
    key = re.sub(r"^user_config\.[^.]+", "user_config.*", where)
    if key in ENUMS and isinstance(v, str) and v not in ENUMS[key]:
        out.append(f"{here} isn't one of {', '.join(ENUMS[key])}")
    if key in PATTERNS and isinstance(v, str) and not re.fullmatch(PATTERNS[key], v):
        out.append(f"{here} doesn't match {PATTERNS[key]}")
    return out


def png_size(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        return None
    return struct.unpack(">II", data[16:24])


def problems(zbytes, version):
    """What the format or the hosts would refuse in this bundle, or what isn't the bundle these sources make: [str]."""
    out = []
    if len(zbytes) > MAX_BYTES:
        out.append(f"larger than {MAX_BYTES >> 20} MB")
    try:
        z = zipfile.ZipFile(io.BytesIO(zbytes))
        infos = z.infolist()
    except zipfile.BadZipFile:
        return ["not a ZIP"]
    want = contents(version)
    names = [i.filename for i in infos]
    if names != sorted(want):
        out.append(f"its entries aren't exactly, in order: {', '.join(sorted(want))} ({', '.join(names)})")
    files = {}
    for i in infos:
        n, mode = i.filename, (i.external_attr >> 16)
        if n.startswith("/") or "\\" in n or ".." in n.split("/") or n.endswith("/"):
            out.append(f"a path that leaves the bundle or is a folder: {n}")
        if stat.S_IFMT(mode) != stat.S_IFREG or i.create_system != 3:
            out.append(f"not a regular file with Unix modes: {n}")
        if n in want and stat.S_IMODE(mode) != want[n][1]:
            out.append(f"{n}: mode {oct(stat.S_IMODE(mode))}, not {oct(want[n][1])}")
        if i.compress_type != zipfile.ZIP_STORED or i.date_time != DATE:
            out.append(f"{n}: not stored, dated 1980-01-01")
        files[n] = z.read(i)
        if n in want and files[n] != want[n][0]:
            out.append(f"{n} isn't what its source makes")
    try:
        m = json.loads(files[MANIFEST])
    except (KeyError, ValueError):
        return out + [f"no readable {MANIFEST}"]
    shape = schema_problems(m, SCHEMA)
    if shape:                               # the rules below read the manifest's shape
        return out + shape
    if m.get("manifest_version") != "0.3":
        out.append("manifest_version isn't 0.3")
    if m["version"] != version or not VERSION.fullmatch(m["version"]):
        out.append(f"its version isn't {version} (a semantic version)")
    for k in ("name", "display_name", "description"):
        if not m.get(k) or "\n" in m[k]:
            out.append(f"{k} is empty or more than one line")
    if len(m["description"]) > MAX_SHORT:
        out.append(f"the description is longer than {MAX_SHORT} characters (as the registry takes one)")
    if PACKAGE["install"] not in (m.get("long_description") or ""):
        out.append("the long description doesn't give the install line")
    srv = m["server"]
    cfg = srv["mcp_config"]
    if srv["type"] != "node" or srv["entry_point"] != ENTRY or ENTRY not in files:
        out.append(f"the server isn't the Node entry {ENTRY}, in the bundle")
    elif stat.S_IMODE(next(i for i in infos if i.filename == ENTRY).external_attr >> 16) != 0o755:
        out.append(f"{ENTRY} isn't 0755")
    if cfg["command"] != "node" or cfg.get("args") != ["${__dirname}/" + ENTRY] or "platform_overrides" in cfg:
        out.append(f"the server's command isn't node ${{__dirname}}/{ENTRY}, for every platform")
    if cfg.get("env") != PACKAGE["env"] or (cfg.get("env") or {}).get("MCOMP_HOST") != "no-shell":
        out.append("the server's environment isn't the channel's, with MCOMP_HOST=no-shell (no shell on the Mac there)")
    comp = m.get("compatibility") or {}
    if comp.get("platforms") != ["darwin"] or not (comp.get("runtimes") or {}).get("node"):
        out.append("compatibility isn't macOS only, with a Node version")
    icon = m.get("icon") or ""
    size = png_size(files.get(icon, b""))
    if not size or size[0] != size[1] or size[0] < MIN_ICON:
        out.append(f"the icon isn't a square PNG of at least {MIN_ICON} px in the bundle")
    urls = [m[k] for k in ("homepage", "documentation", "support") if k in m] + list(m.get("privacy_policies") or [])
    urls += [x["url"] for x in (m.get("author"), m.get("repository")) if x and "url" in x]
    out += [f"{u} isn't an https URL" for u in urls if not u.startswith("https://")]
    if not m.get("privacy_policies"):
        out.append("no privacy policy")
    for k, opt in (m.get("user_config") or {}).items():
        if not opt.get("required") and "default" not in opt:
            out.append(f"user_config.{k} is optional with no default (a host would pass its placeholder as text)")
    return out


def main(argv):
    ap = strictargs.Parser(description="Package metacomputer as an MCP Bundle (.mcpb).")
    ap.add_argument("--version", default=None, help="the bundle's version (default: the release's)")
    ap.add_argument("--out", default=None, help="the .mcpb to write (default: results/mcpb/metacomputer-VERSION.mcpb)")
    ap.add_argument("--check", action="store_true", help="build in memory and check it; write nothing")
    a = ap.parse_args(argv)
    if a.check and a.out:                   # --check writes nothing: an --out would be left unread
        ap.error("--check writes nothing: --out goes with a build")
    version = a.version or release_version()
    if not VERSION.fullmatch(version):
        ap.error(f"--version {version!r} isn't a semantic version (X.Y.Z)")
    data = build(version)
    found = problems(data, version)
    if found:
        for p in found:
            print(f"build-mcpb: {p}", file=sys.stderr)
        return 1
    import hashlib
    sha = hashlib.sha256(data).hexdigest()
    if a.check:
        print(f"the bundle ({len(zipfile.ZipFile(io.BytesIO(data)).infolist())} files, {len(data) // 1024} KB, version "
              f"{version}, sha256 {sha}) builds and passes its checks")
        return 0
    out = a.out or os.path.join(LAB, "results", "mcpb", f"metacomputer-{version}.mcpb")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    tmp = out + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, out)
    print(f"wrote {out} ({len(data) // 1024} KB, version {version}, sha256 {sha})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
