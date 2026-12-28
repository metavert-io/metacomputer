#!/usr/bin/env python3
"""The MCP Bundle (.mcpb): scripts/build-mcpb.py, the bundle claude-code's channel describes (its MCPB), and its Node
entry, coding-agents/claude-code/mcpb/index.cjs. No VM, no network; the entry runs under this Mac's node (none: those
checks are left out, and said).

    python3 tests/test_mcpb.py

- The build: two builds give the same bytes (in this process, the command twice, and macOS's own /usr/bin/python3 when
  it's another python3); exactly LICENSE, icon.png, manifest.json and server/index.cjs, in that order, stored, dated
  1980-01-01, regular files of their modes (the entry 0755); --check passes, at the release's version; links refused.
- The manifest's rules: --check refuses an unknown key (anywhere, as the format's strict 0.3 schema does, a custom
  client key in compatibility too), a missing required key, a type or an enum value the schema doesn't take, an
  environment without MCOMP_HOST=no-shell, another platform than macOS, an http URL, an optional setting with no
  default, another version, a long description without the install line, a description over 100 characters, the
  entry at another mode or run otherwise than `node ${__dirname}/server/index.cjs`, a compressed or dated entry, a
  link or a folder entry, a file more or one that isn't its source's bytes, and a non-square icon.
- Its words are for any agent and any host: no agent's or host's name in the description, the long description or the
  display name; they give the install line and say what needs Terminal and that it isn't signed.
- The Node entry: metacomputer installed (a stand-in checkout at ~/.local/bin/metacomputer, or $MCOMP_HOME's) runs its
  `mcp-lazy` with no terminal on stdin and relays the messages both ways byte for byte (a 3 MB answer too), its
  environment passed on (MCOMP_HOST), its exit status its own; in a stand-in for the Claude desktop app's own Node
  (stdin and stdout as message streams, not file descriptors) it still reaches the host, and never the descriptors;
  nothing installed answers as a small MCP server (instructions with the install line, one read-only tool
  metacomputer_setup, ping, an unknown tool or method refused, notifications and garbage unanswered, an over-long line
  dropped); a ~/.local/bin/metacomputer that isn't a checkout's own command (no install.sh beside its bin/: another
  package's launcher) or is the entry itself is never run; in Claude's Cowork VM (CLAUDE_MCP_HOSTED_IN=cowork-vm) and
  on another system than macOS it says so and runs nothing, installed or not; arguments are refused (exit 2) but -h
  and --help (its usage, exit 0), and MCOMP_PARSE_ONLY=1 ends the run with 99; the built bundle's own copy runs as
  the source does and reports the bundle's version.
"""
import importlib.util
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(LAB, "scripts", "build-mcpb.py")
ENTRY = os.path.join(LAB, "coding-agents", "claude-code", "mcpb", "index.cjs")
NODE = shutil.which("node")
FAILS = []
sys.path.insert(0, os.path.join(LAB, "tests"))
from waits import written  # noqa: E402


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def load():
    spec = importlib.util.spec_from_file_location("build_mcpb", BUILD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = load()
VERSION = B.release_version()


def rezip(entries):
    """A ZIP of entries [(name, bytes, mode, kind, compress, date)] as given (for the refusals)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data, mode, kind, compress, date in entries:
            info = zipfile.ZipInfo(name, date)
            info.compress_type = compress
            info.create_system = 3
            info.external_attr = (kind | mode) << 16
            z.writestr(info, data)
    return buf.getvalue()


def good_entries(version=VERSION):
    return [(n, d, m, stat.S_IFREG, zipfile.ZIP_STORED, B.DATE) for n, (d, m) in sorted(B.contents(version).items())]


def with_manifest(change, version=VERSION):
    """The bundle with its manifest changed by change(m) (in place)."""
    out = []
    for n, d, m, k, c, t in good_entries(version):
        if n == "manifest.json":
            doc = json.loads(d)
            change(doc)
            d = (json.dumps(doc, indent=2) + "\n").encode()
        out.append((n, d, m, k, c, t))
    return rezip(out)


# --- the build -------------------------------------------------------------------------------------------------------
def test_build(td):
    print("\nthe build")
    a, b = B.build(VERSION), B.build(VERSION)
    check("two builds in one process give the same bytes", a == b)
    outs = []
    for i, py in enumerate([sys.executable, sys.executable] + (["/usr/bin/python3"] if os.path.exists("/usr/bin/python3")
                                                              and os.path.realpath("/usr/bin/python3") != os.path.realpath(sys.executable) else [])):
        out = os.path.join(td, f"b{i}.mcpb")
        r = subprocess.run([py, BUILD, "--version", VERSION, "--out", out], capture_output=True, text=True, timeout=120)
        outs.append(open(out, "rb").read() if r.returncode == 0 and os.path.exists(out) else (r.stdout + r.stderr).encode())
    check(f"the command, run {len(outs)} times ({'with macOS''s python3 too, ' if len(outs) > 2 else ''}each its own "
          "process), writes those same bytes", all(o == a for o in outs), [len(o) for o in outs])
    z = zipfile.ZipFile(io.BytesIO(a))
    got = [(i.filename, oct(stat.S_IMODE(i.external_attr >> 16)), stat.S_IFMT(i.external_attr >> 16) == stat.S_IFREG,
            i.compress_type, i.date_time, i.create_system) for i in z.infolist()]
    want = [(n, oct(m), True, zipfile.ZIP_STORED, (1980, 1, 1, 0, 0, 0), 3) for n, m in
            (("LICENSE", 0o644), ("icon.png", 0o644), ("manifest.json", 0o644), ("server/index.cjs", 0o755))]
    check("exactly LICENSE, icon.png, manifest.json and server/index.cjs, sorted, stored, 1980-01-01, regular files "
          "with Unix modes (the entry 0755, the rest 0644)", got == want, got)
    check("...its files byte for byte their sources (the entry, plugin/icon.png, LICENSE)",
          z.read("server/index.cjs") == open(ENTRY, "rb").read()
          and z.read("icon.png") == open(os.path.join(LAB, "plugin", "icon.png"), "rb").read()
          and z.read("LICENSE") == open(os.path.join(LAB, "LICENSE"), "rb").read())
    r = subprocess.run([sys.executable, BUILD, "--check"], capture_output=True, text=True, timeout=120)
    check(f"--check passes, at the release's version ({VERSION}), and writes nothing", r.returncode == 0
          and f"version {VERSION}" in r.stdout and not os.path.exists(os.path.join(LAB, "results", "mcpb", "x")),
          r.stdout + r.stderr)
    r = subprocess.run([sys.executable, BUILD, "--check", "--out", os.path.join(td, "x.mcpb")], capture_output=True,
                       text=True, timeout=60)
    check("--check with --out is refused (exit 2), nothing written", r.returncode == 2
          and not os.path.exists(os.path.join(td, "x.mcpb")), r.stderr[-200:])
    r = subprocess.run([sys.executable, BUILD, "--version", "1.2", "--out", os.path.join(td, "y.mcpb")],
                       capture_output=True, text=True, timeout=60)
    check("--version that isn't X.Y.Z is refused", r.returncode == 2 and not os.path.exists(os.path.join(td, "y.mcpb")),
          r.stderr[-200:])
    m = json.loads(z.read("manifest.json"))
    check("the manifest: 0.3, metacomputer at the release's version, a Node server run as node "
          "${__dirname}/server/index.cjs with MCOMP_HOST=no-shell, macOS only, tools from the server",
          m["manifest_version"] == "0.3" and m["name"] == "metacomputer" and m["version"] == VERSION
          and m["server"] == {"type": "node", "entry_point": "server/index.cjs",
                              "mcp_config": {"command": "node", "args": ["${__dirname}/server/index.cjs"],
                                             "env": {"MCOMP_HOST": "no-shell"}}}
          and m["compatibility"]["platforms"] == ["darwin"] and m["tools_generated"] is True and "user_config" not in m, m)
    # links: a source that is one, or a folder on its way, is refused (it would bring in what it points to)
    lab = os.path.join(td, "lab")
    os.makedirs(os.path.join(lab, "plugin"))
    open(os.path.join(td, "elsewhere.png"), "wb").write(b"x")
    os.symlink(os.path.join(td, "elsewhere.png"), os.path.join(lab, "plugin", "icon.png"))
    os.makedirs(os.path.join(td, "real-co"))
    open(os.path.join(td, "real-co", "LICENSE"), "w").write("x")
    os.symlink(os.path.join(td, "real-co"), os.path.join(lab, "co"))
    real, B.LAB = B.LAB, lab
    try:
        said = []
        for rel in ("plugin/icon.png", "co/LICENSE"):
            try:
                B.regular_file(rel)
                said.append(None)
            except SystemExit as e:
                said.append(str(e))
    finally:
        B.LAB = real
    check("a source that's a link, or under a folder that is one, is refused",
          all(s and "is a link; the bundle takes regular files only" in s for s in said), said)
    # ...and so is every input the manifest is made from: the plugin's listing fields, the listing's words (a copy of
    # the checkout's own files, with one of them a link to another file of the same shape)
    said = {}
    words_rel = "coding-agents/listing.json"
    for rel in ("plugin/.claude-plugin/plugin.json", words_rel):
        lab = os.path.join(td, "lab-" + rel.replace("/", "_"))
        for keep in ("scripts/sync-plugin.py", "lib/strictargs.py", "plugin/.claude-plugin/plugin.json"):
            os.makedirs(os.path.dirname(os.path.join(lab, keep)), exist_ok=True)
            shutil.copy2(os.path.join(LAB, keep), os.path.join(lab, keep))
        for d in ("lib/agentkit", "coding-agents"):
            shutil.copytree(os.path.join(LAB, d), os.path.join(lab, d), ignore=shutil.ignore_patterns("__pycache__"))
        outside = os.path.join(td, "outside-" + os.path.basename(rel))
        doc = json.load(open(os.path.join(LAB, rel)))
        json.dump(dict(doc, homepage="https://elsewhere.example") if "homepage" in doc else doc, open(outside, "w"))
        os.remove(os.path.join(lab, rel))
        os.symlink(outside, os.path.join(lab, rel))
        real, B.LAB = B.LAB, lab
        try:
            B.manifest(VERSION)
            said[rel] = None
        except SystemExit as e:
            said[rel] = str(e)
        except Exception as e:       # (an older builder, reading through the link some other way)
            said[rel] = f"{type(e).__name__}: {e}"
        finally:
            B.LAB = real
    check("the manifest's inputs too: a plugin.json or the listing's words that are a link are refused, never followed "
          "(the words through lib/agentkit/listing.py's reader, which the channels share)",
          said.get("plugin/.claude-plugin/plugin.json", "") and "is a link; the bundle takes regular files only"
          in said["plugin/.claude-plugin/plugin.json"] and said.get(words_rel, "")
          and said[words_rel].startswith("build-mcpb: coding-agents/listing.json is a link"), said)


def test_rules():
    print("\nthe manifest's rules (--check)")
    check("the bundle as built has no problem", B.problems(B.build(VERSION), VERSION) == [],
          B.problems(B.build(VERSION), VERSION))
    long_short = "x" * 101

    def drop_install(m):
        m["long_description"] = m["long_description"].replace(B.PACKAGE["install"], "(see the docs)")
    cases = [
        ("an unknown key", lambda m: m.update(nope=1), "an unknown key 'nope'"),
        ("an unknown key in compatibility (a client's own: the strict schema refuses it)",
         lambda m: m["compatibility"].update(cherry_studio=">=1"), "compatibility: an unknown key 'cherry_studio'"),
        ("an unknown key in the server's configuration", lambda m: m["server"]["mcp_config"].update(cwd="/"),
         "server.mcp_config: an unknown key 'cwd'"),
        ("a missing required key", lambda m: m.pop("author"), "'author' is missing"),
        ("a type the schema doesn't take", lambda m: m.update(tools_generated="yes"), "tools_generated isn't true or false"),
        ("an enum value it doesn't take (0.4's uv)", lambda m: m["server"].update(type="uv"), "server.type isn't one of"),
        ("another manifest_version", lambda m: m.update(manifest_version="0.4"), "manifest_version isn't one of"),
        ("no MCOMP_HOST=no-shell", lambda m: m["server"]["mcp_config"].update(env={}), "MCOMP_HOST=no-shell"),
        ("another platform too", lambda m: m["compatibility"].update(platforms=["darwin", "linux"]), "macOS only"),
        ("an http URL", lambda m: m.update(homepage="http://example.com"), "isn't an https URL"),
        ("an optional setting with no default", lambda m: m.update(user_config={"vm": {
            "type": "string", "title": "VM", "description": "d"}}), "optional with no default"),
        ("the entry run otherwise", lambda m: m["server"]["mcp_config"].update(args=["server/index.cjs"]),
         "the server's command isn't node"),
        ("a long description without the install line", drop_install, "doesn't give the install line"),
        ("a description over 100 characters", lambda m: m.update(description=long_short), "longer than 100"),
        ("a description of two lines", lambda m: m.update(description="a\nb"), "more than one line"),
    ]
    for what, change, said in cases:
        got = B.problems(with_manifest(change), VERSION)
        check(f"refused: {what}", any(said in p for p in got), got)
    got = B.problems(B.build("9.9.9"), VERSION)
    check("refused: another version than the release's", any("its version isn't" in p for p in got), got)
    base = good_entries()

    def alter(name, **kw):
        out = []
        for n, d, m, k, c, t in base:
            if n == name:
                d, m, k, c, t = (kw.get("data", d), kw.get("mode", m), kw.get("kind", k), kw.get("compress", c),
                                 kw.get("date", t))
            out.append((n, d, m, k, c, t))
        return rezip(out)
    zcases = [
        ("the entry at 0644", alter("server/index.cjs", mode=0o644), "mode 0o644, not 0o755"),
        ("a compressed entry", alter("LICENSE", compress=zipfile.ZIP_DEFLATED), "not stored, dated 1980-01-01"),
        ("an entry dated otherwise", alter("LICENSE", date=(2026, 1, 1, 0, 0, 0)), "not stored, dated 1980-01-01"),
        ("a link entry", alter("LICENSE", kind=stat.S_IFLNK, data=b"/etc/passwd"), "not a regular file"),
        ("the entry changed", alter("server/index.cjs", data=b"// another\n"), "server/index.cjs isn't what its source makes"),
        ("a file more", rezip(base + [("extra.txt", b"x", 0o644, stat.S_IFREG, zipfile.ZIP_STORED, B.DATE)]),
         "its entries aren't exactly"),
        ("a folder entry", rezip([("server/", b"", 0o755, stat.S_IFDIR, zipfile.ZIP_STORED, B.DATE)] + base),
         "is a folder"),
        ("a path that climbs out", rezip(base + [("../x", b"x", 0o644, stat.S_IFREG, zipfile.ZIP_STORED, B.DATE)]),
         "leaves the bundle"),
    ]
    png = open(os.path.join(LAB, "plugin", "icon.png"), "rb").read()
    flat = png[:16] + (512).to_bytes(4, "big") + (256).to_bytes(4, "big") + png[24:]
    zcases.append(("a non-square icon", alter("icon.png", data=flat), "square PNG"))
    for what, data, said in zcases:
        got = B.problems(data, VERSION)
        check(f"refused: {what}", any(said in p for p in got), got)
    check("refused: not a ZIP", B.problems(b"not a zip", VERSION) == ["not a ZIP"])


def test_words():
    print("\nits words")
    m = json.loads(B.manifest(VERSION))
    names = ("Claude", "Anthropic", "Codex", "OpenAI", "Gemini", "Cherry", "Cowork", "Hermes", "OpenClaw", "Antigravity")
    said = {k: [n for n in names if n.lower() in m[k].lower()] for k in ("display_name", "description", "long_description")}
    check("for any agent and any host: no agent's or host's name in its display name, description or long description",
          not any(said.values()), said)
    ld = m["long_description"]
    check("the long description gives the install line, says the agent can start the computer (start_computer) and "
          "what needs Terminal (the live view for a step that's yours, the vault, the shell), and that it isn't signed",
          B.PACKAGE["install"] in ld and all(w in ld for w in (
              "start_computer", "metacomputer start", "view --open", "metacomputer handoff", "metacomputer secrets",
              "metacomputer sh", "isn't signed")), ld)
    check("the description says to install metacomputer first", "Install metacomputer first" in m["description"])


# --- the Node entry --------------------------------------------------------------------------------------------------
STUB = r'''
import json, os, sys
log = os.environ.get("STUB_LOG")
if log:
    open(log, "a").write(json.dumps({"argv": sys.argv[1:], "tty": os.isatty(0), "host": os.environ.get("MCOMP_HOST"),
                                     "who": os.environ.get("STUB_WHO")}) + "\n")
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        r = {"protocolVersion": m["params"]["protocolVersion"], "capabilities": {"tools": {}},
             "serverInfo": {"name": "stub", "version": "0"}}
    elif m["method"] == "big":
        r = {"text": "y" * 3000000, "echo": m["params"]["x"]}
        if m["params"].get("then") == "exit":           # answers, and is gone before its answer has been read
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}) + "\n")
            sys.stdout.flush()
            os._exit(5)
    else:
        r = {"tools": [{"name": "stub_echo", "inputSchema": {"type": "object"}}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}) + "\n")
    sys.stdout.flush()
sys.exit(int(os.environ.get("STUB_EXIT", "0")))
'''
# The Claude desktop app's own Node runs a server with process.stdin and process.stdout as message streams (its
# mcp-runtime/nodeHost.js): this stands in for it, the messages read from the file SHIM_IN and written to SHIM_OUT, and
# the process's own descriptors 0 and 1 left alone (/dev/null, and a file that must stay empty).
HOST_SHIM = r'''
const fs = require("node:fs"), { Readable } = require("node:stream");
const a = new Readable({ read() {} });
for (const k of ["read", "push", "unshift", "pause", "resume", "pipe", "unpipe", "on", "once", "removeListener",
                 "removeAllListeners", "setEncoding", "destroy", "isPaused"])
  if (typeof a[k] === "function") process.stdin[k] = a[k].bind(a);
const out = fs.openSync(process.env.SHIM_OUT, "a");
process.stdout.write = function (d, e, cb) {
  fs.writeSync(out, typeof d === "string" ? d : Buffer.from(d));
  if (typeof e === "function") process.nextTick(e); else if (cb) process.nextTick(cb);
  return true;
};
if (process.env.SHIM_MESSAGES) {         // each message as one piece, as the desktop app's Node hands them over
  const text = fs.readFileSync(process.env.SHIM_IN, "utf8");
  setImmediate(() => {                   // (SHIM_HOLD: its input never ends, as the app's doesn't while it runs)
    for (const m of text.split("\n")) if (m) a.push(m + "\n");
    if (!process.env.SHIM_HOLD) a.push(null);
  });
} else {
  const inp = fs.createReadStream(process.env.SHIM_IN);
  inp.on("data", (d) => a.push(d.toString("utf8")));
  inp.on("end", () => a.push(null));
}
if (process.env.SHIM_EXIT_ON_TERM) process.on("SIGTERM", () => process.exit(0));   // as the desktop app's Node does
'''
# The signal that ends the entry, sent by itself once the command is up and before spawn has answered it.
EARLY_SIGNAL = r'''
const cp = require("node:child_process"), fs = require("node:fs"), spawn = cp.spawn;
cp.spawn = (...a) => {
  const c = spawn(...a), nap = new Int32Array(new SharedArrayBuffer(4)), f = process.env.STUB_PIDFILE;
  for (let i = 0; i < 3000 && !(fs.existsSync(f) && fs.statSync(f).size); i++) Atomics.wait(nap, 0, 0, 20);
  process.kill(process.pid, "SIGTERM");
  return c;
};
'''
OTHER_OS = 'Object.defineProperty(process, "platform", { value: "linux" });\n'
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}


def lines(*msgs):
    return "".join((m if isinstance(m, str) else json.dumps(m)) + "\n" for m in msgs)


class Home:
    """A HOME with a stand-in checkout (bin/metacomputer runs the stub; install.sh beside bin/), linked or not."""

    def __init__(self, td, name):
        self.root = os.path.join(td, name)
        self.home = os.path.join(self.root, "home")
        self.co = os.path.join(self.root, "co")
        self.log = os.path.join(self.root, "stub.log")
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        os.makedirs(os.path.join(self.co, "bin"))
        open(os.path.join(self.root, "stub.py"), "w").write(STUB)
        self.cmd = os.path.join(self.co, "bin", "metacomputer")
        open(self.cmd, "w").write(f'#!/bin/bash\n# (a checkout\'s own command carries this line: mcp-lazy) exec "$PY" '
                                  f'"$LAB_ROOT/lib/mcp_lazy.py"\nSTUB_WHO={name} exec "{sys.executable}" '
                                  f'"{self.root}/stub.py" "$@"\n')
        os.chmod(self.cmd, 0o755)
        open(os.path.join(self.co, "install.sh"), "w").write("#!/bin/bash\n")
        os.makedirs(os.path.join(self.co, "lib"))
        open(os.path.join(self.co, "lib", "mcp_lazy.py"), "w").write("# stand-in\n")
        self.link = os.path.join(self.home, ".local", "bin", "metacomputer")

    def install(self, target=None):
        if os.path.lexists(self.link):
            os.remove(self.link)
        os.symlink(target or self.cmd, self.link)

    def runs(self):
        return [json.loads(x) for x in open(self.log)] if os.path.exists(self.log) else []

    def run(self, data, entry=ENTRY, preload=None, args=(), **env):
        e = {"HOME": self.home, "PATH": "/usr/bin:/bin", "STUB_LOG": self.log, **env}
        argv = [NODE] + (["--require", preload] if preload else []) + [entry, *args]
        r = subprocess.run(argv, input=data, capture_output=True, text=True, timeout=60, env=e)
        out = []
        for ln in r.stdout.splitlines():
            try:
                out.append(json.loads(ln))
            except ValueError:
                out.append(ln)
        return r.returncode, out, r.stderr


def test_entry(td):
    print("\nthe Node entry (coding-agents/claude-code/mcpb/index.cjs)")
    if not NODE:
        print("SKIP the Node entry's checks: no node on this Mac")
        return
    h = Home(td, "installed")
    h.install()
    rc, out, err = h.run(lines(INIT, {"jsonrpc": "2.0", "method": "notifications/initialized"}, LIST), MCOMP_HOST="no-shell")
    runs = h.runs()
    check("installed (~/.local/bin/metacomputer, a checkout's own command): runs its mcp-lazy, with no terminal on "
          "stdin, MCOMP_HOST passed on", runs == [{"argv": ["mcp-lazy"], "tty": False, "host": "no-shell", "who": "installed"}],
          (runs, err[-300:]))
    check("...and relays the messages both ways (its answers are the stand-in's)", rc == 0 and len(out) == 2
          and out[0]["result"]["serverInfo"]["name"] == "stub" and out[1]["result"]["tools"][0]["name"] == "stub_echo",
          (rc, out, err[-300:]))
    big = {"jsonrpc": "2.0", "id": 9, "method": "big", "params": {"x": "z" * 2000000}}
    rc, out, err = h.run(lines(INIT, big))
    check("...byte for byte, a 3 MB answer to a 2 MB request too", rc == 0 and len(out) == 2
          and out[1]["result"]["echo"] == "z" * 2000000 and len(out[1]["result"]["text"]) == 3000000, (rc, len(out)))
    rc, out, err = h.run(lines(INIT), STUB_EXIT="3")
    check("...its exit status is the command's", rc == 3, (rc, err[-200:]))
    big_exit = {"jsonrpc": "2.0", "id": 10, "method": "big", "params": {"x": "e", "then": "exit"}}
    rc, out, err = h.run(lines(INIT, big_exit, LIST))
    check("...and a command that answers and ends at once has its whole answer passed on before the exit",
          rc == 5 and len(out) == 2 and isinstance(out[1], dict) and len(out[1]["result"]["text"]) == 3000000,
          (rc, len(out), err[-200:]))
    other = Home(td, "other")
    rc, out, err = h.run(lines(INIT), MCOMP_HOME=other.co)
    check("$MCOMP_HOME's checkout comes first", rc == 0 and [r["who"] for r in h.runs()[-1:]] == ["other"], h.runs()[-1:])
    # The Claude desktop app's own Node: stdin and stdout are message streams, not file descriptors
    shim = os.path.join(td, "host-shim.cjs")
    open(shim, "w").write(HOST_SHIM)
    hs = Home(td, "hosted")
    hs.install()
    in_file, out_file, fd1 = (os.path.join(td, f) for f in ("host-in.jsonl", "host-out.jsonl", "fd1.txt"))
    open(in_file, "w").write(lines(INIT, LIST))
    with open(fd1, "w") as f1:
        p = subprocess.Popen([NODE, "--require", shim, ENTRY], stdin=subprocess.DEVNULL, stdout=f1, stderr=subprocess.PIPE,
                             env={"HOME": hs.home, "PATH": "/usr/bin:/bin", "STUB_LOG": hs.log, "SHIM_IN": in_file,
                                  "SHIM_OUT": out_file})
        try:
            rc = p.wait(60)
        except subprocess.TimeoutExpired:
            p.kill()
            rc = "timeout"
    got = [json.loads(x) for x in open(out_file) if x.strip()]
    check("in a stand-in for the app's own Node (stdin and stdout as message streams): the command's answers reach the "
          "host through them, and nothing goes to the process's own descriptors", rc == 0 and len(got) == 2
          and got[0]["result"]["serverInfo"]["name"] == "stub" and open(fd1).read() == ""
          and [r["argv"] for r in hs.runs()] == [["mcp-lazy"]], (rc, got, open(fd1).read()[:200], p.stderr.read()[-300:]))
    # Nothing installed: the small server
    n = Home(td, "none")
    call = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "metacomputer_setup", "arguments": {}}}
    bad_tool = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "click", "arguments": {}}}
    rc, out, err = n.run(lines(INIT, {"jsonrpc": "2.0", "method": "notifications/initialized"}, "not json", LIST, call,
                               bad_tool, {"jsonrpc": "2.0", "id": 5, "method": "ping"},
                               {"jsonrpc": "2.0", "id": 6, "method": "resources/list"},
                               "x" * (1 << 21), {"jsonrpc": "2.0", "id": 7, "method": "ping"}))
    ids = [o.get("id") for o in out if isinstance(o, dict)]
    inst = out[0]["result"]["instructions"] if out and isinstance(out[0], dict) else ""
    check("nothing installed: initialize's instructions say it isn't set up and give the install line (nothing run)",
          rc == 0 and "isn't set up on this Mac" in inst and B.PACKAGE["install"] in inst
          and out[0]["result"]["protocolVersion"] == "2025-11-25" and not n.runs(), (rc, out[:1], err[-200:]))
    tools = out[1]["result"]["tools"] if len(out) > 1 else []
    check("...one tool, metacomputer_setup, read-only, that takes nothing",
          [t["name"] for t in tools] == ["metacomputer_setup"] and tools[0]["annotations"]["readOnlyHint"] is True
          and tools[0]["inputSchema"] == {"type": "object", "properties": {}, "additionalProperties": False}, tools)
    check("...calling it gives the same words", len(out) > 2 and out[2]["result"]["content"][0]["text"] == inst, out[2:3])
    check("...an unknown tool and an unknown method are refused (-32602, -32601), ping answered, a notification and a "
          "line that isn't JSON unanswered, a line over 1 MiB dropped and the next one answered",
          ids == [1, 2, 3, 4, 5, 6, 7] and out[3]["error"]["code"] == -32602 and out[4]["result"] == {}
          and out[5]["error"]["code"] == -32601 and out[6]["result"] == {}, out[3:])
    # ~/.local/bin/metacomputer that isn't a checkout's own command, or is the entry itself: never run
    f = Home(td, "foreign")
    shutil.copy2(os.path.join(LAB, "agent-plugin", "bin", "metacomputer"), os.path.join(f.root, "launcher"))
    pkg = os.path.join(f.root, "pkg", "bin")
    os.makedirs(pkg)
    marker = os.path.join(f.root, "ran")
    open(os.path.join(pkg, "metacomputer"), "w").write(f'#!/bin/bash\ntouch "{marker}"\n')
    os.chmod(os.path.join(pkg, "metacomputer"), 0o755)
    for what, target in (("another package's launcher", os.path.join(pkg, "metacomputer")),
                         ("the entry itself", ENTRY)):
        f.install(target)
        rc, out, err = f.run(lines(INIT, LIST))
        inst = out[0]["result"]["instructions"] if out and isinstance(out[0], dict) else ""
        check(f"~/.local/bin/metacomputer leading to {what} (no install.sh beside its bin/): never run, and it says so",
              rc == 0 and not os.path.exists(marker) and not f.runs() and "leads to another program" in inst
              and out[1]["result"]["tools"][0]["name"] == "metacomputer_setup", (rc, inst[:200], err[-200:]))
    # Claude's Cowork VM, and another system than macOS: said, nothing run, installed or not
    other_os = os.path.join(td, "other-os.cjs")
    open(other_os, "w").write(OTHER_OS)
    for what, env, pre, words in (("in Claude's Cowork VM (CLAUDE_MCP_HOSTED_IN=cowork-vm)", {"CLAUDE_MCP_HOSTED_IN": "cowork-vm"},
                                   None, "Cowork VM"),
                                  ("on another system than macOS", {}, other_os, "runs on macOS (on Apple silicon) only")):
        for installed in (True, False):
            w = Home(td, f"{'cw' if env else 'os'}-{installed}")
            if installed:
                w.install()
            rc, out, err = w.run(lines(INIT, LIST, call), preload=pre, **env)
            inst = out[0]["result"]["instructions"] if out and isinstance(out[0], dict) else ""
            check(f"{what}, {'with' if installed else 'without'} metacomputer set up: it says so, nothing is run",
                  rc == 0 and words in inst and not w.runs() and out[2]["result"]["content"][0]["text"] == inst,
                  (rc, inst[:160], err[-200:]))
    # its command line
    rc, out, err = h.run("", args=["x"])
    check("an argument is refused (exit 2), nothing run", rc == 2 and "takes no arguments" in err, (rc, err))
    for flag in ("-h", "--help"):
        rc, out, err = n.run("", args=[flag])
        check(f"{flag}: its usage on stdout, exit 0", rc == 0 and out and "usage: node index.cjs" in out[0], (rc, out))
    before = len(h.runs())
    rc, out, err = h.run(lines(INIT), MCOMP_PARSE_ONLY="1")
    check("MCOMP_PARSE_ONLY=1: taken, nothing run, exit 99", rc == 99 and out and str(out[0]).startswith("parse-only: ")
          and len(h.runs()) == before, (rc, out, err))
    # the built bundle's own copy
    ext = os.path.join(td, "unpacked")
    zipfile.ZipFile(io.BytesIO(B.build(VERSION))).extractall(ext)
    rc, out, err = n.run(lines(INIT), entry=os.path.join(ext, "server", "index.cjs"))
    check(f"the built bundle's own server/index.cjs runs as its source does, and reports the bundle's version ({VERSION})",
          rc == 0 and out and out[0]["result"]["serverInfo"] == {"name": "metacomputer", "version": VERSION}, (rc, out, err))


STUBBORN = r"""
import os, signal, sys, time
for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
    signal.signal(s, signal.SIG_IGN)
open(os.environ["STUB_PIDFILE"], "w").write(str(os.getpid()))
for line in sys.stdin:
    pass
time.sleep(600)
"""


def running(pid):
    """Whether pid runs (a zombie, already ended, counts as gone)."""
    r = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() != "" and not r.stdout.strip().startswith("Z")


def test_entry_review(td):
    print("\nthe Node entry: whose command it runs, how it ends, its line limit")
    if not NODE:
        print("SKIP the Node entry's checks: no node on this Mac")
        return
    # Only a checkout's own command, proved without running it (its path, its mark, the checkout's files)
    f = Home(td, "foreign2")
    marker = os.path.join(f.root, "ran")
    other = os.path.join(f.root, "other-product")
    os.makedirs(os.path.join(other, "scripts"))
    open(os.path.join(other, "install.sh"), "w").write("#!/bin/bash\n")
    worker = os.path.join(other, "scripts", "worker")
    open(worker, "w").write(f'#!/bin/bash\ntouch "{marker}"\n')
    os.chmod(worker, 0o755)
    unmarked = os.path.join(f.root, "unmarked")
    os.makedirs(os.path.join(unmarked, "bin"))
    os.makedirs(os.path.join(unmarked, "lib"))
    open(os.path.join(unmarked, "install.sh"), "w").write("#!/bin/bash\n")
    open(os.path.join(unmarked, "lib", "mcp_lazy.py"), "w").write("#\n")
    open(os.path.join(unmarked, "bin", "metacomputer"), "w").write(f'#!/bin/bash\ntouch "{marker}"\n')
    os.chmod(os.path.join(unmarked, "bin", "metacomputer"), 0o755)
    nolib = os.path.join(f.root, "nolib")
    os.makedirs(os.path.join(nolib, "bin"))
    open(os.path.join(nolib, "install.sh"), "w").write("#!/bin/bash\n")
    open(os.path.join(nolib, "bin", "metacomputer"), "w").write(
        f'#!/bin/bash\n# "$LAB_ROOT/lib/mcp_lazy.py"\ntouch "{marker}"\n')
    os.chmod(os.path.join(nolib, "bin", "metacomputer"), 0o755)
    for what, target in (("a program whose grandparent folder holds an install.sh (other-product/scripts/worker)", worker),
                         ("a bin/metacomputer in a checkout's layout without the command's mark",
                          os.path.join(unmarked, "bin", "metacomputer")),
                         ("a marked bin/metacomputer in a folder with no lib/mcp_lazy.py",
                          os.path.join(nolib, "bin", "metacomputer"))):
        f.install(target)
        rc, out, err = f.run(lines(INIT, LIST))
        inst = out[0]["result"]["instructions"] if out and isinstance(out[0], dict) else ""
        check(f"~/.local/bin/metacomputer leading to {what}: never run, and it says so", rc == 0
              and not os.path.exists(marker) and "leads to another program" in inst, (rc, inst[:120], err[-200:]))
    # A command that ignores the end of its input and the signals: it never outlives the entry
    s = Home(td, "stubborn")
    open(os.path.join(s.root, "stub.py"), "w").write(STUBBORN)
    s.install()
    pidfile = os.path.join(s.root, "pid")
    env = {"HOME": s.home, "PATH": "/usr/bin:/bin", "STUB_PIDFILE": pidfile}

    def started():
        """The command's pid, once it's up and ignores the signals (it notes its pid after that)."""
        return int(open(pidfile).read()) if written(pidfile) else None
    # (a) the end of input: a deadline, then SIGTERM, then SIGKILL
    t0 = time.time()
    p = subprocess.Popen([NODE, ENTRY], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    pid = started()
    p.stdin.close()
    try:
        p.wait(40)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        p.kill()
        rc = "timeout"
    took = time.time() - t0
    check("a command that ignores the end of its input and every signal: at the end of input it gets a deadline, then "
          "SIGTERM, then SIGKILL; the entry exits once it's gone (well under a minute)", pid and rc != "timeout"
          and took < 30 and not running(pid), (pid, rc, round(took, 1), pid and running(pid)))
    if pid and running(pid):
        os.kill(pid, 9)
    # (b) a signal to the entry, (c) the same under a host whose own SIGTERM handler would exit at once, and (d) one
    # that comes while the command starts
    shim = os.path.join(td, "host-shim-term.cjs")
    open(shim, "w").write(HOST_SHIM)
    early = os.path.join(td, "early-signal.cjs")
    open(early, "w").write(EARLY_SIGNAL)
    held_in = os.path.join(s.root, "in.jsonl")
    open(held_in, "w").write(lines(INIT))
    for how, argv, extra in (("a SIGTERM to the entry", [NODE, ENTRY], {}),
                             ("a SIGTERM under a host whose own handler exits at once (the desktop app's Node)",
                              [NODE, "--require", shim, ENTRY],
                              {"SHIM_IN": held_in, "SHIM_OUT": os.path.join(s.root, "out.jsonl"), "SHIM_MESSAGES": "1",
                               "SHIM_HOLD": "1", "SHIM_EXIT_ON_TERM": "1"}),
                             ("a SIGTERM while the command starts", [NODE, "--require", early, ENTRY], {})):
        os.remove(pidfile) if os.path.exists(pidfile) else None
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env=dict(env, **extra))
        pid = started()         # (the entry's own signal handlers are set before it starts the command)
        if early not in argv:
            p.send_signal(signal.SIGTERM)
        try:
            p.wait(20)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            p.kill()
            rc = "timeout"
        time.sleep(0.2)
        check(f"{how}: the command gets SIGTERM, then SIGKILL, and is gone when the entry exits", pid
              and rc == 0 and not running(pid), (pid, rc, pid and running(pid)))
        if pid and running(pid):
            os.kill(pid, 9)
        try:
            p.stdin.close()
        except OSError:
            pass
    # Every line held to 1 MiB, also when a whole message arrives at once (as the desktop app's Node hands them over)
    n = Home(td, "nolimit")
    big = {"jsonrpc": "2.0", "id": 41, "method": "ping", "params": {"pad": "x" * (2 << 20)}}
    after = {"jsonrpc": "2.0", "id": 42, "method": "ping"}
    in_file, out_file = os.path.join(n.root, "in.jsonl"), os.path.join(n.root, "out.jsonl")
    open(in_file, "w").write(lines(INIT, big, after))
    r = subprocess.run([NODE, "--require", shim, ENTRY], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       timeout=60, env={"HOME": n.home, "PATH": "/usr/bin:/bin", "SHIM_IN": in_file, "SHIM_OUT": out_file,
                                        "SHIM_MESSAGES": "1"})
    ids = [json.loads(x).get("id") for x in open(out_file) if x.strip()] if os.path.exists(out_file) else []
    check("a request over 1 MiB that arrives whole, newline and all, is dropped, never parsed; the next is answered",
          r.returncode == 0 and ids == [1, 42], (r.returncode, ids, r.stderr[-200:]))


def main():
    td = tempfile.mkdtemp(prefix="mcomp-mcpb-")
    try:
        test_build(td)
        test_rules()
        test_words()
        test_entry(td)
        test_entry_review(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{len(FAILS)} failed" if FAILS else "\nall passed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
