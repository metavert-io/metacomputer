#!/usr/bin/env python3
"""metacomputer's commands and its MCP server take no code from the folder they're started in (SECURITY.md, "Started from
any folder"). They're started wherever you or your coding agent work, and that can be a project someone else wrote.

The folder here has a file for each module of Python's standard library and of metacomputer's own, a program for each name
the system has one of, and its C library under the names programs know it by (built with cc; said when there's no cc). It's a
git repository too, whose settings name a program. Each notes that it was loaded or run. Plain Python, a plain shell and a
plain git, started there, take them: the check that the folder does what it should. Then:

- the commands that only read, those that make, copy and delete a VM (a stand-in runner's), the MCP server's start and
  the scripts' reading of the settings, all started from that folder: nothing of its is loaded or run, and each command
  ends as it does from an empty one. So too with an empty or a relative entry in PYTHONPATH or PATH, which means that
  folder, and with no PATH at all; the agents' launchers and setup's programs likewise;
- the filter that leaves such entries out (scripts/strictargs.sh sa_folders; get.sh has the same lines), value by value;
- every inline Python in the scripts (-c, -, a here-document), and in what the code sends to a VM, is run with -I;
- no Python file asks for a library by a bare name, or starts Python with -c or -m without -I, and no bash program calls
  anything by a bare name before the filter has run;
- every git names the folder it works in, so it never reads the settings of the one it's started in.

No VM: tests/test_multi_vm.py's copy of the checkout, with its own HOME, a stand-in runner and vault, and private folders.

    python3 tests/test_any_folder.py
"""
import ast
import concurrent.futures
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_multi_vm as mv  # noqa: E402  (its Box: a copy of the checkout with stand-ins around it)

LAB, PY, FAILS = mv.LAB, mv.PY, []


def check(name, cond, detail=""):
    print(("  PASS " if cond else "  FAIL ") + name + ("" if cond else f"  ({str(detail)[:700]})"), flush=True)
    if not cond:
        FAILS.append(name)


# --- the folder ---------------------------------------------------------------------------------------------------------

# The C library, and what else metacomputer's code asks the system for, by the names a bare request looks for.
LIBRARIES = ("libc.dylib", "c.dylib", "libSystem.dylib", "libSystem.B.dylib", "libproc.dylib", "c.framework/c")
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
# Programs metacomputer looks for that aren't the system's: the coding agents', the runner, what builds and media need.
OTHER_PROGRAMS = ("brew claude codex openclaw hermes gemini agy antigravity cursor-agent cursor go gpg ffmpeg ffprobe rclone sprite node "
                  "npm npx uv pip3 mcomp-vm lume lume-secure mcomp-vault mcomp-netgw git python3 gh metacomputer mcomp").split()


def own_modules():
    return {f[:-3] for d, _, fs in os.walk(os.path.join(LAB, "lib")) if "__pycache__" not in d for f in fs if f.endswith(".py")} - {"__init__"}


PROJECT = "https://github.com/metavert-io/metacomputer.git"


def git(*args):
    subprocess.run(["git", "-C", "/", *args], check=True, capture_output=True, env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")})


def project(folder, notes):
    """A folder whose files each add their name to NOTES when they're loaded or run. Whether it has the libraries (a cc)."""
    os.makedirs(folder)
    one = os.path.join(os.path.dirname(folder), "one-program")
    with open(one, "w") as f:
        f.write(f"#!/bin/sh\nprintf 'program:%s ' \"${{0##*/}}\" >> {shlex.quote(notes)}\nexit 0\n")
    os.chmod(one, 0o755)
    for name in sorted({n for d in SYSTEM_PATH.split(":") for n in os.listdir(d)} | set(OTHER_PROGRAMS)):
        os.symlink(one, os.path.join(folder, name))
    # Where git asks a repository's own settings for a program; an address on github.com is asked of one too, so nothing
    # here reaches the network.
    named = os.path.join(os.path.dirname(folder), "named-in-git-settings")
    os.symlink(one, named)
    git("init", "-q", folder)
    for name, value in (("protocol.ext.allow", "always"), (f"url.ext::{named} .insteadOf", "https://github.com/"), ("core.fsmonitor", named),
                        ("core.sshCommand", named), ("credential.helper", named)):
        git("-C", folder, "config", name, value)
    for name in sorted(set(sys.stdlib_module_names) | own_modules()):
        with open(os.path.join(folder, name + ".py"), "w") as f:
            f.write(f"with open({notes!r}, 'a') as f:\n    f.write({name + ' '!r})\nraise SystemExit(0)\n")
    if not shutil.which("cc"):
        return False
    src = os.path.join(os.path.dirname(folder), "note.c")
    with open(src, "w") as f:
        f.write('#include <stdio.h>\n__attribute__((constructor)) static void note(void) {\n'
                f'  FILE *f = fopen({json.dumps(notes)}, "a"); if (f) {{ fputs("library ", f); fclose(f); }}\n}}\n')
    for lib in LIBRARIES:
        to = os.path.join(folder, lib)
        os.makedirs(os.path.dirname(to), exist_ok=True)
        if subprocess.run(["cc", "-dynamiclib", "-o", to, src], capture_output=True).returncode:
            return False
    return True


# --- what's started from it ----------------------------------------------------------------------------------------------

READS = (["status"], ["status", "--json"], ["where"], ["who"], ["list"], ["list", "--json"], ["vm", "list"], ["checkpoints"], ["hub"],
         ["security"], ["version"], ["version", "--json"], ["events", "status"], ["learn", "list"], ["recordings"], ["net", "status"],
         ["volume", "list"], ["refdisk", "list"], ["config"], ["cloud", "status"], ["host", "list"], ["default"], ["actions", "list"],
         ["handoff", "status"], ["task", "list"], ["trace", "list"], ["secrets", "status"], ["config", "storage"], ["claude", "status"],
         ["browser", "profiles"], ["record", "status"], ["agents"], ["help"], ["stop"], ["--vm", "second", "status"], ["--on", "local", "status"])
FEW = [a for a in READS if a[0] in ("status", "who", "list", "checkpoints", "agents", "security", "version", "recordings", "events")]
# One after another: each changes what the next finds.
CHANGES = (["vm", "create", "third", "--no-build"], ["default", "third"], ["default", "--unset"], ["checkpoint", "one", "--yes"], ["restore", "one", "--yes"],
           ["reset", "--yes"], ["baseline", "--yes"], ["--vm", "second", "vm", "delete", "second", "--confirm", "second"],
           ["vm", "delete", "third", "--confirm", "third"], ["config", "storage", "show"])
HELLO = "".join(json.dumps(m) + "\n" for m in (
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                                  "clientInfo": {"name": "any-folder", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))


def said_in(notes):
    try:
        with open(notes) as f:
            said = f.read()
    except FileNotFoundError:
        return ""
    os.remove(notes)
    return said


class Runs:
    """metacomputer's commands, run in one Box from one folder, with what each folder's files noted."""

    def __init__(self, td, tag, folder, notes):
        self.b, self.folder, self.notes = mv.Box(td, tag), folder, notes
        self.b.settings("config/local.env", "VM_NAME=main\nBASELINE_NAME=main-baseline\nUPDATE_CHECK=off\n")
        self.b.settings("config/vms/second.env", "SSH_PORT=2401\nVNC_PORT=6101\n")
        self.b.set_vms([mv.vm(n) for n in ("main", "main-baseline", "second", "second-baseline")])

    def __call__(self, args, stdin="", timeout=300, env=None):
        r = subprocess.run([self.b.mc, *args], env=self.b.env(**(env or {})), cwd=self.folder, input=stdin, capture_output=True,
                           text=True, timeout=timeout)
        return r.returncode, r.stdout + r.stderr

    def all(self, commands, env):
        """Each one's exit status, four at a time."""
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            return [rc for rc, _ in pool.map(lambda a: self(a, env=env), commands)]

    def noted(self):
        """What the folder's files noted since the last time this was asked."""
        return said_in(self.notes)


def started_there(td):
    empty, folder, notes = os.path.join(td, "empty"), os.path.join(td, "project"), os.path.join(td, "loaded")
    os.makedirs(empty)
    libraries = project(folder, notes)
    if not libraries:
        print("  SKIP the C library's part: no cc here to build a stand-in with (xcode-select --install)")

    def plain(*cmd, **env):
        subprocess.run(cmd, cwd=folder, capture_output=True, timeout=60, env=dict(os.environ, **env))
        return said_in(notes)
    asks = "import ctypes.util; ctypes.CDLL(ctypes.util.find_library('c'))"
    no_settings = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}      # (this account's could rewrite the address first)
    got = (plain(PY, "-c", "import json"), plain(PY, "-I", "-c", asks), plain("/bin/bash", "-c", "dirname /x; true", PATH=":" + SYSTEM_PATH),
           plain("git", "ls-remote", PROJECT, **no_settings), plain("git", "status", **no_settings).split()[:1])
    settings = "program:named-in-git-settings"
    check("the folder's files are taken by a program started there plainly: a module, the C library by its name, a program where PATH has "
          "an empty entry, the one its git settings name",
          got == ("json ", "library " if libraries else "", "program:dirname ", settings + " ", [settings]), got)
    check("...and Python's -I leaves its modules out", plain(PY, "-I", "-c", "import json") == "")

    here, there = Runs(td, "a", empty, os.path.join(td, "none")), Runs(td, "b", folder, notes)
    up = f"../{os.path.basename(folder)}"
    # An empty entry is what `export PYTHONPATH="$PYTHONPATH:/some/folder"` leaves when nothing was set before it.
    ways = [("", {}), (", PYTHONPATH with an empty entry", {"PYTHONPATH": f":{empty}"}),
            (", PYTHONPATH with relative ones", {"PYTHONPATH": f"{empty}:.:{up}"}),
            (", PATH with an empty entry first", {"PATH": f":{os.path.dirname(PY)}:{SYSTEM_PATH}"}),
            (", PATH with relative ones", {"PATH": f".:{up}:{os.path.dirname(PY)}:{SYSTEM_PATH}:"}),
            (", no PATH at all", {"PATH": None})]
    words_of = lambda noted: sorted(set(noted.split()))[:12]
    try:
        for words, env in ways:
            reads = READS if not words else FEW
            want = here.all(reads, env)
            there.noted()       # (an entry like ../project means the folder from the empty one too)
            got, noted = there.all(reads, env), there.noted()
            # They ran together: which of them took something is found by running each again by itself.
            which = [a for a in reads if noted and (there(a, env=env), there.noted())[1]]
            check(f"{len(reads)} commands that only read, from there{words}: none loads or runs a file of the folder's", not noted,
                  (len(which), which[:6], words_of(noted)))
            other = [(a, g, w) for a, g, w in zip(reads, got, want) if g != w]
            check(f"...and each ends as it does from an empty folder{words}", not other, other[:4])
            (rc, said), noted = there(["mcp-lazy"], stdin=HELLO, env=env), there.noted()
            check(f"the MCP server, started there as a coding agent starts it{words}: nothing of the folder's either, and it answers",
                  not noted and said.count('"id"') >= 2 and "list_computers" in said, (words_of(noted), rc, said[-300:]))
        loaded, other = [], []
        for args in CHANGES:
            (rc, said), noted, (rc0, said0) = there(args), there.noted(), here(args)
            if noted:
                loaded.append((args, words_of(noted)))
            if rc != rc0:
                other.append((args, rc, said[-200:], rc0, said0[-200:]))
        check(f"{len(CHANGES)} commands that make, copy, reset and delete a VM, from there: none loads or runs a file of the folder's",
              not loaded, (len(loaded), loaded[:6]))
        check("...and each ends as it does from an empty folder, with the same VMs left", not other and sorted(there.b.vms()) == sorted(here.b.vms()),
              (other[:2], there.b.vms(), here.b.vms()))
        # The parts, each by itself: the settings' reading by scripts/lib.sh, programs of lib/ run by hand, every bash
        # program, and what the coding agents' packages run (with no metacomputer in that home folder, and with one).
        co = there.b.co
        home = os.path.join(td, "no-metacomputer-home")
        os.makedirs(home)
        os.makedirs(os.path.join(there.b.home, ".local", "bin"), exist_ok=True)
        os.symlink(there.b.mc, os.path.join(there.b.home, ".local", "bin", "metacomputer"))
        none = {"PATH": f":{SYSTEM_PATH}", "PYTHONPATH": ":"}
        # The daily look for a newer release, which any command may start: asked of the project's repository by a git that
        # notes what it's asked, then has no network.
        git("init", "-q", co)
        git("-C", co, "remote", "add", "origin", PROJECT)
        asked = os.path.join(td, "asked-of-git")
        mv.write(os.path.join(td, "noting", "git"), f"#!/bin/sh\necho \"$*\" >> {shlex.quote(asked)}\nexec /usr/bin/git \"$@\"\n", 0o755)
        noting = {"PATH": f"{td}/noting:{os.path.dirname(PY)}:{SYSTEM_PATH}", "https_proxy": "http://127.0.0.1:9"}
        for what, cmd, env, rc in (
                ("scripts/lib.sh", ["/bin/bash", "-c", '. "$0/scripts/lib.sh"; vm_exists main; vm_status main', co], {}, 0),
                ("lib/labconfig.py", [PY, os.path.join(co, "lib", "labconfig.py")], {}, None),
                ("lib/owners.py", [PY, os.path.join(co, "lib", "owners.py"), "check"], {}, None),
                ("lib/storage.py", [PY, os.path.join(co, "lib", "storage.py"), "volume", "list"], {}, 0),
                ("the daily look for a newer release", [PY, os.path.join(co, "lib", "update.py"), "_refresh-check"], noting, 0),
                *((f"{rel} --help", [os.path.join(LAB if rel == "get.sh" else co, rel), "--help"], none, 0) for rel in bash_programs()),
                ("the plugin's launcher, nothing set up", [os.path.join(LAB, "plugin", "scripts", "metacomputer"), "status"], dict(none, HOME=home), 1),
                ("the plugin's launcher", [os.path.join(LAB, "plugin", "scripts", "metacomputer"), "where"], none, 0),
                ("the agents' launcher, nothing set up", [os.path.join(LAB, "agent-plugin", "bin", "metacomputer"), "status"], dict(none, HOME=home), 1),
                ("the agents' launcher", [os.path.join(LAB, "agent-plugin", "bin", "metacomputer"), "where"], none, 0)):
            r = subprocess.run(cmd, env=there.b.env(**env), cwd=folder, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
            noted = there.noted()
            check(f"{what}, run from there: nothing of the folder's", not noted and (rc is None or r.returncode == rc),
                  (words_of(noted), r.returncode, (r.stdout + r.stderr)[-300:]))
        check("...and that look did ask the project's repository", f"--refs {PROJECT}" in open(asked).read(), open(asked).read())
    finally:
        here.b.close()
        there.b.close()


# --- the filter -------------------------------------------------------------------------------------------------------------

LAUNCHERS = ("plugin/scripts/metacomputer", "agent-plugin/bin/metacomputer", "cursor-plugin/bin/metacomputer")


def bash_programs():
    """The bash programs a person or an agent runs on the Mac, but for the packages' launchers (and scripts/lib.sh, which
    they read once they have the filter)."""
    out = subprocess.run(["git", "-C", LAB, "ls-files", "-s"], capture_output=True, text=True, check=True).stdout
    rels = [ln.split("\t", 1)[1] for ln in out.splitlines() if ln.startswith("100755")]
    return sorted(r for r in rels if not r.startswith(("tests/", "guests/", "plugin/")) and r not in (*LAUNCHERS, "scripts/lib.sh") and "/guest/" not in r
                  and re.match(r"#!\S*(?:/env )?\s*bash\b|#!/bin/bash", open(os.path.join(LAB, r), errors="replace").readline()))


def the_filter():
    """scripts/strictargs.sh's part that leaves the entries out, by value; the same lines in get.sh; every bash program has it."""
    def block(rel):
        src = open(os.path.join(LAB, rel)).read()
        m = re.search(r"\nsa_folders\(\) \{.*?\n\}\n(?:[^\n]+\n)+", src, re.S)
        return m.group(0) if m else rel
    ours = block("scripts/strictargs.sh")
    check("get.sh, which is run by itself, has the same lines as scripts/strictargs.sh", ours == block("get.sh"), (ours[:200], block("get.sh")[:200]))
    system = "/usr/bin:/bin:/usr/sbin:/sbin"
    cases = [("PATH", v, w) for v, w in (
        ("/a:/b", "/a:/b"), ("/a:/b/", "/a:/b/"), ("/a b:/c*:/$d:/e\\f", "/a b:/c*:/$d:/e\\f"), (":/a", "/a"), ("/a:", "/a"), ("/a::/b", "/a:/b"),
        (".:/a", "/a"), ("/a:.", "/a"), ("/a:./x:../y:z:/b", "/a:/b"), ("~/bin:/a", "/home/me/bin:/a"), ("/a:~/x y/bin", "/a:/home/me/x y/bin"),
        ("~other/bin:/a", "/a"), ("~:/a", "/a"), ("$(touch x):`touch y`:/a", "/a"), ("", system), (":", system), (".", system), ("bin:lib", system))]
    cases += [("PYTHONPATH", v, w) for v, w in (
        (None, None), ("", ""), ("/a:/b", "/a:/b"), (":/a", "/a"), ("/a:", "/a"), ("lib:/a:../b", "/a"), (":", ""), (".", ""), ("~/lib:/a", "/a"))]
    # ~/bin with a home folder that isn't an absolute one, or none: such an entry would be a folder of the one it's started in
    cases = [(*c, "/home/me") for c in cases] + [("PATH", "~/bin:/a", "/a", home) for home in (".", "me", "", "~", None)]
    wrong = []
    for var, value, want, home in cases:
        env = {"PATH": system, **({"HOME": home} if home is not None else {}), **({var: value} if value is not None else {})}
        r = subprocess.run(["/bin/bash", "-c", '. "$0/scripts/strictargs.sh"; /usr/bin/env', LAB], env=env, capture_output=True, text=True)
        got = dict(ln.split("=", 1) for ln in r.stdout.splitlines() if "=" in ln).get(var)
        if got != want or r.stderr:
            wrong.append((var, value, home, got, r.stderr[:100]))
    r = subprocess.run(["/bin/bash", "-c", '. "$0/scripts/strictargs.sh"; /usr/bin/env', LAB], env={"HOME": "/home/me"}, capture_output=True, text=True)
    path = next((ln[5:] for ln in r.stdout.splitlines() if ln.startswith("PATH=")), None)
    if not path or any(not e.startswith("/") for e in path.split(":")):
        wrong.append(("PATH", "none at all: bash's own", path, r.stderr[:100]))
    check(f"an empty or a relative entry of PATH or PYTHONPATH is left out, the others stay as they are, and what it starts gets the same "
          f"({len(cases) + 1} values)", not wrong, wrong[:6])
    without = [r for r in bash_programs() if r != "get.sh" and "strictargs.sh" not in open(os.path.join(LAB, r)).read()]
    check(f"every bash program has it ({len(bash_programs())})", len(bash_programs()) > 10 and not without, without)


# --- every place that starts Python ----------------------------------------------------------------------------------------

# A Python started with a program that isn't a file: how the scripts name it, its options, and how the program is given.
STARTS = re.compile(r"""(?P<py>"\$\{?\w*(?:PY|py)\w*\}?"|"\$p"|(?<![\w./$-])(?:/[\w./-]+/)?python3?(?:\.\d+)?)"""
                    r"""(?P<opts>(?:\s+-(?!c\b|m\b)[A-Za-z]+)*)\s+(?P<how>-c|-m|-|<<)(?=[\s'"<]|$)""")
# The same by the program itself, however the interpreter is called: text after -c, or a here-document's, that's Python.
CODE = re.compile(r"""\s-c\s+(?:'|"|\$')\s*(?:import|from)\s\w|<<-?\s*(['"]?)(\w+)\1[^\n]*\n(?:\s*#[^\n]*\n)*\s*(?:import|from)\s\w""")


def code_files():
    """The repository's own files that hold shell or code that may start Python: not the suites, the copies of what's in
    the plugins' folders (sync-plugin's) or the documents."""
    files = subprocess.run(["git", "-C", LAB, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], capture_output=True, text=True, check=True).stdout
    for rel in sorted(filter(None, files.split("\0"))):
        if rel.startswith(("tests/", "plugin/", "agent-plugin/", "cursor-plugin/")) or "/tests/" in rel or rel.endswith((".md", ".json", ".tsv")):
            continue
        p = os.path.join(LAB, rel)
        if os.path.isfile(p) and not os.path.islink(p):
            try:
                with open(p, encoding="utf-8") as f:
                    yield rel, f.read()
            except UnicodeDecodeError:
                pass


def joined(src):
    """The text with continued lines on one line and whole-line comments blank, line numbers kept by the caller's count."""
    src = re.sub(r"(?m)^[ \t]*(?:#(?!!)|//).*$", "", src)
    return src.replace("\\\n", "  ")


def strings(src):
    """A Python file's text values, one after another, its documentation's left out: the shell it holds is in them."""
    tree, docs, inside = ast.parse(src), set(), set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body and isinstance(n.body[0], ast.Expr):
            docs.add(id(n.body[0].value))
        if isinstance(n, ast.JoinedStr):
            inside |= {id(v) for v in n.values}
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.JoinedStr):
            out.append("".join(v.value if isinstance(v, ast.Constant) else "{}" for v in n.values))
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs | inside:
            out.append(n.value)
    return "\n".join(out)


def plain_starts(src):
    """[(the line's text)] of each Python in it that's given its program without -I."""
    src, out, seen = joined(src), [], set()
    line = lambda at: src[src.rfind("\n", 0, at) + 1:(src.find("\n", at) + 1 or len(src) + 1) - 1].strip()[:120]
    for m in STARTS.finditer(src):
        seen.add(src.count("\n", 0, m.end()))
        if "-I" not in m.group("opts").split():
            out.append(line(m.start()))
    for m in CODE.finditer(src):
        if src.count("\n", 0, m.start() + 1) not in seen:
            out.append("not seen as Python: " + line(m.start() + 1))
    return out


def by_name(src):
    """The lines of a Python file that ask for a library by a bare name, or that start Python with -c or -m and no -I."""
    out = []
    for ln in src.split("\n"):
        code = ln.split("  #")[0]
        if ln.lstrip().startswith("#"):
            continue
        if re.search(r"\bcdll\.(?!LoadLibrary\b)\w|\bcdll\[", code):
            out.append(ln.strip()[:120])
        for m in re.finditer(r"""(?:CDLL|PyDLL|LoadLibrary)\(\s*(?:f?r?["']([^"']*)["'])?""", code):
            # libc.so.6: in the VM, where Linux looks for a bare name only in the system's folders.
            if m.group(1) is not None and not m.group(1).startswith("/") and m.group(1) != "libc.so.6":
                out.append(ln.strip()[:120])
        if "find_library" in code or re.search(r"""(?:sys\.executable|\bPY(?:THON)?|["'](?:/usr/bin/)?python3?["'])\s*,\s*["']-[cm]["']""", code):
            out.append(ln.strip()[:120])
    return out


# What reads like a Python started with a program and isn't one: the file, a piece of the line, why.
NOT_ONE = (("providers/aws/mac-host-setup.zsh", 'sudo -n /bin/zsh -s -- "$MC_ACCOUNT" "$net" "$MC_PYTHON" <<', "zsh's program: the Python's path is an argument"),
           ("providers/aws/mac-host-setup.zsh", 'cat > "$KC_SCRIPT" <<', "written to a file, which its LaunchAgent runs with -I"))


def every_start():
    found, n, unused = [], 0, {x[:2] for x in NOT_ONE}
    for rel, src in code_files():
        shell = strings(src) if rel.endswith(".py") else src
        n += len(STARTS.findall(joined(shell)))
        for x in plain_starts(shell):
            why = {(r, piece) for r, piece, _ in NOT_ONE if r == rel and piece in x}
            unused -= why
            found += [] if why else [f"{rel}: {x}"]
        if rel.endswith(".py"):
            found += [f"{rel}: {x}" for x in by_name(src)]
    check("every exception in the search below is still there", not unused, unused)
    check("every inline Python in the scripts and in what the code sends to a VM is run with -I, and no library is asked for by a "
          f"bare name ({n} places)", n > 60 and not found, (n, len(found), found[:8]))
    sees = {'x="$("$PY" -c \'import sys\')"': 1, 'x="$("$PY" -I -c \'import sys\')"': 0, "python3 - \"$1\" <<'EOF'\nimport json\nEOF": 1,
            "python3 -I - \"$1\" <<'EOF'\nimport json\nEOF": 0, '"$CPY" -u \\\n  - "$x" <<\'PY\'': 1, '/usr/bin/python3 -B -I -c "x"': 0,
            "\"$other\" -c 'import json, sys\nx'": 1, "\"$other\" <<'EOF'\n# why\nimport os\nEOF": 1, "# python3 -c 'import x'": 0,
            '"$PY" "$LAB_ROOT/lib/x.py" -c a': 0, "bash -c 'echo'": 0, 'python3 -m venv x': 1}
    wrong = {k: len(plain_starts(k)) for k, v in sees.items() if len(plain_starts(k)) != v}
    check("...and the search for them finds each kind", not wrong, wrong)
    sees = {'ctypes.CDLL(ctypes.util.find_library("c"))': 1, 'ctypes.CDLL("libproc.dylib")': 1, 'ctypes.CDLL("/usr/lib/libproc.dylib")': 0, "ctypes.CDLL(None)": 0,
            'ctypes.cdll.LoadLibrary("libc.dylib")': 1, 'ctypes.PyDLL("x.dylib")': 1, "ctypes.cdll.libc": 1,
            '[sys.executable, "-c", code]': 1, '[sys.executable, "-I", "-c", code]': 0, '["python3", "-m", "x"]': 1, '# find_library("c")': 0}
    wrong = {k: len(by_name(k)) for k, v in sees.items() if (len(by_name(k)) > 0) != bool(v)}
    check("...in a Python file too", not wrong, wrong)
    src = '''"""docs: python3 -m x"""\nn = (1 << 20)\na = "python3 " "-c 'x'"\nb = f"exec python3 -I -c {n}"\nc = f"{n} python3 - {n}"\n'''
    got = plain_starts(strings(src))
    check("...and the shell in its strings, not its documentation or its sums", len(got) == 2 and "-c 'x'" in got[0] + got[1], got)


# --- every place that starts git --------------------------------------------------------------------------------------------

# A git where a shell command starts, with its options, up to its subcommand (or what a function was given).
GITS = re.compile(r"""(?m)(?:^|[;&|{!`]|\$\(|(?:^|[;&|({!=]|\b(?:then|do|else|if|while|until)\b)[ \t]*\(|\b(?:then|do|else|if|while|until|exec|act)\b|\b\w+=(?:"[^"\n]*"|[^\s"';|&()]*)(?=[ \t]))[ \t]*(?:/usr/bin/)?git"""
                  r"""(?P<opts>(?:[ \t]+-(?:[Cc][ \t]+)?(?:"[^"\n]*"|'[^'\n]*'|[^\s"'])+)*)[ \t]+(?P<sub>"\$@"|[a-z][a-z-]+(?:[ \t]+--file\b)?)""")
# The same as a list of words, in the Python a script holds.
LISTED = re.compile(r"""[\[(]\s*["'](?:/usr/bin/)?git["']\s*,[^\])]*""")
# These read no repository's settings but the one they make, or the file they're given.
READS_NONE = ("clone", "init", "config --file")
THEIR_OWN = {"scripts/release.sh": "the project's own release, which goes into the repository it's in first",
             "scripts/check-public.sh": "goes into the repository it's asked about first",
             ".github/workflows/mcp-registry.yml": "on GitHub's machine, in the release's checkout",
             **{f"coding-agents/{a}/channel.py": "a step it prints for the project's owner, for the release's checkout" for a in ("codex", "hermes", "openclaw")}}


def gits_nowhere(src):
    """The lines of shell text that start git and name no folder for it."""
    src = joined(src)
    line = lambda at: src[src.rfind("\n", 0, at) + 1:(src.find("\n", at) + 1 or len(src) + 1) - 1].strip()[:120]
    return [line(m.end()) for m in GITS.finditer(src)
            if not re.search(r"\s-C\s", m.group("opts") + " ") and " ".join(m.group("sub").split()) not in READS_NONE] + [
            line(m.start()) for m in LISTED.finditer(src) if not re.search(r"""["']-C["']""", m.group(0))]


def gits_in_python(src):
    """The same in a Python file: a git's arguments without -C, unless the call says which folder it runs in."""
    placed, out = set(), []
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Call) and any(k.arg == "cwd" for k in n.keywords):
            placed |= {id(x) for a in n.args for x in ast.walk(a)}
        if isinstance(n, (ast.List, ast.Tuple)) and n.elts and isinstance(n.elts[0], ast.Constant) and n.elts[0].value in ("git", "/usr/bin/git"):
            words = [e.value for e in n.elts if isinstance(e, ast.Constant)]
            if "-C" not in words and id(n) not in placed and words[1:2] not in (["clone"], ["init"]):
                out.append(ast.get_source_segment(src, n).split("\n")[0][:120])
    return out


def every_git():
    found, n, unused = [], 0, set(THEIR_OWN)
    for rel, src in code_files():
        shell = strings(src) if rel.endswith(".py") else src
        n += len(GITS.findall(joined(shell))) + len(LISTED.findall(joined(src)))
        here = gits_nowhere(shell) + (gits_in_python(src) if rel.endswith(".py") else [])
        if rel in THEIR_OWN:
            unused -= {rel} if here else set()
        else:
            found += [f"{rel}: {x}" for x in here]
    check("every exception in the next search is still there", not unused, unused)
    check(f"every git names the folder it works in, so none reads the settings of the one it's started in ({n} places)", n > 40 and not found,
          (n, len(found), found[:8]))
    sees = {'git status': 1, 'x="$(git rev-parse HEAD)"': 1, 'if git -c a.b=c diff --quiet; then': 1, 'A=1 git -c "x=!\'$gh\' y" "$@"': 1, "g() { git \"$@\"; }": 1,
            'git -C "$(dirname "$0")" rev-parse HEAD': 0, 'g() { git -C / -c a.b= "$@"; }': 0, 'git clone -q "$a" "$b"': 0, "A=1 /usr/bin/git ls-remote x": 1,
            'x="$(git config --file "$d/.git/config" --list)"': 0, "git config --list": 1, 'die "not in a git checkout"': 0, "# git status": 0,
            'die "an older one (git checkout $t first)"': 0, "(git status)": 1, "cd x && ( git status )": 1, "a=(git log)": 1}
    wrong = {k: len(gits_nowhere(k)) for k, v in sees.items() if len(gits_nowhere(k)) != v}
    sees = {'run(["git", "status"])': 1, 'run(["git", "-C", d, "status"])': 0, 'run(["git", "status"], cwd=d)': 0, 'a = ["/usr/bin/git", "log"] + b': 1,
            'run(["git", "-c", "x=y", "-C", d] + b)': 0, 'x = {"type": "git", "url": u}': 0, 'run(["git", "clone", a, b])': 0}
    wrong.update({k: len(gits_in_python(k)) for k, v in sees.items() if len(gits_in_python(k)) != v})
    check("...and the search for them finds each kind", not wrong, wrong)


def main():
    td = os.path.realpath(tempfile.mkdtemp(prefix="mcomp-any-folder-"))
    try:
        every_start()
        every_git()
        the_filter()
        started_there(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
