#!/usr/bin/env python3
"""scripts/release.sh against a throwaway repository: no network, no GitHub, nothing of this checkout's.

    python3 tests/test_release.py

A bare repository in a temporary folder stands in for origin, and a clone of it for the checkout, holding a copy
of scripts/release.sh, a CHANGELOG, and stand-ins for scripts/check-public.sh, get.sh and every suite in
release.sh's NO_VM_SUITES (each logs that it ran; the test makes any of them fail). A stand-in `gh` logs its
arguments and answers `pr create`, `pr list` (from a file the test writes) and `release create`. It checks:
- the refusals, each changing nothing: a VERSION that isn't MAJOR.MINOR.PATCH or isn't newer than every tag; not
  on main; a tree that isn't clean; main behind origin; an [Unreleased] section with no entries; check-public
  failing (then no suite runs); a suite failing (twice: it runs once more on its own); --skip-tests without --dry-run; a tag
  only origin has;
- the dry run: every check, the CHANGELOG change shown, nothing changed (no branch, commit, push or PR);
- the real run: [Unreleased] moved to [VERSION] - DATE under a new empty [Unreleased], committed on
  release-vVERSION, check-public run again before the push, the branch pushed (main untouched), the PR opened
  against main, and the checkout back on a clean main;
- --tag: refused before the PR is merged, when the merge commit isn't on origin/main, or when the publish check (the real
  one) finds something in that commit's own files, which this checkout doesn't have; its dry run changes
  nothing; then an annotated tag on the merge commit, pushed, get.sh's dry run (from origin/main, in a temporary
  HOME) picking it, and with --draft-release a GitHub Release made only as a draft; a second --tag is refused.
- Every generator's --check (release.sh's GENERATOR_CHECKS, stand-ins that log): run before the suites, a failing one
  refusing the release (no suite runs); and on --tag, again on the merge commit's own files, then the channel checklist
  (scripts/release-channels.py, the real one, from the channels of coding-agents/): the channel files carrying the version
  checked against it, and every channel's steps in the registry's order, filled in with the version, the tag, the merge
  commit and the repository, in the dry run and after the tag.
- The MCP Bundle (scripts/build-mcpb.py, the real one, with the files it's made from): the dry run shows server.json's
  change (its version, and packages[0]: mcpb, the release asset's URL, the bundle's SHA-256, stdio); the release
  commit holds it, and the SHA is the bundle's built from that commit's files; --tag builds it again from the merge
  commit's files (git archive) and refuses, tagging nothing, when they make another bundle than the one pinned (a
  file it's made from changed after the PR), and with --draft-release attaches it to the draft.
- scripts/check-public.sh itself, on small repositories: whatever a tracked file's name and however it's written, what it says
  is looked at, and one that can't be read is a finding; a deny-list is found from the folder it's named in, and one that
  can't be read fails the check; -a takes in the commits of a HEAD that's on no branch, and fails without gitleaks; a git
  command that fails, fails the check.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({str(detail)[-700:]})" if detail and not cond else ""), flush=True)
    if not cond:
        FAILS.append(name)


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


SUITES = re.findall(r"\b(test_[a-z0-9_]+)", re.search(r"NO_VM_SUITES=\((.*?)\)",
                                                       open(os.path.join(LAB, "scripts", "release.sh")).read(), re.S)[1])
GENERATORS = re.findall(r"\b(scripts/[a-z0-9-]+\.py)", re.search(r"GENERATOR_CHECKS=\((.*?)\)",
                                                                open(os.path.join(LAB, "scripts", "release.sh")).read(), re.S)[1])
EXTENSION = """{
  "name": "metacomputer",
  "version": "0.2.0",
  "description": "a stand-in",
  "mcpServers": {"metacomputer": {"command": "x", "args": ["mcp-lazy"], "version": "not this one"}}
}
"""
CHANGELOG = """# Changelog

All notable changes are recorded here.

## [Unreleased]

### Added
- A new thing.

### Fixed
- An old bug.

## [0.2.0] - 2026-11-18

### Added
- The first public release.
"""
GH = r"""#!/usr/bin/env python3
import json, os, sys
with open(os.environ["STUB_GH_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
a = sys.argv[1:]
def text(option, limit):                                # what GitHub answers to one that's longer
    t = open(a[a.index(option) + 1], encoding="utf-8").read()
    if len(t) > limit:
        sys.exit("Body is too long (maximum is %d characters)" % limit)
    with open(os.environ["STUB_GH_LOG"] + ".body", "w", encoding="utf-8") as f:
        f.write(t)
if a[:2] == ["pr", "create"]:
    text("--body-file", 65536)
    print("https://example.invalid/metacomputer/pull/99")
elif a[:2] == ["pr", "list"]:
    p = os.environ.get("STUB_GH_PRS", "")
    print(open(p).read() if p and os.path.exists(p) else "[]")
elif a[:2] == ["release", "create"]:
    text("--notes-file", 125000)
    print("https://example.invalid/metacomputer/releases/tag/untagged-1")
else:
    sys.exit(1)
"""
GET_SH = r"""#!/bin/bash
# stand-in for get.sh --dry-run: names the newest vX.Y.Z tag of --repo and its commit, as get.sh does
repo=""; while [ $# -gt 0 ]; do [ "$1" = --repo ] && repo="$2"; shift; done
[ -n "$repo" ] || { echo "get.sh stand-in: no --repo"; exit 1; }
echo "HOME=$HOME" >> "$STUB_GETSH_LOG"
git ls-remote --tags "$repo" | python3 -c '
import re, sys
best = {}
for line in sys.stdin:
    sha, ref = line.split()
    m = re.fullmatch(r"refs/tags/v(\d+)\.(\d+)\.(\d+)(\^\{\})?", ref)
    if m:
        v = tuple(map(int, m.group(1, 2, 3)))
        if m.group(4) or v not in best:
            best[v] = sha
v = max(best)
print("  would check out release v%d.%d.%d, commit %s" % (v + (best[v][:12],)))'
"""
SUITE = """import json, os, sys, time
name, log = os.path.basename(__file__)[:-3], os.environ["STUB_SUITE_LOG"]
def words(var):
    return os.environ.get(var, "").split()
def ran():
    return open(log).read().split()
with open(log, "a") as f:
    f.write(name + "\\n")
with open(log + ".env", "a") as f:
    f.write(json.dumps([name] + [os.environ.get(v) for v in ("MCOMP_SESSIONS_DIR", "MCOMP_CONFIG", "CLAUDECODE")]) + "\\n")
end = time.time() + 30
while name in words("STUB_PAIR_SUITES") and not set(words("STUB_PAIR_SUITES")) <= set(ran()):   # each waits for the other to begin
    if time.time() > end:
        sys.exit(1)
    time.sleep(0.02)
sys.exit(1 if name in words("STUB_FAIL_SUITES") or name in words("STUB_FAIL_ONCE") and ran().count(name) == 1 else 0)
"""
GENERATOR = """import os, sys
name = os.path.basename(__file__)[:-3]
with open(os.environ["STUB_GEN_LOG"], "a") as f:
    f.write(name + " " + " ".join(sys.argv[1:]) + " " + os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "\\n")
sys.exit(1 if name in os.environ.get("STUB_FAIL_GENS", "").split() else 0)
"""
CHECK_PUBLIC = """#!/bin/bash
echo "check-public $*" >> "$STUB_CHECK_LOG"
[ -z "${STUB_CHECK_FAIL:-}" ] || { echo "leak: something private"; exit 1; }
echo "0 findings"
"""


class World:
    def __init__(self, td):
        self.td = td
        self.origin = os.path.join(td, "origin.git")
        self.work = os.path.join(td, "work")
        self.logs = {k: os.path.join(td, f"{k}.log") for k in ("gh", "suite", "check", "getsh", "gen")}
        self.prs = os.path.join(td, "prs.json")
        fakebin = os.path.join(td, "bin")
        write(os.path.join(fakebin, "gh"), GH, 0o755)
        write(os.path.join(fakebin, "gitleaks"), "#!/bin/sh\nexit 0\n", 0o755)      # (it finds nothing)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "MCOMP_"))}
        self.env.update(PATH=fakebin + ":" + os.environ.get("PATH", "/usr/bin:/bin"), HOME=os.path.join(td, "home"),
                        STUB_GEN_LOG=self.logs["gen"],
                        GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
                        GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid",
                        STUB_GH_LOG=self.logs["gh"], STUB_SUITE_LOG=self.logs["suite"],
                        STUB_CHECK_LOG=self.logs["check"], STUB_GETSH_LOG=self.logs["getsh"], STUB_GH_PRS=self.prs,
                        TMPDIR=os.path.join(td, "tmp"))
        os.makedirs(self.env["HOME"])
        os.makedirs(self.env["TMPDIR"])
        self.git("init", "-q", "--bare", "-b", "main", self.origin)
        self.git("clone", "-q", self.origin, self.work)
        self.git("-C", self.work, "checkout", "-q", "-b", "main")
        write(os.path.join(self.work, "CHANGELOG.md"), CHANGELOG)
        write(os.path.join(self.work, "gemini-extension.json"), EXTENSION)
        write(os.path.join(self.work, "scripts", "release.sh"),
              open(os.path.join(LAB, "scripts", "release.sh")).read(), 0o755)
        write(os.path.join(self.work, "scripts", "check-public.sh"), CHECK_PUBLIC, 0o755)
        for f in ("scripts/safe-rmtree.sh", "scripts/lib.sh", "config/defaults.env", "lib/safedelete.py", "lib/vms.py", "lib/termsafe.py",
                  "scripts/strictargs.sh", "lib/strictargs.py", "lib/cloud/providers.sh",   # release.sh's temporary folder goes through it
                  "lib/agentkit/agents.sh",                         # which channel file carries the release's version
                  "lib/guestkit/guests.sh"):                        # (scripts/lib.sh reads the guests' data)
            write(os.path.join(self.work, f), open(os.path.join(LAB, f)).read(), 0o755 if f.endswith(".sh") else 0o644)
        write(os.path.join(self.work, "get.sh"), GET_SH, 0o755)
        # what the MCP Bundle is made from (scripts/build-mcpb.py, the real one), and the registry's entry it's pinned in
        for f in ("scripts/build-mcpb.py", "lib/gensafe.py", "plugin/.claude-plugin/plugin.json",
                  "plugin/icon.png", "LICENSE", "server.json",
                  "scripts/check-public.allow",
                  "scripts/release-channels.py"):              # the channel checklist --tag prints (the real one)
            os.makedirs(os.path.dirname(os.path.join(self.work, f)), exist_ok=True)
            shutil.copy2(os.path.join(LAB, f), os.path.join(self.work, f))
        for d in ("lib/agentkit", "lib/guestkit", "coding-agents", "guests"):
            shutil.copytree(os.path.join(LAB, d), os.path.join(self.work, d), ignore=shutil.ignore_patterns("__pycache__"),
                            dirs_exist_ok=True)
        for s in SUITES:
            write(os.path.join(self.work, "tests", s + ".py"), SUITE)
        for g in GENERATORS:                                    # stand-ins: sync-plugin.py among them
            write(os.path.join(self.work, g), GENERATOR, 0o755)
        self.git("-C", self.work, "add", "-A")
        self.git("-C", self.work, "commit", "-q", "-m", "start")
        self.git("-C", self.work, "tag", "v0.2.0")
        self.git("-C", self.work, "push", "-q", "origin", "main", "v0.2.0")

    def git(self, *args, cwd=None):
        # (maintenance.auto off: a commit starts it in the background, and a clone right after can lose files it repacks)
        r = subprocess.run(["git", "-c", "maintenance.auto=false", *args], cwd=cwd, env=self.env, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)}: {r.stderr}")
        return r.stdout.strip()

    def release(self, *args, **env):
        for p in [*self.logs.values(), self.logs["suite"] + ".env", self.logs["gh"] + ".body"]:
            if os.path.exists(p):
                os.remove(p)
        e = dict(self.env, **env)
        return subprocess.run([os.path.join(self.work, "scripts", "release.sh"), *args], cwd=self.work, env=e,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)

    def log(self, k):
        p = self.logs[k]
        return open(p).read().splitlines() if os.path.exists(p) else []

    def state(self):
        """What a refusal must leave alone: branches here and on origin, tags, the CHANGELOG, HEAD, the tree."""
        return (self.git("-C", self.work, "for-each-ref", "--format=%(refname) %(objectname)"),
                self.git("ls-remote", self.origin), open(os.path.join(self.work, "CHANGELOG.md")).read(),
                self.git("-C", self.work, "rev-parse", "--abbrev-ref", "HEAD"),
                self.git("-C", self.work, "status", "--porcelain"))


def refusals(w):
    print("refusals: each changes nothing")
    before = w.state()

    def refused(name, args, want, code=None, **env):
        r = w.release(*args, **env)
        out = r.stdout + r.stderr
        check(name, (r.returncode == code if code is not None else r.returncode != 0) and want in out
              and w.state() == before and not any(a[:2] == ["pr", "create"] for a in map(json.loads, w.log("gh"))),
              (r.returncode, out[-500:]))
        return r

    refused("a VERSION with a v, or not MAJOR.MINOR.PATCH", ["v0.3.0"], "MAJOR.MINOR.PATCH", code=2)
    refused("…--skip-tests without --dry-run", ["0.3.0", "--skip-tests"], "goes with --dry-run only", code=2)
    refused("a VERSION that isn't newer than every tag", ["0.1.9"], "isn't newer than the newest release tag, v0.2.0")
    refused("a VERSION whose tag exists", ["0.2.0"], "already exists")
    w.git("-C", w.work, "switch", "-q", "-c", "elsewhere")
    before_b = w.state()
    r = w.release("0.3.0")
    check("not on main", r.returncode != 0 and "not main" in r.stderr and w.state() == before_b, r.stderr[-300:])
    w.git("-C", w.work, "switch", "-q", "main")
    w.git("-C", w.work, "branch", "-q", "-D", "elsewhere")
    write(os.path.join(w.work, "notes.txt"), "an untracked file\n")
    r = w.release("0.3.0")
    check("a tree that isn't clean (an untracked file)", r.returncode != 0 and "isn't clean" in r.stderr
          and "notes.txt" in r.stderr, r.stderr[-300:])
    os.remove(os.path.join(w.work, "notes.txt"))
    # origin moves on: this checkout's main is behind
    other = os.path.join(w.td, "other")
    w.git("clone", "-q", w.origin, other)
    write(os.path.join(other, "more.txt"), "x\n")
    w.git("-C", other, "add", "more.txt")
    w.git("-C", other, "commit", "-q", "-m", "more")
    w.git("-C", other, "push", "-q", "origin", "main")
    r = w.release("0.3.0")
    check("main behind origin/main", r.returncode != 0 and "isn't origin/main" in r.stderr
          and not w.log("suite"), r.stderr[-300:])
    w.git("-C", w.work, "pull", "-q", "--ff-only", "origin", "main")
    before = w.state()
    refused("check-public failing: refused, and no suite runs", ["0.3.0"], "check-public.sh -a didn't pass",
            STUB_CHECK_FAIL="1")
    check("…check-public ran with -a", w.log("check") == ["check-public -a"] and not w.log("suite"), w.log("check"))
    check("…and no generator check ran either", not w.log("gen"), w.log("gen"))
    r = refused("a generator's check failing: refused, naming it, and no suite runs", ["0.3.0", "--dry-run", "--skip-tests"],
                "generator check(s) failed: scripts/gen-agents.py", STUB_FAIL_GENS="gen-agents")
    check("…after running every generator's --check on this checkout's files",
          [x.split()[:2] for x in w.log("gen")] == [[os.path.basename(g)[:-3], "--check"] for g in GENERATORS]
          and all(x.split()[2] == w.work or os.path.realpath(x.split()[2]) == os.path.realpath(w.work) for x in w.log("gen"))
          and not w.log("suite"), w.log("gen"))
    r = refused("a suite failing: refused, naming it", ["0.3.0"], "suite(s) failed: test_hub", STUB_FAIL_SUITES="test_hub")
    check("…after running every suite, and that one once more at the end", w.log("suite")[-1] == "test_hub"
          and sorted(w.log("suite")) == sorted(SUITES + ["test_hub"]), w.log("suite"))
    logs = re.search(r"Their logs: (\S+)", r.stdout + r.stderr)
    check("…and keeping the logs of both runs", logs and {"test_hub.log", "test_hub-again.log"} <= set(os.listdir(logs[1])),
          (r.stdout + r.stderr)[-300:])
    # an [Unreleased] with no entries
    empty = CHANGELOG.replace("### Added\n- A new thing.\n\n### Fixed\n- An old bug.\n\n", "")
    write(os.path.join(w.work, "CHANGELOG.md"), empty)
    w.git("-C", w.work, "commit", "-q", "-am", "nothing to release")
    w.git("-C", w.work, "push", "-q", "origin", "main")
    before = w.state()
    refused("an [Unreleased] section with no entries", ["0.3.0"], "no entries")
    write(os.path.join(w.work, "CHANGELOG.md"), CHANGELOG)
    w.git("-C", w.work, "commit", "-q", "-am", "entries again")
    w.git("-C", w.work, "push", "-q", "origin", "main")
    # a tag only origin has (on a commit main doesn't hold, so fetching main doesn't bring it here)
    w.git("-C", other, "switch", "-q", "-c", "side")
    write(os.path.join(other, "side.txt"), "x\n")
    w.git("-C", other, "add", "side.txt")
    w.git("-C", other, "commit", "-q", "-m", "side")
    w.git("-C", other, "tag", "v0.2.5")
    w.git("-C", other, "push", "-q", "origin", "v0.2.5")
    r = w.release("0.2.5", "--dry-run", "--skip-tests")
    check("a VERSION whose tag only origin has is refused", r.returncode != 0
          and "already exists on origin" in r.stderr, r.stderr[-300:])
    r = w.release("0.2.4", "--dry-run", "--skip-tests")
    check("…and so is one older than origin's newest tag", r.returncode != 0
          and "isn't newer than the newest release tag, v0.2.5" in r.stderr, r.stderr[-300:])


def prepare(w):
    print("the dry run, then the real run")
    before = w.state()
    r = w.release("0.3.0", "--dry-run")
    date = time.strftime("%Y-%m-%d")
    check("the dry run passes its checks and shows the CHANGELOG change",
          r.returncode == 0 and f"+## [0.3.0] - {date}" in r.stdout and "Dry run: nothing was changed" in r.stdout,
          (r.returncode, (r.stdout + r.stderr)[-500:]))
    sha = bundle_sha(w.work, "0.3.0")
    check("…and server.json's: version 0.3.0, packages[0] the bundle (mcpb, the release asset's URL, its SHA-256, stdio)",
          # the mcpb line is added by the first release with a bundle and unchanged context after it (server.json is the
          # repository's own); the real run's check below pins packages[0] exactly
          '+  "version": "0.3.0",' in r.stdout and '"registryType": "mcpb",' in r.stdout
          and '+      "identifier": "https://github.com/metavert-io/metacomputer/releases/download/v0.3.0/metacomputer-0.3.0.mcpb",'
          in r.stdout and f'+      "fileSha256": "{sha}",' in r.stdout and f"the bundle, sha256 {sha}" in r.stdout,
          r.stdout[-1500:])
    check("…ran check-public, every generator's --check and every suite", w.log("check") == ["check-public -a"]
          and [x.split()[:2] for x in w.log("gen")] == [[os.path.basename(g)[:-3], "--check"] for g in GENERATORS]
          and sorted(w.log("suite")) == sorted(SUITES), (w.log("check"), w.log("gen"), len(w.log("suite"))))
    check("…and changed nothing (no branch, commit, push or PR)", w.state() == before and not w.log("gh"), w.log("gh"))
    r = w.release("0.3.0", "--dry-run", STUB_PAIR_SUITES=" ".join(SUITES[:2]), MCOMP_CONFIG="/nowhere.env", CLAUDECODE="1")
    envs = [json.loads(x) for x in open(w.logs["suite"] + ".env")]
    check("the suites run side by side (two that each wait for the other to begin both pass)", r.returncode == 0
          and w.log("suite").count(SUITES[0]) == 1, (r.stdout + r.stderr)[-500:])
    check("…each with a sessions folder of its own, and without MCOMP_CONFIG and CLAUDECODE",
          all(e[1] and e[2:] == [None, None] for e in envs) and len({e[1] for e in envs}) == len(SUITES), envs[:3])
    r = w.release("0.3.0", "--dry-run", "--skip-tests")
    check("--dry-run --skip-tests leaves out the suites", r.returncode == 0 and not w.log("suite"), r.stderr[-200:])

    main_before = w.git("ls-remote", w.origin, "refs/heads/main")
    r = w.release("0.3.0", STUB_FAIL_ONCE="test_hub")
    out = r.stdout + r.stderr
    check("the real run finishes and names the next step", r.returncode == 0 and "scripts/release.sh 0.3.0 --tag" in out,
          out[-600:])
    said = "passed only on its own, after failing beside the others: test_hub"
    check("…a suite that failed beside the others and passed on its own, last, named there and in the PR's text",
          w.log("suite")[-1] == "test_hub" and said in out and said in open(w.logs["gh"] + ".body").read(), out[-600:])
    check("…and the version's list of changes in that text", "## 0.3.0\n\n### Added\n- A new thing.\n\n### Fixed\n- An old bug.\n"
          in open(w.logs["gh"] + ".body").read(), open(w.logs["gh"] + ".body").read()[-300:])
    branch = w.git("ls-remote", w.origin, "refs/heads/release-v0.3.0")
    check("…pushes release-v0.3.0, and main on origin is untouched",
          branch and w.git("ls-remote", w.origin, "refs/heads/main") == main_before, (branch, main_before))
    new = w.git("-C", w.work, "show", "origin/release-v0.3.0:CHANGELOG.md") + "\n"
    want = CHANGELOG.replace("## [Unreleased]\n\n", f"## [Unreleased]\n\n## [0.3.0] - {date}\n\n", 1)
    check("…with [Unreleased] moved to [0.3.0] - DATE under a new, empty [Unreleased]", new == want, new)
    msg = w.git("-C", w.work, "log", "-1", "--format=%s", "origin/release-v0.3.0")
    files = w.git("-C", w.work, "diff", "--name-only", "origin/main", "origin/release-v0.3.0")
    check("…in one commit that changes only the CHANGELOG, gemini-extension.json and server.json",
          msg == "Release 0.3.0: CHANGELOG" and files.split() == ["CHANGELOG.md", "gemini-extension.json", "server.json"],
          (msg, files))
    srv = json.loads(w.git("-C", w.work, "show", "origin/release-v0.3.0:server.json"))
    tree = os.path.join(w.td, "branch-tree")
    os.makedirs(tree)
    subprocess.run(f"git archive origin/release-v0.3.0 | tar -x -C '{tree}'", shell=True, cwd=w.work, env=w.env, check=True)
    check("…whose server.json pins the bundle that commit's files make (version 0.3.0; the asset's URL; its SHA-256)",
          srv["version"] == "0.3.0" and srv["packages"] == [{
              "registryType": "mcpb",
              "identifier": "https://github.com/metavert-io/metacomputer/releases/download/v0.3.0/metacomputer-0.3.0.mcpb",
              "fileSha256": bundle_sha(tree, "0.3.0"), "transport": {"type": "stdio"}}]
          and list(srv)[list(srv).index("repository") + 1] == "packages", srv)
    ext = w.git("-C", w.work, "show", "origin/release-v0.3.0:gemini-extension.json") + "\n"
    check("…whose version line alone becomes 0.3.0", ext == EXTENSION.replace('"version": "0.2.0"', '"version": "0.3.0"'), ext)
    check("…check-public ran again before the push", w.log("check") == ["check-public -a", "check-public -a"], w.log("check"))
    gh = [json.loads(x) for x in w.log("gh")]
    pr = next((a for a in gh if a[:2] == ["pr", "create"]), [])
    check("…opens a PR from release-v0.3.0 against main",
          pr and pr[pr.index("--base") + 1] == "main" and pr[pr.index("--head") + 1] == "release-v0.3.0", gh)
    check("…and leaves the checkout on a clean main",
          w.git("-C", w.work, "rev-parse", "--abbrev-ref", "HEAD") == "main"
          and not w.git("-C", w.work, "status", "--porcelain")
          and w.git("-C", w.work, "rev-parse", "HEAD") == w.git("-C", w.work, "rev-parse", "origin/main"))
    r = w.release("0.3.0")
    check("a second run is refused (the branch exists)", r.returncode != 0 and "already exists" in r.stderr, r.stderr[-200:])


def merged(w):
    """What GitHub does when the PR is merged: a merge commit on origin's main. Returns the clone it's made in and the commit."""
    m = os.path.join(w.td, "merger")
    w.git("clone", "-q", w.origin, m)
    w.git("-C", m, "merge", "-q", "--no-ff", "-m", "Merge pull request #99", "origin/release-v0.3.0")
    w.git("-C", m, "push", "-q", "origin", "main")
    return m, w.git("-C", m, "rev-parse", "HEAD")


def tag(w):
    print("--tag after the merge")
    before = w.state()
    r = w.release("0.3.0", "--tag")
    check("--tag before the PR is merged is refused", r.returncode != 0 and "no merged pull request" in r.stderr
          and w.state() == before, r.stderr[-300:])
    m, sha = merged(w)
    write(w.prs, json.dumps([{"number": 99, "state": "MERGED", "mergeCommit": {"oid": "1" * 40},
                              "url": "https://example.invalid/pull/99"}]))
    r = w.release("0.3.0", "--tag")
    check("a merge commit that isn't on origin/main is refused", r.returncode != 0 and "isn't on origin/main" in r.stderr,
          r.stderr[-300:])
    # From here on the real publish check, with a word of the owner's own list, which no commit has. This checkout's main isn't
    # brought up to date after the merge, so what came with it is in none of its files or branches.
    write(os.path.join(w.work, "scripts", "check-public.sh"), open(os.path.join(LAB, "scripts", "check-public.sh")).read(), 0o755)
    write(os.path.join(w.work, "local", "publish-denylist.txt"), "heliotrope\n")
    write(os.path.join(m, "notes.txt"), "a heliotrope\n")
    w.git("-C", m, "add", "notes.txt")
    w.git("-C", m, "commit", "-q", "-m", "a private word, added in the review")
    w.git("-C", m, "push", "-q", "origin", "main")
    write(w.prs, json.dumps([{"number": 99, "state": "MERGED", "mergeCommit": {"oid": w.git("-C", m, "rev-parse", "HEAD")},
                              "url": "https://example.invalid/pull/99"}]))
    r = w.release("0.3.0", "--tag", "--dry-run")
    check("--tag refuses a merge commit with something private in its files, which this checkout doesn't have", r.returncode != 0
          and "notes.txt:1: [deny-list: heliotrope]" in r.stdout and "check-public.sh -a didn't pass" in r.stderr
          and "would run" not in r.stdout, (r.returncode, (r.stdout + r.stderr)[-700:]))
    os.remove(os.path.join(m, "notes.txt"))
    # a file the bundle is made from changes after the PR (here a commit on main named as the merge): another bundle
    write(os.path.join(m, "LICENSE"), open(os.path.join(m, "LICENSE")).read() + "\nchanged\n")
    w.git("-C", m, "commit", "-q", "-am", "the license changes after the release PR")
    w.git("-C", m, "push", "-q", "origin", "main")
    write(w.prs, json.dumps([{"number": 99, "state": "MERGED", "mergeCommit": {"oid": w.git("-C", m, "rev-parse", "HEAD")},
                              "url": "https://example.invalid/pull/99"}]))
    w.git("-C", w.work, "fetch", "-q", "origin", "main")           # (what the run fetches, so state() compares the rest)
    before = w.state()
    r = w.release("0.3.0", "--tag", "--draft-release")
    check("--tag refuses when the merge commit's files make another bundle than its server.json pins: nothing tagged, "
          "nothing drafted", r.returncode != 0 and "isn't the one its server.json pins (" in r.stderr and "nothing was tagged" in r.stderr
          and w.state() == before and not any(a[:2] == ["release", "create"] for a in map(json.loads, w.log("gh"))),
          (r.returncode, (r.stdout + r.stderr)[-500:]))
    write(w.prs, json.dumps([{"number": 99, "state": "MERGED", "mergeCommit": {"oid": sha},
                              "url": "https://example.invalid/pull/99"}]))
    before = w.state()
    r = w.release("0.3.0", "--tag", "--draft-release", "--dry-run")
    check("--tag --dry-run shows the tag and get.sh's pick today, and changes nothing",
          r.returncode == 0 and f"git tag -a v0.3.0 {sha[:12]}" in r.stdout and "would check out release v0.2.5" in r.stdout
          and w.state() == before and not any(a[:2] == ["release", "create"] for a in map(json.loads, w.log("gh"))),
          (r.returncode, (r.stdout + r.stderr)[-500:]))
    check("…after building the bundle again from the merge commit's files: the one its server.json pins",
          f"the bundle built from {sha[:12]}'s files is the one its server.json pins" in r.stdout
          and "metacomputer-0.3.0.mcpb" in r.stdout, r.stdout[-800:])
    check("…and the publish check on that commit's files and history, wherever this checkout is", "check-public: nothing found" in r.stdout
          and f"scripts/check-public.sh -a, on the files and history of {sha[:12]}\n" in r.stdout, r.stdout[:800])
    checklist(w, r.stdout, sha, "the dry run")
    r = w.release("0.3.0", "--tag", "--draft-release")
    out = r.stdout + r.stderr
    check("--tag tags, pushes and checks get.sh", r.returncode == 0 and "Released v0.3.0" in out, out[-600:])
    checklist(w, r.stdout, sha, "after the tag")
    check("…printed after the tag is pushed", r.stdout.index("pushed v0.3.0") < r.stdout.index("Every channel to refresh"),
          r.stdout[-400:])
    kind = w.git("--git-dir", w.origin, "cat-file", "-t", "refs/tags/v0.3.0")
    peeled = w.git("--git-dir", w.origin, "rev-parse", "refs/tags/v0.3.0^{commit}")
    check("…an annotated tag v0.3.0 on origin, on the merge commit", kind == "tag" and peeled == sha, (kind, peeled, sha))
    check("…get.sh's dry run ran in a temporary HOME, not yours",
          w.log("getsh") and all(x != f"HOME={w.env['HOME']}" and "mcomp-release." in x for x in w.log("getsh")),
          w.log("getsh"))
    check("…and saw the new tag", f"get.sh would install v0.3.0 (commit {sha[:12]})" in out, out[-400:])
    rel = [a for a in map(json.loads, w.log("gh")) if a[:1] == ["release"]]
    check("…the GitHub Release is only drafted, never published",
          len(rel) == 1 and rel[0][:3] == ["release", "create", "v0.3.0"] and "--draft" in rel[0]
          and "--verify-tag" in rel[0] and not any("draft=false" in x or x == "--latest" for x in rel[0]), rel)
    notes = rel[0][rel[0].index("--notes-file") + 1] if rel and "--notes-file" in rel[0] else ""
    check("…from the CHANGELOG's section (the notes file is gone with the run's temporary folder)",
          notes and not os.path.exists(notes), notes)
    check("…with the bundle attached (metacomputer-0.3.0.mcpb, built from the merge commit's files)",
          rel and rel[0][-1].endswith("/metacomputer-0.3.0.mcpb") and "gh workflow run mcp-registry.yml -f version=0.3.0" in out,
          (rel, out[-300:]))
    r = w.release("0.3.0", "--tag")
    check("a second --tag is refused (the tag exists)", r.returncode != 0 and "already exists" in r.stderr, r.stderr[-200:])


def long_list(td):
    print("a list of changes that's longer than GitHub takes (its stand-in here refuses those too)")
    entry = "- A new thing, and what it's for.\n"
    for size, whole in ((90_000, True), (130_000, False)):         # (a pull request's text: 65,536; a release's: 125,000)
        w = World(os.path.join(td, f"long-{size}"))
        write(os.path.join(w.work, "CHANGELOG.md"), CHANGELOG.replace("- A new thing.\n", entry * (size // len(entry) + 1)))
        w.git("-C", w.work, "commit", "-q", "-am", "a long list")
        w.git("-C", w.work, "push", "-q", "origin", "main")
        body = w.logs["gh"] + ".body"
        r = w.release("0.3.0")
        said = open(body).read() if os.path.exists(body) else ""
        check(f"{size:,} characters: the PR is opened, and its text says where they are", r.returncode == 0
              and entry not in said and "Read it in CHANGELOG.md, among this pull request's changes." in said, r.stderr[-300:])
        _, sha = merged(w)
        write(w.prs, json.dumps([{"number": 99, "state": "MERGED", "mergeCommit": {"oid": sha}, "url": "https://example.invalid/pull/99"}]))
        r = w.release("0.3.0", "--tag", "--draft-release")
        said = open(body).read() if os.path.exists(body) else ""
        check("…and the draft release " + ("has them all" if whole else "says so too"), r.returncode == 0
              and (said.count(entry) * len(entry) > size) == whole
              and ("Read it in CHANGELOG.md at v0.3.0." in said) != whole, (r.stderr[-300:], said[:200]))


def checklist(w, out, sha, when):
    """--tag's channel list (scripts/release-channels.py), from the channels of this checkout's coding-agents/ (the
    fixture's copy): the generator checks on the merge commit's files, the versioned files, every channel's lines."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from agentkit import registry
    names = [r["channel"] for n in registry.AGENTS if registry.has(n, "channel.py")
             for r in getattr(registry.module(n, "channel"), "RELEASE", ())]
    tail = out[out.find("Every channel to refresh for v0.3.0"):] if "Every channel to refresh for v0.3.0" in out else ""
    gens = [x.split() for x in w.log("gen")]
    check(f"{when}: the generator checks ran on the merge commit's own files (a temporary folder of the run's)",
          [g[:2] for g in gens[-len(GENERATORS):]] == [[os.path.basename(g)[:-3], "--check"] for g in GENERATORS]
          and all("mcomp-release." in g[2] and g[2].endswith("/tree") for g in gens[-len(GENERATORS):]), gens)
    check(f"{when}: every channel to refresh, from the channels, in the registry's order",
          tail and names and all(n in tail for n in names)
          and [tail.index(n) for n in names] == sorted(tail.index(n) for n in names), (names, tail[:1500]))
    check(f"{when}: the files that carry the version say v0.3.0's (server.json, gemini-extension.json)",
          "✓ server.json says 0.3.0" in tail and "✓ gemini-extension.json says 0.3.0" in tail, tail[:600])
    check(f"{when}: each line filled in: the version, the tag, the merge commit, the canonical repository (origin "
          "isn't GitHub here), the listing's words; no placeholder left",
          "gh workflow run mcp-registry.yml -R metavert-io/metacomputer -f version=0.3.0" in tail
          and f"sha: {sha}" in tail and "--source-ref v0.3.0" in tail and "metacomputer-0.3.0.zip" in tail
          and "Ubuntu or macOS" in tail and not re.search(r"\{[A-Z]+\}", tail), tail[-1500:])
    check(f"{when}: a channel not listed yet says so (when: once it's listed)", "when: once it's listed" in tail, tail[-600:])


def bundle_sha(tree, version):
    """The SHA-256 of the bundle a tree's own scripts/build-mcpb.py makes at version."""
    import hashlib
    out = os.path.join(tempfile.mkdtemp(), "b.mcpb")
    r = subprocess.run([sys.executable, "-B", os.path.join(tree, "scripts", "build-mcpb.py"), "--version", version, "--out", out],
                       capture_output=True, text=True, timeout=120)
    return hashlib.sha256(open(out, "rb").read()).hexdigest() if r.returncode == 0 else r.stderr


def bash32_arrays():
    """macOS's bash is 3.2, where "${a[@]}" of an empty array is an unbound variable under set -u: every array the
    release script expands must be guarded (${a[@]+"${a[@]}"}). v0.3.0's --tag stopped at get.sh's check because
    repo_arg is empty for the real repository, a case these tests (a local origin) don't reach."""
    print("bash 3.2 and empty arrays")
    src = open(os.path.join(LAB, "scripts", "release.sh")).read()
    bare = [m.group(0) for m in re.finditer(r'(?<!\+)"\$\{(\w+)\[@\]\}"', src)]
    check("release.sh expands no array without the empty-array guard", not bare, bare)


def publish_check(w):
    """scripts/check-public.sh itself, on small repositories, with a gitleaks that finds nothing: what it can't read is never
    counted as nothing found."""
    print("the publish check")
    mail, lists = "anna" + "@" + "mail-host.net", os.path.join(w.td, "lists")
    os.makedirs(lists)

    def commit(d, said):
        w.git("-C", d, "add", "-A")
        w.git("-C", d, "commit", "-q", "-m", said)

    def repository(name, files):
        d = os.path.join(w.td, name)
        w.git("init", "-q", "-b", "main", d)
        for f, data in files.items():
            with open(os.path.join(d, f), "wb") as out:
                out.write(data)
        commit(d, "start")
        return d

    def asked(d, *args, **env):
        r = subprocess.run([os.path.join(LAB, "scripts", "check-public.sh"), *args], cwd=d, env=dict(w.env, OPEN_SOURCE_PREP_DIR=lists, **env),
                           capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
        return r.returncode, r.stdout + r.stderr

    odd = {"caf\u00e9.txt": ("a name with an accent", f"write to {mail}\n".encode()),
           "a\tb.txt": ("a tab in its name", f"write to {mail}\n".encode()),
           "latin.txt": ("text that isn't UTF-8", f"R\u00e9union: {mail}\n".encode("latin-1")),
           "wide.txt": ("text in UTF-16", f"{mail}\n".encode("utf-16")),
           "picture.png": ("bytes that aren't text, and an address among them", b"\x89PNG\0\xff\x1b[2J " + mail.encode() + b"\0\xfe")}
    d = repository("odd", {"plain.txt": b"nothing in here\n"})
    rc, out = asked(d)
    check("a repository with nothing private in it passes", rc == 0 and "0 finding(s) in 1 tracked files" in out, (rc, out))
    for name, (what, data) in odd.items():
        d = repository("odd-" + name.split(".")[0], {name: data})
        rc, out = asked(d)
        check(f"a tracked file with {what}: what it says is looked at (found, exit 1)", rc == 1 and f"[email: {mail}]" in out
              and "1 finding(s) in 1 tracked files" in out and "\x1b" not in out, (rc, out))
    d = repository("odd-link", {"plain.txt": b"nothing in here\n"})
    os.symlink("/Users/" + "anna/notes.txt", os.path.join(d, "link"))
    commit(d, "a link")
    rc, out = asked(d)
    check("a tracked link: where it leads is what's published, and is looked at", rc == 1 and "link:1: [home-path:" in out, (rc, out))
    d = repository("odd-gone", {"plain.txt": b"nothing in here\n", "gone.txt": f"write to {mail}\n".encode()})
    os.remove(os.path.join(d, "gone.txt"))
    rc, out = asked(d)
    check("a tracked file that can't be read is a finding", rc == 1 and "gone.txt: [can't be read" in out, (rc, out))

    d = repository("words", {"plain.txt": b"a heliotrope\n"})
    sub = os.path.join(d, "sub")
    write(os.path.join(sub, "mine.txt"), "heliotrope\n")
    rc, out = asked(sub, "mine.txt")
    check("a deny-list named from a folder below the repository's top: its words are looked for", rc == 1
          and "plain.txt:1: [deny-list: heliotrope]" in out, (rc, out))
    r = subprocess.run(["/bin/bash", "-c", '"$0" <(echo heliotrope)', os.path.join(LAB, "scripts", "check-public.sh")], cwd=d, timeout=60,
                       env=dict(w.env, OPEN_SOURCE_PREP_DIR=lists), capture_output=True, text=True, stdin=subprocess.DEVNULL)
    check("... and those another command writes", r.returncode == 1 and "[deny-list: heliotrope]" in r.stdout, (r.returncode, r.stdout, r.stderr))
    shut = os.path.join(lists, "denylist.txt")
    write(shut, "heliotrope\n", 0)
    for what, args in (("with a mistake in its name", ("mien.txt",)), ("that's a folder", (".",)), ("of your own that can't be read", ())):
        rc, out = asked(sub, *args)
        check(f"a deny-list {what}: the check fails, naming it, and doesn't say how much it found", rc == 1 and "Traceback" not in out
              and "can't read" in out and (args or ["denylist.txt"])[0] in out and "finding(s)" not in out, (rc, out))
    os.remove(shut)

    d = repository("detached", {"plain.txt": b"nothing in here\n"})
    w.git("-C", d, "checkout", "-q", "--detach")
    write(os.path.join(d, "more.txt"), "nothing in here either\n")
    commit(d, f"thanks to {mail}")
    for args in ((), ("-a",)):
        rc, out = asked(d, *args)
        check(f"check-public.sh {' '.join(args)}: the commits of a HEAD that's on no branch are looked at", rc == 1 and re.search(
            r"commit \w{7} message: \[email: " + re.escape(mail), out), (rc, out))
    w.git("-C", d, "branch", "thanks")
    w.git("-C", d, "checkout", "-q", "--orphan", "new")
    (none, _), (rc, out) = asked(d), asked(d, "-a")
    check("... and with a HEAD that has no commit yet, those of the other branches (-a), or none", none == 0 and rc == 1 and mail in out,
          (none, rc, out))

    d, bare = repository("whole", {"plain.txt": b"nothing in here\n"}), os.path.join(w.td, "no-gitleaks")
    write(os.path.join(bare, "python3"), f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', 0o755)
    rc, out = asked(d, "-a", PATH=f"{bare}:/usr/bin:/bin")
    check("check-public.sh -a without gitleaks: it stops, says how to install it, and doesn't say how much it found", rc == 1
          and "brew install gitleaks" in out and "finding(s)" not in out, (rc, out))
    rc, out = asked(d, PATH=f"{bare}:/usr/bin:/bin")
    check("... without -a, a note that the secrets weren't looked for", rc == 0 and "gitleaks not installed" in out and "0 finding(s)" in out, (rc, out))
    first = w.git("-C", d, "rev-parse", "HEAD")
    write(os.path.join(d, "more.txt"), "nothing in here either\n")
    commit(d, "more")
    os.remove(os.path.join(d, ".git", "objects", first[:2], first[2:]))
    index = repository("index", {"plain.txt": b"nothing in here\n"})
    write(os.path.join(index, ".git", "index"), "not an index\n")
    for what, where in (("a commit of the history's that's missing", d), ("a list of files that git can't read", index)):
        rc, out = asked(where)
        check(f"a git command that fails ({what}): the check fails, and doesn't say how much it found", rc == 1 and "so not everything was checked" in out
              and "Traceback" not in out and "finding(s)" not in out, (rc, out))


def main():
    td = tempfile.mkdtemp(prefix="mcomp-release-test-")
    try:
        w = World(td)
        refusals(w)
        prepare(w)
        tag(w)
        long_list(td)
        bash32_arrays()
        publish_check(w)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{'FAILED: ' + ', '.join(FAILS) if FAILS else 'all passed'}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
