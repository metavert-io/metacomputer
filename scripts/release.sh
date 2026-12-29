#!/bin/bash
# release.sh: make a release of metacomputer in two steps, each through a pull request or a tag, never a push to
# main. Run it from a checkout of this repository (any folder inside it).
#
#   scripts/release.sh VERSION [--dry-run] [--skip-tests]
#       1. Prepare. Refuses unless: you're on main, up to date with origin/main, with a clean tree; the CHANGELOG
#          has an [Unreleased] section with entries; scripts/check-public.sh -a passes; every generator's --check
#          passes (GENERATOR_CHECKS below: the files made from the manifests and the listing's words are current);
#          and every no-VM test suite passes (NO_VM_SUITES below, the list in CLAUDE.md): several run side by side, and one
#          that fails runs once more on its own (the pull request names one that passed only then). Then it moves
#          [Unreleased] to [VERSION] - DATE
#          (a new, empty [Unreleased] above it), sets gemini-extension.json's version to VERSION, builds the MCP Bundle
#          (scripts/build-mcpb.py, at VERSION, from the files this commit holds) and pins it in server.json (its
#          version, and packages[0]: the release asset's URL, its SHA-256, stdio), commits that on a branch
#          release-vVERSION, pushes the branch,
#          opens a pull request against main (gh) and switches back to main. Merging the PR is up to you.
#          (Its text has the version's list of changes, as the draft release's has; where GitHub wouldn't take one that
#          long, the text says where to read it.)
#
#   scripts/release.sh VERSION --tag [--draft-release] [--dry-run]
#       2. After the PR is merged: runs scripts/check-public.sh -a on the merge commit's own files and history (this
#          checkout needn't have them), builds the MCP Bundle again from its files (git archive) and
#          refuses unless it's the one that commit's server.json pins, byte for byte; then tags the merge commit
#          vVERSION (annotated), pushes the tag, and runs get.sh's
#          dry run (the get.sh on origin/main, which the one-line install downloads) in a temporary HOME to
#          confirm it now installs vVERSION. --draft-release also drafts a GitHub Release from the CHANGELOG
#          section, with the bundle attached (metacomputer-VERSION.mcpb): a draft only, never published (publishing
#          it is the owner's decision; the registry workflow, mcp-registry.yml, runs after that). Nothing is uploaded
#          from CI. Last, it prints every channel to refresh for the release, from the channels themselves
#          (scripts/release-channels.py, run from the tagged commit's files after their generator checks): the
#          channel files that carry the version checked against VERSION, then each channel's steps and checks (the
#          MCP Registry, OpenAI's ZIP, ClawHub, Hermes Agent's catalog, ...), all of them the owner's to do.
#
#   --dry-run      run every check and show what it would do (the CHANGELOG and server.json changes as diffs, each
#                  command);
#                  change nothing (it does fetch origin, to know whether main is up to date)
#   --skip-tests   with --dry-run only: leave out the test suites (a quick look at the rest); a real run always
#                  runs them
#
# VERSION is MAJOR.MINOR.PATCH (get.sh installs the newest vX.Y.Z tag) and must be newer than every v* tag.
# Nothing here asks for or handles a credential: pushing and gh use your own git and gh setup.
set -uo pipefail

# (The longest first, so that the last ones to end are short.)
NO_VM_SUITES=(test_vm_storage test_help test_secrets test_install test_multi_vm test_remote test_hosts test_recording test_handoff
  test_vault_payments test_macos test_hub test_acting test_secret_capture test_vault_approvals test_events test_plugin test_tasks
  test_storage test_vm_claude test_guests test_build_refusals test_vault_ops test_agent_setup test_sprites test_any_folder
  test_vm_shell test_vm_runner test_bench_workdir test_vm_stop test_secret_mint test_session_guard test_vault_tokens
  test_guest_import test_doc_claims test_vault_codes test_hub_parity test_aws test_actionlog test_vault_import test_update
  test_cloudflare test_learn test_secret_fill test_release test_payments test_mcpb test_netpolicy test_owners test_hidden_text
  test_vercel test_agents test_termsafe test_page_guest test_key_pinning test_hubguards test_ssh_options test_browsers
  test_cloud_adapters test_bench_checks test_guest_profiles test_traces test_reset_sync test_botcheck)
# Every generator's check (each SCRIPT --check changes nothing and fails when what it makes isn't current), run before
# the release PR is opened and again, as a report, on the tagged commit's files.
GENERATOR_CHECKS=(scripts/sync-plugin.py scripts/gen-providers.py scripts/gen-agents.py scripts/gen-sinks.py
  scripts/gen-guests.py scripts/gen-browsers.py scripts/gen-payments.py scripts/build-openai-plugin.py)
REMOTE=origin
MAIN=main
CANONICAL_SLUG="metavert-io/metacomputer"   # get.sh's own repository: its dry run needs no --repo for it

usage() { sed -n '2,/^set -uo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
if [ -t 1 ]; then b=$'\033[1m'; g=$'\033[32m'; y=$'\033[33m'; r=$'\033[31m'; o=$'\033[0m'; else b=; g=; y=; r=; o=; fi
say()  { printf '%s\n' "$*"; }
ok()   { printf '%s\n' "  ${g}✓${o} $*"; }
warn() { printf '%s\n' "  ${y}!${o} $*"; }
step() { printf '\n%s\n' "${b}$*${o}"; }
die()  { printf '\n%s\n' "${r}release: $1${o}" >&2; shift; local l; for l in "$@"; do printf '%s\n' "  $l" >&2; done; exit 1; }
would() { printf '%s\n' "  would run: $*"; }

. "$(/usr/bin/dirname "$0")/strictargs.sh"
SA_DEFER=1
if ! sa_check release.sh "scripts/release.sh VERSION [--tag [--draft-release]] [--dry-run [--skip-tests]]" 1 1 \
       "--tag --dry-run --skip-tests --draft-release" "" "$@"; then usage; exit 0; fi
VERSION="" TAG_STEP=0 DRY=0 SKIP_TESTS=0 DRAFT=0 ALONE=""
for a in "$@"; do
  case "$a" in
    --tag) TAG_STEP=1 ;;
    --dry-run) DRY=1 ;;
    --skip-tests) SKIP_TESTS=1 ;;
    --draft-release) DRAFT=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "release: unknown option $a (see --help)" >&2; exit 2 ;;
    *) [ -z "$VERSION" ] || { echo "release: one VERSION only (see --help)" >&2; exit 2; }; VERSION="$a" ;;
  esac
done
[ -n "$VERSION" ] || { usage >&2; exit 2; }
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "release: VERSION is MAJOR.MINOR.PATCH, like 0.3.0 (no v)" >&2; exit 2; }
[ "$SKIP_TESTS" = 0 ] || [ "$DRY" = 1 ] || { echo "release: --skip-tests goes with --dry-run only" >&2; exit 2; }
[ "$DRAFT" = 0 ] || [ "$TAG_STEP" = 1 ] || { echo "release: --draft-release goes with --tag" >&2; exit 2; }
sa_parsed release.sh

ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null)" || die "not in a git checkout"
cd "$ROOT" || die "can't enter $ROOT"
TAG="v$VERSION" BRANCH="release-v$VERSION"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/mcomp-release.XXXXXX")" || die "couldn't make a temporary folder"
trap '"$ROOT/scripts/safe-rmtree.sh" --quiet "$TMP"' EXIT
command -v python3 >/dev/null 2>&1 || die "python3 not found"

# --- shared checks ------------------------------------------------------------------------------------------------
newest_tag() { # REMOTE_TAG_NAMES: the newest vX.Y.Z tag, here or on the remote
  { git tag -l 'v*'; printf '%s\n' "$1"; } | python3 -I -c '
import re, sys
vs = {tuple(map(int, l.strip()[1:].split("."))) for l in sys.stdin if re.fullmatch(r"v\d+\.\d+\.\d+", l.strip())}
print("v" + ".".join(map(str, max(vs))) if vs else "")'
}
newer() { # A B: A is a newer MAJOR.MINOR.PATCH than B
  python3 -I -c 'import sys; a, b = (tuple(map(int, v.split("."))) for v in sys.argv[1:3]); sys.exit(0 if a > b else 1)' "$1" "$2"
}
tag_free() {
  git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && die "the tag $TAG already exists here"
  local remote_tags last
  remote_tags="$(git ls-remote --tags --refs "$REMOTE" 'v*')" || die "couldn't list $REMOTE's tags"
  remote_tags="$(printf '%s\n' "$remote_tags" | sed -n 's#.*refs/tags/##p')"
  ! printf '%s\n' "$remote_tags" | grep -qxF "$TAG" || die "the tag $TAG already exists on $REMOTE"
  last="$(newest_tag "$remote_tags")" || die "couldn't compare the release tags"
  if [ -n "$last" ]; then
    newer "$VERSION" "${last#v}" || die "$VERSION isn't newer than the newest release tag, $last"
  fi
  ok "$TAG is free and newer than ${last:-every tag (there are none)}"
}
check_public() { # [COMMIT]: this checkout, or COMMIT's own files and history; standalone, gated on its exit code (never piped)
  local where=()
  if [ -n "${1:-}" ]; then
    # In a clone of its own, checked out there: this checkout may not have that commit in any of its branches.
    { git clone -q --shared --no-checkout "$ROOT" "$TMP/tagged" && git -C "$TMP/tagged" checkout -q --detach "$1"; } \
      || die "couldn't lay out ${1:0:12}'s files for the publish check"
    if [ -e local/publish-denylist.txt ] || [ -L local/publish-denylist.txt ]; then      # (your own words: no commit has them)
      { mkdir -p "$TMP/tagged/local" && cp local/publish-denylist.txt "$TMP/tagged/local/"; } || die "couldn't read local/publish-denylist.txt"
    fi
    where=(-r "$TMP/tagged")
  fi
  say "  scripts/check-public.sh -a${1:+, on the files and history of ${1:0:12}}"
  if "$ROOT/scripts/check-public.sh" ${where[@]+"${where[@]}"} -a; then
    ok "check-public: nothing found"
  else
    die "scripts/check-public.sh -a didn't pass (above), so nothing was released" \
      "Put it right (a file's change through a PR), and run this again."
  fi
}
gen_checks() { # DIR die|warn: each of GENERATOR_CHECKS on DIR's files, standalone, each gated on its own exit status
  local gen bad=()       # (not g: that's ok()'s colour)
  for gen in ${GENERATOR_CHECKS[@]+"${GENERATOR_CHECKS[@]}"}; do
    if python3 -B "$1/$gen" --check > "$TMP/generator.log" 2>&1 < /dev/null; then
      ok "$gen --check"
    else
      printf '  %s %s --check: failed\n' "${r}✗${o}" "$gen"; sed 's/^/      /' "$TMP/generator.log"; bad+=("$gen")
    fi
  done
  [ "${#bad[@]}" -eq 0 ] && return 0
  [ "$2" = die ] && die "${#bad[@]} generator check(s) failed: ${bad[*]}" \
    "Run each without --check, commit what it writes through a PR, and run this again."
  warn "${#bad[@]} generator check(s) failed on these files: ${bad[*]}"
  return 1
}
section_of() { # FILE VERSION: the body of CHANGELOG's ## [VERSION] section
  python3 -I - "$1" "$2" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"^## \[" + re.escape(sys.argv[2]) + r"\][^\n]*\n(.*?)(?=^## \[|\Z)", text, re.M | re.S)
sys.stdout.write(m.group(1).strip() + "\n" if m else "")
PY
}

notes_within() { # BYTES WHERE: the version's CHANGELOG section (notes.md), or WHERE it is when GitHub wouldn't take a text that long
  if [ "$(($(wc -c < "$TMP/notes.md")))" -le "$1" ]; then cat "$TMP/notes.md"
  else printf 'The list of changes is too long to show here. Read it in %s.\n' "$2"; fi
}

# --- step 2: tag the merged release ----------------------------------------------------------------------------
if [ "$TAG_STEP" = 1 ]; then
  step "Tagging $TAG$([ "$DRY" = 1 ] && echo "  (dry run: nothing changes)")"
  command -v gh >/dev/null 2>&1 || die "gh (GitHub's CLI) not found: it finds the merged pull request"
  git fetch -q "$REMOTE" "$MAIN" || die "couldn't fetch $REMOTE/$MAIN"
  tag_free
  prs="$(gh pr list --state all --head "$BRANCH" --base "$MAIN" --json number,state,mergeCommit,url)" \
    || die "gh couldn't list the pull requests for $BRANCH"
  merge="$(python3 -I -c '
import json, sys
prs = [p for p in json.loads(sys.argv[1] or "[]") if p.get("state") == "MERGED" and (p.get("mergeCommit") or {}).get("oid")]
print(prs[0]["mergeCommit"]["oid"] + " " + prs[0]["url"] if prs else "")' "$prs")" || die "couldn't read gh's answer"
  [ -n "$merge" ] || die "no merged pull request from $BRANCH into $MAIN yet" \
    "Prepare it with: scripts/release.sh $VERSION, and merge the pull request it opens; then run this again."
  sha="${merge%% *}" url="${merge#* }"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || die "gh named an odd merge commit: $sha"
  git merge-base --is-ancestor "$sha" "$REMOTE/$MAIN" 2>/dev/null \
    || die "the merge commit $sha (from $url) isn't on $REMOTE/$MAIN"
  ok "merged: $url, merge commit ${sha:0:12} on $REMOTE/$MAIN"
  git show "$sha:CHANGELOG.md" > "$TMP/CHANGELOG.md" 2>/dev/null || die "no CHANGELOG.md in $sha"
  grep -qE "^## \[$VERSION\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" "$TMP/CHANGELOG.md" \
    || die "the CHANGELOG at ${sha:0:12} has no '## [$VERSION] - DATE' section"
  section_of "$TMP/CHANGELOG.md" "$VERSION" > "$TMP/notes.md"
  notes_within 120000 "CHANGELOG.md at $TAG" > "$TMP/release.md"      # (GitHub's limit is 125,000 characters)
  ok "the CHANGELOG at ${sha:0:12} has [$VERSION]"
  check_public "$sha"
  # The MCP Bundle: built again from the merge commit's own files (what the tag will hold), it must be the one that
  # commit's server.json pins, byte for byte (its build is reproducible), or nothing is tagged.
  git show "$sha:server.json" > "$TMP/server.json" 2>/dev/null || die "no server.json in ${sha:0:12}"
  pinned="$(python3 -I - "$TMP/server.json" "$VERSION" <<'PY'
import json, re, sys
d, v = json.load(open(sys.argv[1], encoding="utf-8")), sys.argv[2]
p = (d.get("packages") or [{}])[0]
ok = (d.get("version") == v and p.get("registryType") == "mcpb" and p.get("transport") == {"type": "stdio"}
      and re.fullmatch(r"[0-9a-f]{64}", p.get("fileSha256") or "")
      and re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/releases/download/v" + re.escape(v)
                       + r"/metacomputer-" + re.escape(v) + r"\.mcpb", p.get("identifier") or ""))
print(p["fileSha256"] if ok else "")
PY
)" || die "couldn't read the server.json at ${sha:0:12}"
  [ -n "$pinned" ] || die "the server.json at ${sha:0:12} doesn't pin the bundle for $VERSION" \
    "(its version $VERSION, and packages[0]: mcpb, the release asset's URL, a SHA-256, stdio: what step 1 writes)"
  mkdir -p "$TMP/tree"
  git archive "$sha" | tar -x -C "$TMP/tree" || die "couldn't unpack the merge commit's files (git archive ${sha:0:12})"
  BUNDLE="$TMP/metacomputer-$VERSION.mcpb"
  python3 -B "$TMP/tree/scripts/build-mcpb.py" --version "$VERSION" --out "$BUNDLE" > "$TMP/bundle.log" 2>&1 \
    || { cat "$TMP/bundle.log" >&2; die "the MCP Bundle didn't build from ${sha:0:12}'s files (above)"; }
  built="$(shasum -a 256 "$BUNDLE" | cut -d' ' -f1)"
  [ "$built" = "$pinned" ] || die "the bundle built from ${sha:0:12}'s files (sha256 $built) isn't the one its server.json pins ($pinned): nothing was tagged" \
    "Something it's made from changed after the release PR was opened. Pin it again through a pull request" \
    "(server.json's packages[0].fileSha256: python3 scripts/build-mcpb.py --version $VERSION prints it), then run this again."
  ok "the bundle built from ${sha:0:12}'s files is the one its server.json pins (sha256 ${built:0:16}...)"

  url_origin="$(git remote get-url "$REMOTE")" || die "no remote $REMOTE"
  slug="$(printf '%s' "$url_origin" | sed -E 's#^(https://|ssh://git@|git@)github\.com[:/]##; s#\.git$##; s#/$##')"
  repo_arg=(); [ "$slug" = "$CANONICAL_SLUG" ] || repo_arg=(--repo "$url_origin")   # empty for the real repository (bash 3.2: guard it)
  gh_repo="$slug"; [[ "$gh_repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || gh_repo="$CANONICAL_SLUG"   # the channels' GitHub repository
  channels() { # after the tag: the tagged commit's generator checks, then every channel to refresh (its own files' list)
    step "Every channel to refresh for $TAG$([ "$DRY" = 1 ] && echo "  (once it's tagged)")"
    say "  The generator checks on ${sha:0:12}'s files (what the channels read from the repository):"
    gen_checks "$TMP/tree" warn
    if python3 -B "$TMP/tree/scripts/release-channels.py" "$VERSION" "$sha" "$gh_repo" > "$TMP/channels.txt" 2>&1 < /dev/null; then
      say ""; sed 's/^./  &/' "$TMP/channels.txt"
    else
      say ""; sed 's/^./  &/' "$TMP/channels.txt"
      warn "scripts/release-channels.py found something to fix (above): a channel file doesn't say $VERSION, or a channel's list is malformed"
    fi
  }
  git show "$REMOTE/$MAIN:get.sh" > "$TMP/get.sh" 2>/dev/null || die "no get.sh on $REMOTE/$MAIN"
  getsh_check() { # the release get.sh's dry run picks, from a temporary HOME
    mkdir -p "$TMP/home"
    HOME="$TMP/home" bash "$TMP/get.sh" --dry-run ${repo_arg[@]+"${repo_arg[@]}"} < /dev/null > "$TMP/get.log" 2>&1
  }

  if [ "$DRY" = 1 ]; then
    would git tag -a "$TAG" "${sha:0:12}" -m "\"metacomputer $VERSION\""
    would git push "$REMOTE" "refs/tags/$TAG"
    if getsh_check; then
      now="$(grep -o 'would check out [^,]*' "$TMP/get.log" | head -1)"
      say "  get.sh's dry run today: ${now:-no release line (see below)}; after the push it must say: would check out release $TAG"
    else
      warn "get.sh's dry run failed today (exit status above 0); its output:"; cat "$TMP/get.log"
    fi
    [ "$DRAFT" = 0 ] || would gh release create "$TAG" --draft --verify-tag --title "\"metacomputer $VERSION\"" --notes-file NOTES \
                                "metacomputer-$VERSION.mcpb"
    channels
    say ""; say "Dry run: nothing was changed. The release notes would be:"; cat "$TMP/release.md"
    exit 0
  fi

  git tag -a "$TAG" "$sha" -m "metacomputer $VERSION" || die "couldn't make the tag $TAG"
  ok "tagged ${sha:0:12} as $TAG (annotated)"
  git push "$REMOTE" "refs/tags/$TAG" || die "couldn't push $TAG to $REMOTE (the tag is here; push it with: git push $REMOTE refs/tags/$TAG)"
  ok "pushed $TAG to $REMOTE"
  step "Checking that the one-line install picks $TAG (get.sh --dry-run, temporary HOME)"
  if ! getsh_check; then
    cat "$TMP/get.log"
    die "get.sh's dry run failed (its output is above); the tag $TAG is pushed" "Look into it before announcing the release."
  fi
  if grep -q "would check out release $TAG, commit ${sha:0:12}" "$TMP/get.log"; then
    ok "get.sh would install $TAG (commit ${sha:0:12})"
  else
    cat "$TMP/get.log"
    die "get.sh's dry run doesn't pick $TAG at ${sha:0:12} (its output is above); the tag is pushed" \
      "Look into it before announcing the release."
  fi
  if [ "$DRAFT" = 1 ]; then
    rel="$(gh release create "$TAG" --draft --verify-tag --title "metacomputer $VERSION" --notes-file "$TMP/release.md" \
             "$BUNDLE")" \
      || die "gh couldn't draft the release (the tag is pushed): gh release create $TAG --draft --notes-file NOTES FILE.mcpb"
    ok "drafted a GitHub Release (a draft, not published), with the bundle attached (metacomputer-$VERSION.mcpb): $rel"
    say "  Publishing it is your decision: review it on GitHub, then publish it there. Then the registry entry:" \
        "  gh workflow run mcp-registry.yml -f version=$VERSION"
  else
    say "  No release drafted, so the bundle isn't attached. Its bytes come again from a checkout of $TAG:" \
        "  python3 scripts/build-mcpb.py --version $VERSION --out metacomputer-$VERSION.mcpb (sha256 ${built:0:16}...)," \
        "  then gh release upload $TAG metacomputer-$VERSION.mcpb, before the registry workflow runs."
  fi
  channels
  say ""; say "${g}Released $TAG.${o} Refresh the channels above (each is yours to do)."
  exit 0
fi

# --- step 1: prepare the release PR --------------------------------------------------------------------------------
step "Preparing $VERSION$([ "$DRY" = 1 ] && echo "  (dry run: nothing changes)")"
head_branch="$(git symbolic-ref -q --short HEAD)" || die "not on a branch (a detached HEAD): switch to $MAIN"
[ "$head_branch" = "$MAIN" ] || die "on the branch $head_branch, not $MAIN: git switch $MAIN"
dirty="$(git status --porcelain --untracked-files=normal)"
[ -z "$dirty" ] || die "the tree isn't clean (commit, move or remove these first):" "$dirty"
git fetch -q "$REMOTE" "$MAIN" || die "couldn't fetch $REMOTE/$MAIN"
[ "$(git rev-parse HEAD)" = "$(git rev-parse "$REMOTE/$MAIN")" ] \
  || die "$MAIN isn't $REMOTE/$MAIN (ahead, behind or both): git pull --ff-only, or look at what differs"
ok "on $MAIN at $(git rev-parse --short=12 HEAD), the same as $REMOTE/$MAIN, clean tree"
tag_free
git rev-parse -q --verify "refs/heads/$BRANCH" >/dev/null && die "the branch $BRANCH already exists here"
remote_branch="$(git ls-remote --heads "$REMOTE" "refs/heads/$BRANCH")" || die "couldn't list $REMOTE's branches"
[ -z "$remote_branch" ] || die "the branch $BRANCH already exists on $REMOTE"

unreleased_entries() { # FILE VERSION: how many entries [Unreleased] has (or HAS_VERSION / NO_SECTION)
  python3 -I - "$1" "$2" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
if re.search(r"^## \[" + re.escape(sys.argv[2]) + r"\]", text, re.M):
    print("HAS_VERSION")
    sys.exit()
m = re.search(r"^## \[Unreleased\][ \t]*\n(.*?)(?=^## \[|\Z)", text, re.M | re.S)
print(sum(1 for line in m.group(1).splitlines() if line.startswith("- ")) if m else "NO_SECTION")
PY
}
entries="$(unreleased_entries CHANGELOG.md "$VERSION")"
case "$entries" in
  HAS_VERSION) die "the CHANGELOG already has a [$VERSION] section" ;;
  NO_SECTION) die "the CHANGELOG has no '## [Unreleased]' section" ;;
  0|"") die "the CHANGELOG's [Unreleased] section has no entries ('- ' lines): nothing to release" ;;
esac
ok "the CHANGELOG's [Unreleased] has $entries entries"
check_public
step "Generator checks (${#GENERATOR_CHECKS[@]})"
gen_checks "$ROOT" die

if [ "$SKIP_TESTS" = 1 ]; then
  warn "test suites left out (--skip-tests, dry run only)"
else
  SUITES_AT_ONCE=$(( $(/usr/sbin/sysctl -n hw.ncpu 2>/dev/null || echo 6) / 3 ))   # (a third of the processors, 2 to 6)
  [ "$SUITES_AT_ONCE" -ge 2 ] || SUITES_AT_ONCE=2
  [ "$SUITES_AT_ONCE" -le 6 ] || SUITES_AT_ONCE=6
  step "No-VM test suites (${#NO_VM_SUITES[@]}, $SUITES_AT_ONCE side by side; logs in $TMP/tests until this ends)"
  mkdir -p "$TMP/tests"
  # Each is standalone and gated on its own exit status; its output goes to a file, not through a pipe. Session records
  # (lib/sessionvm.py) of the bridges and claims a suite makes go to a folder of its own, never the account's. A suite that
  # fails runs once more, on its own, when the others are done (one that waits a fixed time can fail on a busy Mac); that run
  # decides, and ALONE names it for the pull request.
  python3 -I - "$TMP/tests" "$SUITES_AT_ONCE" "${g}✓${o}" "${r}✗${o}" ${NO_VM_SUITES[@]+"${NO_VM_SUITES[@]}"} <<'PY'
import concurrent.futures, os, subprocess, sys, time
out, at_once, good, bad, names = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5:]
env = {k: v for k, v in os.environ.items() if k not in ("MCOMP_CONFIG", "CLAUDECODE")}


def run(name, again=""):
    start, own = time.monotonic(), os.path.join(out, name + again)
    if not os.path.isfile(f"tests/{name}.py"):
        print(f"  {bad} {name}: missing", flush=True)
        return False
    with open(own + ".log", "wb") as log:
        rc = subprocess.run(["python3", f"tests/{name}.py"], env=dict(env, MCOMP_SESSIONS_DIR=own + ".sessions"),
                            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT).returncode
    print(f"  {bad if rc else good} {name}{' on its own' if again else ''} ({time.monotonic() - start:.0f}s)"
          f"{': failed' if rc else ''}", flush=True)
    return rc == 0


pool = concurrent.futures.ThreadPoolExecutor(at_once)
try:
    passed = dict(zip(names, pool.map(run, names)))
    failed = [n for n in names if not passed[n]]
    alone = [n for n in failed if run(n, "-again")]
except KeyboardInterrupt:                    # (Ctrl-C reaches the suites that run as well: nothing more starts)
    pool.shutdown(wait=True, cancel_futures=True)
    sys.exit(130)
for name, what in (("failed", [n for n in failed if n not in alone]), ("alone", alone)):
    with open(os.path.join(out, name), "w") as f:
        f.write(" ".join(what))
PY
  rc=$?
  [ "$rc" = 0 ] && [ -f "$TMP/tests/failed" ] && [ -f "$TMP/tests/alone" ] || die "the test suites didn't run to their end (exit $rc)"
  failed="$(cat "$TMP/tests/failed")" ALONE="$(cat "$TMP/tests/alone")"
  if [ -n "$failed$ALONE" ]; then
    keep="$(mktemp -d "${TMPDIR:-/tmp}/mcomp-release-logs.XXXXXX")" && cp "$TMP"/tests/*.log "$keep/" 2>/dev/null
  fi
  [ -z "$failed" ] || die "$(wc -w <<< "$failed" | tr -d ' ') suite(s) failed: $failed" "Their logs: ${keep:-(not kept)}"
  [ -z "$ALONE" ] || warn "passed only on its own, after failing beside the others: $ALONE (the logs: ${keep:-(not kept)})"
  ok "all ${#NO_VM_SUITES[@]} suites passed"
fi

DATE="$(date +%Y-%m-%d)"
cp CHANGELOG.md "$TMP/CHANGELOG.new"
python3 -I - "$TMP/CHANGELOG.new" "$VERSION" "$DATE" <<'PY' || die "couldn't rewrite the CHANGELOG"
import re, sys
path, version, date = sys.argv[1:4]
text = open(path, encoding="utf-8").read()
new, n = re.subn(r"^## \[Unreleased\][ \t]*\n", f"## [Unreleased]\n\n## [{version}] - {date}\n", text, count=1, flags=re.M)
if n != 1:
    sys.exit(1)
new = re.sub(r"(## \[" + re.escape(version) + r"\] - [0-9-]+\n)\n*", r"\1\n", new, count=1)
open(path, "w", encoding="utf-8").write(new)
PY
# The channel file that carries the release's version (an agent's manifest's "release_file": its agent shows it, and
# its gallery lists it) is the release's too: set in the same commit. Its one top-level "version" line changes, and the
# file must still read as that version.
. "$ROOT/lib/agentkit/agents.sh" || die "couldn't read lib/agentkit/agents.sh: this checkout is incomplete"
EXT="$MC_AGENT_RELEASE_FILE"
FILES=(CHANGELOG.md)
if [ -f "$EXT" ]; then
  python3 -I - "$EXT" "$VERSION" > "$TMP/ext.new" <<'PY' || die "couldn't set the version in $EXT"
import json, re, sys
path, version = sys.argv[1:3]
text = open(path, encoding="utf-8").read()
new, n = re.subn(r'^(  "version": ")[^"\n]*(",?)$', lambda m: m.group(1) + version + m.group(2), text, count=1, flags=re.M)
if n != 1 or json.loads(new).get("version") != version:
    sys.exit(1)
sys.stdout.write(new)
PY
  FILES+=("$EXT")
fi
# The MCP Bundle (scripts/build-mcpb.py), built at VERSION from the files this commit holds (the tree is clean), and
# pinned in server.json in the same commit: its version, and packages[0], the release asset's URL and SHA-256 (the
# bundle doesn't hold server.json, so the tag builds the same bytes; step 2 and the registry workflow check that).
python3 -B scripts/build-mcpb.py --version "$VERSION" --out "$TMP/bundle.mcpb" > "$TMP/bundle.log" 2>&1 \
  || { cat "$TMP/bundle.log" >&2; die "the MCP Bundle didn't build (scripts/build-mcpb.py, above)"; }
BUNDLE_SHA="$(shasum -a 256 "$TMP/bundle.mcpb" | cut -d' ' -f1)"
python3 -I - server.json "$VERSION" "$BUNDLE_SHA" > "$TMP/server.new" <<'PY' || die "couldn't pin the bundle in server.json"
import json, re, sys
path, version, sha = sys.argv[1:4]
d = json.load(open(path, encoding="utf-8"))
repo = d["repository"]["url"].rstrip("/")
if not re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or not re.fullmatch(r"[0-9a-f]{64}", sha):
    sys.exit(1)
pkg = {"registryType": "mcpb", "identifier": f"{repo}/releases/download/v{version}/metacomputer-{version}.mcpb",
       "fileSha256": sha, "transport": {"type": "stdio"}}
d["version"] = version
if "packages" in d:
    d["packages"] = [pkg] + list(d["packages"] or [])[1:]
else:                                       # after repository, where the registry's examples have it
    d = {k: v for i in d.items() for k, v in ([i, ("packages", [pkg])] if i[0] == "repository" else [i])}
sys.stdout.write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
PY
FILES+=(server.json)
section_of "$TMP/CHANGELOG.new" "$VERSION" > "$TMP/notes.md"
{
  printf 'Release %s: moves the CHANGELOG'"'"'s [Unreleased] entries to [%s] - %s.\n\n' "$VERSION" "$VERSION" "$DATE"
  printf 'Checked before this PR was opened: main at %s, a clean tree, `scripts/check-public.sh -a`, the %s generator checks, and the %s no-VM suites%s.\n\n' \
    "$(git rev-parse --short=12 HEAD)" "${#GENERATOR_CHECKS[@]}" "${#NO_VM_SUITES[@]}" \
    "$([ "$SKIP_TESTS" = 1 ] && echo " (left out: dry run)")${ALONE:+ (passed only on its own, after failing beside the others: $ALONE)}"
  printf 'The MCP Bundle, metacomputer-%s.mcpb, is pinned in server.json: sha256 %s.\n\n' "$VERSION" "$BUNDLE_SHA"
  printf 'After merging: `scripts/release.sh %s --tag` builds the bundle again from the merge commit (it must match), tags it %s, pushes the tag, checks that get.sh installs it, and prints every channel to refresh.\n\n' "$VERSION" "$TAG"
  printf '## %s\n\n' "$VERSION"; notes_within 60000 "CHANGELOG.md, among this pull request's changes"   # (GitHub's: 65,536)
} > "$TMP/pr.md"

if [ "$DRY" = 1 ]; then
  step "What it would do"
  say "  the CHANGELOG change:"
  diff -u CHANGELOG.md "$TMP/CHANGELOG.new" | sed 's/^/    /'
  [ ! -f "$TMP/ext.new" ] || diff -u "$EXT" "$TMP/ext.new" | sed 's/^/    /'
  say "  the server.json change (the bundle, sha256 $BUNDLE_SHA):"
  diff -u server.json "$TMP/server.new" | sed 's/^/    /'
  would git switch -c "$BRANCH"
  would git commit -m "\"Release $VERSION: CHANGELOG\"" ${FILES[@]+"${FILES[@]}"}
  would scripts/check-public.sh -a
  would git push -u "$REMOTE" "HEAD:refs/heads/$BRANCH"
  would gh pr create --base "$MAIN" --head "$BRANCH" --title "\"Release $VERSION\"" --body-file PR.md
  would git switch "$MAIN"
  say ""; say "Dry run: nothing was changed."
  exit 0
fi

command -v gh >/dev/null 2>&1 || die "gh (GitHub's CLI) not found: it opens the pull request"
git switch -q -c "$BRANCH" || die "couldn't make the branch $BRANCH"
cp "$TMP/CHANGELOG.new" CHANGELOG.md
[ ! -f "$TMP/ext.new" ] || cp "$TMP/ext.new" "$EXT"
cp "$TMP/server.new" server.json
back() { git switch -q "$MAIN" 2>/dev/null || warn "couldn't switch back to $MAIN"; }
if ! git commit -q -m "Release $VERSION: CHANGELOG" -- ${FILES[@]+"${FILES[@]}"}; then
  git checkout -q -- ${FILES[@]+"${FILES[@]}"}; back; git branch -q -D "$BRANCH"
  die "couldn't commit the CHANGELOG (nothing was pushed)"
fi
ok "committed the CHANGELOG on $BRANCH ($(git rev-parse --short=12 HEAD))"
say "  scripts/check-public.sh -a, again, before the push"
if ! "$ROOT/scripts/check-public.sh" -a; then
  back
  die "check-public didn't pass after the commit (above); nothing was pushed" "The commit stays on $BRANCH for you to look at."
fi
git push -q -u "$REMOTE" "HEAD:refs/heads/$BRANCH" || { back; die "couldn't push $BRANCH (it stays here)"; }
ok "pushed $BRANCH to $REMOTE"
pr="$(gh pr create --base "$MAIN" --head "$BRANCH" --title "Release $VERSION" --body-file "$TMP/pr.md")" \
  || { back; die "gh couldn't open the pull request; $BRANCH is pushed: gh pr create --base $MAIN --head $BRANCH"; }
back
ok "opened $pr"
say ""
say "${g}Next:${o} review and merge $pr; then: scripts/release.sh $VERSION --tag"
