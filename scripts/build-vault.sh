#!/bin/bash
# Build mcomp-vault, the secrets vault behind `metacomputer secrets` (SECURITY.md,
# "Secrets and logins"). Needs Apple's Command Line Tools (swiftc); macOS 15+.
#
#   scripts/build-vault.sh              build, sign and install to
#                                       ~/.local/share/metacomputer/bin/mcomp-vault
#                                       (skipped when the installed one is this source)
#   scripts/build-vault.sh --force      rebuild and install even if it's up to date
#   scripts/build-vault.sh --out PATH   build a release binary at PATH; don't install
#   scripts/build-vault.sh --test PATH  build a TEST binary at PATH, never in the install
#                                       folder: it honours MCOMP_VAULT_TEST_SSH (a stub
#                                       instead of /usr/bin/ssh), MCOMP_VAULT_TEST_LISTENERS,
#                                       MCOMP_VAULT_TEST_PROMPT_TIMEOUT, MCOMP_VAULT_TEST_LOCAL_AUTH
#                                       (a stand-in for the person at the Touch ID dialog, which a
#                                       test build never shows), MCOMP_VAULT_TEST_BIOMETRY (a
#                                       stand-in for "this Mac has Touch ID"), MCOMP_VAULT_TEST_CHROME_DIR
#                                       and MCOMP_VAULT_TEST_CHROME_KEY (synthetic Chrome profiles; it
#                                       never reads the real ones or asks the Keychain), and runs only
#                                       with MCOMP_VAULT_DIR outside ~/Library; tests/test_secrets.py
#                                       uses it. Release builds don't contain that code.
#
# The VM side of a fill isn't in this binary: it's /opt/metacomputer/bin/secret-fill,
# installed root-owned when the VM is built, and run by the VM's fill account.
# The binary is signed ad hoc with the hardened runtime: other processes of yours
# can't attach a debugger to it or inject libraries into it.
set -Eeuo pipefail
ROOT="$(cd "$(/usr/bin/dirname "$0")/.." && pwd)"
. "$ROOT/scripts/strictargs.sh"
SA_DEFER=1
if ! sa_check build-vault.sh "scripts/build-vault.sh [--force] | --out PATH | --test PATH" 0 0 "--force" "--out --test" "$@"; then
  sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0
fi
case " $* " in *" --out "*" --test "*|*" --test "*" --out "*|*" --force "*" --out "*|*" --force "*" --test "*|*" --out "*" --force "*|*" --test "*" --force "*)
  sa_fail build-vault.sh "scripts/build-vault.sh [--force] | --out PATH | --test PATH" "one of --force, --out or --test" ;; esac
sa_parsed build-vault.sh
SRC="$ROOT/vault"
INSTALL_DIR="$HOME/.local/share/metacomputer/bin"
INSTALLED="$INSTALL_DIR/mcomp-vault"
mode=install out="" force=0
while [ $# -gt 0 ]; do
  case "$1" in
    --force) force=1 ;;
    --out) mode=out; out="${2:?--out needs a path}"; shift ;;
    --test) mode=test; out="${2:?--test needs a path}"; shift ;;
    -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "build-vault: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
die() { echo "build-vault: $*" >&2; exit 1; }
command -v swiftc >/dev/null 2>&1 || die "swiftc not found: install Apple's Command Line Tools (xcode-select --install)"
[ "$(sw_vers -productVersion | cut -d. -f1)" -ge 15 ] || die "needs macOS 15 or later"
if [ "$mode" = test ]; then   # checked before anything is created
  outdir="$(cd "$(dirname "$out")" 2>/dev/null && pwd -P || dirname "$out")"
  idir="$(cd "$INSTALL_DIR" 2>/dev/null && pwd -P || echo "$INSTALL_DIR")"
  [ "$outdir" != "$idir" ] && [ "$(dirname "$out")" != "$INSTALL_DIR" ] || die "a test build never goes in $INSTALL_DIR"
fi

# The agents' recognition tables (coding-agents/<name>/recognition.json, the same ones lib/owners.py reads), as Swift: compiled
# in with the vault's own files, so the vault keeps no second copy of them. Each program checks its manifests first
# (each is a contributor's input: lib/gensafe.py) and writes nothing when one isn't sound, saying why: the build stops
# here.
recognition="$(python3 "$ROOT/lib/agentkit/recognition.py" swift)" \
  || die "the agents' recognition tables aren't sound, or can't be read: nothing was built" \
         "(python3 lib/agentkit/recognition.py check lists why)"
# What the audit sinks send alike with the event stream (sinks/<kind>/manifest.json, the same ones lib/events.py reads), as
# Swift, the same way.
sinkdefs="$(python3 "$ROOT/lib/sinkkit/vault.py" swift)" \
  || die "the sinks' manifests aren't sound, or can't be read: nothing was built" \
         "(python3 lib/sinkkit/vault.py check lists why)"
# The payment rails (payments/<rail>/, payments/README.md): each registered rail's Swift (payments/<rail>/vault/*.swift),
# compiled in with the vault's own files, and the registry, as Swift (`paymentRails`, lib/paykit/registry.py's order). A
# folder that isn't registered is never compiled. lib/paykit/vault.py checks the rails first (their manifests, and that no
# file the build compiles has another's name) and writes nothing when one isn't sound, saying why: the build stops here.
rails="$(python3 "$ROOT/lib/paykit/vault.py" swift)" \
  || die "the payment rails aren't sound, or can't be read: nothing was built" \
         "(python3 lib/paykit/vault.py check lists why)"
railfiles="$(python3 "$ROOT/lib/paykit/vault.py" files)" \
  || die "the payment rails aren't sound, or can't be read: nothing was built" \
         "(python3 lib/paykit/vault.py check lists why)"
railsrc=()
while IFS= read -r f; do [ -z "$f" ] || railsrc+=("$ROOT/$f"); done <<< "$railfiles"
# The source this binary is built from: the vault's files, each rail's (by its path in the repository, then its text),
# and what's generated from the manifests. `metacomputer update` rebuilds the vault when this changes (install.sh), so a
# changed rail is a changed source.
src_hash="$({ cat "$SRC"/*.swift
              for f in ${railsrc[@]+"${railsrc[@]}"}; do printf '== %s\n' "${f#"$ROOT/"}"; cat "$f"; done
              printf '%s\n' "$rails"; printf '%s\n' "$recognition"; printf '%s\n' "$sinkdefs"; } | shasum -a 256 | cut -c1-16)"
if [ "$mode" = install ] && [ "$force" = 0 ] && [ -x "$INSTALLED" ] \
   && "$INSTALLED" version --json 2>/dev/null | grep -q "\"source\":\"$src_hash\"" \
   && "$INSTALLED" version --json 2>/dev/null | grep -q '"build":"release"'; then
  echo "mcomp-vault is up to date ($INSTALLED, source $src_hash)"
  exit 0
fi

tmp="$(mktemp -d)"; trap '"$ROOT/scripts/safe-rmtree.sh" --quiet "$tmp"' EXIT
printf '// Generated by scripts/build-vault.sh.\nlet buildSourceHash = "%s"\n' "$src_hash" > "$tmp/BuildInfo.swift"
printf '%s\n' "$recognition" > "$tmp/Recognition.swift"
printf '%s\n' "$sinkdefs" > "$tmp/SinkDefs.swift"
printf '%s\n' "$rails" > "$tmp/PaymentRailList.swift"

flags=(-O -swift-version 6 -target "$(uname -m)-apple-macos15.0")
[ "$mode" = test ] && flags+=(-D MCOMP_VAULT_TESTING)
# With only Apple's Command Line Tools, the linker can name SDK folders those tools don't have
# ("ld: warning: search path '/Library/Developer/CommandLineTools/Developer/usr/lib' not found"): harmless,
# so exactly those lines are left out. Everything else swiftc prints stays on its own stream, and its exit
# status still stops the build.
drop_ld_search_path_warnings() { awk "!/ld: warning: search path '[^']*' not found\\r?\$/ { print; fflush() }"; }
{ swiftc "${flags[@]}" -o "$tmp/mcomp-vault" "$SRC"/*.swift ${railsrc[@]+"${railsrc[@]}"} "$tmp/BuildInfo.swift" "$tmp/Recognition.swift" \
    "$tmp/SinkDefs.swift" "$tmp/PaymentRailList.swift" 2>&1 1>&3 3>&- \
    | drop_ld_search_path_warnings >&2; } 3>&1 | drop_ld_search_path_warnings
codesign -s - -o runtime --force --identifier io.metavert.mcomp-vault "$tmp/mcomp-vault" 2>/dev/null \
  || die "codesign failed"
"$tmp/mcomp-vault" selftest >/dev/null || { "$tmp/mcomp-vault" selftest | grep FAIL >&2; die "the new binary failed its selftest"; }

case "$mode" in
  install)
    mkdir -p "$INSTALL_DIR"
    cp "$tmp/mcomp-vault" "$INSTALLED.new" && chmod 755 "$INSTALLED.new" && mv -f "$INSTALLED.new" "$INSTALLED"
    echo "installed $INSTALLED (source $src_hash, sha256 $(shasum -a 256 "$INSTALLED" | cut -c1-16)...)" ;;
  *)
    mkdir -p "$(dirname "$out")"
    cp "$tmp/mcomp-vault" "$out" && chmod 755 "$out"
    echo "built $out ($([ "$mode" = test ] && echo TEST || echo release) build, source $src_hash)" ;;
esac
