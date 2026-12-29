#!/bin/bash
# get.sh: install metacomputer on this Mac with one command.
#
#   curl -fsSL https://raw.githubusercontent.com/metavert-io/metacomputer/main/get.sh | bash
#   bash get.sh [OPTIONS]            (the same, from a downloaded copy; --help lists the options)
#
# What it does, in order:
#   1. Checks this Mac: Apple silicon, macOS 14 or later, free disk space, memory, the network.
#   2. Prerequisites. Homebrew (for Go, GnuPG and ffmpeg): if it's missing, it offers to run
#      Homebrew's official installer, which asks for your Mac password itself. Apple's Command
#      Line Tools (git, Swift): if they're missing, it opens Apple's installer dialog and waits.
#   3. Downloads metacomputer into ~/metacomputer (git clone), or updates the copy already there,
#      at the latest release (main until the first release).
#   4. Runs ./install.sh --yes in it: the missing Homebrew packages, the VM runner (mcomp-vm),
#      this Mac's settings, the Claude Code plugin and MCP server, the secrets vault, and the VM itself.
#   5. Starts the VM, checks it (metacomputer status) and shows what to try in Claude Code.
#
# It never asks for, sees or stores a password and never runs sudo; Homebrew's installer and
# Apple's dialog ask for what they need themselves. Each step is skipped when it's already done,
# so running it again is safe and carries on where an interrupted run stopped.
# Everything runs from main(), on the last line, so a download cut short runs nothing.
# Source and license (MIT): https://github.com/metavert-io/metacomputer

set -uo pipefail

# Programs and Python modules are looked for in absolute folders only. An empty or a relative entry of PATH or PYTHONPATH
# means the folder a program is started in, which can be a project someone else wrote (SECURITY.md, "Started from any
# folder"); a profile's PYTHONPATH="$PYTHONPATH:/some/folder" leaves one, and bash's own PATH, for when it's given none,
# ends in one. They're left out here, for this program and all it starts. ~/bin is the home folder's, as bash reads it.
sa_folders() { # PATH or PYTHONPATH: that variable without those entries
  local left="${!1-}:" e keep=""
  while [ -n "$left" ]; do
    e="${left%%:*}"; left="${left#*:}"
    case "$1:$e" in *:/*) keep="$keep:$e" ;; "PATH:~/"*) case "${HOME-}" in /*) keep="$keep:$HOME/${e#??}" ;; esac ;; esac
  done
  [ -n "$keep" ] || [ "$1" != PATH ] || keep=:/usr/bin:/bin:/usr/sbin:/sbin
  eval "$1=\${keep#:}"
}
case ":${PATH-}:" in *:[!/]*) sa_folders PATH ;; esac
case ":${PYTHONPATH-/}:" in *:[!/]*) sa_folders PYTHONPATH ;; esac
export PATH   # (bash doesn't pass on its own)

MC_REPO="https://github.com/metavert-io/metacomputer.git"
MC_SLUG="metavert-io/metacomputer"
MIN_MACOS=14          # mcomp-vm and the VM; the secrets vault needs 15
VAULT_MACOS=15
VM_FS_GB=10           # free space needed where Lume keeps VMs: the VM and its clean snapshot (about 5 GB, measured), and room to grow
CHECKOUT_FS_GB=2      # ... where the checkout goes: its downloads (about 1 GB, measured); plus 1 GB each in the home
                      # folder (build caches, ~/.local) and the temporary folders, and 2 for Homebrew's packages
GOOD_FREE_GB=30       # warned below this: the VM's disk grows as it's used (up to 50 GB, sparse)
CLT_WAIT_MIN=90       # how long to wait for Apple's Command Line Tools dialog to finish
HOMEBREW_INSTALL_URL="https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh"

usage() {
  cat <<'EOF'
get.sh: install metacomputer on this Mac (Apple silicon, macOS 14 or later).

  curl -fsSL https://raw.githubusercontent.com/metavert-io/metacomputer/main/get.sh | bash
  bash get.sh [OPTIONS]

Options:
  --dir DIR     where the checkout goes (default: the checkout ~/.local/bin/metacomputer
                already runs, else ~/metacomputer)
  --ref REF     a tag or branch instead of the latest release (main until the first release)
  --repo URL    clone from another URL or path: a fork, a mirror, a local clone
  --no-chrome   Firefox only in the VM (by default Google Chrome is added too, which means
                accepting Google's terms: https://www.google.com/chrome/terms/)
  --no-build    set everything up but don't build the VM yet (it ends by saying how to, later)
  --no-claude   leave Claude Code alone; --no-codex  leave Codex alone; --no-openclaw, --no-hermes, --no-gemini,
                --no-antigravity, --no-cursor likewise for OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI and
                Cursor (by default metacomputer is set up for each one installed; remembered for later updates:
                docs/codex.md, docs/openclaw.md, docs/hermes.md, docs/gemini.md, docs/antigravity.md, docs/cursor.md)
  --replace-vm  delete the VM and its clean snapshot and build them again (for a build that didn't
                finish, or a VM without its snapshot); never implied by --yes
  --confirm     explain what it will do and ask before changing anything
                (what `metacomputer setup` runs; with no terminal to ask on, it stops after
                explaining unless --yes is given too)
  -y, --yes     answer yes: go ahead, and run Homebrew's installer if Homebrew is missing
                (it still asks for your password itself)
  --dry-run     check this Mac and print what it would do; change nothing
  -h, --help    this text

Run it again at any time: finished steps are skipped. Uninstall: docs/install.md.
EOF
}

# --- output ---------------------------------------------------------------------------------
if [ -t 1 ]; then b=$'\033[1m'; d=$'\033[2m'; g=$'\033[32m'; y=$'\033[33m'; r=$'\033[31m'; o=$'\033[0m'
else b=; d=; g=; y=; r=; o=; fi
STEP_N=0; STEP_TOTAL=5; STEP_T0=$SECONDS; STEP_NAME=""; T_START=$SECONDS; TIMES=()
say()  { printf '%s\n' "$*"; }
ok()   { printf '%s\n' "  ${g}✓${o} $*"; }
note() { printf '%s\n' "  ${d}$*${o}"; }
warn() { printf '%s\n' "  ${y}!${o} $*"; }
die()  { printf '\n%s\n' "${r}get.sh: $1${o}" >&2; shift; local l; for l in "$@"; do printf '%s\n' "  $l" >&2; done; exit 1; }
dur()  { local s=$1; if [ "$s" -ge 60 ]; then printf '%dm %02ds' $((s / 60)) $((s % 60)); else printf '%ds' "$s"; fi; }
step_done() { [ -z "$STEP_NAME" ] || TIMES+=("$STEP_NAME|$((SECONDS - STEP_T0))"); STEP_NAME=""; }
step() { # TITLE [ESTIMATE]
  step_done
  STEP_N=$((STEP_N + 1)); STEP_T0=$SECONDS; STEP_NAME="$1"
  printf '\n%s%s\n' "${b}[$STEP_N/$STEP_TOTAL] $1${o}" "${2:+  ${d}($2)${o}}"
}
# A command, or in a dry run what it would run.
act() {
  if [ "$DRY" = 0 ]; then "$@"; return; fi
  printf '  %swould run:%s' "$d" "$o"; [ "$1" = git_net ] && { printf ' git'; shift; }; printf ' %q' "$@"; printf '\n'
}

HAVE_TTY=0
( : </dev/tty ) 2>/dev/null && HAVE_TTY=1
# A question at the terminal -> 0 = yes. --yes answers yes; with no terminal, the default. The end of the input (Ctrl-D, a
# terminal that's gone) is no answer: a no.
ask() { # QUESTION DEFAULT(Y|N)
  local a
  if [ "$YES" = 1 ]; then return 0; fi
  if [ "$HAVE_TTY" = 0 ]; then [ "$2" = Y ]; return; fi
  printf '  %s [%s] ' "$1" "$([ "$2" = Y ] && echo Y/n || echo y/N)" >/dev/tty
  read -r a </dev/tty || { echo >/dev/tty; return 1; }
  case "${a:-$2}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}

# git reads the settings of the folder it's run from, and this is run from anywhere, an unpacked project included, whose
# settings could name a command or send a question elsewhere. So git runs from / (a checkout is named with -C), without
# the caller's GIT_* variables; and on a checkout it never runs the hooks or a file-system monitor its settings could name,
# nor goes into another repository inside it, which has settings of its own.
unset ${!GIT_@}
git_local() { git -C / -c core.hooksPath=/dev/null -c core.fsmonitor=false -c submodule.recurse=false "$@"; }
# git that also works for a private fork or mirror: when plain git can't reach it, retry
# with the GitHub CLI's credentials (gh auth login), if gh is installed and logged in.
git_net() {
  local err rc gh
  err="$(mktemp -t mcomp-get)"
  GIT_TERMINAL_PROMPT=0 git_local "$@" 2>"$err"; rc=$?
  if [ $rc != 0 ] && gh="$(command -v gh)" && "$gh" auth status >/dev/null 2>&1; then
    GIT_TERMINAL_PROMPT=0 git_local -c credential.helper= -c "credential.helper=!'$gh' auth git-credential" "$@" 2>"$err"; rc=$?
  fi
  [ $rc = 0 ] || sed 's/^/  /' "$err" >&2
  rm -f "$err"
  return $rc
}


# One install at a time for this user (any checkout, any $HOME): an exclusive flock on a file in a private
# per-user folder, taken on descriptor 8, which every process this run starts inherits: the lock lasts as long
# as the last of them (killing this script doesn't free it while its children work) and the kernel drops it
# when they've all exited. install.sh run by get.sh inherits it. A second install waits MCOMP_LOCK_WAIT
# seconds, then refuses. perl (part of macOS) takes the lock.
install_lock() { # WHAT
  local ld="${MCOMP_LOCK_DIR:-}" file
  if [ -z "$ld" ]; then
    ld="$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null)"; ld="${ld%/}"; [ -n "$ld" ] || ld="/tmp/mcomp-$(id -u)"
    ld="$ld/metacomputer-locks"
  fi
  ( umask 077; mkdir -p "$ld" ) 2>/dev/null
  [ -d "$ld" ] && [ ! -L "$ld" ] && [ -O "$ld" ] && chmod 700 "$ld" 2>/dev/null \
    || die "couldn't make the private lock folder $ld"
  file="$ld/install.lock"
  # Held already through a descriptor this process inherited (get.sh running install.sh)?
  /usr/bin/perl -e 'use Fcntl qw(:flock); open(my $fh, ">>&=", 8) or exit 1; my @a = stat($fh); my @b = stat($ARGV[0]);
    exit 1 unless @a && @b && $a[0] == $b[0] && $a[1] == $b[1]; exit(flock($fh, LOCK_EX | LOCK_NB) ? 0 : 1)' "$file" 2>/dev/null \
    && return 0
  exec 8>>"$file" || die "couldn't open $file"
  if ! /usr/bin/perl -e 'use Fcntl qw(:flock); open(my $fh, ">>&=", 8) or exit 2; my $end = time + $ARGV[0];
      until (flock($fh, LOCK_EX | LOCK_NB)) { exit 1 if time >= $end; select(undef, undef, undef, 0.2); } exit 0' \
      "${MCOMP_LOCK_WAIT:-10}" 2>/dev/null; then
    exec 8>&-
    die "another metacomputer install is running ($(sed -n 's/^what=//p' "$ld/install.owner" 2>/dev/null), pid $(sed -n 's/^pid=//p' "$ld/install.owner" 2>/dev/null), since $(sed -n 's/^since=//p' "$ld/install.owner" 2>/dev/null)); nothing was changed." \
        "Wait for it to finish, then run this again."
  fi
  printf 'pid=%s\nsince=%s\nwhat=%s\n' "$$" "$(date '+%H:%M:%S')" "$1" > "$ld/install.owner"
}

# --- 1. this Mac ------------------------------------------------------------------------------
check_mac() {
  step "Checking this Mac" "a few seconds"
  local os arch ver major mem_gb
  os="$(uname -s)"; arch="$(uname -m)"
  [ "$os" = Darwin ] || die "metacomputer runs on macOS; this is $os."
  if [ "$arch" != arm64 ]; then
    if [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then
      die "this terminal runs under Rosetta (x86_64), so the tools would be built for Intel." \
          "Open a Terminal that runs natively (Get Info on Terminal: untick 'Open using Rosetta') and run this again."
    fi
    die "metacomputer needs a Mac with Apple silicon (M1 or later); this Mac is $arch." \
        "The VM is an ARM64 Ubuntu desktop run by Apple's Virtualization framework."
  fi
  ver="$(sw_vers -productVersion)"; major="${ver%%.*}"
  case "$major" in ''|*[!0-9]*) die "couldn't read the macOS version ($ver)" ;; esac
  [ "$major" -ge "$MIN_MACOS" ] || die "metacomputer needs macOS $MIN_MACOS or later; this Mac has $ver." \
      "Update macOS (System Settings > General > Software Update) and run this again."
  ok "macOS $ver on Apple silicon"
  [ "$major" -ge "$VAULT_MACOS" ] || warn "the secrets vault (metacomputer secrets) needs macOS $VAULT_MACOS; everything else works on $ver"
  check_space
  mem_gb=$(( $(sysctl -n hw.memsize) / 1073741824 ))
  if [ "$mem_gb" -lt 16 ]; then ok "$mem_gb GB of memory: the VM gets 4 GB of it while it runs"
  else ok "$mem_gb GB of memory: the VM gets 8 GB of it while it runs"; fi
  if curl -fsS -m 15 -o /dev/null https://github.com 2>/dev/null; then
    ok "network: github.com reachable"
  else
    die "can't reach github.com, so nothing can be downloaded." \
        "Check this Mac's internet connection (and any proxy or firewall that blocks github.com) and run this again."
  fi
}

# Free space, on every disk a fresh install writes to: where Lume keeps VMs, the checkout, the home folder
# (build caches, ~/.local), the temporary folders and, when tools are missing, Homebrew's prefix; summed per
# disk. An existing checkout is left to install.sh, which knows what's still to build.
fs_of() { # PATH (or its nearest existing parent) -> "DEVICE FREE_GB"
  local p="$1"
  while [ ! -e "$p" ] && [ "$p" != / ]; do p="$(dirname "$p")"; done
  df -k "$p" 2>/dev/null | awk 'NR==2 { print $1, int($4 / 1048576) }'
}
account_home() { # Lume's ~: the account's home folder, whatever $HOME says; status 1 if it can't be told
  local h; h="$(dscl . -read "/Users/$(id -un)" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
  case "$h" in /*) printf '%s' "$h" ;; *) return 1 ;; esac
}
# Where Lume will create the VM: an installed runner's default storage location (`config get`), else the
# default in Lume's settings file (~/.config/lume/config.yaml), else Lume's own default, ~/.lume. Status 1
# when that can't be told for certain: no guessing.
vm_storage_dir() {
  local lb out path="" h n
  h="$(account_home)" || return 1
  for lb in "$HOME/.local/bin/mcomp-vm" "$HOME/.local/bin/lume-secure" "$HOME/.local/bin/lume"; do
    [ -x "$lb" ] || continue
    out="$("$lb" config get 2>/dev/null)" || return 1
    path="$(printf '%s\n' "$out" | awk '/^Configured VM storage locations:/ { f = 1; next } f && NF == 0 { f = 0 }
      f && /\(default\)$/ { l = $0; sub(/^[[:space:]]*- [^:]*: /, "", l); sub(/ \(default\)$/, "", l); print l }')"
    n="$(printf '%s' "$path" | grep -c '')"; [ "$n" = 1 ] || return 1
    break
  done
  if [ -z "$path" ]; then
    if [ -e "$h/.config/lume/config.yaml" ]; then
      path="$(awk '
        /^defaultLocationName:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/"/, "", v); def = v }
        /^[[:space:]]*-[[:space:]]*name:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/"/, "", v); cur = v }
        /^[[:space:]]+path:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/"/, "", v); p[cur] = (cur in p) ? "\001" : v }
        END { if (def != "" && (def in p) && p[def] != "\001") print p[def] }' "$h/.config/lume/config.yaml")"
      [ -n "$path" ] || return 1
    else
      path="~/.lume"
    fi
  fi
  case "$path" in "~") path="$h" ;; "~/"*) path="$h/${path#\~/}" ;; esac
  case "$path" in /*) printf '%s' "$path" ;; *) return 1 ;; esac
}
tildify() { case "$1" in "$HOME"/*) printf '~%s' "${1#"$HOME"}" ;; *) printf '%s' "$1" ;; esac; }
check_space() {
  local vm_store line path gb what dev free room devs="" dv sum names min_free=""
  local -a need=() rows=()
  pick_dir
  if is_checkout "$DIR" || [ "$NO_BUILD" = 1 ]; then
    note "free space: install.sh checks it, knowing what's still to build"
    return 0
  fi
  vm_store="$(vm_storage_dir)" || die "couldn't tell where Lume will keep the VM (its settings didn't say, or couldn't be read)." \
      "Check 'mcomp-vm config get' (or ~/.config/lume/config.yaml), then run this again (or use --no-build for now)."
  # "GB FOLDER|WHAT": the number first, so nothing in a folder's name is ever read as one.
  need=("$VM_FS_GB $vm_store|the VM, where Lume keeps VMs" "$CHECKOUT_FS_GB $DIR|the checkout and its downloads"
        "1 $HOME|build caches and tools, in your home folder" "1 ${TMPDIR:-/tmp}|temporary files" "1 /tmp|mcomp-vm's build")
  command -v go >/dev/null 2>&1 && command -v gpg >/dev/null 2>&1 && command -v ffmpeg >/dev/null 2>&1 \
    || need+=("2 $( (command -v brew >/dev/null 2>&1 && brew --prefix) 2>/dev/null || echo /opt/homebrew)|Homebrew's packages")
  for line in "${need[@]}"; do
    gb="${line%% *}"; line="${line#* }"; path="${line%|*}"; what="${line##*|}"
    read -r dev free <<<"$(fs_of "$path")"
    [ -n "${free:-}" ] || die "couldn't read the free space for $what ($(tildify "$path"))"
    rows+=("$gb $free $dev $what ($(tildify "$path"))")
    case " $devs " in *" $dev "*) ;; *) devs="$devs $dev" ;; esac
  done
  for dv in $devs; do
    sum=0; names=""; free=0
    for line in "${rows[@]}"; do
      read -r gb room dev what <<<"$line"
      [ "$dev" = "$dv" ] || continue
      free="$room"; sum=$(( sum + gb )); names="${names:+$names, }$what"
    done
    [ "$free" -ge "$sum" ] || die "only $free GB free on the disk that holds $names; metacomputer needs at least $sum GB there." \
        "The install uses about 6 GB (the VM and its clean snapshot share most of it), up to 4 GB more for Apple's" \
        "Command Line Tools and Homebrew's packages if they're new, and the VM's disk grows as it's used." \
        "Free some space there and run this again (or use --no-build for now)."
    ok "$free GB free on the disk with $names ($sum GB needed)"
    case "$names" in *"the VM,"*) min_free="$free" ;; esac
  done
  [ -z "$min_free" ] || [ "$min_free" -ge "$GOOD_FREE_GB" ] \
    || warn "$min_free GB free where the VM goes: enough to build, but the VM's disk grows as it's used (up to 50 GB)"
}

# --- 2. prerequisites ---------------------------------------------------------------------------
clt_ok() { # Apple's Command Line Tools (or Xcode) with Swift; never triggers the install dialog
  local dir
  dir="$(xcode-select -p 2>/dev/null)" && [ -d "$dir" ] || return 1
  [ -x "$dir/usr/bin/swiftc" ] || [ -x "$dir/Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc" ]
}
brew_on_path() { # Homebrew installed but not on this shell's PATH yet (a fresh install)
  command -v brew >/dev/null 2>&1 && return 0
  local p; for p in ${GET_SH_BREW_PATHS:-/opt/homebrew/bin/brew /usr/local/bin/brew}; do   # (tests set GET_SH_BREW_PATHS)
    if [ -x "$p" ]; then eval "$("$p" shellenv)"; return 0; fi
  done
  return 1
}
prereqs() {
  step "Prerequisites: Homebrew and Apple's Command Line Tools" "seconds if they're here; otherwise 5-15 minutes"
  local need=() t
  brew_on_path || true
  for t in go gpg ffmpeg; do command -v "$t" >/dev/null 2>&1 || need+=("$t"); done
  if command -v brew >/dev/null 2>&1; then
    ok "Homebrew: $(command -v brew)"
    [ ${#need[@]} = 0 ] || note "install.sh adds the missing tools with it: ${need[*]} (a few minutes; ffmpeg brings many libraries)"
  elif [ ${#need[@]} = 0 ]; then
    ok "Homebrew isn't installed, and isn't needed: go, gpg and ffmpeg are already here"
  else
    say "  Homebrew, the package manager for macOS (https://brew.sh), installs the tools metacomputer"
    say "  builds with: ${need[*]}. Its official installer shows what it will do and asks for your Mac"
    say "  password itself (it needs an administrator account). It also installs Apple's Command Line"
    say "  Tools if they're missing. This script never sees the password. Takes about 2-5 minutes."
    if [ "$DRY" = 1 ]; then
      note "would offer to download Homebrew's installer ($HOMEBREW_INSTALL_URL) and run it"
    elif [ "$HAVE_TTY" = 0 ]; then
      die "Homebrew is needed, and there's no terminal here for its installer to ask for your password in." \
          "Install it in Terminal with the command on https://brew.sh, then run this again."
    elif ask "Run Homebrew's installer now?" Y; then
      # The whole installer first; only a download that finished is run (a cut-off script could run halfway).
      local brew_inst; brew_inst="$(mktemp -t mcomp-homebrew-install)" || die "couldn't make a temporary file"
      if ! curl -fsSL --retry 2 -o "$brew_inst" "$HOMEBREW_INSTALL_URL" || [ ! -s "$brew_inst" ]; then
        rm -f "$brew_inst"
        die "couldn't download Homebrew's installer ($HOMEBREW_INSTALL_URL); nothing was run." \
            "Check the network and run this again, or install Homebrew from https://brew.sh."
      fi
      /bin/bash "$brew_inst" </dev/tty || { rm -f "$brew_inst"; die "Homebrew's installer didn't finish (see its messages above)." \
          "It needs an administrator account and the internet. Install it from https://brew.sh, then run this again."; }
      rm -f "$brew_inst"
      brew_on_path || die "Homebrew's installer finished, but brew isn't in /opt/homebrew/bin." "Open a new Terminal and run this again."
      ok "Homebrew installed: $(command -v brew)"
      note "to use brew in new Terminal windows, follow the 'Next steps' Homebrew printed above"
    else
      die "metacomputer needs these tools: ${need[*]}." \
          "Install Homebrew (https://brew.sh), or install them another way, then run this again."
    fi
  fi
  if clt_ok; then
    ok "Command Line Tools: $(xcode-select -p)"
    return 0
  fi
  say "  Apple's Command Line Tools (git, Swift) build mcomp-vm and the secrets vault."
  if [ "$DRY" = 1 ]; then note "would run: xcode-select --install, then wait for Apple's dialog to finish"; return 0; fi
  say "  A macOS dialog now asks to install the \"command line developer tools\": click ${b}Install${o},"
  say "  then ${b}Agree${o}. Apple downloads them (several hundred MB; usually 5-15 minutes). This waits"
  say "  and carries on by itself. No screen to click on (an SSH session)? Press Ctrl-C and see"
  say "  docs/install.md, \"Command Line Tools without the dialog\"."
  xcode-select --install >/dev/null 2>&1 || true
  local waited=0
  while ! clt_ok; do
    sleep 10; waited=$((waited + 10))
    [ $((waited % 60)) = 0 ] && note "still waiting for the Command Line Tools ($((waited / 60)) min)"
    [ "$waited" -lt $((CLT_WAIT_MIN * 60)) ] || die "the Command Line Tools still aren't installed after $CLT_WAIT_MIN minutes." \
        "Run xcode-select --install yourself (or see docs/install.md), then run this again."
  done
  ok "Command Line Tools installed: $(xcode-select -p)"
}

# --- 3. the checkout -----------------------------------------------------------------------------
is_checkout() { [ -d "$1/.git" ] && [ -f "$1/install.sh" ] && [ -f "$1/bin/metacomputer" ] \
                && grep -qs '"name": *"metacomputer"' "$1/.claude-plugin/marketplace.json"; }
pick_dir() {
  [ -z "$DIR" ] || return 0
  local cur
  cur="$(readlink -f "$HOME/.local/bin/metacomputer" 2>/dev/null || true)"
  if [ -n "$cur" ] && [ -f "$cur" ] && is_checkout "$(dirname "$(dirname "$cur")")"; then
    DIR="$(dirname "$(dirname "$cur")")"; DIR_FROM="the checkout ~/.local/bin/metacomputer runs"
  else
    DIR="$HOME/metacomputer"
  fi
}
# Is DIR's origin the project's own repository (github.com/metavert-io/metacomputer, any URL form)?
origin_is_project() {
  local u gh=github.com; u="$(git_local -C "$1" remote get-url origin 2>/dev/null | tr '[:upper:]' '[:lower:]')"; u="${u%/}"; u="${u%.git}"
  case "$u" in "https://$gh/$MC_SLUG"|"git@$gh:$MC_SLUG"|"ssh://git@$gh/$MC_SLUG") return 0 ;; esac
  return 1
}
# --confirm (the plugin's setup) runs only the project's own code, with settings that only set values. An existing
# checkout is accepted only when it's a plain clone of the project's repository on its default branch, and every file in it
# is the project's or data (data_problems). It's looked at twice, each time before anything in it could run:
# - as it's found, before anything in it changes (confirm_problems): its .git has a plain clone's settings and nothing that
#   makes git run or read something else, and it has no other files, nor one of Lume's storage locations inside it;
# - at the version being installed (copy_problems): which files are the project's was its own .git's word until then, and
#   a .git can call another file the project's. So every file is compared with a new copy of the repository.
# Nothing is ever deleted: any other checkout is refused, and its owner runs its ./install.sh or picks a fresh --dir. These
# functions print the problems they find, nothing if there are none.
# Whether a settings file only sets values, told as bash will read it: every line is blank, a comment or one
# [export ]NAME=value (one bare word or one quoted string; a comment after it only after a space or a tab, the only
# blanks bash knows), and no other control character is in it anywhere. A number, a port, a size or a time must look like
# one, quoted or not: bash works out a setting's text as arithmetic later, and runs a command written in it. The rest are
# one word, or text with nothing in it that means something to bash between double quotes. What it can't tell, it refuses.
env_is_data() { # FILE: status 1 unless it does, and says what's wrong with which line, never what's on it
  [ -f "$1" ] && [ -r "$1" ] || { printf "can't be read"; return 1; }
  LC_ALL=C tr '\000-\010\013-\037\177' '\001' < "$1" | LC_ALL=C awk '
    function no(why) { printf "%s (line %d)", why, NR; bad = 1; exit }
    function must(form, most, what) { if (v !~ form || length(v) > most) no("sets " k " to something that isn\047t " what) }
    /\001/ { no("has a control character") }
    /^[ \t]*(#.*)?$/ { next }
    !/^[ \t]*(export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*=([A-Za-z0-9_.\/:@%+,=-]*|"(\$HOME\/)?[^"$`\\]*"|\047[^\047"$`\\]*\047)([ \t]+(#.*)?)?$/ {
      no("has a line that isn\047t a comment or one plain NAME=value") }
    {
      sub(/^[ \t]*(export[ \t]+)?/, ""); k = $0; sub(/=.*/, "", k); v = substr($0, length(k) + 2); q = substr(v, 1, 1)
      if (q == "\"" || q == "\047") { v = substr(v, 2); v = substr(v, 1, index(v, q) - 1) } else sub(/[ \t].*/, "", v)
      # Settings that are only values, by the form each must have. Not here (and so refused): anything naming a command
      # (*_GET, *_SET, PY), a source or a pin (*_REPO, *_TAG, *_COMMIT, *_URL, *_SHA256, *_FPR, *_VERSION, RCLONE_*, ...),
      # keys, manifests, lessons, guest accounts, places and the network.
      if (k ~ /^(VM_CPU|VM_DISK_BYTES|IMPORT_MIN_FREE_GB|RECORD_FPS|TASK_SYNC_INTERVAL|S3_SYNC_INTERVAL|S3_BACKUP_MAX_GB|VIEW_CLIPBOARD_S)$/)
        must("^(0|[1-9][0-9]*)$", 15, "a whole number")
      else if (k ~ /^(SSH_PORT|VNC_PORT|SECRETS_PROXY_PORT)$/) must(v + 0 > 65535 ? "^$" : "^[1-9][0-9]*$", 5, "a port number")
      else if (k == "VM_MEMORY") must("^[1-9][0-9]*([KkMmGgTt][Bb]?)?$", 15, "a size like 8GB")
      else if (k == "VM_DISPLAY") must("^[1-9][0-9]*x[1-9][0-9]*$", 15, "a size like 1920x1080")
      else if (k ~ /^(HUB_IDLE|SSH_CERT_TTL|DRIVER_EXPIRES|DRIVER_IDLE)$/) must("^([0-9]+([.][0-9]+)?[SsMmHhDdWw]?)+$", 20, "a time like 10m")
      else if (k ~ /^(VM_NAME|BASELINE_NAME|VM_HOSTNAME|VM_STORAGE|VIRTUAL_AUDIO|SHARE_CLIPBOARD|SHARE_AUDIO|SHARE_ROSETTA|RECORD_QUALITY|RECORD_TO|RECORD_AUDIO|BROWSER|MODE|BROWSER_PACING|VM_SHELL|SHELL_LOG|MCP_HUB|COORD_GUARD|KEY_GUARD|REPLAY_GUARD|HIDDEN_TEXT|BOT_CHECK|ACTION_LOG|ACTION_LOG_TEXT|SSH_AUTH|DRIVER_MODE|DRIVER_PROFILE|VIEW_REMEMBER|INTERACTIVE_PROMPTS|HANDBACK_PANEL|UPDATE_CHECK|LESSONS|CODES_VIA)$/)
        must("^([A-Za-z0-9][A-Za-z0-9._-]*)?$", 255, "one word")
      # Lists and folders; storage (docs/storage.md): where images go, what to attach.
      else if (k ~ /^(BROWSERS|EXTRA_PACKAGES|BROWSER_EXTENSIONS|DRIVER_ORIGINS|SSH_DIR|RUN_DIR|LOG_DIR|RECORD_DIR|STORAGE_DIR|VOLUMES|REFDISKS|VAULT_DIR|EVENTS_SPOOL)$/) next
      else if (k == "LUME" && v ~ /^\$HOME\/\.local\/bin\/(mcomp-vm|lume|lume-secure)$/) next
      else if (k == "VNC_PASSWORD_STORE" && v ~ /^(file|keychain)$/) next
      else no("has settings that choose a command, a source or a pin, or that setup doesn\047t know")
    }
    END { exit bad }'
  [ "${PIPESTATUS[*]}" = "0 0" ]
}
# A file in .cache/rclone-vVERSION/ (scripts/fetch-artifacts.sh rclone, for S3 volumes) that is checked again
# before every use: SHA256SUMS (downloaded again, then its signature by the pinned key), the key files (used
# only through that check) and the zip (its pinned SHA-256), with an unfinished download of it. Not the
# unpacked program (rclone) or a digest file beside it: storage checks the program against its pinned digest
# (RCLONE_BIN_SHA256) before every use and unpacks it again from the zip, so one in a checkout is never
# needed, and refusing it keeps this check from depending on that.
rclone_download() {
  case "$1" in
    */*) return 1 ;;
    SHA256SUMS|KEYS.asc|pinned-key.asc|signing-key.gpg|rclone-v*.zip|rclone-v*.zip.part) return 0 ;;
  esac
  return 1
}
# Every Lume storage location (an installed runner's, else Lume's settings file's), one absolute path a line.
lume_locations() {
  local lb h out=""
  h="$(account_home)" || return 0
  for lb in "$HOME/.local/bin/mcomp-vm" "$HOME/.local/bin/lume-secure" "$HOME/.local/bin/lume"; do
    [ -x "$lb" ] || continue
    out="$("$lb" config get 2>/dev/null | awk '/^Configured VM storage locations:/ { f = 1; next } f && NF == 0 { f = 0 }
      f && /^[[:space:]]*- / { l = $0; sub(/^[[:space:]]*- [^:]*: /, "", l); sub(/ \(default\)$/, "", l); print l }')"
    break
  done
  if [ -z "$out" ] && [ -f "$h/.config/lume/config.yaml" ]; then
    out="$(awk '/^[[:space:]]+path:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/"/, "", v); print v }' "$h/.config/lume/config.yaml")"
  fi
  printf '%s\n' "$out" | while IFS= read -r l; do
    case "$l" in "~") printf '%s\n' "$h" ;; "~/"*) printf '%s\n' "$h/${l#\~/}" ;; /*) printf '%s\n' "$l" ;; esac
  done
}
# File names, each with a zero byte after it (-z, -print0), as lines: a line break in a name is a \001 from here on.
lines() { LC_ALL=C tr '\n\000' '\001\n'; }
# The names on stdin for a message: each once, the first three, and only characters that are safe to show.
few() {
  LC_ALL=C tr -c ' -~\n' '?' | LC_ALL=C sort -u \
    | LC_ALL=C awk 'length($0) { if (++n <= 3) l = l (n > 1 ? ", " : "") $0 } END { printf "%s", l (n > 3 ? " and " n - 3 " more" : "") }'
}
# The names on stdin are files in DIR that git ignores. Data is accepted: logs, recordings and notes, run state, verified
# downloads, settings that only set values (env_is_data), which computer is the default, and the records of Mac hosts and
# their computers (a name or fields each, checked where they're read, never run). Anything else is something the installer
# could run or would replace: build outputs (vendor/, .cache/cua-src, .cache/mcomp-vm, __pycache__), or a file it doesn't
# know.
data_problems() { # DIR
  local d="$1" p="" bad="" e why
  while IFS= read -r e; do
    case "$e" in
      ''|logs/*|results/*|recordings/*|screenshots/*|.run/*|local/*|.run-vms/*|logs-vms/*) ;;
      config/default-vm|config/default-vm-*|config/.default-vm.*|config/hosts/*|.hosted/*|.run-hosts/*) ;;
      .cache/ubuntu-*/*|.cache/cua-driver-*/*|.cache/mozilla/*|.cache/google/*) ;;
      .cache/rclone-v*/*) rclone_download "${e#.cache/rclone-v*/}" || bad="$bad$e"$'\n' ;;
      config/local.env|config/*.local.env|config/vms/*.env) why="$(env_is_data "$d/$e")" || p="${p:+$p; }$(few <<<"$e") $why" ;;
      .DS_Store|*/.DS_Store|*.pem|CLAUDE.local.md) ;;
      *) case "$e" in
           .cache/*) e=".cache/$(printf '%s' "${e#.cache/}" | cut -d/ -f1)" ;;
           */__pycache__/*) e="${e%%/__pycache__/*}/__pycache__" ;;
           */*) e="${e%%/*}/" ;;
           *vnc-pass*) continue ;;
         esac
         bad="$bad$e"$'\n' ;;
    esac
  done
  [ -z "$bad" ] || p="${p:+$p; }build outputs or other files the installer would use or replace ($(few <<<"$bad"))"
  printf '%s' "$p"
}
# Whether PATH is the folder DIR or something in it. The disk is asked about each folder from PATH up (from its nearest one,
# when it isn't there yet), since a path can go through a link, or have a name in another case. A link to what isn't there
# counts by where it leads. Can't tell counts as in it, and so does what's there but can't be entered. ($(...) takes the
# line breaks off the end of what it reads, and a name can end in one: another folder's then.)
inside() ( # PATH DIR
  links=0
  case "$1" in /*) ;; *) set -- "./$1" "$2" ;; esac     # (a step up takes off the last slash and what's after it)
  while ! cd -P "$1" 2>/dev/null; do
    set -- "${1%"${1##*[!/]}"}" "$2"            # (with a slash after its name, a link or a closed folder isn't seen)
    if [ -L "$1" ] && [ ! -e "$1" ] && [ "$((links += 1))" -le 40 ]; then
      to="$(readlink -n "$1" && echo .)" && to="${to%.}" && [ -n "$to" ] || exit 0
      case "$to" in /*) ;; *) cd -P "${1%/*}/" 2>/dev/null || exit 0; to="./$to" ;; esac     # (from the link's own folder)
      set -- "$to" "$2"
    elif [ -e "$1" ] || [ -L "$1" ]; then exit 0
    else set -- "${1%/*}/" "$2"; fi
  done
  while [ ! . -ef / ]; do [ ! . -ef "$2" ] && cd -P .. || exit 0; done
  [ . -ef "$2" ]
)
confirm_problems() { # DIR
  local d="$1" p="" bad real loc
  if [ ! -d "$d/.git" ] || [ -L "$d/.git" ]; then printf '%s' "it isn't a plain clone (.git isn't a folder)"; return 0; fi
  # First its .git, read as files: what's in there decides what git would read and run when it's asked about the rest. Each
  # is looked up by the path git opens, so a name the disk takes for it, one in another case say, counts too. And every
  # folder has to be one that can be entered: find says nothing of one it can only list.
  bad="$(cd "$d/.git" && find . -type d -exec /bin/bash -c 'for f; do [ -x "$f" ] || exit 1; done' _ {} + 2>/dev/null \
      && find . -type l -print0 2>/dev/null | lines \
      && for f in commondir info/attributes info/grafts objects/info/{,http-}alternates refs/replace remotes branches; do
        [ ! -e "$f" ] || find "./$f" ! -type d -print0 2>/dev/null | lines || exit 1
      done && { ! LC_ALL=C grep -qs refs/replace/ packed-refs || echo ./packed-refs; })" || p="its .git can't all be read"
  [ -z "$bad" ] || p="${p:+$p; }its .git has more in it than a plain clone's ($(LC_ALL=C sed 's|^\.|.git|' <<<"$bad" | few))"
  bad="$(git_local config --file "$d/.git/config" --name-only --list 2>/dev/null)" || p="${p:+$p; }its git settings can't be read"
  # (What it fetches as well: branches and tags, each under its own name.)
  bad="$(LC_ALL=C grep -Ev '^(core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode)|remote\.origin\.(url|fetch)|branch\.[^.]+\.(remote|merge))$' <<<"$bad"
    git_local config --file "$d/.git/config" --get-all remote.origin.fetch 2>/dev/null | LC_ALL=C grep -Ev \
      '^\+?refs/(heads/([^:]*):refs/remotes/origin/\2|tags/([^:]*):refs/tags/\3)$' | LC_ALL=C sed 's/^/remote.origin.fetch = /')"
  [ -z "$bad" ] || p="${p:+$p; }git settings beyond a plain clone's ($(few <<<"$bad"))"
  bad="$(cd "$d/.git" && find hooks -type f ! -name '*.sample' -print0 2>/dev/null | lines | LC_ALL=C sed 's|^|.git/|')"
  [ -z "$bad" ] || p="${p:+$p; }git hooks ($(few <<<"$bad"))"
  if [ -n "$p" ]; then printf '%s' "$p"; return 0; fi
  # (A .git that git doesn't take for one makes it go by a repository in a folder above, and that one's settings.)
  real="$(git_local -C "$d" rev-parse --absolute-git-dir 2>/dev/null)"
  if [ -z "$real" ] || ! [ "$real" -ef "$d/.git" ]; then printf '%s' "its .git isn't a repository git can read"; return 0; fi
  bad="$(git_local -C "$d" ls-files -z --others --exclude-standard 2>/dev/null | lines)" || p="git can't tell which files are its own"
  [ -z "$bad" ] || p="${p:+$p; }files git doesn't know ($(few <<<"$bad"))"
  # With what git ignores, what it never mentions: a repository inside this one, and pipes and other things that aren't files.
  bad="$(git_local -C "$d" ls-files -z --others --ignored --exclude-standard 2>/dev/null | lines && cd "$d" \
    && find . -path ./.git -prune -o \( -iname .git -o ! -type f ! -type d ! -type l \) -print0 2>/dev/null | lines | LC_ALL=C sed 's|^\./||')" \
    || p="${p:+$p; }it can't all be read"
  bad="$(data_problems "$d" <<<"$bad")" || bad="it can't all be read"
  [ -z "$bad" ] || p="${p:+$p; }$bad"
  while IFS= read -r loc; do
    [ -z "$loc" ] || ! inside "$loc" "$d" || p="${p:+$p; }a Lume storage location inside it ($loc)"
  done <<<"$(lume_locations)"
  # Last, since it takes a few seconds: git checks that an object is what its name says when it downloads it, not later.
  [ -n "$p" ] || git_local -C "$d" fsck --no-dangling --no-reflogs --no-progress >/dev/null 2>&1 \
    || p="its git objects aren't all in order (git fsck says which)"
  printf '%s' "$p"
}
# DIR is at REF_COMMIT, by its own .git's word. A new copy of the repository, in a private folder of its own, says whether
# each file is: byte for byte, without the line ends and filters that attributes or this Mac's git settings could name.
# Status 1 when it can't tell.
copy_problems() ( # DIR
  p=""; tmp="$(mktemp -d -t mcomp-copy)" || exit 1
  trap 'rm -rf "$tmp"' EXIT
  copy() { git_local --git-dir="$tmp/copy/.git" --work-tree="$1" -c core.fileMode=false -c core.ignoreCase=false "${@:2}"; }
  git_net clone -q --no-checkout --no-local --template= --depth 1 --branch "$REF" "$REPO" "$tmp/copy" || exit 1
  [ "$(copy / rev-parse HEAD)" = "$REF_COMMIT" ] || { echo "  its $REF is another commit now" >&2; exit 1; }
  mkdir -p "$tmp/copy/.git/info" && echo '* -text -ident -filter !working-tree-encoding' > "$tmp/copy/.git/info/attributes" \
    && copy / read-tree HEAD || exit 1
  copy "$1" status --porcelain -z --no-renames --untracked-files=all --ignored 2> "$tmp/said" | lines > "$tmp/files" && [ ! -s "$tmp/said" ] \
    || { LC_ALL=C tr -c ' -~\n' '?' < "$tmp/said" | sed 's/^/  /' >&2; exit 1; }
  add() { # WORDS SED-SCRIPT COMMAND...: what COMMAND says of the names that script picks
    local it; it="$(LC_ALL=C sed -n "$2" "$tmp/files" | "${@:3}")" || exit 1
    [ -z "$it" ] || p="${p:+$p; }$1$it"
  }
  add "changed: " '/^ D /d; /^?? /d; /^!! /d; s/^...//p' few
  add "missing: " 's/^ D //p' few
  add "not the project's: " 's/^?? //p' few
  add "" 's/^!! //p' data_problems "$1"
  printf '%s' "$p"
)
# What to install, decided from the repository before anything is downloaded: REF and REF_KIND (given,
# release or default), and REF_COMMIT, the commit it names there, which the checkout must then be. A failed
# query stops here: it never looks like "no releases".
pick_ref() {
  local out branch
  REF_COMMIT=""; REF_BRANCH=""
  if [ -n "$REF" ]; then
    REF_KIND=given
    out="$(git_net ls-remote "$REPO" "refs/tags/$REF" "refs/tags/$REF^{}" "refs/heads/$REF")" \
      || die "couldn't ask $REPO about $REF (above)." "Check the network (and, for a private fork, 'gh auth status'), then run this again."
    REF_COMMIT="$(printf '%s\n' "$out" | awk -v t="refs/tags/$REF^{}" '$2 == t { print $1 }')"
    [ -n "$REF_COMMIT" ] || REF_COMMIT="$(printf '%s\n' "$out" | awk -v t="refs/tags/$REF" '$2 == t { print $1 }')"
    if [ -z "$REF_COMMIT" ]; then
      REF_COMMIT="$(printf '%s\n' "$out" | awk -v t="refs/heads/$REF" '$2 == t { print $1 }')"
      [ -n "$REF_COMMIT" ] || die "$REF is neither a tag nor a branch of $REPO"
      REF_BRANCH="$REF"
    fi
    return 0
  fi
  out="$(git_net ls-remote --sort=v:refname --tags "$REPO" 'v[0-9]*')" \
    || die "couldn't list $REPO's releases (above), so it can't tell which one to install." \
           "Check the network (and, for a private fork, 'gh auth status'), then run this again."
  REF="$(printf '%s\n' "$out" | awk '{ print $2 }' | sed 's|^refs/tags/||; s|\^{}$||' | grep -E '^v[0-9]+(\.[0-9]+)*$' | uniq | tail -1 || true)"
  if [ -n "$REF" ]; then
    REF_KIND=release
    REF_COMMIT="$(printf '%s\n' "$out" | awk -v t="refs/tags/$REF^{}" '$2 == t { print $1 }')"
    [ -n "$REF_COMMIT" ] || REF_COMMIT="$(printf '%s\n' "$out" | awk -v t="refs/tags/$REF" '$2 == t { print $1 }')"
    return 0
  fi
  REF_KIND=default
  out="$(git_net ls-remote --symref "$REPO" HEAD)" \
    || die "couldn't ask $REPO for its default branch (above)." "Check the network, then run this again."
  branch="$(printf '%s\n' "$out" | awk '$1 == "ref:" && $3 == "HEAD" { sub(/^refs\/heads\//, "", $2); print $2 }')"
  REF_COMMIT="$(printf '%s\n' "$out" | awk '$1 != "ref:" && $2 == "HEAD" { print $1 }')"
  [ -n "$branch" ] && [ -n "$REF_COMMIT" ] || die "$REPO didn't say what its default branch is"
  REF_BRANCH="$branch"; REF="$branch"
}
# A checkout --confirm doesn't take, and what to do instead.
refuse() { # WHY WHAT-IT-DID
  die "$DIR isn't a plain checkout of the project: $1. $2" \
      "metacomputer setup runs only the project's own code, with settings that only set values. Either run that" \
      "checkout's installer yourself if you trust it ($DIR/install.sh), or set up a fresh copy: setup --dir <a new folder>"
}
checkout() {
  step "Getting metacomputer" "under a minute"
  pick_dir
  local cur why=""
  if is_checkout "$DIR"; then
    ok "already here: $DIR${DIR_FROM:+ ($DIR_FROM)}"
    # From the plugin (--confirm), only the project's own code runs: a checkout from elsewhere, with local
    # changes, other files or on a branch of its own is refused. Run directly, get.sh runs such a checkout as it is:
    # that is trusting the code in DIR, and it says so.
    [ "$CONFIRM" = 0 ] || why="$(confirm_problems "$DIR")" || why="it can't be looked at"
    origin_is_project "$DIR" || [ "$REPO" != "$MC_REPO" ] \
      || why="${why:+$why; }its origin isn't github.com/$MC_SLUG ($(git_local -C "$DIR" remote get-url origin 2>/dev/null || echo none))"
    # (Not asked of one --confirm refuses already: to tell what changed, git runs the filters a checkout's settings name.)
    if [ "$CONFIRM" = 0 ] || [ -z "$why" ]; then
      cur="$(git_local -C "$DIR" status --porcelain --untracked-files=no --ignore-submodules=all 2>/dev/null)" \
        || [ "$CONFIRM" = 0 ] || why="git can't tell what's changed in it"
      [ -z "$cur" ] || why="${why:+$why; }it has local changes"
    fi
    cur="$(git_local -C "$DIR" symbolic-ref -q --short HEAD 2>/dev/null || true)"
    if [ -n "$cur" ] && [ -z "$REF" ]; then
      local def; def="$(git_local -C "$DIR" symbolic-ref -q --short refs/remotes/origin/HEAD 2>/dev/null | sed 's|^origin/||')"
      [ "$cur" = "${def:-main}" ] || why="${why:+$why; }it's on the branch $cur"
    fi
    if [ -n "$why" ]; then
      [ "$CONFIRM" = 0 ] || refuse "$why" "Nothing in it was changed."
      warn "$why: it isn't updated or checked against the repository; install.sh runs the code in $DIR as it is (you chose it)"
      return 0
    fi
    pick_ref
    act git_net -C "$DIR" fetch -q --tags --prune origin || die "couldn't update $DIR from its origin." \
        "Check the network (and, for a private fork, that 'gh auth status' is logged in), then run this again."
    if [ "$DRY" = 1 ]; then
      note "would switch it to $(ref_desc)$([ "$CONFIRM" = 0 ] || echo ", and compare every file in it with a new copy of the repository")"
      return 0
    fi
    switch_ref "$DIR"
    [ "$CONFIRM" = 1 ] || return 0
    why="$(copy_problems "$DIR")" || die "couldn't compare $DIR with a new copy of $REPO (above), so nothing in it was run." \
        "Check the network (and, for a private fork, that 'gh auth status' is logged in), then run this again."
    [ -z "$why" ] || refuse "$why" "It's at $REF now, and nothing in it was run."
    # And its index is made anew: the old one can hold marks by which git, a later update's too, leaves a file as it is.
    git_local -C "$DIR" read-tree "$REF_COMMIT" || die "couldn't write $DIR's git index (above), so nothing in it was run."
    ok "compared with a new copy of the repository: every file in it is the project's, or data"
    return 0
  fi
  if [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ]; then
    die "$DIR already exists and isn't a metacomputer checkout." "Move it away, or choose another folder with --dir DIR."
  fi
  pick_ref
  act git_net clone -q "$REPO" "$DIR" || die "couldn't download metacomputer from $REPO." \
      "Check the network. For a private fork, log in to GitHub first: gh auth login."
  if [ "$DRY" = 1 ]; then note "would check out $(ref_desc)"; return 0; fi
  switch_ref "$DIR"
  ok "downloaded to $DIR ($(ref_desc))"
}
ref_desc() {
  case "$REF_KIND" in release) printf 'release %s' "$REF" ;; given) printf '%s' "$REF" ;; *) printf '%s (no release yet)' "$REF" ;; esac
  printf ', commit %.12s' "$REF_COMMIT"
}
switch_ref() { # DIR: check out what pick_ref chose, then make sure HEAD is the commit it named
  local dir="$1" branch="$REF_BRANCH" head
  if [ -z "$branch" ]; then
    git_local -C "$dir" rev-parse -q --verify "refs/tags/$REF" >/dev/null || die "$REF isn't in $dir after the download"
    git_local -C "$dir" -c advice.detachedHead=false checkout -q "refs/tags/$REF" 2>/dev/null || die "couldn't check out $REF in $dir"
  else
    git_local -C "$dir" rev-parse -q --verify "refs/remotes/origin/$branch" >/dev/null || die "the branch $branch isn't in $dir after the download"
    if [ "$(git_local -C "$dir" symbolic-ref -q --short HEAD)" != "$branch" ]; then
      git_local -C "$dir" checkout -q "$branch" 2>/dev/null || git_local -C "$dir" checkout -q -b "$branch" "origin/$branch" \
        || die "couldn't check out $branch in $dir"
    fi
    if ! git_local -C "$dir" merge -q --ff-only "origin/$branch" >/dev/null 2>&1; then
      [ "$CONFIRM" = 0 ] || die "$branch in $dir has commits of its own that origin/$branch doesn't, so it isn't the project's code as the repository has it." \
          "metacomputer setup runs only that. If you mean to use those commits, run $dir/install.sh yourself."
      warn "$branch has commits of its own that origin/$branch doesn't, so it's left as it is, unchecked (install.sh runs it as it is)"
      return 0
    fi
  fi
  head="$(git_local -C "$dir" rev-parse HEAD)"
  [ "$head" = "$REF_COMMIT" ] || die "$dir is at $(printf '%.12s' "$head"), not the commit $REPO named for $REF ($(printf '%.12s' "$REF_COMMIT"))." \
      "The repository changed while this ran (a new push or a moved tag). Run this again; if it repeats, report it."
  ok "at $REF, commit $(printf '%.12s' "$head")"
}

# --- 4. install.sh -------------------------------------------------------------------------------
install() {
  step "Installing (./install.sh)" "$([ "$NO_BUILD" = 1 ] && echo "about 2 minutes" || echo "about 5 minutes on a fast connection, 10-15 on a slow one; unattended")"
  local args=(--yes)
  [ "$CONFIRM" = 0 ] || args+=(--fresh-sources)   # from the plugin: the host tools and mcomp-vm from new clones
  [ "$NO_CHROME" = 1 ] && args+=(--no-chrome)
  [ "$NO_BUILD" = 1 ] && args+=(--no-build)
  [ "$NO_CODEX" = 1 ] && args+=(--no-codex)
  [ "$NO_CLAUDE" = 1 ] && args+=(--no-claude)
  [ "$NO_OPENCLAW" = 1 ] && args+=(--no-openclaw)
  [ "$NO_HERMES" = 1 ] && args+=(--no-hermes)
  [ "$NO_GEMINI" = 1 ] && args+=(--no-gemini)
  [ "$NO_ANTIGRAVITY" = 1 ] && args+=(--no-antigravity)
  [ "$NO_CURSOR" = 1 ] && args+=(--no-cursor)
  [ "$REPLACE_VM" = 1 ] && args+=(--replace-vm)
  if [ "$NO_CHROME" = 0 ]; then
    note "the VM gets Google Chrome next to Firefox, which means accepting Google's terms"
    note "(https://www.google.com/chrome/terms/). To leave it out, stop now (Ctrl-C) and run again with --no-chrome"
  fi
  if [ "$DRY" = 1 ]; then
    act "$DIR/install.sh" "${args[@]}"
    note "it installs the missing Homebrew packages, builds mcomp-vm (the VM runner) and the secrets vault,"
    note "writes config/local.env, adds the Claude Code plugin and metacomputer's MCP server, and builds the VM (about 1.5 GB of downloads)"
    return 0
  fi
  # install.sh writes vm_built=1 to MCOMP_INSTALL_REPORT when it built the VM in this run: only then does
  # the health check below run its self-test, which opens and closes windows (a VM it kept may hold work).
  # An install.sh from before this handoff writes nothing, so its VM counts as kept.
  local report rc=0
  report="$(mktemp -t mcomp-install)" || die "couldn't make a temporary file"
  # stdin: when this script is piped into bash, the rest of the pipe is this script, not answers.
  MCOMP_INSTALL_REPORT="$report" "$DIR/install.sh" "${args[@]}" </dev/null || rc=$?
  grep -qx 'vm_built=1' "$report" 2>/dev/null && VM_NEW=1
  rm -f "$report"
  [ "$rc" = 0 ] \
    || die "install.sh stopped; its messages above say why and what to do." \
           "Fix that and run this again: everything that's finished is skipped."
}

# --- 5. health check -----------------------------------------------------------------------------
# The computer this run set up, by the name its settings give it: every command below is told it's for that one
# (MCOMP_EXPECT_VM), so it neither lands on another nor is stopped because an agent's session holds another. ON is what
# you'd add to a command to reach it: " --vm NAME" while config/default-vm makes another computer your default.
own_vm() {
  local vm
  ON=""
  [ "$DRY" = 0 ] || return 0
  vm="$("$DIR/bin/metacomputer" where 2>/dev/null | sed -n 's/^vm  *\([A-Za-z0-9_][A-Za-z0-9._-]*\) (.*/\1/p' | head -1)"
  [ -n "$vm" ] || return 0
  export MCOMP_EXPECT_VM="$vm"
  [ -n "${MCOMP_CONFIG:-}" ] || [ ! -f "$DIR/config/default-vm" ] \
    || [ "$(cat "$DIR/config/default-vm" 2>/dev/null)" = "$vm" ] || ON=" --vm $vm"
}
health() {
  local mc="$DIR/bin/metacomputer"
  own_vm
  if [ "$NO_BUILD" = 1 ]; then
    step "Checking it" "skipped: --no-build"
    note "build the VM when you're ready: $mc$ON build  (about 1.5 GB of downloads, then a few minutes)"
    return 0
  fi
  if [ "$DRY" = 1 ]; then
    step "Checking it" "under half a minute"
    note "on a VM this run builds: start it, check it, and a quick self-test (test A opens and closes a window)"
    act "$mc" start; act "$mc" status; act "$mc" test A
    note "on a VM it keeps: only reads (start only if it's stopped), so nothing in it is closed or typed into"
    act "$mc" status; act "$mc" call list_windows '{}'
    return 0
  fi
  HEALTH=ok
  if [ "$VM_NEW" = 1 ]; then
    # A VM this run built holds nothing of the user's yet: the self-test may open and close windows in it.
    step "Checking it: start the VM, metacomputer$ON status, a quick self-test" "under half a minute"
    "$mc" start || { HEALTH=failed; warn "the VM didn't start (above); try: $mc$ON start, then $mc$ON status"; return 0; }
    if "$mc" status; then ok "metacomputer$ON status: ready"
    else HEALTH=failed; warn "metacomputer$ON status says it isn't ready (above); docs/install.md, Troubleshooting"; return 0; fi
    if "$mc" test A >/dev/null 2>&1; then ok "self-test passed: Claude's tools read the VM's desktop (test A)"
    else HEALTH=partial; warn "the self-test (metacomputer$ON test A) didn't pass; run it again to see why"; fi
    return 0
  fi
  # A VM this run kept may hold the user's work: only reads. No self-test (test A closes an editor and
  # answers No to its recovery prompt), and start only for a stopped VM: on a running one it can restart
  # the VM (when its network gateway is gone), which would lose what's open in it.
  step "Checking it: metacomputer$ON status and a read-only look at the desktop" "under half a minute"
  note "this run kept your VM, so nothing in it is closed, restarted or typed into"
  local st
  st="$("$mc" status --json 2>/dev/null)"
  if grep -qx '  "vm": "stopped",' <<<"$st"; then
    "$mc" start || { HEALTH=failed; warn "the VM didn't start (above); try: $mc$ON start, then $mc$ON status"; return 0; }
  fi
  if "$mc" status; then ok "metacomputer$ON status: ready"
  else HEALTH=failed; warn "metacomputer$ON status says it isn't ready (above); docs/install.md, Troubleshooting"; return 0; fi
  # list_windows is one of the hub's read-only tools: it claims nothing, and its answer (the VM's text) isn't shown.
  if "$mc" call list_windows '{}' >/dev/null 2>&1; then ok "Claude's tools read the VM's desktop (a read-only check)"
  else HEALTH=partial; warn "the read-only check (metacomputer$ON call list_windows) didn't answer; run it again to see why"; fi
}

finish() {
  step_done
  local total=$((SECONDS - T_START)) t
  printf '\n%s\n' "${b}Done in $(dur "$total")${o}"
  for t in ${TIMES[@]+"${TIMES[@]}"}; do printf '  %-62s %s\n' "${t%|*}" "$(dur "${t##*|}")"; done
  [ "$DRY" = 1 ] && { say ""; say "Dry run: nothing was changed."; return 0; }
  cat <<EOF

metacomputer is in $DIR, and its command is ~/.local/bin/metacomputer (alias mcomp).
EOF
  case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *)
    say "~/.local/bin isn't on your PATH: add it (echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zprofile),"
    say "or type ~/.local/bin/metacomputer. Claude Code and Codex always use the full path." ;;
  esac
  if [ "$NO_BUILD" = 0 ] && [ "${HEALTH:-}" != failed ]; then
    if [ -z "$ON" ]; then say "The VM is running (metacomputer$ON stop to stop it; Claude starts it again when it needs it)."
    else say "The VM is running (metacomputer$ON stop to stop it). Coding agents use your default computer, which is another one (metacomputer default says which)."; fi
    cat <<EOF

Open Claude Code or Codex (start a new session: an open Claude Code one needs a restart, or /mcp, to load the tools) and try:
  "Get yourself a virtual computer and tell me what's on its screen."
  "On your virtual computer, open news.ycombinator.com in Firefox and summarize the top three stories."
  "Is this link safe? Open it on your virtual computer and tell me what it does: <a link you're unsure of>"
EOF
  fi
  say ""
  say "More: $DIR/docs/install.md (updating, uninstalling, troubleshooting) and metacomputer help."
}

# --- the plan, for --confirm and --dry-run ----------------------------------------------------------
agents_found() { # what the plan says about the coding agents on this Mac
  local c=0 x=0
  [ "$NO_CLAUDE" = 0 ] && command -v claude >/dev/null 2>&1 && c=1
  [ "$NO_CODEX" = 0 ] && command -v codex >/dev/null 2>&1 && x=1
  case "$c$x" in
    11) printf '%s' "metacomputer for Claude Code and Codex (both found here)" ;;
    10) printf '%s' "the Claude Code plugin and MCP server (Claude Code found here)" ;;
    01) printf '%s' "metacomputer for Codex (found here)" ;;
    *) printf '%s' "the metacomputer command (no coding agent found: install Claude Code or Codex, then ./install.sh --only-agents)" ;;
  esac
}
plan() {
  pick_dir
  cat <<EOF
${b}metacomputer setup${o} will:
  1. check this Mac (Apple silicon, macOS $MIN_MACOS+, $((VM_FS_GB + CHECKOUT_FS_GB)) GB free where the VM and checkout go, the network);
  2. offer to install Homebrew if it's needed and missing (its installer asks for your password
     itself), and Apple's Command Line Tools if they're missing (a dialog: click Install);
  3. download metacomputer into $DIR (git clone, about 3 MB), or update a clean checkout of
     github.com/$MC_SLUG there and compare every file in it with a new copy (any other
     checkout, or one with changes, is refused);
  4. run its ./install.sh: Go, GnuPG and ffmpeg from Homebrew if missing, mcomp-vm (the VM runner)
     and the secrets vault built from source, this Mac's settings, $(agents_found), and
     $([ "$NO_BUILD" = 1 ] && echo "NOT the VM (--no-build)" || echo "the VM: an Ubuntu desktop with Firefox$([ "$NO_CHROME" = 1 ] || echo " and Google Chrome"), about 1.5 GB of downloads");
  5. check it: a VM it built gets started and a quick self-test; a VM you already had gets only
     read-only checks (started only if it's stopped), so nothing open in it is touched.
Nothing outside $DIR, ~/.local, ~/.ssh/metacomputer and the agents' settings (Claude Code's plugins and MCP servers; Codex's
~/.codex and ~/.agents/skills) changes,
apart from Homebrew packages and the VM itself (Lume keeps it in ~/.lume). Expect a minute or two
of your time; about 5 minutes in all on a fast connection with the prerequisites in place, 15-30 on a
new Mac. If it's interrupted, run it again: it carries on.
EOF
}

main() {
  DIR=""; DIR_FROM=""; REF=""; REF_KIND=""; REF_COMMIT=""; REF_BRANCH=""; REPO="$MC_REPO"; NO_CHROME=0; NO_BUILD=0; NO_CODEX=0; NO_CLAUDE=0; REPLACE_VM=0
  NO_OPENCLAW=0; NO_HERMES=0; NO_GEMINI=0; NO_ANTIGRAVITY=0; NO_CURSOR=0
  DRY=0; YES=0; CONFIRM=0; HEALTH=""; VM_NEW=0
  # metacomputer's command-line rules (scripts/strictargs.sh; this file runs on its own, so they're here): exactly -h or
  # --help prints the usage; each option once; a value never starts with '-'; anything else is refused (exit 2), and
  # nothing is done.
  local a opt seen=" "                 # (not o, which is one of the output's colours)
  # Its options (each case below is one of these; tests/test_help.py makes every misuse from this declaration):
  local flags="--no-chrome --no-build --no-codex --no-claude --no-openclaw --no-hermes --no-gemini --no-antigravity --no-cursor --replace-vm --confirm --yes --dry-run"
  local vals="--dir --ref --repo"
  for a in "$@"; do case "$a" in -h|--help) usage; exit 0 ;; esac; done
  while [ $# -gt 0 ]; do
    case "$1" in
      -h?*|--h|--he|--hel|--help=*) echo "get.sh: '$1' isn't a request for usage: -h or --help (see --help)" >&2; exit 2 ;;
    esac
    opt="${1%%=*}"; [ "$opt" = -y ] && opt=--yes
    case " $flags $vals " in *" $opt "*) ;; *) echo "get.sh: unknown option: $1 (see --help)" >&2; exit 2 ;; esac
    case "$seen" in *" $opt "*) echo "get.sh: $opt given twice (see --help)" >&2; exit 2 ;; esac
    seen="$seen$opt "
    case "$1" in --dir|--ref|--repo) case "${2:-}" in -*) echo "get.sh: $1 needs a value, not '${2:-}' (see --help)" >&2; exit 2 ;; esac ;;
                 --dir=-*|--ref=-*|--repo=-*) echo "get.sh: ${1%%=*} needs a value, not '${1#*=}' (see --help)" >&2; exit 2 ;; esac
    case "$1" in
      --dir) [ $# -ge 2 ] && [ -n "$2" ] || { echo "get.sh: --dir needs a folder" >&2; exit 2; }; DIR="$2"; shift ;;
      --dir=*) DIR="${1#--dir=}" ;;
      --ref) [ $# -ge 2 ] && [ -n "$2" ] || { echo "get.sh: --ref needs a tag or branch" >&2; exit 2; }; REF="$2"; shift ;;
      --ref=*) REF="${1#--ref=}" ;;
      --repo) [ $# -ge 2 ] && [ -n "$2" ] || { echo "get.sh: --repo needs a URL or path" >&2; exit 2; }; REPO="$2"; shift ;;
      --repo=*) REPO="${1#--repo=}" ;;
      --no-chrome) NO_CHROME=1 ;;
      --no-build) NO_BUILD=1 ;;
      --no-codex) NO_CODEX=1 ;;
      --no-claude) NO_CLAUDE=1 ;;
      --no-openclaw) NO_OPENCLAW=1 ;;
      --no-hermes) NO_HERMES=1 ;;
      --no-gemini) NO_GEMINI=1 ;;
      --no-antigravity) NO_ANTIGRAVITY=1 ;;
      --no-cursor) NO_CURSOR=1 ;;
      --replace-vm) REPLACE_VM=1 ;;
      --confirm) CONFIRM=1 ;;
      -y|--yes) YES=1 ;;
      --dry-run) DRY=1 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "get.sh: unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
    shift
  done
  case "$REF" in -*|*..*|*[[:space:]]*) echo "get.sh: --ref '$REF' isn't a tag or branch name" >&2; exit 2 ;; esac
  if [ "${MCOMP_PARSE_ONLY:-}" = 1 ]; then         # (tests/test_help.py: taken, nothing done; what it declares)
    printf 'parse-only: get.sh: taken {"flags": [%s], "values": [%s], "words": 0, "max_words": 0}\n' \
      "$(printf '"%s", ' $flags | sed 's/, $//')" "$(printf '"%s", ' $vals | sed 's/, $//')"
    echo "parse only: nothing was done" >&2
    exit 99                                       # (never 0)
  fi
  case "$DIR" in '') ;; /*) ;; *) DIR="$PWD/$DIR" ;; esac
  case "${REPO%%/*}" in ''|*:*) ;; *) REPO="$PWD/$REPO" ;; esac   # a folder, not a URL or host:path: from here too
  # Everything below is about this checkout's own computer (config/local.env's), whichever one config/default-vm makes
  # the default for other commands: the installer's steps, and the check at the end, which starts it and tests it.
  export MCOMP_NO_DEFAULT_VM=1
  # When piped into bash, stdin is the rest of this script: nothing below may read it.
  [ -t 0 ] || exec </dev/null

  if [ "$CONFIRM" = 1 ] && [ "$DRY" = 0 ]; then
    plan
    if [ "$YES" = 0 ]; then
      if [ "$HAVE_TTY" = 0 ]; then
        say ""
        say "Nothing was changed. To go ahead, run the same command with --yes (or run it in Terminal to be asked)."
        exit 3
      fi
      ask "Set up metacomputer now?" Y || { say "Nothing was changed."; exit 0; }
    fi
  fi
  [ "$DRY" = 1 ] && say "${b}Dry run${o}: checks this Mac and prints what it would do; nothing is changed."
  [ "$DRY" = 1 ] || install_lock get.sh
  check_mac
  prereqs
  checkout
  install
  health
  finish
  [ "${HEALTH:-ok}" != failed ] || exit 1
  exit 0
}

main "$@"
