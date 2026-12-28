# macOS's own build steps (lib/guestkit; guests/README.md): bash hooks, gs_macos_HOOK, that the build scripts run
# where the shared code calls them (scripts/lib.sh mc_gs_load, mc_gs_run, mc_gs_opt). Sourced into the calling script,
# so each runs with its variables (bash's dynamic scope): nothing here runs when it's sourced, only these functions
# are made.
#
# The build never puts the VM on a network but this Mac's gateway (scripts/lib.sh vm_start), and never on NAT:
# mcomp-vm's `create --isolated-install` installs with no network device and stores network "none", so a run that
# forgets --network is refused rather than put on NAT (mcomp-vm 0.7.2-mcomp.3 or later).
#
#   fetch_dir        scripts/fetch-artifacts.sh, first: its folder in .cache, and Cua Driver's macOS build for the
#                    shared driver download (its pinned digest, cross-checked against the release's SHA256SUMS)
#   fetch_image      scripts/fetch-artifacts.sh: the restore image (MACOS_IPSW: pinned, checked against its SHA-256,
#                    or latest), kept in MACOS_IPSW_DIR for later builds; its size and time said before it downloads
#   fetch_more       scripts/fetch-artifacts.sh, last: the pinned standalone Python, and the marking helper built here
#                    from mark/main.swift (ad-hoc signed)
#   lume_create      scripts/build-vm.sh: the VM, installed from the restore image with no network device
#   lume_disk        scripts/build-vm.sh: one boot on the gateway to the setup screen (macOS makes its first-boot state
#                    then), and off again
#   lume_seed        scripts/build-vm.sh: mcomp-vm's offline setup (never boots): the setup admin's typeable password,
#                    the overlay (the pinned host key, sshd's settings, both accounts' root-owned key lists), the
#                    first-login script; no seed disk
#   lume_first_login scripts/build-vm.sh: once the admin's SSH answers, the first-login script as root (the owners of
#                    what the offline setup wrote), then the setup's sudo for the rest of the build
#   lume_provision   scripts/build-vm.sh: the payload over SSH, and provision.sh started as root
#   lume_progress    scripts/build-vm.sh: how far that got (DONE, FAILED, its last step, or "(ssh unavailable)")
#   lume_done        scripts/build-vm.sh, last: the setup admin's password into the login Keychain (metacomputer's own
#                    convention: item metacomputer-macos-admin, account VM_NAME, as the live-view password's), its
#                    file removed once it's there

# The restore image's file: MACOS_IPSW=pinned (MACOS_IPSW_FILE in the folder), or the newest this Mac supports.
gs_macos_ipsw_dir() { printf '%s' "${MACOS_IPSW_DIR:-$MC_SYS_HOME/.local/share/metacomputer/ipsw}"; }
gs_macos_ipsw_file() {
  case "${MACOS_IPSW:-pinned}" in
    pinned) printf '%s/%s' "$(gs_macos_ipsw_dir)" "$MACOS_IPSW_FILE" ;;
    latest) local f; f="$(cat "$(gs_macos_ipsw_dir)/latest.name" 2>/dev/null)" || return 1
            case "$f" in *[!A-Za-z0-9._-]*|'') return 1 ;; esac; printf '%s/%s' "$(gs_macos_ipsw_dir)" "$f" ;;
    *) return 1 ;;
  esac
}
gs_macos_fetch_dir() {
U="$CACHE_DIR/macos"; mkdir -p "$U"
# The shared driver download (fetch-artifacts.sh, after this) gets Cua Driver's macOS build.
CUA_DRIVER_TARBALL="$MACOS_CUA_DRIVER_TARBALL"; CUA_DRIVER_SHA256="$MACOS_CUA_DRIVER_SHA256"
}
gs_macos_fetch_image() {
local dir url name size_gb got
dir="$(gs_macos_ipsw_dir)"; ( umask 077; mkdir -p "$dir" ) || die "can't make the restore images' folder $dir"
case "${MACOS_IPSW:-pinned}" in
  pinned) url="$MACOS_IPSW_URL"; name="$MACOS_IPSW_FILE"
          [[ "$MACOS_IPSW_SHA256" =~ ^[0-9a-f]{64}$ ]] || die "MACOS_IPSW_SHA256 isn't a SHA-256" ;;
  latest) say "asking which macOS this Mac's Virtualization framework supports (MACOS_IPSW=latest: not pinned)"
          url="$("$LUME" ipsw 2>/dev/null | grep -Eo 'https://[A-Za-z0-9./_-]+\.ipsw' | tail -1)" \
            || die "couldn't learn the newest restore image ($LUME ipsw)"
          name="${url##*/}" ;;
  *) die "MACOS_IPSW must be pinned or latest" ;;
esac
case "$url" in https://updates.cdn-apple.com/*.ipsw) ;; *) die "the restore image's address isn't Apple's (${url:-none})" ;; esac
[[ "$name" =~ ^[A-Za-z0-9._-]+\.ipsw$ ]] || die "the restore image's file name isn't one ($name)"
size_gb="${MACOS_IPSW_GB:-26}"; mc_number MACOS_IPSW_GB "$size_gb"
if [ ! -s "$dir/$name" ]; then
  say "downloading macOS's restore image $name: about $size_gb GB, about $(( size_gb * 1000 / 20 / 60 )) minutes at 20 MB/s (kept in $(mc_tilde "$dir") for later builds)"
  curl -fL --retry 3 -C - --progress-bar -o "$dir/$name.part" "$url" \
    || die "the download of the restore image stopped (network?): run the build again to resume it"
  mv "$dir/$name.part" "$dir/$name"
fi
if [ "${MACOS_IPSW:-pinned}" = pinned ]; then
  # Checked once per file (its size, change time and inode recorded beside it); a file that changed is checked again.
  local stamp="$dir/$name.verified" want
  want="$MACOS_IPSW_SHA256 $(stat -f '%z %c %i' "$dir/$name")"
  if [ "$(cat "$stamp" 2>/dev/null || true)" != "$want" ]; then
    say "checking the restore image's SHA-256 (about a minute)"
    got="$(shasum -a 256 "$dir/$name" | cut -d' ' -f1)"
    [ "$got" = "$MACOS_IPSW_SHA256" ] || die "the restore image $name isn't the pinned one (SHA-256 $got); remove it and build again to download it"
    printf '%s\n' "$want" > "$stamp"
  fi
  ok "$name sha256 verified (MACOS_IPSW_SHA256)"
else
  printf '%s\n' "$name" > "$dir/latest.name"
  ok "$name (MACOS_IPSW=latest: not pinned, so not checked against a digest)"
fi
}
gs_macos_fetch_more() {
local P="$CACHE_DIR/macos/python" listed
say "Python for metacomputer's helpers in the guest ($MACOS_PYTHON_TARBALL)"
mkdir -p "$P"
curl -fsSL -o "$P/SHA256SUMS" "$MACOS_PYTHON_URL/SHA256SUMS" || die "couldn't download the Python release's SHA256SUMS"
listed="$(awk -v f="$MACOS_PYTHON_TARBALL" '$2==f{print $1}' "$P/SHA256SUMS" | head -1)"
[ "$listed" = "$MACOS_PYTHON_SHA256" ] || die "pinned Python digest differs from the release's SHA256SUMS (${listed:-not listed})"
if [ ! -f "$P/$MACOS_PYTHON_TARBALL" ] || ! echo "$MACOS_PYTHON_SHA256  $P/$MACOS_PYTHON_TARBALL" | shasum -a 256 -c - >/dev/null 2>&1; then
  curl -fL --retry 3 --progress-bar -o "$P/$MACOS_PYTHON_TARBALL" "$MACOS_PYTHON_URL/$MACOS_PYTHON_TARBALL" \
    || die "couldn't download $MACOS_PYTHON_TARBALL"
fi
echo "$MACOS_PYTHON_SHA256  $P/$MACOS_PYTHON_TARBALL" | shasum -a 256 -c - >/dev/null || die "Python digest mismatch"
ok "$MACOS_PYTHON_TARBALL sha256 verified"
say "the marking helper (mcomp-mark, built here from guests/macos/mark/main.swift)"
command -v swiftc >/dev/null 2>&1 || die "swiftc isn't installed (Apple's Command Line Tools: xcode-select --install)"
local M="$CACHE_DIR/macos/mark" src="$MC_GUEST_DIR/mark/main.swift" sum
sum="$(shasum -a 256 "$src" | cut -d' ' -f1)"
if [ ! -x "$M/mcomp-mark" ] || [ "$(cat "$M/source.sha256" 2>/dev/null || true)" != "$sum" ]; then
  mkdir -p "$M"; rm -f "$M/mcomp-mark"
  swiftc -O -target arm64-apple-macos14 -o "$M/mcomp-mark.part" "$src" >/dev/null 2>&1 || die "couldn't build mcomp-mark"
  codesign --force -s - --identifier io.metavert.metacomputer.mark "$M/mcomp-mark.part" >/dev/null 2>&1 || die "couldn't sign mcomp-mark"
  mv "$M/mcomp-mark.part" "$M/mcomp-mark"; printf '%s\n' "$sum" > "$M/source.sha256"
fi
ok "mcomp-mark built ($(stat -f %z "$M/mcomp-mark") bytes)"
}

# The VM, installed from the restore image with no network device; it's stored with network "none".
gs_macos_lume_create() {
local ipsw
mc_number VM_DISK_BYTES "$VM_DISK_BYTES"
"$LUME" create --help 2>&1 | grep -q -- --isolated-install \
  || die "$LUME can't install macOS without a network ($($LUME --version 2>/dev/null)): metacomputer needs mcomp-vm 0.7.2-mcomp.3 or later (./install.sh)"
ipsw="$(gs_macos_ipsw_file)" && [ -s "$ipsw" ] || die "no restore image to install from (scripts/fetch-artifacts.sh)"
say "installing macOS from $(basename "$ipsw") (no network device; about 3 minutes)"
mc_create_args     # MC_CR: its storage location (VM_STORAGE), checked again now; nothing for Lume's default
"$LUME" create "$VM_NAME" --os macos --ipsw "$ipsw" --isolated-install --cpu "$VM_CPU" --memory "$VM_MEMORY" \
  --disk-size "$((VM_DISK_BYTES / 1024 / 1024 / 1024))GB" --display "$VM_DISPLAY" ${MC_CR[@]+"${MC_CR[@]}"}
[ "$(lume_field "$VM_NAME" networkMode 2>/dev/null)" != nat ] || die "$VM_NAME is stored on NAT; not booting it"
}
# One boot on the gateway (never NAT) to the setup screen, then off: macOS makes its first-boot state (the admin group
# among it), which the offline setup needs. Nothing can sign in yet: there's no account, no key and no SSH.
gs_macos_lume_disk() {
local mac i lease
say "first boot, to macOS's setup screen (on this Mac's gateway; about a minute)"
mac="$(vm_mac "$VM_NAME")"; [ -n "$mac" ] || die "can't read $VM_NAME's MAC address"
vm_start "$VM_NAME"
# Its run process is this script's own background job (scripts/lib.sh daemonize); the power-off below ends it, which
# bash would otherwise report as a killed job.
disown "$(head -1 "$RUN_DIR/lume.pid" 2>/dev/null || true)" 2>/dev/null || true
i=0; lease=""
while [ $i -lt 60 ]; do
  lease="$(netgw_control "lease $mac")"; case "$lease" in *"$NET_GUEST_IP"*) break ;; esac
  sleep 2; i=$((i + 1))
done
case "$lease" in *"$NET_GUEST_IP"*) ok "the installer's first boot has its address ($NET_GUEST_IP)" ;;
  *) warn "no DHCP lease seen yet ($lease); waiting a little longer" ;; esac
sleep 45
vm_force_stop "$VM_NAME"
i=0; while vm_running "$VM_NAME" && [ $i -lt 30 ]; do sleep 1; i=$((i + 1)); done
netgw_stop
vm_running "$VM_NAME" && die "$VM_NAME didn't stop after its first boot"
ok "first boot done"
}
# mcomp-vm's offline setup: the admin's typeable password (letters, digits and hyphens: four short words and two
# digits), the overlay and the first-login script. The password lives in SSH_DIR (0600) until lume_done keeps it in the
# login Keychain; it's never an argument, an environment variable or in a log.
gs_macos_password() {
  local words n w out="" i
  words="$MC_GUEST_DIR/words.txt"
  n="$(grep -c . "$words")"; [ "$n" -ge 256 ] || die "guests/macos/words.txt has too few words"
  for i in 1 2 3 4; do
    w="$(sed -n "$(( $(od -An -N4 -tu4 /dev/urandom | tr -d ' ') % n + 1 ))p" "$words")"
    out="$out$w-"
  done
  printf '%s%02d' "$out" "$(( $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 100 ))"
}
gs_macos_lume_seed() {
local O="$RUN_DIR/overlay" pw="$SSH_DIR/admin-password"
"$LAB_ROOT/scripts/safe-rmtree.sh" "$O" || die "not deleting the old overlay (above)"
( umask 077
  mkdir -p "$O/private/etc/ssh/sshd_config.d" "$O/private/etc/ssh/metacomputer-keys"
  [ -s "$pw" ] || gs_macos_password > "$pw" )
chmod 600 "$pw"
grep -Eqx '[A-Za-z0-9-]{12,64}' "$pw" || die "the setup admin's password file isn't a typeable password"
# Folders the VM doesn't have get the overlay folder's mode: the key lists' folder must be readable to sshd's check as
# the account signing in (root's, 0755), as /etc/ssh is.
chmod 755 "$O" "$O/private" "$O/private/etc" "$O/private/etc/ssh" "$O/private/etc/ssh/sshd_config.d" "$O/private/etc/ssh/metacomputer-keys"
install -m 600 "$SSH_DIR/hostkey" "$O/private/etc/ssh/ssh_host_ed25519_key"
install -m 644 "$SSH_DIR/hostkey.pub" "$O/private/etc/ssh/ssh_host_ed25519_key.pub"
{ printf '%s\n' "# metacomputer: SSH reaches this VM only through this Mac's gateway (127.0.0.1:$SSH_PORT there)." \
    "# Keys only, from root-owned lists outside the homes; no passwords, no forwarding of any kind." \
    "AuthorizedKeysFile /etc/ssh/metacomputer-keys/%u" "PasswordAuthentication no" "KbdInteractiveAuthentication no" \
    "PermitRootLogin no" "AllowUsers $ADMIN_USER $GUEST_USER" "X11Forwarding no" "AllowTcpForwarding no" \
    "AllowAgentForwarding no" "AllowStreamLocalForwarding no" "PermitTunnel no" "GatewayPorts no" \
    "PermitUserEnvironment no" "ClientAliveInterval 30" "ClientAliveCountMax 4"
} > "$O/private/etc/ssh/sshd_config.d/10-metacomputer.conf"
chmod 644 "$O/private/etc/ssh/sshd_config.d/10-metacomputer.conf"
# (A VM this Mac keeps for a controlling Mac lists that Mac's key for each role too: scripts/lib.sh mc_key_lines.)
mc_key_lines admin 'restrict,pty' > "$O/private/etc/ssh/metacomputer-keys/$ADMIN_USER"
{ mc_key_lines ops 'restrict,pty'
  mc_key_lines mcp 'restrict,command="/opt/metacomputer/bin/driver-mcp"'
} > "$O/private/etc/ssh/metacomputer-keys/$GUEST_USER"
chmod 644 "$O/private/etc/ssh/metacomputer-keys/"*
rm -f "$RUN_DIR/first-login.sh"
say "offline setup: the setup admin ($ADMIN_USER), its password, sshd and the pinned host key (the VM isn't booted)"
mc_sa "$VM_NAME"   # MC_SA: its storage location (VM_STORAGE), or nothing
"$LUME" setup "$VM_NAME" ${MC_SA[@]+"${MC_SA[@]}"} --no-boot --admin-password-file "$pw" --overlay "$O" --first-login-script "$RUN_DIR/first-login.sh" \
  || { "$LAB_ROOT/scripts/safe-rmtree.sh" --quiet "$O"; die "mcomp-vm's offline setup failed (above)"; }
"$LAB_ROOT/scripts/safe-rmtree.sh" "$O" || die "not deleting the overlay (it holds the VM's host key; above)"
[ -s "$RUN_DIR/first-login.sh" ] || die "mcomp-vm's offline setup wrote no first-login script"
chmod 600 "$RUN_DIR/first-login.sh"
BUILD_SEED=""     # no seed disk: the next boot is the admin's first login
ok "offline setup done"
}
# As root at the admin's first login, before anything else: the owners of what the offline setup wrote (until then
# every account in the VM could read /etc/kcpassword), then the setup's sudo for the rest of the build.
gs_macos_lume_first_login() {
local pw="$SSH_DIR/admin-password" done_line
{ cat "$pw"; echo; cat "$RUN_DIR/first-login.sh"; } | gssh admin 'sudo -S -p "" /bin/sh -s' >/dev/null \
  || die "the first-login script failed in the VM (metacomputer ssh admin; /var/db/mcomp-vm/first-login.done)"
rm -f "$RUN_DIR/first-login.sh"
{ cat "$pw"; echo; printf '%s\n' \
  "printf '%s ALL=(ALL) NOPASSWD: ALL\n' '$ADMIN_USER' > /etc/sudoers.d/89-metacomputer-setup" \
  "chown root:wheel /etc/sudoers.d/89-metacomputer-setup; chmod 440 /etc/sudoers.d/89-metacomputer-setup" \
  "/usr/sbin/visudo -cf /etc/sudoers.d/89-metacomputer-setup >/dev/null"; } | gssh admin 'sudo -S -p "" /bin/sh -s' >/dev/null \
  || die "couldn't give the setup admin the build's sudo"
gssh admin 'sudo -n true' || die "the setup admin's sudo doesn't work"
ok "the setup admin has the build's sudo (finalize narrows it)"
done_line="$(gssh admin 'sudo -n cat /var/db/mcomp-vm/first-login.done' 2>/dev/null || true)"
case "$done_line" in *"owners: fixed"*"preboot: updated"*) ok "first login: $(printf '%s' "$done_line" | tr '\n' ' ')" ;;
  *) die "the first-login script didn't finish (/var/db/mcomp-vm/first-login.done: ${done_line:-none})" ;; esac
}
# The payload over SSH (tar on ssh's standard input), then provision.sh as root, in the background (it restarts the VM).
gs_macos_lume_provision() {
local P="$RUN_DIR/payload"
"$LAB_ROOT/scripts/safe-rmtree.sh" "$P" || die "not deleting the old payload (above)"
mkdir -p "$P"
cp -R "$LAB_ROOT/$(mc_guest payload)/." "$P/"
cp "$CACHE_DIR/cua-driver-$CUA_DRIVER_VERSION/$MACOS_CUA_DRIVER_TARBALL" "$P/"
cp "$CACHE_DIR/macos/python/$MACOS_PYTHON_TARBALL" "$P/"
cp "$CACHE_DIR/macos/mark/mcomp-mark" "$P/mcomp-mark"
# provision.sh reads this one as shell, as root: plain characters only (scripts/lib.sh mc_env_line).
{ mc_env_line GUEST_USER "$GUEST_USER"; mc_env_line ADMIN_USER "$ADMIN_USER"; mc_env_line VM_NAME "$VM_NAME"
  mc_env_line NET_GATEWAY_IP "$NET_GATEWAY_IP"; mc_env_line CUA_DRIVER_VERSION "$CUA_DRIVER_VERSION"
  mc_env_line MACOS_CUA_DRIVER_TARBALL "$MACOS_CUA_DRIVER_TARBALL"; mc_env_line MACOS_PYTHON_TARBALL "$MACOS_PYTHON_TARBALL"
  mc_env_line BUILD_ID "$TS"; } > "$P/versions.env"
say "the payload into the VM, then its setup ($(mc_guest setup_time))"
(cd "$P" && COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs --exclude __pycache__ --uid 0 --gid 0 -czf - .) \
  | gssh admin 'sudo -n /bin/sh -c "rm -rf /opt/metacomputer-payload && mkdir -p -m 700 /opt/metacomputer-payload && tar -xzf - -C /opt/metacomputer-payload"' \
  || die "couldn't copy the payload into the VM"
"$LAB_ROOT/scripts/safe-rmtree.sh" "$P" || die "not deleting the payload's copy here (above)"
gssh admin 'sudo -n /bin/sh -c "nohup /bin/bash /opt/metacomputer-payload/provision.sh /opt/metacomputer-payload </dev/null >/dev/null 2>&1 &"' \
  || die "couldn't start the setup in the VM"
}
gs_macos_lume_progress() {
  gssh admin 'if test -f /var/lib/metacomputer/failed; then echo FAILED; elif test -f /var/lib/metacomputer/provisioned; then echo DONE; else grep "^=== " /var/log/metacomputer-provision.log 2>/dev/null | tail -1 || echo "starting"; fi' 2>/dev/null || echo "(ssh unavailable)"
}
# The setup admin's password, kept in the login Keychain (item metacomputer-macos-admin, account VM_NAME: what
# `metacomputer macos approve` types for you), through security's own prompt on its standard input: never an argument.
gs_macos_keychain_put() { # VM PASSWORD-FILE
local vm="$1" f="$2" kc tag pw
[[ "$vm" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
pw="$(head -n 1 "$f")"; [[ "$pw" =~ ^[A-Za-z0-9-]{12,64}$ ]] || return 1
tag="mcomp-$(od -An -N10 -tx1 /dev/urandom | tr -d ' \n')"     # (no tr | head: pipefail and the ERR trap)
kc="$(security login-keychain </dev/null 2>/dev/null | sed -n '1s/^[[:space:]]*"\(.*\)"[[:space:]]*$/\1/p')"
case "$kc" in /*) ;; *) return 1 ;; esac
case "$kc" in *'"'*|*'\'*) return 1 ;; esac
[ -f "$kc" ] || return 1
printf 'add-generic-password -U -s metacomputer-macos-admin -a %s -l "metacomputer macOS setup admin" -j %s -w %s "%s"\n' \
  "$vm" "$tag" "$pw" "$kc" | security -i >/dev/null 2>&1
security find-generic-password -s metacomputer-macos-admin -a "$vm" "$kc" </dev/null 2>/dev/null \
  | grep -F "\"icmt\"<blob>=\"$tag\"" >/dev/null
}
gs_macos_lume_done() {
local f="$SSH_DIR/admin-password"
[ -s "$f" ] || return 0
if gs_macos_keychain_put "$VM_NAME" "$f"; then
  rm -f "$f"
  ok "the setup admin's password is in your login Keychain (metacomputer-macos-admin, account $VM_NAME), never shown here"
else
  warn "couldn't keep the setup admin's password in your login Keychain (locked, or no login session); it stays in $(mc_tilde "$f") (0600)"
fi
}
