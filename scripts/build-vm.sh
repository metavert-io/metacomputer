#!/bin/bash
# Build the metacomputer guest from nothing, unattended:
#   official Ubuntu 24.04 arm64 cloud image -> raw Lume disk -> cloud-init seed
#   (users, SSH keys, pinned host key, payload) -> first boot provisions XFCE,
#   AT-SPI, apps and Cua Driver -> reboot into the desktop -> verify ->
#   finalize (narrow sudo, cloud-init off) -> stop -> clone the baseline.
#
#   scripts/build-vm.sh            refuses if the VM or baseline already exists
#   scripts/build-vm.sh --replace  deletes and rebuilds the working VM AND baseline; it asks first (--yes: don't ask),
#                                  and copies a running VM's recordings to this Mac before it deletes anything
#                                  (--discard-unsynced: go on without what can't be copied); it refuses while another
#                                  session uses the VM (--override: you agreed to take it over)
. "$(/usr/bin/dirname "$0")/strictargs.sh"
# Its own options only: anything else (one it doesn't have, a word) is a usage error, before anything runs.
usage="metacomputer build [--replace [--yes] [--discard-unsynced] [--override]]" SA_DEFER=1
if ! sa_check build-vm.sh "$usage" 0 0 "--replace --yes --discard-unsynced --override" "" "$@"; then sed -n '2,/^[^#]/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0; fi   # usage only
REPLACE=0 YES=0 DISCARD="" OVERRIDE=0
for a in "$@"; do case "$a" in --replace) REPLACE=1 ;; --yes) YES=1 ;; --discard-unsynced) DISCARD="$a" ;; --override) OVERRIDE=1 ;; esac; done
[ $REPLACE = 1 ] || [ $# = 0 ] || sa_fail build-vm.sh "$usage" "--yes, --discard-unsynced and --override go with --replace"
sa_parsed build-vm.sh
set -Eeuo pipefail
MC_SCRIPT_SAID="${MCOMP_VM:-}${MCOMP_CONFIG:-}${MCOMP_EXPECT_VM:-}"   # the VM named, before lib.sh reads the settings
. "$(dirname "$0")/lib.sh"
BUILD_NEXT="" BUILD_LEFT=""     # what to run after an interruption or a failure, once the VM itself is built (section 7)
trap 'die "failed at ${BASH_SOURCE[0]##*/} line $LINENO: $BASH_COMMAND${BUILD_LEFT:+. $BUILD_LEFT}"' ERR
mc_gs_load        # the guest's own steps (guests/OS/build.sh): only functions, nothing runs
vm_target_check   # which VM: never the defaults' VM on a guess (scripts/lib.sh)
vm_notice
# Run on its own as well as by bin/metacomputer: the session guard, and (below) the handoff check.
script_session_guard "$MC_SCRIPT_SAID" build "$@" || exit 1
# The optional event stream (docs/events.md): build_done or build_failed, however the build ends.
# Refusing to overwrite an existing VM sends nothing; an interrupted build (Ctrl-C) is info.
BUILD_QUIET_EXIT=0
trap 'rc=$?; if [ $rc = 0 ]; then emit_event lifecycle build_done info "The virtual computer $VM_NAME was built" "$(mc_cmd) start";
      elif [ $rc = 130 ] || [ $rc = 143 ]; then emit_event lifecycle build_failed info "Building the virtual computer $VM_NAME was interrupted" "$(mc_cmd) ${BUILD_NEXT:-build --replace to start again}" "exit=$rc";
      elif [ "$BUILD_QUIET_EXIT" = 0 ]; then emit_event lifecycle build_failed error "Building the virtual computer $VM_NAME failed (exit $rc)" "see ${BUILD_LOG:-the newest logs/build-*.log}" "exit=$rc"; fi' EXIT
# The handoff check, held for the whole build (scripts/lib.sh script_handoff_hold): --replace stops and deletes the VM
# the user may have, and every build sets the guest up, finalizes it, clears its run files and stops it, so no
# handoff opens meanwhile; while one is open, nothing of the VM's is looked at, stopped, deleted or written.
script_handoff_hold || { BUILD_QUIET_EXIT=1; exit 4; }
TS="$(date +%Y%m%d-%H%M%S)"
BUILD_LOG="$LOG_DIR/build-$TS.log"
# At a terminal, descriptor 3 stays on it until the old VM is stopped: what saves its recordings may have to ask there.
ASK_FD=2; if [ -t 0 ] && [ -t 2 ]; then exec 3>&2; ASK_FD=3; fi
exec > >(tee -a "$BUILD_LOG") 2>&1
say "build $TS (log: ${BUILD_LOG#"$LAB_ROOT"/})"

# --- 0. prerequisites -------------------------------------------------------
# Every check that can refuse the build comes first: until the build is certain to go
# ahead, nothing of the existing VM's may change (its host key and known_hosts entry
# keep SSH to it working).
command -v "$LUME" >/dev/null || die "lume not found ($LUME)"
pkg_re="$(mc_guest package_name)"   # the guest's package names (its manifest's pattern)
for p in $EXTRA_PACKAGES; do   # names go into the guest's provisioning script
  [[ "$p" =~ $pkg_re ]] || die "EXTRA_PACKAGES: '$p' is not $(mc_guest article) $(mc_guest label) package name"
done
case "${VIRTUAL_AUDIO:-off}" in on|off) ;; *) die "VIRTUAL_AUDIO must be on or off" ;; esac
for b in $BROWSERS; do case "$b" in firefox|chrome|webkit) ;; *) die "BROWSERS: '$b' isn't firefox, chrome or webkit" ;; esac; done
for e in ${BROWSER_EXTENSIONS:-}; do case "$e" in ublock|consent-o-matic) ;; *) die "BROWSER_EXTENSIONS: '$e' isn't ublock or consent-o-matic" ;; esac; done
mc_number VM_DISK_BYTES "$VM_DISK_BYTES"   # worked out for the create, once the old VM is gone
mc_build_settings_check
# One build of a VM at a time, across checkouts and homes: this lock is held from before the first look at
# the VM until the build ends, so another build can't create or delete it in between.
lock_rc=0; lock_hold "$(vm_lock_name "$VM_NAME")" "${MCOMP_LOCK_WAIT:-10}" "a build of $VM_NAME" || lock_rc=$?
case "$lock_rc" in
  0) ;;
  1) BUILD_QUIET_EXIT=1; die "another build or change of the VM $VM_NAME is running ($LOCK_OWNER); nothing was changed. Wait for it to finish, then run this again" ;;
  *) die "couldn't make the private lock folder (MCOMP_LOCK_DIR, or the per-user temporary folder)" ;;
esac
# The identity rule, whichever VM this is (the main one too), before anything is deleted (the runner's VMs on
# --replace, the seed under RUN_DIR): every other settings file of this checkout reads cleanly, no name or folder of
# this VM's is another's, no folder of its is in another's or holds one, and no VM's folder is in the runner's VM
# storage or another place that gets deleted on its own (scripts/lib.sh mc_identity_check; it fails closed when the
# runner's storage can't be known). Checked here, again before the downloads, and again before the first deletion.
build_identity_check() { mc_identity_check --no-ports || die "not building $VM_NAME: $MC_REFUSAL. Nothing was deleted"; }
build_identity_check
# Its storage location (VM_STORAGE, docs/storage.md "Where VMs live"), when it has one: in the runner's list, its drive
# there now, and nothing of this VM's kept in another location (scripts/lib.sh mc_storage_need). Checked again before
# the create and the baseline's copy.
mc_storage_need "not building $VM_NAME"
# This marker says that $VM_NAME is a build in progress (install.sh reads it: only then is a VM without its baseline an
# interrupted build, and even then it's replaced only on an explicit --replace-vm). It goes when the baseline exists; with
# a line built= the VM is finished, and its baseline is all that's missing.
BUILD_MARKER="$RUN_DIR/build-unfinished-$VM_NAME"
was_marked="$(cat "$BUILD_MARKER" 2>/dev/null || true)"
# A listing that fails is never "absent": nothing is created or deleted on a guess.
found=" " vm_state=""       # which of the two are there, and whether the VM runs
for vm in "$VM_NAME" "$BASELINE_NAME"; do
  st="$(vm_lookup "$vm")" || die "couldn't list the VMs with $LUME, so it can't tell whether $vm exists; nothing was changed"
  [ "$st" = present ] || continue
  if [ $REPLACE -ne 1 ]; then
    BUILD_QUIET_EXIT=1; die "$vm already exists; use '$(mc_cmd) reset' to restore it, or '$(mc_cmd) build --replace' to rebuild"
  fi
  # --replace deletes it: never one whose state can't be told (it may be running; vm_status "unknown").
  vm_known_or_die "$vm" "deleting and rebuilding it (--replace)"
  [ "$vm" != "$VM_NAME" ] || vm_state="$MC_VM_STATE"
  found="$found$vm "
done
was_found() { case "$found" in *" $1 "*) return 0 ;; esac; return 1; }
# Another session may be at work in the VM that --replace deletes: refused, as reset does. (4: the user has the VM, and
# then only a build at their own terminal got past the handoff check above.) Looked at again after the downloads.
build_owners_check() {
  local rc=0 said
  was_found "$VM_NAME" && [ $OVERRIDE = 0 ] || return 0
  said="$(trap - ERR; "$PY" "$LAB_ROOT/lib/owners.py" check 2>&1)" || rc=$?
  [ $rc != 4 ] || return 0             # (what it says then is for everyone but the user)
  [ -z "$said" ] || printf '%s\n' "$said"
  [ $rc != 0 ] || return 0
  BUILD_QUIET_EXIT=1
  die "another session is using $VM_NAME ($(mc_cmd) who); nothing was deleted. Ask before taking over; then run: $(mc_cmd) build --replace --override"
}
build_owners_check
# The VM of a build that didn't finish: marked, never called built, and with no baseline (install.sh's "interrupted"). It
# holds no work yet and often can't be reached to look, so what can't be copied from it doesn't stop --replace. With a
# baseline there, the VM is a finished one whatever the marker says.
unfinished=0
if [ -n "$was_marked" ] && [ "${was_marked#*built=}" = "$was_marked" ] && [ "$found" = " $VM_NAME " ]; then unfinished=1; fi
# --replace asks first, as reset does (--yes: agreed already), naming what it deletes and saying what is lost with it.
# Without a terminal to ask on, or with any answer but y, nothing was changed: no failed build.
if [ "$found" != " " ] && [ $YES = 0 ]; then
  if was_found "$VM_NAME"; then
    q="Delete the VM '$VM_NAME'"
    if was_found "$BASELINE_NAME"; then q="$q and its baseline '$BASELINE_NAME'"
    elif [ $unfinished = 1 ]; then q="$q (a build that didn't finish)"; fi
    q="$q, then build again from scratch? Everything in the VM is lost: files, apps and sign-ins (volumes, and the recordings and results on this Mac, are kept"
    if [ $unfinished = 1 ]; then q="$q; recordings in this one that can't be copied here are lost too)"
    elif [ "$vm_state" = running ]; then q="$q; recordings still in the VM are copied here first)"
    else q="$q; the VM is stopped, so recordings still inside it are not copied: start it and run $(mc_cmd) recordings --sync first to keep them)"; fi
  else
    q="Delete the baseline '$BASELINE_NAME', then build the VM and its baseline from scratch? ($VM_NAME isn't there: $(mc_cmd) reset makes it again from that baseline instead)"
  fi
  BUILD_QUIET_EXIT=1
  [ -t 0 ] || die "$q — refusing without a terminal; re-run with --yes"
  printf '%s [y/N] ' "$q"; read -r a || a=""
  case "$a" in y|Y) BUILD_QUIET_EXIT=0 ;; *) die "cancelled; nothing was deleted" ;; esac
fi
command -v ssh-keygen >/dev/null || die "ssh-keygen not found"
"$(dirname "$0")/build-tools.sh"
build_identity_check   # again before the downloads (fetch-artifacts.sh cleans up in .cache, a place no VM's folder is)
"$(dirname "$0")/fetch-artifacts.sh"
build_identity_check   # and before anything of the VM's is deleted: the settings may have changed meanwhile

# --- --replace: the old VM is saved, stopped and deleted ----------------------
# Its keys, known_hosts and features file stay as they are until it's gone: when it can't be saved, stopped or deleted,
# it's there and reached as before.
old=()
for vm in "$VM_NAME" "$BASELINE_NAME"; do
  st="$(vm_lookup "$vm")" || die "couldn't list the VMs with $LUME before replacing them; nothing was deleted"
  [ "$st" = present ] || continue
  # One that appeared since the first look isn't ours to delete, nor was it asked about.
  was_found "$vm" || die "$vm appeared while this build was getting ready (made by something else); nothing was deleted"
  old+=("$vm")
done
build_owners_check
if [ $REPLACE = 1 ]; then
  # What reset does before it deletes a VM (bin/metacomputer save_and_stop): it stops here, nothing deleted, unless the VM's
  # recordings are on this Mac and it's shut down. From an unfinished build's VM what can be copied is.
  if [ $unfinished = 1 ] && [ -z "$DISCARD" ]; then
    DISCARD=--discard-unsynced
    say "the build of $VM_NAME didn't finish: recordings in it that can't be copied don't stop this"
  fi
  MCOMP_EXPECT_VM="$VM_NAME" "$LAB_ROOT/bin/metacomputer" _build-save ${DISCARD:+"$DISCARD"} 2>&"$ASK_FD" 3>&- || exit 1
  build_identity_check     # once more: the copy can take a while
  # A hub still serving the VM being replaced pinned its host key (lib/mcp_hub.py pin_identity) and would refuse the
  # new one: it ends here, and the next client starts a hub for the new VM.
  ( export_options; "$PY" "$LAB_ROOT/lib/mcp_hub.py" stop --quiet ) >/dev/null 2>&1 || true
fi
exec 3>&-
for vm in ${old[@]+"${old[@]}"}; do
  [ "$vm" = "$VM_NAME" ] || vm_stop "$vm" --force      # a baseline runs only when someone started it by hand
  vm_stopped_or_die "$vm" "deleting it (--replace)" "Nothing was deleted"
done
# The build goes ahead: from here on, $VM_NAME is a build in progress.
printf 'started=%s\nvm=%s\n' "$TS" "$VM_NAME" > "$BUILD_MARKER"
for vm in ${old[@]+"${old[@]}"}; do
  say "--replace: deleting $vm"
  if ! runner_delete "$vm"; then
    if [ "$vm" = "${old[0]}" ]; then
      # Nothing was: the VM isn't a build in progress, or it's the one it was before.
      if [ -n "$was_marked" ]; then printf '%s\n' "$was_marked" > "$BUILD_MARKER"; else rm -f "$BUILD_MARKER"; fi
      die "$vm wasn't deleted (above); nothing was replaced"
    fi
    die "$vm wasn't deleted (above), but $VM_NAME was: $(mc_cmd) reset makes it again from that baseline, and $(mc_cmd) build --replace tries this again"
  fi
  [ "$vm" != "$VM_NAME" ] || recordings_gone
done
recordings_gone      # (the same when there was no VM to delete)
# Keys, then the host key's known_hosts entry.
for k in admin ops mcp fill proxy hostkey; do   # fill, proxy: the secrets accounts (mcfill, mcproxy)
  # A finished build deletes the host key's private half (below), so a rebuild makes a new
  # host key: drop the old .pub with it (bind the secrets vault again afterwards).
  [ -f "$SSH_DIR/$k" ] || { mkdir -p -m 700 "$SSH_DIR"; rm -f "$SSH_DIR/$k.pub"; ssh-keygen -q -t ed25519 -N '' -C "mcomp-$k" -f "$SSH_DIR/$k"; }
done
echo "[127.0.0.1]:$SSH_PORT $(cut -d' ' -f1,2 "$SSH_DIR/hostkey.pub")" > "$KNOWN_HOSTS"
# What the VM being built can do that older builds can't (bin/metacomputer checks it before attaching
# storage), and which version built it. Gone until the VM is finished (section 7), so a failed build claims neither.
rm -f "$SSH_DIR/guest-features" "$RUN_DIR/vm-build.json"

# --- 1. VM shell --------------------------------------------------------------
# Storage the old VM had attached (docs/storage.md): stop its watcher, sync S3 volumes once more, let go of
# the locks. Volumes and their files stay; the new VM attaches them at its first start.
( export_options; "$PY" "$LAB_ROOT/lib/storage.py" release --quiet ) || true
say "creating $VM_NAME ($VM_CPU vCPU, $VM_MEMORY, $VM_DISPLAY)"
if mc_gs_has lume_create; then
  mc_gs_opt lume_create    # the guest's own way (guests/OS/build.sh): an installer, say
else
mc_create_args     # MC_CR: its storage location (VM_STORAGE), checked again now; nothing for Lume's default
"$LUME" create "$VM_NAME" --os "$(mc_guest lume_os)" --cpu "$VM_CPU" --memory "$VM_MEMORY" \
  --disk-size "$((VM_DISK_BYTES / 1024 / 1024 / 1024))GB" --display "$VM_DISPLAY" --network nat ${MC_CR[@]+"${MC_CR[@]}"}
fi
# The new VM's folder, from Lume's own settings (~/.lume, or its storage location: VM_STORAGE).
# Its empty disk is replaced only when the folder is certainly this VM's: found without guessing, and with
# the MAC address Lume reports for $VM_NAME.
VMDIR="$(vm_dir "$VM_NAME")" || die "couldn't tell which folder holds $VM_NAME (above); nothing was replaced"
vm_dir_is "$VMDIR" "$VM_NAME" || die "$VMDIR isn't the folder of the VM just created ($VM_NAME: no disk.img, or another MAC address); nothing was replaced"
mc_gs_run lume_disk     # its disk, the guest's way (guests/OS/build.sh)
MAC="$(vm_mac "$VM_NAME")"

# --- 2. what the first boot is given (the guest's: guests/OS/build.sh lume_seed) ---
# The settings and pins the build puts in the guest, as lib/update.py reads them: every guest's, then its own (its
# manifest's settings).
guest_env() { mc_gs_settings_env
  env MCOMP_G_CUA_DRIVER_VERSION="$CUA_DRIVER_VERSION" MCOMP_G_CUA_DRIVER_SHA256="$CUA_DRIVER_SHA256" \
  ${MC_GS_ENV[@]+"${MC_GS_ENV[@]}"} MCOMP_G_BROWSERS="$BROWSERS" \
  MCOMP_G_EXTRA_PACKAGES="${EXTRA_PACKAGES:-}" MCOMP_G_BROWSER_EXTENSIONS="${BROWSER_EXTENSIONS:-}" \
  MCOMP_G_VIRTUAL_AUDIO="${VIRTUAL_AUDIO:-off}" MCOMP_G_GUEST_USER="$GUEST_USER" MCOMP_G_ADMIN_USER="${ADMIN_USER:-}" \
  MCOMP_G_SECRETS_PROXY_PORT="${SECRETS_PROXY_PORT:-18765}" MCOMP_G_NET_GATEWAY_IP="${NET_GATEWAY_IP:-}" "$@"; }
# The guest files as this build copied them (recorded once it succeeds: metacomputer version, update).
GUEST_DIGEST="$(guest_env "$PY" "$LAB_ROOT/lib/update.py" _guest-digest 2>/dev/null || true)"
unset BUILD_SEED            # only the guest's lume_seed may set it (never the caller's environment)
mc_gs_run lume_seed

# --- 3. first boot: the guest's setup runs ----------------------------------
say "first boot (provisioning runs inside the guest: about 2 minutes on a fast connection, 10 or more on a slow one)"
vm_start "$VM_NAME" "${BUILD_SEED-$RUN_DIR/seed.iso}"     # a guest's lume_seed may give it no seed disk (BUILD_SEED="")
wait_ssh admin 600 || die "admin SSH never came up (see logs/lume-$VM_NAME.log)"
ok "admin SSH up"
mc_gs_opt lume_first_login    # what the guest does first, as root, once its admin's SSH answers (guests/OS/build.sh)
BOOT1="$(gssh admin "$(mc_guest boot_id)")"
mc_gs_opt lume_provision      # a guest whose setup the build starts over SSH (one whose first boot doesn't run it)
last=""
start=$(date +%s)
while :; do
  st="$(mc_gs_run lume_progress)"    # DONE, FAILED, its last step, or (ssh unavailable)
  [ "$st" != "$last" ] && { echo "  … $st"; last="$st"; }
  case "$st" in
    DONE) break ;;
    FAILED) gssh admin 'sudo tail -60 /var/log/metacomputer-provision.log' || true; die "guest provisioning failed (VM left running for inspection: $(mc_cmd) ssh admin)" ;;
    "(ssh unavailable)") gssh admin true 2>/dev/null || true ;;
  esac
  [ $(( $(date +%s) - start )) -gt 3600 ] && die "provisioning took over an hour"
  sleep 10
done
ok "provisioned in $(( ($(date +%s) - start) / 60 )) min"
gssh admin 'sudo cat /var/log/metacomputer-provision.log' > "$LOG_DIR/provision-$TS.log" 2>/dev/null || true

# --- 4. reboot into the desktop --------------------------------------------
say "waiting for the reboot into $(mc_guest desktop)"
start=$(date +%s)
while :; do
  b="$(gssh admin "$(mc_guest boot_id)" 2>/dev/null || true)"
  [ -n "$b" ] && [ "$b" != "$BOOT1" ] && break
  [ $(( $(date +%s) - start )) -gt 600 ] && die "guest did not reboot after provisioning"
  sleep 5
done
wait_session 300 || die "desktop session never became ready"
ok "desktop session ready"

# --- 5. live-view password (VNC_PASSWORD_STORE: 0600 file or your command) --
# A guest whose live view is in it (guest_vnc); one whose live view is its window on this Mac's screen needs none.
if mc_guest_has guest_vnc; then "$LAB_ROOT/bin/metacomputer" _vnc-install; fi

# --- 6. verify, finalize ----------------------------------------------------
gssh ops /opt/metacomputer/bin/guest-status > "$LOG_DIR/guest-status-$TS.json"
# Every check the guest's manifest lists (health.build) must hold, not only its "ready": a guest firewall or a
# marking that didn't come up fails the build.
"$PY" -I - "$LOG_DIR/guest-status-$TS.json" $(mc_guest build_checks) <<'EOF' || die "guest not ready: a check above failed (see the guest-status log)"
import json, sys
s = json.load(open(sys.argv[1]))
for k in sys.argv[2:]:      # the guest's checks (its manifest's health.build)
    print(f"  {'✓' if s.get(k) else '✗'} {k}")
# What the guest reports (its resolution, its driver's version and doctor): only the values it gives.
shown = lambda v: "".join(c if c.isprintable() else "?" for c in str(v))[:40]   # noqa: E731  (the VM's words)
said = [f"{w} {shown(s[k])}" for k, w in (("os_version", "system"), ("resolution", "resolution"),
                                          ("driver_version", "driver"), ("driver_doctor_rc", "doctor rc"))
        if s.get(k) is not None]
if said:
    print("  " + ", ".join(said))
sys.exit(0 if s.get("ready") is True and len(sys.argv) > 2 and all(s.get(k) is True for k in sys.argv[2:]) else 1)
EOF
gssh admin "sudo bash -s '$ADMIN_USER' '$GUEST_USER'" < "$LAB_ROOT/$(mc_guest finalize)"
gssh admin 'sync; test -f /var/lib/metacomputer/finalized && sudo -n -l | grep -q metacomputer-admin' \
  || die "finalize did not take effect"
ok "finalized"

# --- 7. the VM is built --------------------------------------------------------
# What this Mac keeps of it comes before its baseline: a VM that doesn't stop, or can't be copied, is a finished one all
# the same, and `metacomputer baseline` makes its baseline and ends this build (bin/metacomputer build_over).
# Which version and guest files built this VM (metacomputer version, update: whether a rebuild would add something),
# and which operating system it runs, as its guest-status said it (metacomputer list: no VM is asked).
guest_env "$PY" "$LAB_ROOT/lib/update.py" _record-build "$RUN_DIR" "$GUEST_DIGEST" "$LOG_DIR/guest-status-$TS.json" \
  || warn "couldn't record which version built the VM (metacomputer version)"
# The VM's private host key now lives only in its disk and the baseline (reset restores
# it from there), and in the seed disk until the VM has stopped (below). On the Mac only
# the public half is needed (known_hosts, the secrets vault's pin); anything able to read
# the private half could pose as the VM.
rm -f "$SSH_DIR/hostkey"
# storage=1: storage-helper and `metacomputer-admin storage` (volumes, Mac folders, reference disks), for a guest that
# has them (its manifest's features).
if mc_guest_has storage; then printf 'storage=1\nbuild=%s\n' "$TS"; else printf 'build=%s\n' "$TS"; fi > "$SSH_DIR/guest-features"
ok "removed the VM's private host key from $SSH_DIR (the VM keeps it; a rebuild makes a new one)"
mc_gs_opt lume_done           # the guest's last step (guests/OS/build.sh)
printf 'built=%s\n' "$TS" >> "$BUILD_MARKER"
BUILD_NEXT="baseline to finish it: the VM is built"
BUILD_LEFT="The VM is built, but its baseline wasn't made: once it has stopped, run $(mc_cmd) baseline"

# --- 8. baseline -------------------------------------------------------------
say "stopping and cloning the clean baseline"
gssh ops 'rm -rf ~/metacomputer-runs/* 2>/dev/null; true'
vm_stop "$VM_NAME"
# A copy of a VM that still runs, or may (vm_stopped_or_die), is no baseline.
vm_stopped_or_die "$VM_NAME" "copying it to the baseline" "$BUILD_LEFT"
rm -f "$RUN_DIR/seed.iso"                   # the VM had it until it stopped
mc_clone_args "$VM_NAME" "$BASELINE_NAME"   # MC_CA: both in its storage location (VM_STORAGE), checked again now
"$LUME" clone "$VM_NAME" "$BASELINE_NAME" ${MC_CA[@]+"${MC_CA[@]}"}
ok "baseline $BASELINE_NAME created"
rm -f "$BUILD_MARKER"
say "build complete. Start it with: $(mc_cmd) start"
