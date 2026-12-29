# Ubuntu's own build steps (lib/guestkit; guests/README.md): bash hooks, gs_ubuntu_HOOK, that the build scripts run
# where the shared code calls them (scripts/lib.sh mc_gs_load, mc_gs_run). Sourced into the calling script, so each
# runs with its variables (bash's dynamic scope): nothing here runs when it's sourced, only these functions are made.
#
#   fetch_dir       scripts/fetch-artifacts.sh, first: the image's folder in .cache (U)
#   fetch_image     scripts/fetch-artifacts.sh, for this Mac's VMs: the cloud image, verified (SHA256SUMS signed by
#                   the pinned key, then the image's SHA-256)
#   fetch_keys      scripts/fetch-artifacts.sh, last: the APT keys the payload's sources are signed by (only the pinned
#                   key from each download; scripts/pin-gpg-key.sh)
#   install_reach   install.sh, before a build: the image server answers
#   lume_disk       scripts/build-vm.sh: the new VM's disk, from the cloud image
#   lume_seed       scripts/build-vm.sh: what the first boot is given (the NoCloud seed: user-data with the pinned
#                   host key and the two accounts, and the payload, which provision.sh installs)
#   lume_progress   scripts/build-vm.sh: how far the first boot's setup got (one line: DONE, FAILED, the setup's last
#                   step, or "(ssh unavailable)")

# U: the image's folder (made whatever fetch-artifacts.sh fetches)
gs_ubuntu_fetch_dir() {
U="$CACHE_DIR/ubuntu-$UBUNTU_RELEASE"; mkdir -p "$U"
}
# the cloud image (UBUNTU_IMAGE, UBUNTU_RELEASE; pinned UBUNTU_SIGNING_KEY_FPR, UBUNTU_IMAGE_SHA256)
gs_ubuntu_fetch_image() {
say "Ubuntu cloud image ($UBUNTU_RELEASE)"
curl -fsSL -o "$U/SHA256SUMS" "$UBUNTU_BASE_URL/SHA256SUMS"
curl -fsSL -o "$U/SHA256SUMS.gpg" "$UBUNTU_BASE_URL/SHA256SUMS.gpg"
KEYRING="$U/ubuntu-signing-key.gpg"
if [ ! -s "$KEYRING" ]; then
  curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$UBUNTU_SIGNING_KEY_FPR" -o "$U/signing-key.asc" \
    || die "could not download Ubuntu's signing key"
  gpg --batch --dearmor < "$U/signing-key.asc" > "$KEYRING.part" || die "could not read Ubuntu's signing key"
  mv "$KEYRING.part" "$KEYRING"
fi
# (Both read all that gpg says: under pipefail, one that's cut short counts as failed.)
kfpr="$(gpg --batch --with-colons --show-keys "$KEYRING" 2>/dev/null | awk -F: '$1=="fpr" && !n++ {print $10}')"
[ "$kfpr" = "$UBUNTU_SIGNING_KEY_FPR" ] || die "Ubuntu signing key fingerprint $kfpr != pinned $UBUNTU_SIGNING_KEY_FPR"
gpgv --keyring "$KEYRING" --status-fd 1 "$U/SHA256SUMS.gpg" "$U/SHA256SUMS" 2>/dev/null \
  | grep "VALIDSIG $UBUNTU_SIGNING_KEY_FPR" >/dev/null || die "SHA256SUMS signature is not from $UBUNTU_SIGNING_KEY_FPR"
ok "SHA256SUMS signed by $UBUNTU_SIGNING_KEY_FPR"
listed="$(awk -v f="*$UBUNTU_IMAGE" '$2==f{print $1}' "$U/SHA256SUMS")"
[ "$listed" = "$UBUNTU_IMAGE_SHA256" ] || die "pinned image digest differs from the signed SHA256SUMS ($listed)"
image_ok() { echo "$UBUNTU_IMAGE_SHA256  $1" | shasum -a 256 -c - >/dev/null 2>&1; }
if [ ! -f "$U/$UBUNTU_IMAGE" ] || ! image_ok "$U/$UBUNTU_IMAGE"; then
  # An interrupted download resumes from its .part file (-C -); one that can't resume starts again.
  part="$U/$UBUNTU_IMAGE.part"
  if [ ! -f "$part" ] || ! image_ok "$part"; then
    say "downloading the image (about 600 MB$([ -s "$part" ] && echo "; resuming the earlier download"))"
    curl -fL --retry 3 -C - --progress-bar -o "$part" "$UBUNTU_BASE_URL/$UBUNTU_IMAGE" \
      || { rm -f "$part"; curl -fL --retry 3 --progress-bar -o "$part" "$UBUNTU_BASE_URL/$UBUNTU_IMAGE"; } \
      || die "the download of Ubuntu's image stopped (network?): run the build again to resume it"
  fi
  mv "$part" "$U/$UBUNTU_IMAGE"
fi
image_ok "$U/$UBUNTU_IMAGE" || { rm -f "$U/$UBUNTU_IMAGE"; die "image digest mismatch (the file is removed; the next build downloads it again)"; }
ok "$UBUNTU_IMAGE sha256 verified"
}
# the APT keys (MOZILLA_KEY_*, and GOOGLE_KEY_* when BROWSERS includes chrome)
gs_ubuntu_fetch_keys() {
say "Mozilla APT signing key"
M="$CACHE_DIR/mozilla"; mkdir -p "$M"
curl -fsSL -o "$M/repo-signing-key.gpg" "$MOZILLA_KEY_URL"
# Only the pinned key (and the subkeys it has bound) goes to the guest: APT trusts every
# key in a Signed-By keyring, so an extra key in the download must not come along.
rm -f "$M/pinned-key.asc"
"$LAB_ROOT/scripts/pin-gpg-key.sh" "$M/repo-signing-key.gpg" "$MOZILLA_KEY_FPR" "$M/pinned-key.asc" \
  || die "Mozilla's key file has no key with the pinned fingerprint $MOZILLA_KEY_FPR"
ok "Mozilla key $MOZILLA_KEY_FPR (only that key kept)"

case " $BROWSERS " in *" chrome "*)
  say "Google Linux packages signing key (BROWSERS includes chrome)"
  G="$CACHE_DIR/google"; mkdir -p "$G"
  curl -fsSL -o "$G/linux_signing_key.pub" "$GOOGLE_KEY_URL"
  rm -f "$G/pinned-key.asc"
  "$LAB_ROOT/scripts/pin-gpg-key.sh" "$G/linux_signing_key.pub" "$GOOGLE_KEY_FPR" "$G/pinned-key.asc" \
    || die "Google's key file has no key with the pinned fingerprint $GOOGLE_KEY_FPR"
  ok "Google key $GOOGLE_KEY_FPR (only that key kept)"
esac
}
# install.sh: the image server answers (it dies saying so, with install.sh's die, if not)
gs_ubuntu_install_reach() {
  curl -fsS -m 15 -o /dev/null "$UBUNTU_BASE_URL/SHA256SUMS" 2>/dev/null || die "can't reach Ubuntu's image server (${UBUNTU_BASE_URL%%/releases*})." \
    "The VM is built from Ubuntu's official cloud image. Check the network, then run ./install.sh again (or use --no-build for now)."
}
# VMDIR's empty disk replaced by the cloud image, converted to a raw disk of the same size
gs_ubuntu_lume_disk() {
size="$(stat -f %z "$VMDIR/disk.img")"
rm -f "$VMDIR/disk.img"
"$QCOW2RAW_BIN" "$CACHE_DIR/ubuntu-$UBUNTU_RELEASE/$UBUNTU_IMAGE" "$VMDIR/disk.img" "$size"
ok "disk: Ubuntu $UBUNTU_RELEASE cloud image, $((size / 1024 / 1024 / 1024)) GiB sparse"
}
# RUN_DIR/seed.iso: the cloud-init seed (NoCloud, ISO9660 label cidata) with the payload
gs_ubuntu_lume_seed() {
# Every recursive delete goes through scripts/safe-rmtree.sh (lib/safedelete.py): never a folder another VM uses.
SEED="$RUN_DIR/seed"; "$LAB_ROOT/scripts/safe-rmtree.sh" "$SEED" "$RUN_DIR/seed.iso" || die "not deleting the old seed (above)"
mkdir -p "$SEED/payload"
cp -R "$LAB_ROOT/$(mc_guest payload)/." "$SEED/payload/"
cp "$CACHE_DIR/cua-driver-$CUA_DRIVER_VERSION/$CUA_DRIVER_TARBALL" "$SEED/payload/"
cp "$CACHE_DIR/mozilla/pinned-key.asc" "$SEED/payload/mozilla-repo-signing-key.gpg"   # only the pinned key (fetch-artifacts.sh)
# The fill and proxy accounts' keys (provision.sh installs them under /etc, a line each).
mc_key_lines fill "" > "$SEED/payload/fill.pub"
mc_key_lines proxy "" > "$SEED/payload/proxy.pub"
# The desktop user's and the maintenance account's key lists, with the options cloud-init's bootstrap copies
# (user-data, below) carry: provision.sh installs them root-owned in /etc/ssh/metacomputer-keys/, the only
# place sshd reads keys from once it's provisioned (10-metacomputer.conf), and finalize.sh removes the copies
# in the homes. So nothing in the VM can add a key, or cut the Mac off by deleting ~/.ssh. A VM this Mac keeps for a
# controlling Mac (docs/hosts.md) lists that Mac's key for each role too, with the same options (scripts/lib.sh
# mc_key_lines).
{ mc_key_lines ops 'restrict,pty'
  mc_key_lines mcp 'restrict,command="/opt/metacomputer/bin/driver-mcp"'
} > "$SEED/payload/keys-guest"
mc_key_lines admin 'restrict,pty' > "$SEED/payload/keys-admin"
case " $BROWSERS " in *" chrome "*) cp "$CACHE_DIR/google/pinned-key.asc" "$SEED/payload/google-linux-signing-key.pub" ;; esac
# provision.sh reads this one as shell, as root: plain characters only (scripts/lib.sh mc_env_line).
{
  mc_env_line GUEST_USER "$GUEST_USER"; mc_env_line ADMIN_USER "$ADMIN_USER"
  mc_env_line CUA_DRIVER_VERSION "$CUA_DRIVER_VERSION"; mc_env_line CUA_DRIVER_TARBALL "$CUA_DRIVER_TARBALL"
  mc_env_line CUA_DRIVER_SHA256 "$CUA_DRIVER_SHA256"; mc_env_line NET_GATEWAY_IP "$NET_GATEWAY_IP"
  mc_env_line UBUNTU_IMAGE "$UBUNTU_IMAGE"; mc_env_line UBUNTU_RELEASE "$UBUNTU_RELEASE"
  mc_env_line LUME_VERSION "$LUME_VERSION"; mc_env_line CUA_SRC_COMMIT "$CUA_SRC_COMMIT"; mc_env_line BUILD_ID "$TS"
  mc_env_line MCOMP_BROWSERS "$(echo $BROWSERS)"
  mc_env_line MCOMP_EXTRA_PACKAGES "$(echo $EXTRA_PACKAGES)"
  mc_env_line MCOMP_BROWSER_EXTENSIONS "$(echo ${BROWSER_EXTENSIONS:-})"
  mc_env_line MCOMP_VIRTUAL_AUDIO "${VIRTUAL_AUDIO:-off}"
  mc_env_line SECRETS_PROXY_PORT "${SECRETS_PROXY_PORT:-18765}"
} > "$SEED/payload/versions.env"
(cd "$SEED/payload" && COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs --exclude __pycache__ --uid 0 --gid 0 -czf ../payload.tgz .)
"$LAB_ROOT/scripts/safe-rmtree.sh" "$SEED/payload" || die "not deleting the seed's payload (above)"
TZ_NAME="$(readlink /etc/localtime | sed 's|.*/zoneinfo/||')"
"$PY" -I - "$SEED" "$SSH_DIR" "$TS" "$TZ_NAME" "$VM_HOSTNAME" "$GUEST_USER" "$ADMIN_USER" <<'EOF'
import json, sys, pathlib
seed, keys, ts, tz, host, guser, auser = sys.argv[1:]
k = lambda n: pathlib.Path(keys, n).read_text().strip()
def q(s): return json.dumps(s)  # JSON strings are valid YAML scalars
priv = k("hostkey")
ud = f"""#cloud-config
hostname: {host}
manage_etc_hosts: true
timezone: {q(tz)}
locale: en_US.UTF-8
ssh_pwauth: false
disable_root: true
ssh_deletekeys: true
ssh_genkeytypes: []
ssh_keys:
  ed25519_private: |
""" + "".join(f"    {l}\n" for l in priv.splitlines()) + f"""  ed25519_public: {q(k('hostkey.pub'))}
users:
  - name: {guser}
    gecos: metacomputer
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - {q('restrict,pty ' + k('ops.pub'))}
      - {q('restrict,command="/opt/metacomputer/bin/driver-mcp" ' + k('mcp.pub'))}
  - name: {auser}
    gecos: metacomputer maintenance
    shell: /bin/bash
    lock_passwd: true
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - {q('restrict,pty ' + k('admin.pub'))}
growpart:
  mode: auto
  devices: ["/"]
runcmd:
  - [sh, -c, "set -e; mkdir -p /run/cua-seed /opt/metacomputer-payload; mount -o ro /dev/disk/by-label/cidata /run/cua-seed; tar -xzf /run/cua-seed/payload.tgz -C /opt/metacomputer-payload --no-same-owner; umount /run/cua-seed"]
  - [bash, /opt/metacomputer-payload/provision.sh, /opt/metacomputer-payload]
power_state:
  mode: reboot
  delay: now
  message: metacomputer provisioning finished, rebooting into the desktop
  timeout: 300
  condition: test -f /var/lib/metacomputer/provisioned
"""
p = pathlib.Path(seed)
(p / "user-data").write_text(ud)
(p / "meta-data").write_text(f"instance-id: metacomputer-{ts}\nlocal-hostname: {host}\n")
(p / "network-config").write_text(
    "version: 2\nethernets:\n  primary:\n    match:\n      name: \"en*\"\n    dhcp4: true\n    dhcp6: false\n")
EOF
chmod 600 "$SEED/user-data"
hdiutil makehybrid -quiet -o "$RUN_DIR/seed.iso" "$SEED" -iso -joliet -iso-volume-name cidata -joliet-volume-name cidata
"$LAB_ROOT/scripts/safe-rmtree.sh" "$SEED" || die "not deleting the seed (above)"
chmod 600 "$RUN_DIR/seed.iso"
ok "seed: $(du -h "$RUN_DIR/seed.iso" | cut -f1) (user-data, keys, payload)"
}
# one line: FAILED, DONE, the setup's last step (or cloud-init's status before it logs one), or (ssh unavailable)
gs_ubuntu_lume_progress() {
  gssh admin 'if test -f /var/lib/metacomputer/failed; then echo FAILED; elif test -f /var/lib/metacomputer/provisioned; then echo DONE; else grep "^=== " /var/log/metacomputer-provision.log 2>/dev/null | tail -1 || cloud-init status 2>/dev/null; fi' 2>/dev/null || echo "(ssh unavailable)"
}
