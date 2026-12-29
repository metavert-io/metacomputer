#!/bin/bash
# metacomputer guest provisioning. Runs once as root from cloud-init (runcmd) on the
# first boot of a fresh Ubuntu 24.04 cloud image. Everything it installs comes
# from Ubuntu's archive, Mozilla's APT repo, or the host-verified payload on
# the cloud-init seed disk (mounted at $PAYLOAD). It ends by writing
# /var/lib/metacomputer/provisioned; cloud-init's power_state then reboots into the
# XFCE desktop. On failure it writes /var/lib/metacomputer/failed and leaves the VM
# running so the host can collect /var/log/metacomputer-provision.log over SSH.
# MCOMP_TARGET=remote in versions.env (an Ubuntu 24.04 VM reached over the internet: lib/remote.py uploads the
# payload over SSH and runs this, then reboots it) changes only what such a VM needs: a display in memory (Xorg's
# dummy driver), its own firewall instead of the Mac's gateway (provisioning/remote/), the live view on 127.0.0.1,
# arm64 or amd64, and no storage modules. Run again, it changes nothing that's already right.
# On your own server (OWNER, below), what was there before the setup stays: it takes no package off (snapd included, with
# its snaps and their data), stops and switches off no service, leaves how the server updates itself as it is, and keeps
# the settings files it writes over (docs/remote.md, "Your own server").
# MCOMP_TARGET=sprite (a Fly Sprite, docs/sprites.md: providers/sprites/guest/bootstrap.sh made the accounts and sshd,
# through Fly's own channel) differs again: no systemd, cloud-init, display manager or kernel modules, so the display
# is Xvfb and the desktop runs as Sprites services (providers/sprites/guest/rootfs/opt/metacomputer/sprite/), Ubuntu
# 26.04 on amd64, no full upgrade of Fly's image, no guest firewall (Fly's network policy is the boundary, outside the
# VM), browsers' own DNS-over-HTTPS locked off (it would bypass that policy's names), and the setup doesn't reboot.
# MCOMP_TARGET=vercel (a Vercel sandbox, docs/vercel.md: providers/vercel/guest/bootstrap.sh made the accounts and sshd,
# through Vercel's own API) is set up as a Sprite is (no systemd, Xvfb, no full upgrade, no guest firewall, DoH locked
# off: `nosysd`) except where Vercel differs: its own SSH listen settings, and the desktop started by its boot script
# (providers/vercel/guest/rootfs/opt/metacomputer/vercel/boot), which Vercel's API runs at every session (a stop keeps
# the disk, not the programs).
# MCOMP_TARGET=cloudflare (a Cloudflare container, docs/cloudflare.md: providers/cloudflare/guest/bootstrap.sh made the
# accounts and sshd, through the computer's control Worker) is set up as a Vercel sandbox is (`nosysd`, Ubuntu 24.04
# here) except where Cloudflare differs: its own SSH listen settings (port 2222), the desktop started by its boot script
# (providers/cloudflare/guest/rootfs/opt/metacomputer/cloudflare/boot), which the Worker runs at every start, and the
# browsers told to trust the interception CA the platform writes when an allowlist is in force (the boot script puts it
# in place, or takes it out).
# metacomputer's command-line rules (scripts/strictargs.sh; this runs in the VM on its own, so they're here):
# exactly -h or --help shows the usage; an option, anything shaped like one, or a form it doesn't take is
# refused (exit 2), and nothing is done.
mc_usage="provision.sh [PAYLOAD]"
case "$*" in -h|--help) echo "usage: $mc_usage"; exit 0 ;; esac
for mc_a in "$@"; do case "$mc_a" in -*) echo "provision.sh: usage: $mc_usage (nothing was run)" >&2; exit 2 ;; esac; done
case "$#:${1:-}" in 0:|1:*) ;; *) echo "provision.sh: usage: $mc_usage (nothing was run)" >&2; exit 2 ;; esac
# end of the command-line rules
set -Eeuo pipefail
PAYLOAD="${1:-/opt/metacomputer-payload}"
LOG=/var/log/metacomputer-provision.log
STATE=/var/lib/metacomputer
mkdir -p "$STATE"
exec > >(tee -a "$LOG") 2>&1
# A failed setup ends its own downloads at once (EGRESS=off's apt exception): the marker goes and the configured
# policy is loaded again. The build's failure handling does the same from outside, and the marker expires anyway.
end_setup_egress() {
  [ -e /etc/metacomputer/setup-egress ] || return 0
  rm -f /etc/metacomputer/setup-egress
  if [ -x /opt/metacomputer/bin/guest-firewall ]; then /opt/metacomputer/bin/guest-firewall apply || true; fi
  sync                      # on the disk before anything powers it off (a provider's stop is a power-off)
}
trap 'echo "PROVISION FAILED at line $LINENO: $BASH_COMMAND"; date -Is > "$STATE/failed"; end_setup_egress' ERR
step() { echo; echo "=== [$(date -Is)] $*"; }

# shellcheck source=/dev/null
. "$PAYLOAD/versions.env"
GUSER="${GUEST_USER:-cua}"
AUSER="${ADMIN_USER:-cuaadmin}"
TARGET="${MCOMP_TARGET:-lume}"
ARCH="$(dpkg --print-architecture)"
case "$TARGET" in
  lume) ;;
  remote|sprite|vercel|cloudflare) [ "$ARCH" = "${MCOMP_GUEST_ARCH:-$ARCH}" ] || { echo "the payload is for ${MCOMP_GUEST_ARCH}, this is $ARCH"; false; } ;;
  *) echo "MCOMP_TARGET must be lume, remote, sprite, vercel or cloudflare, not $TARGET"; false ;;
esac
# A computer with no systemd, cloud-init or display manager, whose provider's policy outside it is the boundary (a Fly
# Sprite, a Vercel sandbox, a Cloudflare container): set up the same way but where each says otherwise.
nosysd() { [ "$TARGET" = sprite ] || [ "$TARGET" = vercel ] || [ "$TARGET" = cloudflare ]; }
# The account your own server is set up from (the bootstrap wrote it); empty for a computer metacomputer made.
OWNER=""; [ "$TARGET" != remote ] || OWNER="$(head -n 1 /etc/metacomputer/owner 2>/dev/null || true)"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
# Cua Driver: no telemetry, no update checks - for every process in this
# guest (SSH sessions included), set before the driver binary ever runs.
export CUA_DRIVER_RS_TELEMETRY_ENABLED=0 CUA_TELEMETRY_ENABLED=0 CUA_DRIVER_RS_UPDATE_CHECK=0
for kv in CUA_DRIVER_RS_TELEMETRY_ENABLED=0 CUA_TELEMETRY_ENABLED=0 CUA_DRIVER_RS_UPDATE_CHECK=0; do
  grep -q "^${kv%%=*}=" /etc/environment || echo "$kv" >> /etc/environment
done
# Another program can be using apt, a server's automatic updates say, and apt fails at once then: the setup tries again
# for a quarter of an hour in all. (What apt says is read for that, so it says it in English.)
APT_TRIES=90
apt_get() {
  local r said="$STATE/apt-said" waited=""
  while :; do
    r=0; LC_ALL=C apt-get "$@" 2> "$said" || r=$?
    [ "$r" != 0 ] && [ "$APT_TRIES" -gt 0 ] && grep "Could not get lock" "$said" >/dev/null || break
    [ -n "$waited" ] || { waited=yes; cat "$said" >&2; step "another program is using apt (automatic updates, say): waiting for it, 15 minutes at most"; }
    APT_TRIES=$((APT_TRIES - 1)); sleep 10
  done
  cat "$said" >&2; rm -f "$said"
  [ "$r" = 0 ] || echo "apt-get failed (exit $r) at line ${BASH_LINENO[0]}" >&2
  return "$r"
}
APT=(apt_get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
     -o Acquire::Retries=5)
# On your own server apt refuses whatever would take a package off, adds nothing that's only recommended, and keeps none
# of the setup's downloads (what's in its cache is yours).
[ -z "$OWNER" ] || APT+=(-o APT::Get::Remove=false -o APT::Install-Recommends=false -o APT::Keep-Downloaded-Packages=false)

# A provider's computer (reached over the internet, no owner): an apt mirror on the provider's own network can't be
# reached through its firewalls, which refuse private ranges (DigitalOcean's mirrors.digitalocean.com answers there at
# a private address: found live, every download failed). Before anything uses apt, a source whose host resolves to a
# private address uses Ubuntu's own archive instead. Your own server's sources are yours: left as they are.
is_private4() {
  case "$1" in
    10.*|127.*|169.254.*|192.168.*|0.*) return 0 ;;
    172.*) o="${1#172.}"; o="${o%%.*}"; [ "$o" -ge 16 ] && [ "$o" -le 31 ] ;;
    100.*) o="${1#100.}"; o="${o%%.*}"; [ "$o" -ge 64 ] && [ "$o" -le 127 ] ;;
    *) return 1 ;;
  esac
}
apt_public_mirror() { # nothing in it may fail: under set -E a failing command in $(...) would run the ERR trap there
  local f u h a uri
  case "$(dpkg --print-architecture)" in arm64) uri=http://ports.ubuntu.com/ubuntu-ports/ ;; *) uri=http://archive.ubuntu.com/ubuntu/ ;; esac
  for f in /etc/apt/sources.list.d/*.sources /etc/apt/sources.list; do
    [ -f "$f" ] || continue
    for u in $( { grep -oE 'https?://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]*' "$f" || true; } | sort -u); do
      h="${u#*://}"; h="${h%%/*}"
      for a in $( { getent ahostsv4 "$h" 2>/dev/null || true; } | awk '{print $1}' | sort -u); do
        if is_private4 "$a"; then
          sed -i "s#$u#$uri#g" "$f"
          echo "apt: $h is on the provider's own network; $f uses Ubuntu's archive instead"
          break
        fi
      done
    done
  done
}
if [ "$TARGET" = remote ] && [ ! -s /etc/metacomputer/owner ]; then
  step "apt sources (a provider's mirror on its private network: Ubuntu's archive instead)"
  apt_public_mirror
fi

step "payload + versions"
cat "$PAYLOAD/versions.env"

if [ -n "$OWNER" ]; then
  step "snaps: this server's own, left as they are"
else
step "remove snapd and lxd-installer (no snaps in this guest)"
systemctl stop snapd.service snapd.socket snapd.seeded.service 2>/dev/null || true
"${APT[@]}" purge snapd lxd-installer 2>/dev/null || true
rm -rf /snap /var/snap /var/lib/snapd /root/snap
fi

# The desktop user's home is theirs: on a computer that's set up again, anything in it may be a link by now, and root
# would follow it. So root touches nothing below it: each folder and file there is made as that user, a file from its
# text on standard input, and what that user can't write stays as it is and is named.
IN_HOME='
what="$1" f="$2" mode="$3"
umask 022
cd "$HOME" || exit 1
folder() { [ -d "$1" ] && [ -w "$1" ] && [ -x "$1" ]; }
make() {
  if [ "$what" = dir ]; then
    [ -d "$f" ] || { mkdir -p "$f" && chmod "$mode" "$f"; } || return 1
    folder "$f"; return
  fi
  [ "$what" = file ] || [ ! -e "$f" ] || return 0
  [ -L "$f" ] || [ ! -d "$f" ] || return 1
  mkdir -p "$(dirname "$f")" && new="$(mktemp "$f.XXXXXX")" || return 1
  if cat > "$new" && chmod "$mode" "$new" && { [ ! -L "$f" ] || rm -f "$f"; } && mv -f "$new" "$f"; then return 0; fi
  rm -f "$new"; return 1
}
said="$(make 2>&1)" && exit 0
at="" rest="$f/"
[ "$what" = dir ] || rest="$(dirname "$f")/"
while [ -n "$rest" ]; do
  at="$at${at:+/}${rest%%/*}"; rest="${rest#*/}"
  [ -e "$at" ] || [ -L "$at" ] || break
  folder "$at" || { echo "$HOME/$at is in the way (a link, or a folder that user may not write in)"; exit 1; }
done
[ "$what" = dir ] || [ ! -d "$f" ] || said="$HOME/$f is in the way (a folder)"
echo "$said"; exit 1
'
in_home() { # dir|file|new PATH-IN-THE-HOME MODE   (new: a file, only when there's none; a folder that's there keeps its mode)
  local why                     # (the ERR trap would run in the $(...) too: the caller decides what a failure is)
  why="$(trap - ERR; runuser -u "$GUSER" -- env HOME="/home/$GUSER" /bin/sh -c "$IN_HOME" in-home "$@" 2>&1)" && return 0
  echo "couldn't write /home/$GUSER/$2 as $GUSER: $why"
  return 1
}

step "install the guest file tree"
# SSH key lists first: root-owned, outside every home (10-metacomputer.conf: AuthorizedKeysFile
# /etc/ssh/metacomputer-keys/%u), in place before that file is and so before anything (an
# openssh-server upgrade below) can restart sshd with it; cloud-init's copies in the homes stop
# counting then, and finalize.sh removes them. Readable by all (sshd reads a list as its user),
# writable only by root, in a root-owned folder: what sshd's StrictModes asks.
install -d -o root -g root -m 0755 /etc/ssh/metacomputer-keys
for pair in "$GUSER:keys-guest" "$AUSER:keys-admin"; do
  [ -s "$PAYLOAD/${pair#*:}" ] || { echo "the payload has no ${pair#*:} (scripts/build-vm.sh makes it)"; false; }
  install -o root -g root -m 0644 "$PAYLOAD/${pair#*:}" "/etc/ssh/metacomputer-keys/${pair%%:*}"
done
# rootfs/ mirrors target paths. The payload tarball was extracted with
# --no-same-owner, so everything copied here is root-owned. What it has for
# the desktop user's home stays in the payload: that user makes it, below.
HOME_FILES="$PAYLOAD/home"
if [ -d "$PAYLOAD/rootfs/home" ]; then rm -rf "$HOME_FILES"; mv "$PAYLOAD/rootfs/home" "$HOME_FILES"; fi
# The payload has the modes of the checkout on the Mac: made with a private umask, all of it is root's alone here. And cp
# gives a folder's mode to the one that's here already, / and /etc among them, which would shut every other account out.
for f in "$PAYLOAD/rootfs" "$PAYLOAD/remote/rootfs"; do [ ! -d "$f" ] || chmod -R u=rwX,go=rX "$f"; done
# The secrets proxy's port, as the Mac has it set, before sshd can read the file.
PROXY_PORT="${SECRETS_PROXY_PORT:-18765}"
case "$PROXY_PORT" in ''|*[!0-9]*) echo "SECRETS_PROXY_PORT must be a number"; false ;; esac
sed -i "s/^\([[:space:]]*PermitListen 127\.0\.0\.1:\)[0-9][0-9]*[[:space:]]*$/\1$PROXY_PORT/" \
  "$PAYLOAD/rootfs/etc/ssh/sshd_config.d/16-metacomputer-proxy.conf"
# A VM reached over the internet: its firewall, idle stop, the live view's SSH tunnel and a display in memory. Its SSH
# settings and firewall go in here, before any package is upgraded (an openssh-server upgrade restarts sshd with the
# settings it finds) and before the rest of the guest tree. The setup can end at any moment (a full disk, a lost
# connection, the power), and a server of your own has to let you in whatever is there then. So what sshd and the network
# start with goes in one file after the other, each whole and on the disk before the next, in an order that lets you in at
# every step; and what sshd would make of all of it is asked before the first.
put() { # FROM TO: a file of the payload's (it goes from there), or standard input's text, in its place (a program stays one)
  local new mode=0644
  new="$(dirname "$2")/.$(basename "$2").new"           # (a name that neither sshd nor systemd reads)
  [ ! -x "$1" ] || mode=0755
  install -D -o root -g root -m "$mode" "$1" "$new" && sync "$new" && mv -f "$new" "$2" && sync "$(dirname "$2")" \
    || { rm -f "$new"; return 1; }
  [ "$1" = /dev/stdin ] || rm -f "$1"
}
lets_in() { # ACCOUNT KEYS [-f SETTINGS]: sshd takes the settings, with the account on its list and its keys read from KEYS
  local who="$1" keys="$2" said
  shift 2
  sshd -t "$@" || return 1
  said="$(trap - ERR; sshd -T "$@" -C "user=$who,host=localhost,addr=127.0.0.1")" || return 1
  said=$'\n'"$said"$'\n'
  [[ "$said" == *$'\n'"allowusers $who"$'\n'* && "$said" == *$'\n'"authorizedkeysfile $keys"$'\n'* ]]
}
remote_ssh_and_firewall() {
  local tree="$PAYLOAD/remote/rootfs" live=/etc/ssh/sshd_config.d new="$PAYLOAD/ssh" who="$AUSER" keys=/etc/ssh/metacomputer-keys/%u f ports
  step "SSH settings and the guest firewall (before anything is upgraded)"
  # The network must require the firewall (fail closed): systemd-networkd and NetworkManager have the drop-in; a
  # server whose network something else manages is refused, with the setup's first step taken back.
  if ! systemctl is-enabled --quiet systemd-networkd.service 2>/dev/null && ! systemctl is-enabled --quiet NetworkManager.service 2>/dev/null; then
    echo "this server's network isn't managed by systemd-networkd or NetworkManager: the firewall couldn't keep it down when it fails to load; metacomputer sets up only those"
    /opt/metacomputer/bin/remote-uninstall rollback || true
    false
  fi
  # The ports sshd listens on (and the one metacomputer came in on) stay open in the firewall. (sshd -T needs its
  # privilege separation folder, which a socket-activated ssh may not have made yet.)
  install -d -m 0755 /run/sshd
  ports="$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' | tr '\n' ' ') ${MCOMP_SSH_PORT:-22}"
  printf '%s\n' $ports | sort -un | put /dev/stdin /etc/metacomputer/ssh-ports
  # The new SSH settings, put together with the server's own in a folder that sshd doesn't read.
  install -d -m 0700 "$new" "$new/sshd_config.d"
  for f in "$live"/*.conf "$PAYLOAD"/rootfs/etc/ssh/sshd_config.d/*.conf "$tree"/etc/ssh/sshd_config.d/*.conf; do
    [ ! -f "$f" ] || cp "$f" "$new/sshd_config.d/"
  done
  rm -rf "$PAYLOAD/rootfs/etc/ssh" "$tree/etc/ssh"        # (they go in from there, never with the rest of the tree)
  if [ -n "$OWNER" ]; then
    [[ "$OWNER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && getent passwd "$OWNER" >/dev/null || { echo "/etc/metacomputer/owner: no account $OWNER"; false; }
    # Your keys are read from where they are now (a list of the setup's own there is a cut-off setup's, never yours).
    who="$OWNER"
    keys="$(sshd -T -C "user=$OWNER,host=localhost,addr=127.0.0.1" | sed -n 's/^authorizedkeysfile //p')"
    case "$keys" in */metacomputer-keys/*) keys=".ssh/authorized_keys .ssh/authorized_keys2" ;; esac
    sed -i "s/^AllowUsers .*/AllowUsers $GUSER $AUSER mcfill mcproxy $OWNER/" "$new/sshd_config.d/10-metacomputer.conf"
    printf '%s\n' "# metacomputer: $OWNER set this server up and keeps signing in with the keys it had." \
      "Match User $OWNER" "	AuthorizedKeysFile $keys" "Match all" > "$new/sshd_config.d/11-metacomputer-owner.conf"
  fi
  awk -v at="$new/" 'tolower($1) ~ /^include(=|$)/ { gsub("(/etc/ssh/)?sshd_config[.]d/", at "sshd_config.d/") } { print }' \
    /etc/ssh/sshd_config > "$new/sshd_config"
  no_way_in() { # (a provider's computer is metacomputer's: its firewall stays)
    echo "the new SSH settings would lock $who out: they come out again"
    if [ -n "$OWNER" ]; then /opt/metacomputer/bin/remote-uninstall rollback || true
    else rm -f /etc/ssh/sshd_config.d/1[0-9]-metacomputer*.conf; fi
    return 1
  }
  lets_in "$who" "$keys" -f "$new/sshd_config" || no_way_in
  # Your account's own access first, and the list of who signs in, which turns the rest away, last.
  for f in "$new"/sshd_config.d/1[1-9]-metacomputer*.conf "$new/sshd_config.d/10-metacomputer.conf"; do put "$f" "$live/${f##*/}"; done
  rm -rf "$new"
  lets_in "$who" "$keys" || no_way_in
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  # The firewall, with all it needs, before what makes the network wait for it (without it there would be no network).
  put "$tree/opt/metacomputer/bin/guest-firewall" /opt/metacomputer/bin/guest-firewall
  put "$tree/etc/systemd/system/metacomputer-firewall.service" /etc/systemd/system/metacomputer-firewall.service
  printf '%s\n' "${MCOMP_EGRESS:-internet}" | put /dev/stdin /etc/metacomputer/egress
  /opt/metacomputer/bin/guest-firewall mark-setup  # EGRESS=off: apt's downloads, this boot, until finalize.sh (3 h at most)
  printf '127.0.0.1\n' > /etc/metacomputer/vnc-listen
  date -Is > /etc/metacomputer/remote
  chmod 0644 /etc/metacomputer/vnc-listen /etc/metacomputer/remote
  command -v nft >/dev/null || { "${APT[@]}" update; "${APT[@]}" install --no-install-recommends nftables; }
  /opt/metacomputer/bin/guest-firewall apply
  systemctl daemon-reload
  systemctl enable metacomputer-firewall.service
  put "$tree/etc/systemd/system/systemd-networkd.service.d/10-metacomputer-firewall.conf" \
    /etc/systemd/system/systemd-networkd.service.d/10-metacomputer-firewall.conf
  put "$tree/etc/systemd/system/NetworkManager.service.d/10-metacomputer-firewall.conf" \
    /etc/systemd/system/NetworkManager.service.d/10-metacomputer-firewall.conf
  # What's left of the tree: the idle stop and the display in memory.
  cp -r --preserve=mode,timestamps "$tree/." /
  systemctl daemon-reload
}
if [ "$TARGET" = remote ]; then       # the way back, before anything it takes back
  install -d -m 0755 /etc/metacomputer /opt/metacomputer/bin
  put "$PAYLOAD/remote/rootfs/opt/metacomputer/bin/remote-uninstall" /opt/metacomputer/bin/remote-uninstall
fi
# Your own server: each settings file of its own that the setup writes over (or takes away) is kept first, once, under its
# path in $STATE/replaced (until the setup is taken off: remote-uninstall all sets that folder aside, so the next setup
# keeps its own). Of a server that an earlier version set up nothing is kept: what's there is that setup's.
keep_replaced() {
  local f new="$STATE/replaced.new"
  if [ -e "$STATE/replaced" ] || [ -e /etc/metacomputer/remote ]; then return 0; fi
  rm -rf "$new"; install -d -m 0700 "$new"
  for f in $(cd "$PAYLOAD" && find rootfs/etc remote/rootfs/etc -type f | sed 's|^.*rootfs/etc/||') default/locale \
           default/google-chrome apt/sources.list.d/google-chrome.list apt/sources.list.d/google-chrome.sources \
           apt/keyrings/packages.mozilla.org.asc apt/keyrings/google-chrome.asc asound.conf X11/default-display-manager; do
    [ -f "/etc/$f" ] || continue
    mkdir -p "$new/etc/$(dirname "$f")"; cp -p "/etc/$f" "$new/etc/$f"
  done
  mv "$new" "$STATE/replaced"
}
if [ -n "$OWNER" ]; then
  keep_replaced
  # These are for a whole computer of metacomputer's: no snapd, no sound module, extra disks hidden from the desktop.
  # (An earlier version put them on your server too: they go again.)
  for f in apt/preferences.d/metacomputer-no-snap modprobe.d/metacomputer-blacklist.conf udev/rules.d/61-metacomputer-storage.rules; do
    rm -f "$PAYLOAD/rootfs/etc/$f" "/etc/$f"
  done
  # How the server updates itself is its owner's. Where that's automatic, Firefox's updates (from Mozilla) come with it.
  rm -f "$PAYLOAD/rootfs/etc/apt/apt.conf.d/20auto-upgrades"
  printf '%s\n' "// metacomputer: Firefox (from Mozilla) is updated with the rest, when this server updates itself." \
    'Unattended-Upgrade::Origins-Pattern { "site=packages.mozilla.org"; };' > "$PAYLOAD/rootfs/etc/apt/apt.conf.d/52metacomputer-unattended"
fi
if [ "$TARGET" = remote ]; then remote_ssh_and_firewall; fi
cp -r --preserve=mode,timestamps "$PAYLOAD/rootfs/." /
# A Fly Sprite: the setup's own SSH settings replace the bootstrap's (the live view's forward from the remote tree),
# checked, then sshd (the Sprites service, its master process) reloads them. No firewall in the guest: Fly's network
# policy, outside the VM, is the boundary.
sprite_ssh() {
  step "SSH settings (Fly Sprite: sshd on the Sprite's loopback, /.sprite hidden from its sessions)"
  install -m 0644 "$PAYLOAD/remote/rootfs/etc/ssh/sshd_config.d/17-metacomputer-view.conf" /etc/ssh/sshd_config.d/
  install -m 0644 "$PAYLOAD/sprite/rootfs/etc/ssh/sshd_config.d/05-metacomputer-sprite.conf" /etc/ssh/sshd_config.d/
  rm -f /etc/ssh/sshd_config.d/09-metacomputer-bootstrap.conf
  sshd -t
  pkill -HUP -x sshd || true
  printf '127.0.0.1\n' > /etc/metacomputer/vnc-listen
  printf 'GUEST_USER=%s\nDISPLAY_NUM=0\nSCREEN=%s\n' "$GUSER" "${MCOMP_SCREEN:-1920x1080}" > /etc/metacomputer/sprite.env
  printf '%s\n' "${MCOMP_EGRESS:-internet}" > /etc/metacomputer/egress
  chmod 0644 /etc/metacomputer/vnc-listen /etc/metacomputer/sprite.env /etc/metacomputer/egress
}
if [ "$TARGET" = sprite ]; then sprite_ssh; fi
# A Vercel sandbox: the same, with its own listen settings (sshd on the sandbox's 127.0.0.1, reached through the relay
# its broker runs through Vercel's API). sshd isn't a service there: the boot script starts it at every session.
vercel_ssh() {
  step "SSH settings (Vercel sandbox: sshd on the sandbox's loopback, reached through Vercel's API)"
  install -m 0644 "$PAYLOAD/remote/rootfs/etc/ssh/sshd_config.d/17-metacomputer-view.conf" /etc/ssh/sshd_config.d/
  install -m 0644 "$PAYLOAD/vercel/rootfs/etc/ssh/sshd_config.d/05-metacomputer-vercel.conf" /etc/ssh/sshd_config.d/
  rm -f /etc/ssh/sshd_config.d/09-metacomputer-bootstrap.conf
  sshd -t
  pkill -HUP -x sshd || true
  printf '127.0.0.1\n' > /etc/metacomputer/vnc-listen
  printf 'GUEST_USER=%s\nDISPLAY_NUM=0\nSCREEN=%s\n' "$GUSER" "${MCOMP_SCREEN:-1920x1080}" > /etc/metacomputer/vercel.env
  printf '%s\n' "${MCOMP_EGRESS:-internet}" > /etc/metacomputer/egress
  chmod 0644 /etc/metacomputer/vnc-listen /etc/metacomputer/vercel.env /etc/metacomputer/egress
}
if [ "$TARGET" = vercel ]; then vercel_ssh; fi
# A Cloudflare container: the same, with its own settings (sshd on port 2222; the boot script writes where it listens at
# every start: the platform's TCP route from the control Worker arrives at the container's own address).
cloudflare_ssh() {
  step "SSH settings (Cloudflare container: sshd on port 2222, reached through the computer's control Worker)"
  install -m 0644 "$PAYLOAD/remote/rootfs/etc/ssh/sshd_config.d/17-metacomputer-view.conf" /etc/ssh/sshd_config.d/
  install -m 0644 "$PAYLOAD/cloudflare/rootfs/etc/ssh/sshd_config.d/05-metacomputer-cloudflare.conf" /etc/ssh/sshd_config.d/
  rm -f /etc/ssh/sshd_config.d/09-metacomputer-bootstrap.conf
  sshd -t
  pkill -HUP -x sshd || true
  printf '127.0.0.1\n' > /etc/metacomputer/vnc-listen
  printf 'GUEST_USER=%s\nDISPLAY_NUM=0\nSCREEN=%s\n' "$GUSER" "${MCOMP_SCREEN:-1920x1080}" > /etc/metacomputer/cloudflare.env
  printf '%s\n' "${MCOMP_EGRESS:-internet}" > /etc/metacomputer/egress
  chmod 0644 /etc/metacomputer/vnc-listen /etc/metacomputer/cloudflare.env /etc/metacomputer/egress
}
if [ "$TARGET" = cloudflare ]; then cloudflare_ssh; fi

step "the desktop user's home (made as $GUSER: its settings and folders)"
install -d -o "$GUSER" -g "$GUSER" -m 0750 "/home/$GUSER"        # the home itself is an entry of /home, which is root's
blocked=no
in_home dir metacomputer-runs 0755 || blocked=yes
in_home dir Documents 0755 || blocked=yes
in_home dir .config/metacomputer 0700 || blocked=yes
in_home dir .config/libreoffice/4/user 0700 || blocked=yes
[ "${MCOMP_VIRTUAL_AUDIO:-off}" != on ] || in_home dir .config/pulse 0755 || blocked=yes
# Desktop-user config shipped in rootfs/home/$GUSER (xfconf, autostart, mime).
for f in $(cd "$HOME_FILES/$GUSER" && find . -type f | sed 's|^\./||' | sort); do
  in_home file "$f" 0644 < "$HOME_FILES/$GUSER/$f" || blocked=yes
done
if [ "$blocked" = yes ]; then
  echo "the setup writes nothing in /home/$GUSER as root, so it stops here: give what's in the way (above) another name, then build again"
  false
fi
install -d -m 0755 /etc/apt/keyrings
# Only the pinned key (scripts/pin-gpg-key.sh on the Mac); mozilla.sources names it in Signed-By.
install -m 0644 "$PAYLOAD/mozilla-repo-signing-key.gpg" /etc/apt/keyrings/packages.mozilla.org.asc

if [ "$TARGET" = remote ] && [ "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)" -lt 4000000 ] && [ -z "$(swapon --show=NAME --noheadings)" ]; then
  step "swap: this VM has less than 4 GB of memory, so a 2 GB swap file"
  [ -f /swapfile ] || { fallocate -l 2G /swapfile; chmod 600 /swapfile; mkswap /swapfile >/dev/null; }
  swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

if nosysd; then
  step "apt: update (the provider's image is the provider's: it isn't upgraded whole here; the packages below are the newest)"
  "${APT[@]}" update
elif [ -n "$OWNER" ]; then
  step "apt: update (this server's packages are upgraded below, once it's sure that none has to go)"
  "${APT[@]}" update
else
step "apt: update + full upgrade"
"${APT[@]}" update
"${APT[@]}" full-upgrade
fi

# Firefox comes from Mozilla's repository (preferences.d/mozilla pins it at 1000). When apt has no usable index from it
# (a fetch that failed, an index caught mid-publish), its candidate is Ubuntu's firefox, a snap installer whose snapd
# the no-snap pin refuses, and the install below fails with a page of unrelated dependency errors (found live on a
# Sprite, 2026-11-24). So: is the candidate Mozilla's? If not, fetch the lists once more, then say plainly what's wrong.
# apt-cache runs in the C locale: its words are read here (a server set to German says "Installationskandidat:", and
# every build would fail).
firefox_from_mozilla() {
  LC_ALL=C apt-cache policy firefox 2>/dev/null | awk '
    /^  Candidate:/ { c = $2 }
    /^ (\*\*\*|   ) [^ ]/ { v = ($1 == "***") ? $2 : $1; inv = (c != "" && v == c) }
    inv && /packages\.mozilla\.org/ { ok = 1 }
    END { exit !ok }'
}
ensure_firefox_from_mozilla() { # run as a plain command (set -e then applies): 0, or the plain message and 1
  firefox_from_mozilla && return 0
  step "apt: no Firefox from Mozilla's repository in the package lists; fetching them again"
  sleep 5
  # A failed fetch (exit 100: a mirror down, a hash mismatch) mustn't end the setup here, under set -e, before the
  # check below and its message: what it did fetch may be enough.
  "${APT[@]}" update || echo "(fetching the package lists again failed: exit $?)"
  firefox_from_mozilla && return 0
  echo "Mozilla's repository (packages.mozilla.org) gave apt no Firefox after two tries; Ubuntu's own firefox is only a"
  echo "snap installer, which the setup doesn't use. Nothing was installed yet: try the build again in a few minutes."
  apt-cache policy firefox 2>&1 | head -12 || true
  return 1
}
ensure_firefox_from_mozilla

step "apt: desktop, accessibility, apps, recording"
PKGS=(
  # Xorg (real X server on virtio-gpu via modesetting) + LightDM autologin
  xserver-xorg-core xserver-xorg-input-libinput xserver-xorg-legacy
  x11-xserver-utils x11-utils xauth xinit
  lightdm lightdm-gtk-greeter
  # XFCE
  xfce4-session xfwm4 xfdesktop4 xfce4-panel xfce4-settings xfconf
  xfce4-terminal xfce4-notifyd xfce4-appfinder thunar tumbler gvfs
  adwaita-icon-theme hicolor-icon-theme gnome-themes-extra elementary-xfce-icon-theme
  fonts-dejavu-core fonts-liberation fonts-noto-core fonts-noto-cjk
  # session bus + AT-SPI accessibility (GTK2/3 bridge, registry, dconf)
  dbus-x11 dbus-user-session at-spi2-core libatk-adaptor libatk-bridge2.0-0 dconf-cli
  # applications
  firefox gnome-calculator libreoffice-writer libreoffice-calc libreoffice-gtk3 libreoffice-style-colibre
  mousepad
  # files a script can work with (metacomputer sh): spreadsheets, office documents, images, PDFs,
  # archives, SQLite, and a venv/pip for one-off Python tools
  python3-openpyxl python3-docx python3-odf python3-pil poppler-utils sqlite3 zip unzip
  python3-venv python3-pip
  # Vulkan in software (Mesa's lavapipe): WebGPU and Vulkan apps run, slowly, with no GPU in the VM
  mesa-vulkan-drivers
  # capture / diagnostics / clipboard / live view
  ffmpeg x11vnc xdotool wmctrl xclip imagemagick xinput
  # metacomputer claude runs Claude Code in a tmux session (Ubuntu's base image has it; named so it stays)
  tmux
  # maintenance + containment
  unattended-upgrades ufw curl ca-certificates jq locales
)
# A VM with no display of its own draws into memory; its own firewall is nftables (guest-firewall).
if [ "$TARGET" = remote ]; then PKGS+=(xserver-xorg-video-dummy nftables); fi
# A Fly Sprite: Xvfb (no display manager, no systemd to run one), its own D-Bus session and sshd; nothing that needs
# systemd to do its job (LightDM, ufw, unattended-upgrades). libatk-bridge2.0-0 is only a virtual name on 26.04. A Vercel
# sandbox the same (its boot script keeps Vercel's agent port from the desktop with nftables).
if nosysd; then
  drop=" xserver-xorg-core xserver-xorg-input-libinput xserver-xorg-legacy xinit lightdm lightdm-gtk-greeter unattended-upgrades ufw libatk-bridge2.0-0 "
  kept=(); for p in "${PKGS[@]}"; do case "$drop" in *" $p "*) ;; *) kept+=("$p") ;; esac; done
  PKGS=("${kept[@]}" xvfb dbus dbus-x11 libatk-bridge2.0-0t64 libglib2.0-bin openssh-server)
  [ "$TARGET" != vercel ] || PKGS+=(nftables)
  # A Cloudflare container: certutil, for Chrome's store of the interception CA (the boot script).
  [ "$TARGET" != cloudflare ] || PKGS+=(libnss3-tools iproute2)
fi
# Your own server: its firewall and its automatic updates are its own (ufw would push iptables-persistent out). apt is
# asked first what it would take off for all the setup's packages: any at all, and the setup stops here and names them.
owner_packages() {
  local p sim gone all=()
  for p in "${PKGS[@]}"; do case "$p" in ufw|unattended-upgrades) ;; *) all+=("$p") ;; esac; done
  PKGS=("${all[@]}")
  case " ${MCOMP_BROWSERS:-} " in *" webkit "*) all+=(epiphany-browser) ;; esac
  [ "${MCOMP_VIRTUAL_AUDIO:-off}" != on ] || all+=(pulseaudio pulseaudio-utils libasound2-plugins)
  for p in ${MCOMP_EXTRA_PACKAGES:-}; do all+=("$p"); done
  if ! sim="$(trap - ERR; LC_ALL=C "${APT[@]}" -s -o APT::Get::Remove=true install --allow-downgrades --no-install-recommends "${all[@]}" 2>&1)"; then
    printf '%s\n' "$sim" | tail -n 20
    echo "apt can't put the setup's packages beside what's on this server (above). None was installed or upgraded."
    return 1
  fi
  gone="$(printf '%s\n' "$sim" | awk '$1 == "Remv" {print $2}' | sort -u | tr '\n' ' ')"
  if [ -n "$gone" ]; then
    echo "the setup's packages can't be on this server together with: ${gone% }"
    echo "The setup takes no package off a server of yours, so it stops here: none was installed or upgraded. Remove those"
    echo "yourself if you can do without them, then build again, or use another server."
    return 1
  fi
}
if [ -n "$OWNER" ]; then
  owner_packages
  # Firefox before the upgrade: over Ubuntu's own (a snap's installer, with the higher version number) Mozilla's is a
  # downgrade, which apt has to be told.
  "${APT[@]}" install --allow-downgrades --no-install-recommends firefox
  "${APT[@]}" upgrade --with-new-pkgs
fi
"${APT[@]}" install --no-install-recommends "${PKGS[@]}"
# Nothing that locks the screen or syncs the host clipboard may be present (on your own server the bootstrap looked).
purge_unwanted() {
  [ -z "$OWNER" ] || return 0
  "${APT[@]}" purge light-locker xfce4-screensaver xscreensaver spice-vdagent 2>/dev/null || true
  "${APT[@]}" autoremove --purge
}
purge_unwanted
firefox --version || true
XPKGS="xserver-xorg-core lightdm"; ! nosysd || XPKGS="xvfb openssh-server"
dpkg-query -W -f='${Package} ${Version}\n' firefox libreoffice-core libreoffice-calc gnome-calculator $XPKGS xfce4-session ffmpeg python3-openpyxl | tee "$STATE/package-versions.txt"
if nosysd; then
  # Fly's network policy is a list of DNS names, enforced outside the VM: a browser that resolves names itself
  # (DNS over HTTPS) would bypass it, and its addresses would be refused as raw IPs. Off, and locked off. (Vercel's
  # policy matches names too: the same there.)
  pol=/etc/firefox/policies/policies.json
  jq '.policies.DNSOverHTTPS = {"Enabled": false, "Locked": true}' < "$pol" > "$pol.new" && mv "$pol.new" "$pol"
  chmod 0644 "$pol"
  if [ -d /etc/opt/chrome/policies/managed ]; then
    printf '{"DnsOverHttpsMode": "off"}\n' > /etc/opt/chrome/policies/managed/metacomputer-dns.json
    chmod 0644 /etc/opt/chrome/policies/managed/metacomputer-dns.json
  fi
fi
if [ "$TARGET" = cloudflare ]; then
  # An allowlist's HTTPS goes through Cloudflare's TLS interception, with a CA the platform makes at each start: Firefox
  # trusts the copy the boot script puts in the system's store, while it's there (a missing file is skipped).
  pol=/etc/firefox/policies/policies.json
  jq '.policies.Certificates = {"Install": ["/usr/local/share/ca-certificates/metacomputer-cloudflare-intercept.crt"]}' \
    < "$pol" > "$pol.new" && mv "$pol.new" "$pol"
  chmod 0644 "$pol"
fi

# After Chrome's install, and after a run of its daily job (the same code), APT may
# reach Google's repo only through our entry and the pinned key.
chrome_sources_pinned() {
  if [ -x /etc/cron.daily/google-chrome ]; then /etc/cron.daily/google-chrome || echo "(Chrome's daily job failed; checking anyway)"; fi
  local bad=0 f
  for f in /etc/apt/sources.list.d/google-chrome.sources /etc/apt/sources.list.d/google-chrome.list; do
    if [ -e "$f" ]; then echo "Chrome's package created $f"; bad=1; fi
  done
  for f in $(grep -l -r -s 'dl\.google\.com' /etc/apt/sources.list /etc/apt/sources.list.d || true); do
    if [ "$f" != /etc/apt/sources.list.d/metacomputer-google-chrome.sources ]; then
      echo "unexpected APT source for Google's repo: $f"; bad=1
    fi
  done
  grep -qx 'Signed-By: /etc/apt/keyrings/google-chrome.asc' /etc/apt/sources.list.d/metacomputer-google-chrome.sources || bad=1
  if [ "$bad" -ne 0 ]; then echo "Google's APT repo is not limited to the pinned key"; return 1; fi
  echo "Google's APT repo: only metacomputer-google-chrome.sources, Signed-By the pinned key"
}

case " ${MCOMP_BROWSERS:-firefox} " in *" chrome "*)
  step "Google Chrome (optional; Firefox stays the default browser)"
  # Google's official arm64 .deb from its APT repo; the host verified the
  # pinned signing key (config/defaults.env) and kept only that key from Google's
  # download (scripts/pin-gpg-key.sh); Signed-By limits the repo to it.
  install -m 0644 "$PAYLOAD/google-linux-signing-key.pub" /etc/apt/keyrings/google-chrome.asc
  # Keep the repo definition ours. The package's postinst rewrites
  # sources.list.d/google-chrome.sources whenever that file exists (pointing it at
  # /usr/share/keyrings/google-chrome.gpg, a keyring the package's scripts write
  # from their own copy), and its daily cron job adds one when repo_add_once is
  # true. So our entry has a name the package never touches, google-chrome.sources
  # must not exist, and both settings stay false. The keyring the scripts write
  # is then referenced by nothing, so APT never trusts it.
  printf 'repo_add_once="false"\nrepo_reenable_on_distupgrade="false"\n' > /etc/default/google-chrome
  rm -f /etc/apt/sources.list.d/google-chrome.sources /etc/apt/sources.list.d/google-chrome.list
  cat > /etc/apt/sources.list.d/metacomputer-google-chrome.sources <<SRC
Types: deb
URIs: https://dl.google.com/linux/chrome/deb/
Suites: stable
Components: main
Architectures: $ARCH
Signed-By: /etc/apt/keyrings/google-chrome.asc
SRC
  "${APT[@]}" update
  "${APT[@]}" install --no-install-recommends google-chrome-stable
  chrome_sources_pinned
  # Policies (rootfs: /etc/opt/chrome/policies/managed/metacomputer.json) turn off
  # sign-in, sync, metrics, password saving and default-browser prompts.
  for alt in x-www-browser gnome-www-browser; do
    ff="$(update-alternatives --list "$alt" 2>/dev/null | grep -m1 firefox || true)"
    if [ -n "$ff" ]; then update-alternatives --set "$alt" "$ff"; fi
  done
  google-chrome-stable --version || true
  dpkg-query -W -f='${Package} ${Version}\n' google-chrome-stable | tee -a "$STATE/package-versions.txt"
  ;;
esac

case " ${MCOMP_BROWSERS:-firefox} " in *" webkit "*)
  step "GNOME Web (optional; WebKitGTK, for Safari-family checks)"
  "${APT[@]}" install --no-install-recommends epiphany-browser
  purge_unwanted
  dpkg-query -W -f='${Package} ${Version}\n' epiphany-browser libwebkitgtk-6.0-4 2>/dev/null | tee -a "$STATE/package-versions.txt" || true
  ;;
esac

# Browser extensions (BROWSER_EXTENSIONS), for every profile: Firefox installs them from its policies,
# Chrome from its managed policy (each fetches the extension when it first starts).
if [ -n "${MCOMP_BROWSER_EXTENSIONS:-}" ]; then
  step "browser extensions (BROWSER_EXTENSIONS): $MCOMP_BROWSER_EXTENSIONS"
  ff_urls=() cr_ids=()
  for e in $MCOMP_BROWSER_EXTENSIONS; do
    case "$e" in
      ublock) ff_urls+=("https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi")
              cr_ids+=("ddkjiahejlhfcafbddmgiahcphecmpfh") ;;      # uBlock Origin Lite
      consent-o-matic) ff_urls+=("https://addons.mozilla.org/firefox/downloads/latest/consent-o-matic/latest.xpi")
              cr_ids+=("mdjildafknihdffpkfmmpnpoiajfjnjd") ;;
      *) echo "BROWSER_EXTENSIONS: unknown $e"; false ;;
    esac
  done
  pol=/etc/firefox/policies/policies.json
  jq --args '.policies.Extensions = {"Install": $ARGS.positional}' "${ff_urls[@]}" < "$pol" > "$pol.new" && mv "$pol.new" "$pol"
  chmod 0644 "$pol"
  if [ -d /etc/opt/chrome/policies/managed ]; then
    printf '%s\n' "${cr_ids[@]}" | jq -R '. + ";https://clients2.google.com/service/update2/crx"' | jq -s '{ExtensionInstallForcelist: .}' \
      > /etc/opt/chrome/policies/managed/metacomputer-extensions.json
    chmod 0644 /etc/opt/chrome/policies/managed/metacomputer-extensions.json
  fi
  echo "extensions: $MCOMP_BROWSER_EXTENSIONS" | tee -a "$STATE/package-versions.txt"
fi

if [ -n "${MCOMP_EXTRA_PACKAGES:-}" ]; then
  step "extra packages (EXTRA_PACKAGES): $MCOMP_EXTRA_PACKAGES"
  read -r -a EXTRA <<< "$MCOMP_EXTRA_PACKAGES"
  for p in "${EXTRA[@]}"; do
    [[ "$p" =~ ^[a-z0-9][a-z0-9.+-]*$ ]] || { echo "not a package name: $p"; false; }
  done
  "${APT[@]}" install --no-install-recommends "${EXTRA[@]}"
  purge_unwanted
  dpkg-query -W -f='${Package} ${Version}\n' "${EXTRA[@]}" | tee -a "$STATE/package-versions.txt"
fi

if [ "${MCOMP_VIRTUAL_AUDIO:-off}" = on ]; then
  step "virtual sound card (VIRTUAL_AUDIO=on): one PulseAudio sink that plays into nothing"
  # No hardware is involved: virtio_snd stays blacklisted (rootfs/etc/modprobe.d),
  # so the only sink is this null sink, and desktop-record captures its monitor.
  "${APT[@]}" install --no-install-recommends pulseaudio pulseaudio-utils libasound2-plugins
  purge_unwanted
  in_home file .config/pulse/default.pa 0644 <<'PA'
# metacomputer (VIRTUAL_AUDIO=on): the system defaults plus a sound card that plays
# into nothing. Desktop recordings capture its monitor (metacomputer.monitor).
.include /etc/pulse/default.pa
load-module module-null-sink sink_name=metacomputer sink_properties=device.description=Virtual-sound-card
set-default-sink metacomputer
PA
  # ALSA-only programs (PortAudio in Audacity, aplay) play through PulseAudio too.
  printf 'pcm.!default { type pulse }\nctl.!default { type pulse }\n' > /etc/asound.conf
  dpkg-query -W -f='${Package} ${Version}\n' pulseaudio libasound2-plugins | tee -a "$STATE/package-versions.txt"
fi

step "Cua Driver ${CUA_DRIVER_VERSION} ($CUA_DRIVER_TARBALL) from the host-verified payload"
TARBALL="$PAYLOAD/$CUA_DRIVER_TARBALL"
echo "$CUA_DRIVER_SHA256  $TARBALL" | sha256sum -c -
install -d -m 0755 /opt/cua-driver
rm -rf "/opt/cua-driver/$CUA_DRIVER_VERSION"
mkdir -p "/opt/cua-driver/$CUA_DRIVER_VERSION"
tar -xzf "$TARBALL" -C "/opt/cua-driver/$CUA_DRIVER_VERSION" --strip-components=1 --no-same-owner
chmod -R go-w "/opt/cua-driver/$CUA_DRIVER_VERSION"
ln -sfn "/opt/cua-driver/$CUA_DRIVER_VERSION" /opt/cua-driver/current
ln -sfn /opt/cua-driver/current/cua-driver /usr/local/bin/cua-driver
runuser -u "$GUSER" -- env HOME="/home/$GUSER" /usr/local/bin/cua-driver telemetry disable
HOME=/root /usr/local/bin/cua-driver telemetry disable
/usr/local/bin/cua-driver --version
ldd /usr/local/bin/cua-driver | grep -i 'not found' && { echo "missing shared libraries"; false; } || true

step "users, groups, permissions"
getent group autologin >/dev/null || groupadd -r autologin
usermod -aG autologin,input,video,audio "$GUSER"
# XFCE panel: seed the default layout so first login has no "which panel?" prompt.
if [ -f /etc/xdg/xfce4/panel/default.xml ]; then
  in_home new .config/xfce4/xfconf/xfce-perchannel-xml/xfce4-panel.xml 0644 < /etc/xdg/xfce4/panel/default.xml
fi
# LibreOffice: no tip-of-the-day / what's-new / format nags on first start.
LO_VER="$(dpkg-query -W -f='${Version}' libreoffice-core | sed -E 's/^[0-9]+://; s/^([0-9]+\.[0-9]+).*/\1/')"
sed "s/@LO_VERSION@/$LO_VER/g" "$PAYLOAD/templates/registrymodifications.xcu" > "$PAYLOAD/registrymodifications.xcu"
in_home file .config/libreoffice/4/user/registrymodifications.xcu 0644 < "$PAYLOAD/registrymodifications.xcu"
chmod 0755 /opt/metacomputer/bin/* /usr/local/sbin/metacomputer-admin
chown root:root /usr/local/sbin/metacomputer-admin
chown -R root:root /opt/metacomputer

step "secrets fill account (mcfill; SECURITY.md, Secrets and logins)"
# A locked system account whose only use is sshd's forced command,
# /opt/metacomputer/bin/secret-fill (15-metacomputer-fill.conf). Its home is root-owned
# and empty, its shell is dash (no rc files for a non-interactive command), and its key
# list lives under /etc, root-owned: nothing the desktop user can write takes part.
FILL_HOME=/var/lib/metacomputer/fill-home
getent passwd mcfill >/dev/null || useradd --system --user-group --no-create-home \
  --home-dir "$FILL_HOME" --shell /bin/sh --comment "metacomputer secrets fill" mcfill
passwd -l mcfill >/dev/null
usermod -e '' mcfill          # (remote-uninstall ended it, on a server that an earlier setup was taken off)
install -d -o root -g root -m 0755 "$FILL_HOME"
install -d -o root -g root -m 0755 /etc/ssh/metacomputer-fill
[ -s "$PAYLOAD/fill.pub" ] || { echo "the payload has no fill.pub (scripts/build-vm.sh makes it)"; false; }
# A line per key (a VM kept for a controlling Mac has that Mac's fill key too: docs/hosts.md), each an SSH public key.
KEY_RE='^(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/=]{20,}( [^[:space:]]{1,100})?$'
while IFS= read -r k; do
  [ -n "$k" ] || continue
  [[ "$k" =~ $KEY_RE ]] && [ ${#k} -le 2200 ] || { echo "fill.pub: not an SSH public key"; false; }
  printf 'restrict %s\n' "$k"
done < "$PAYLOAD/fill.pub" > /etc/ssh/metacomputer-fill/authorized_keys
chmod 0644 /etc/ssh/metacomputer-fill/authorized_keys
install -d -m 0755 /etc/metacomputer
printf 'desktop_user=%s\n' "$GUSER" > /etc/metacomputer/fill.conf
chmod 0644 /etc/metacomputer/fill.conf

step "secrets proxy account (mcproxy; SECURITY.md, Secrets and logins)"
# Locked like mcfill. Its key may only open one reverse forward, 127.0.0.1:$PROXY_PORT
# inside the VM, to the vault's API proxy on the Mac (16-metacomputer-proxy.conf); a
# session gets nologin.
PROXY_HOME=/var/lib/metacomputer/proxy-home
getent passwd mcproxy >/dev/null || useradd --system --user-group --no-create-home \
  --home-dir "$PROXY_HOME" --shell /bin/sh --comment "metacomputer secrets proxy" mcproxy
passwd -l mcproxy >/dev/null
usermod -e '' mcproxy
install -d -o root -g root -m 0755 "$PROXY_HOME"
install -d -o root -g root -m 0755 /etc/ssh/metacomputer-proxy
[ -s "$PAYLOAD/proxy.pub" ] || { echo "the payload has no proxy.pub (scripts/build-vm.sh makes it)"; false; }
while IFS= read -r k; do
  [ -n "$k" ] || continue
  [[ "$k" =~ $KEY_RE ]] && [ ${#k} -le 2200 ] || { echo "proxy.pub: not an SSH public key"; false; }
  printf 'restrict,port-forwarding,permitlisten="127.0.0.1:%s" %s\n' "$PROXY_PORT" "$k"
done < "$PAYLOAD/proxy.pub" > /etc/ssh/metacomputer-proxy/authorized_keys
chmod 0644 /etc/ssh/metacomputer-proxy/authorized_keys
grep -q "PermitListen 127\.0\.0\.1:$PROXY_PORT\$" /etc/ssh/sshd_config.d/16-metacomputer-proxy.conf \
  || { echo "16-metacomputer-proxy.conf: couldn't set the proxy port"; false; }
printf 'proxy_port=%s\n' "$PROXY_PORT" >> /etc/metacomputer/fill.conf

step "storage: volumes, Mac folders and reference disks (metacomputer-admin storage)"
# The host attaches them at start and asks metacomputer-admin to mount them
# (/opt/metacomputer/bin/storage-helper); nothing mounts them otherwise (udev rule 61).
printf 'desktop_user=%s\n' "$GUSER" > /etc/metacomputer/storage.conf
chmod 0644 /etc/metacomputer/storage.conf
if [ "$TARGET" != lume ]; then
  echo "a VM reached over the internet has no volumes from the Mac yet: no storage modules"
else
# ext4 is built in; folders need virtiofs, reference disks ISO 9660 or UDF (virtio or USB).
# Check the newest installed kernel (the one the reboot starts) and add its extra modules if needed.
KVER="$(ls /lib/modules | sort -V | tail -1)"
missing=""
for m in virtiofs isofs udf usb_storage; do
  modinfo -k "$KVER" "$m" >/dev/null 2>&1 || missing="$missing $m"
done
if [ -n "$missing" ]; then
  echo "kernel $KVER has no$missing; installing its extra modules"
  "${APT[@]}" install --no-install-recommends "linux-modules-extra-$KVER"
  "${APT[@]}" install --no-install-recommends linux-image-extra-virtual || echo "(no linux-image-extra-virtual; later kernels may lack$missing)"
fi
for m in virtiofs isofs udf usb_storage; do
  modinfo -k "$KVER" "$m" >/dev/null 2>&1 && echo "kernel module $m: present" || { echo "kernel module $m: MISSING"; false; }
done
fi

step "identity wallpaper (desktop screenshots and recordings say this is the virtual computer)"
# Applied at each login by session-init, with the Applications-menu title.
install -d -m 0755 /usr/share/backgrounds/metacomputer
WP=/usr/share/backgrounds/metacomputer/metacomputer.png
FB=/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf
FR=/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf
WP_TEXT="metacomputer  |  Ubuntu 24.04 ARM64 VM  |  not the user's Mac"
if [ "$TARGET" = remote ]; then
  WP_TEXT="metacomputer  |  Ubuntu 24.04 $(echo "$ARCH" | tr a-z A-Z) cloud VM  |  not the user's computer"
elif [ "$TARGET" = sprite ]; then
  WP_TEXT="metacomputer  |  Ubuntu $(. /etc/os-release; echo "$VERSION_ID") x86_64 on Fly Sprites  |  not the user's computer"
elif [ "$TARGET" = vercel ]; then
  WP_TEXT="metacomputer  |  Ubuntu $(. /etc/os-release; echo "$VERSION_ID") x86_64 on Vercel Sandbox  |  not the user's computer"
elif [ "$TARGET" = cloudflare ]; then
  WP_TEXT="metacomputer  |  Ubuntu $(. /etc/os-release; echo "$VERSION_ID") x86_64 on Cloudflare Containers  |  not the user's computer"
fi
IM=convert; command -v magick >/dev/null 2>&1 && IM=magick      # ImageMagick 7 (26.04) is `magick`
"$IM" -size 1920x1080 xc:'#17324d' -gravity center \
    -font "$FB" -pointsize 112 -fill '#ffffff' -annotate +0-70 'VIRTUAL COMPUTER' \
    -font "$FR" -pointsize 38 -fill '#bcd4ea' -annotate +0+55 "$WP_TEXT" \
    "$WP" || "$IM" -size 1920x1080 xc:'#17324d' "$WP"
chmod 0644 "$WP"

step "accessibility defaults (dconf system db)"
dconf update

if [ "$TARGET" = sprite ]; then
  step "the desktop: Sprites services (xvfb, desktop), made when the setup has checked it (scripts/remote-build.sh)"
elif [ "$TARGET" = vercel ]; then
  step "the desktop: started by /opt/metacomputer/vercel/boot, which Vercel's API runs at every session (scripts/remote-build.sh runs it first)"
elif [ "$TARGET" = cloudflare ]; then
  step "the desktop: started by /opt/metacomputer/cloudflare/boot, which the control Worker runs at every start (scripts/remote-build.sh runs it first)"
else
step "display manager: LightDM autologin into XFCE on Xorg"
systemctl set-default graphical.target
systemctl enable lightdm.service
# Ubuntu's lightdm package expects this file to name the active DM.
echo /usr/sbin/lightdm > /etc/X11/default-display-manager
fi

step "uinput for the driver's X11 virtual-pointer route"
udevadm control --reload-rules || true
modprobe uinput || true

if [ "$TARGET" = sprite ]; then
  step "egress: Fly's network policy, outside the VM (set from the Mac: EGRESS=${MCOMP_EGRESS:-internet}); no guest firewall"
elif [ "$TARGET" = vercel ]; then
  step "egress: Vercel's network policy, outside the VM (set from the Mac: EGRESS=${MCOMP_EGRESS:-internet}); no guest firewall"
elif [ "$TARGET" = cloudflare ]; then
  step "egress: Cloudflare's outbound rules, outside the container (set from the Mac: EGRESS=${MCOMP_EGRESS:-internet}); no guest firewall"
elif [ "$TARGET" = remote ]; then
  step "the guest firewall, as the setup leaves it (it was put in place before anything was upgraded)"
  /opt/metacomputer/bin/guest-firewall apply
  /opt/metacomputer/bin/guest-firewall status | sed -n 1,40p   # (no head, which stops reading: pipefail)
  step "idle stop (IDLE_STOP=${MCOMP_IDLE_STOP:-off})"
  printf '%s\n' "${MCOMP_IDLE_STOP:-off}" > /etc/metacomputer/idle-stop
  chmod 0644 /etc/metacomputer/idle-stop
  if [ "${MCOMP_IDLE_STOP:-off}" = off ]; then systemctl disable --now metacomputer-idle.timer 2>/dev/null || true
  else systemctl enable metacomputer-idle.timer; fi
else
step "ssh hardening + host firewall (defense in depth; the host gateway is the real boundary)"
sshd -t
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw allow in on enp0s1 from "$NET_GATEWAY_IP" to any port 22 proto tcp comment 'metacomputer ssh via host gateway'
ufw allow in on enp0s1 from "$NET_GATEWAY_IP" to any port 5900 proto tcp comment 'metacomputer vnc via host gateway'
ufw --force enable
ufw status verbose
fi

if nosysd; then
  step "no systemd here: services to trim and update timers don't apply (updates: a new computer, or apt over sh)"
elif [ -n "$OWNER" ]; then
  step "services and automatic updates: this server's own, left as they are"
else
step "trim services the lab doesn't need"
for unit in multipathd.service multipathd.socket ModemManager.service apport.service \
            motd-news.timer ua-timer.timer esm-cache.service; do
  systemctl disable --now "$unit" 2>/dev/null || true
done
pro config set apt_news=false 2>/dev/null || true
# The virtio sound device would pass host audio in/out; the lab has no use for it.
update-initramfs -u 2>/dev/null || true

step "automatic security updates (no automatic reboots)"
systemctl enable unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer
unattended-upgrade --dry-run 2>&1 | tail -3 || true
fi

step "locale + versions"
mkdir -p /etc/metacomputer
locale-gen en_US.UTF-8 >/dev/null
update-locale LANG=en_US.UTF-8
{
  cat "$PAYLOAD/versions.env"
  echo "PROVISIONED_AT=$(date -Is)"
  echo "UBUNTU=$(. /etc/os-release; echo "$VERSION")"
  echo "KERNEL=$(uname -r)"
  echo "CUA_DRIVER_BINARY=$(/usr/local/bin/cua-driver --version 2>&1 | head -1)"
} > /etc/metacomputer/versions
chmod 0644 /etc/metacomputer/versions

if [ "${MCOMP_TARGET:-}" = remote ]; then
  # A VM reached over the internet: cloud-init off before the reboot into the desktop (finalize.sh turns it off too).
  # It has nothing left to do, and its datasource may need the metadata service, which this computer's firewall now
  # refuses: Vultr's then fell back to no datasource, took the computer for a new one and made new host keys (found
  # live; the pinned key refused the computer, as it should).
  [ ! -d /etc/cloud ] || touch /etc/cloud/cloud-init.disabled     # (a server of yours may have none)
fi
date -Is > "$STATE/provisioned"
step "provisioning complete; $(case "$TARGET" in sprite) echo "the desktop starts as Sprites services" ;; vercel|cloudflare) echo "the desktop starts by the boot script" ;; *) echo "cloud-init will reboot into the desktop" ;; esac)"
