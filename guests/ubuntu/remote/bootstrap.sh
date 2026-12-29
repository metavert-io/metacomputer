#!/bin/bash
# metacomputer bootstrap for an Ubuntu 24.04 VM reached over the internet. Runs once as root, before the setup:
#   - a VM a provider made: cloud-init runs it at first boot (lib/cloud/guest.py writes it into the user-data);
#   - your own server: metacomputer runs it over your own SSH connection, with sudo (lib/remote.py).
# It makes the two accounts metacomputer signs in with, each reached only with keys made on the Mac for this
# computer, and nothing else:
#   cua        the desktop user, no sudo (its keys: the shell, the driver, the live view's tunnel)
#   cuaadmin   maintenance: full sudo only until the setup ends (finalize.sh then narrows it to metacomputer-admin)
# Its folder ($1) holds keys-guest and keys-admin (authorized_keys lines, options included), guest-firewall and egress
# (internet or off), and remote-uninstall for your own server; the account it was run for, if any ($2, your own server),
# keeps signing in as before; $3 is the SSH port metacomputer comes in on. On your own server it looks first, before any
# change, for what the setup would end there (look_first), and stops when there's any. The guest firewall is loaded next,
# before the accounts exist (SSH in on every port sshd listens on; out, no metadata, link-local or private ranges), so
# nothing runs unfiltered; provision.sh makes it permanent. It prints the host's ed25519 public key last, which the Mac
# pins (read over a connection you already trust), or UNCHANGED when it stopped before the first change. Running it again
# changes nothing that's already right.
# metacomputer's command-line rules (scripts/strictargs.sh; this runs in the VM on its own, so they're here):
# exactly -h or --help shows the usage; an option, anything shaped like one, or a form it doesn't take is
# refused (exit 2), and nothing is done.
mc_usage="bootstrap.sh DIR [OWNER] [SSH_PORT]"
case "$*" in -h|--help) echo "usage: $mc_usage"; exit 0 ;; esac
for mc_a in "$@"; do case "$mc_a" in -*) echo "bootstrap.sh: usage: $mc_usage (nothing was run)" >&2; exit 2 ;; esac; done
case "$#:${1:-}" in [123]:*) ;; *) echo "bootstrap.sh: usage: $mc_usage (nothing was run)" >&2; exit 2 ;; esac
# end of the command-line rules
set -Eeuo pipefail
# A failure says where, on the console and in cloud-init's log (a step that fails under set -e says nothing otherwise).
trap 'echo "bootstrap: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
DIR="${1:?usage: bootstrap.sh DIR [OWNER] [SSH_PORT]}"
OWNER="${2:-}"
PORT="${3:-22}"
GUSER=cua
AUSER=cuaadmin
fail() { echo "bootstrap: $*" >&2; exit 1; }
# Stopped before the first change, for whatever reason: said in a line of its own, for the build on the Mac.
CHANGED=no
trap '[ $? = 0 ] || [ "$CHANGED" = yes ] || echo UNCHANGED' EXIT
[ "$(id -u)" = 0 ] || fail "run it as root"
. /etc/os-release
[ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 24.04 ] || fail "this is ${PRETTY_NAME:-not Ubuntu}: metacomputer sets up Ubuntu 24.04 only"
case "$(dpkg --print-architecture)" in arm64|amd64) ;; *) fail "$(dpkg --print-architecture) isn't arm64 or amd64" ;; esac
for f in keys-guest keys-admin guest-firewall egress; do [ -s "$DIR/$f" ] || fail "no $f in $DIR"; done
case "$PORT" in ''|*[!0-9]*) fail "the SSH port must be a number" ;; esac
case "$OWNER" in ''|"$GUSER"|"$AUSER"|root|mcfill|mcproxy) [ -z "$OWNER" ] || fail "$OWNER can't be the owner's account" ;;
  *) [[ "$OWNER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && getent passwd "$OWNER" >/dev/null || fail "no account $OWNER here" ;; esac
EGRESS="$(head -n 1 "$DIR/egress")"
case "$EGRESS" in internet|off) ;; *) fail "egress: internet or off" ;; esac
# sshd -T (and -t) need sshd's privilege separation folder, which nothing has made yet at a provider computer's first
# boot when ssh is socket-activated, as Ubuntu's is (found live on Hetzner Cloud: sshd -T failed, and with it this).
install -d -m 0755 /run/sshd
ports="$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}')" \
  || fail "sshd -T couldn't read sshd's settings: $(sshd -T 2>&1 >/dev/null | head -n 2 | tr '\n' ' ')"

# Your own server may be doing something already, and the setup would end it: from then on only SSH comes in, nothing goes
# out to private addresses (with EGRESS=off, to any), only your account and metacomputer's sign in over SSH, and the
# server starts into metacomputer's desktop. So what that would end is looked for first, with what the setup can't work
# with; if there's any, it's named and nothing is changed. Not on a server whose setup is in force (its firewall is
# loaded): there's nothing left to end.
FOUND=""
found() { [ -z "$1" ] || FOUND="$FOUND"$'\n'"  - $2"; }     # WHAT (nothing: not found) WORDS
# awk's part: from lines of ss or /proc/mounts, who does what, said as "who (what, what); who (what)", eight each at most.
LIST='
  function name(s) { if (!sub(/.*users:\(\("/, "", s)) return "a program without a name here"; sub(/".*/, "", s); return s }
  function host(s) { sub(/:[^:]*$/, "", s); sub(/%.*/, "", s); gsub(/\[|\]/, "", s); sub(/^::ffff:/, "", s); return s }
  function port(s) { sub(/.*:/, "", s); return s }
  function itself(a) { return a ~ /^127\./ || a == "::1" }
  function cut(a) {          # an address the setup lets nothing out to
    return egress == "off" || a ~ /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)/ \
           || a ~ /^(f[cd]|fe[89ab])/ }
  function add(who, what) {
    if (!(who in of)) order[++n] = who
    if (index(", " of[who] ", ", ", " what ", ") || ++many[who] > 9) return
    of[who] = of[who] (of[who] == "" ? "" : ", ") (many[who] > 8 ? "..." : what) }
  END { for (i = 1; i <= n; i++) printf "%s%s (%s)", (i > 1 ? "; " : ""), order[i], of[order[i]] }'
look_first() {
  local out="to private addresses" sockets got others="" taken="" u w home f c conf
  ! nft list table inet metacomputer >/dev/null 2>&1 || return 0
  [ "$EGRESS" = internet ] || out="(EGRESS=off)"
  sockets="$(trap - ERR; ss -Hantup)" \
    || fail "couldn't list what this server's programs do on the network (ss), so what the setup would end isn't known"
  list() { LC_ALL=C awk -v egress="$EGRESS" -v ssh=" $(printf '%s ' $ports "$PORT")" "$LIST$1"; }     # PROGRAM
  # Not counted: SSH, a DHCP client's port, the clock's (timesyncd asks from whatever port is free), the one that NFS's
  # programs are found through, the resolver's and Tailscale's own (it works without them; what it serves is asked below).
  got="$(printf '%s\n' "$sockets" | list '
    $2 !~ /^(LISTEN|UNCONN)$/ || itself(host($5)) { next }
    { p = port($5); who = name($0) }
    p == 111 || who == "tailscaled" || who ~ /^systemd-(resolve|timesyn)$/ { next }
    $1 == "tcp" ? index(ssh, " " p " ") : p == 68 || p == 123 || p == 546 { next }
    { add(who, $1 == "tcp" ? p : p "/" $1) }')"
  found "$got" "programs that other computers can reach: $got. The setup closes every port but SSH's"
  got="$(tailscale serve status --json 2>/dev/null | tr -d '[:space:]' || true)"
  case "$got" in ''|'{}'|null) ;;
    *) found yes "what Tailscale serves (tailscale serve status lists it). The setup closes every port but SSH's" ;; esac
  # Nor SSH sessions, a cloud's own programs at its metadata service (169.254: the setup ends that on purpose), and
  # systemd-resolved's questions, the clock's and the DHCP client's, which the setup lets out.
  got="$(printf '%s\n' "$sockets" | list '
    $2 != "ESTAB" || $1 == "tcp" && index(ssh, " " port($5) " ") { next }
    { to = host($6); p = port($6); who = name($0) }
    itself(to) || to ~ /^169\.254\./ || p == 53 && who == "systemd-resolve" { next }
    $1 == "udp" && (p == 67 || p == 123 || p == 547) { next }
    cut(to) { add(who, to) }')"
  found "$got" "programs that talk to other computers: $got. The setup lets nothing out $out"
  # Without systemd-resolved's own address there (127.0.0.53, as Ubuntu comes), every program asks for names itself.
  got="$({ cat /etc/resolv.conf 2>/dev/null || true; } | list '
    $1 == "nameserver" && !itself($2) && (cut($2) || $2 ~ /^169\.254\./) { add("/etc/resolv.conf", $2) }')"
  found "$got" "a DNS server that programs ask themselves: $got. The setup lets only systemd-resolved's questions out $out"
  got="$(list '
    $3 !~ /^(nfs4?|cifs|smb3|ceph|fuse\.(sshfs|glusterfs))$/ { next }
    { to = $4; if (!sub(/.*,addr=/, "", to)) to = ""; sub(/,.*/, "", to) }
    to == "" || cut(to) { add($2, to == "" ? $1 : to) }' < /proc/mounts)"
  found "$got" "folders of other computers: $got. The setup lets nothing out $out"
  found "$(ls /sys/class/iscsi_session 2>/dev/null || true)" "disks over the network (iSCSI). The setup would cut them off"
  got="$(readlink /etc/systemd/system/display-manager.service || true)"; got="${got##*/}"; got="${got%.service}"
  [ "$got" != lightdm ] || [ ! -e /etc/lightdm/lightdm.conf.d/50-metacomputer.conf ] || got=""      # an earlier setup's
  found "$got" "a desktop of its own ($got). The setup starts metacomputer's in its place"
  got="$(dpkg-query -W -f='${db:Status-Status} ${Package}\n' light-locker xfce4-screensaver xscreensaver spice-vdagent 2>/dev/null \
    | awk '$1 == "installed" { printf "%s%s", (n++ ? ", " : ""), $2 }' || true)"
  found "$got" "$got. Metacomputer's desktop can't have what locks its screen, or shares a clipboard with who looks at it"
  # Accounts: others with an SSH key (a list that can't be read counts), and the server's own under a name of the setup's.
  while IFS=: read -r u _ _ _ w home _; do
    case "$u" in
      root|"$OWNER") ;;
      "$GUSER"|"$AUSER"|mcfill|mcproxy) case "$w" in metacomputer*) ;; *) taken="$taken${taken:+, }$u" ;; esac ;;
      *) for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
           if [ -f "$f" ] && { grep -Eqs '^[[:space:]]*[^#[:space:]]' "$f" || [ $? != 1 ]; }; then
             others="$others${others:+, }$u"; break
           fi
         done ;;
    esac
  done <<< "$(getent passwd)"
  found "$others" "other accounts that sign in over SSH with a key: $others. The setup lets in only $OWNER and metacomputer's own"
  found "$taken" "accounts named $taken that aren't metacomputer's. The setup makes its own under these names"
  grep -Eiq '^[[:space:]]*Include[[:space:]].*sshd_config\.d/' /etc/ssh/sshd_config \
    || found yes "an /etc/ssh/sshd_config without the line 'Include /etc/ssh/sshd_config.d/*.conf', which Ubuntu's has at its top. The setup's SSH settings go in that folder"
  conf="$(sshd -T 2>/dev/null)"
  # (A list of users with the maintenance account on it is the setup's own, from one that was cut off.)
  if printf '%s\n' "$conf" | grep -x "allowusers $AUSER" >/dev/null; then conf="$(printf '%s\n' "$conf" | grep -v '^allowusers ')"; fi
  got="$(printf '%s\n' "$conf" | list '
    $1 == "allowusers" { add("AllowUsers", $2) }
    $1 == "allowgroups" { add("AllowGroups", $2) }
    $1 == "usepam" && $2 == "no" { add("UsePAM", "no") }')"
  found "$got" "sshd settings that keep metacomputer's accounts out: $got. The setup brings a list of its own, with theirs and $OWNER"
  # sshd keeps the first value it reads, and a Match block's over that: what the server's own files say can hold over the
  # setup's 10-metacomputer.conf. sshd is asked, about a copy of them with the setup's words on passwords in their place.
  w="$DIR/look"
  mkdir -p "$w/sshd_config.d"
  for c in /etc/ssh/sshd_config.d/*.conf; do if [ -f "$c" ]; then cp "$c" "$w/sshd_config.d/"; fi; done
  printf '%s\n' "PasswordAuthentication no" "KbdInteractiveAuthentication no" > "$w/sshd_config.d/10-metacomputer.conf"
  awk -v at="$w/" 'tolower($1) ~ /^include(=|$)/ { gsub("(/etc/ssh/)?sshd_config[.]d/", at "sshd_config.d/") } { print }' /etc/ssh/sshd_config > "$w/sshd_config"
  got="$(trap - ERR; sshd -T -f "$w/sshd_config" -C "user=$OWNER,host=localhost,addr=127.0.0.1" \
    | awk '$1 ~ /^(password|kbdinteractive)authentication$/ && $2 != "no" { printf "%s%s", (n++ ? ", " : ""), $1 }')" || got="?"
  rm -rf "$w"          # root's, in the owner's folder: the build, which clears that as the owner, couldn't take it away
  [ "$got" != "?" ] || fail "couldn't ask sshd whether it would still take passwords after the setup"
  found "$got" "SSH sign-in with a password, which the server's own settings would keep on ($got): in a file that sshd reads before the setup's 10-metacomputer.conf, or in a Match block. The setup lets accounts in with a key only"
  systemctl is-enabled --quiet systemd-networkd.service 2>/dev/null || systemctl is-enabled --quiet NetworkManager.service 2>/dev/null \
    || found yes "a network that isn't run by systemd-networkd or NetworkManager. The setup's firewall needs one of the two"
  # (Names come from the server's programs: only plain characters of theirs reach a terminal.)
  [ -z "$FOUND" ] || fail "$(printf '%s%s\n%s\n' "the setup would end what's listed here, or can't work with it:" "$FOUND" \
    "Stop, move or remove it and build again, or take a server that does nothing else (docs/remote.md, \"Your own server\")." \
    | LC_ALL=C tr -cd '\n -~')"
}
[ -z "$OWNER" ] || look_first

# The guest firewall, before anything else (provision.sh installs its service, which loads it at every boot).
CHANGED=yes
install -d -m 0755 /etc/metacomputer /opt/metacomputer/bin /var/lib/metacomputer
# What sshd and, on a server that's set up again, the network start with is written beside its place, and is on the disk
# before it takes its name: whatever ends this script, and whenever, they find it whole.
put() { # MODE TO, its text on standard input
  local new; new="$(dirname "$2")/.$(basename "$2").new"
  install -o root -g root -m "$1" /dev/stdin "$new" && sync "$new" && mv -f "$new" "$2" || { rm -f "$new"; return 1; }
}
# Your own server: what takes the setup back comes first (the build runs it when your account can't sign in after this).
[ ! -s "$DIR/remote-uninstall" ] || put 0755 /opt/metacomputer/bin/remote-uninstall < "$DIR/remote-uninstall"
printf '%s\n' "$EGRESS" | put 0644 /etc/metacomputer/egress
printf '%s\n' $ports "$PORT" | sort -un | put 0644 /etc/metacomputer/ssh-ports
put 0755 /opt/metacomputer/bin/guest-firewall < "$DIR/guest-firewall"
/opt/metacomputer/bin/guest-firewall mark-setup   # being set up: EGRESS=off lets apt's downloads out (this boot, 3 h)
if ! command -v nft >/dev/null; then
  n=60           # another program can be using apt (automatic updates, say), and it fails at once then: it's tried again
  until said="$(trap - ERR; export LC_ALL=C DEBIAN_FRONTEND=noninteractive
                { apt-get -y -q update && apt-get -y -q install nftables; } 2>&1 >/dev/null)"; do
    case "$said" in *"Could not get lock"*) [ "$n" -gt 0 ] ;; *) false ;; esac \
      || { printf '%s\n' "$said" >&2; fail "couldn't install nftables for the guest firewall"; }
    [ "$n" != 60 ] || echo "bootstrap: another program is using apt (automatic updates, say): waiting for it, 10 minutes at most" >&2
    n=$((n - 1)); sleep 10
  done
fi
/opt/metacomputer/bin/guest-firewall apply

for u in "$GUSER" "$AUSER"; do
  if ! getent passwd "$u" >/dev/null; then
    useradd --create-home --shell /bin/bash --comment "metacomputer" "$u"
  fi
  passwd -l "$u" >/dev/null
  usermod -e '' "$u"          # (remote-uninstall ended it, on a server that an earlier setup was taken off)
done
# Nothing but metacomputer's own sudo rule: the desktop user is in no admin group.
for g in sudo admin adm wheel lxd docker; do gpasswd -d "$GUSER" "$g" >/dev/null 2>&1 || true; done
# A provider's computer: root signs in with nothing. The key the provider put in root's account (it makes a server
# without a root password only when it's given one: the computer's admin key, for this first boot) comes off, and
# root's password is locked (Vultr sets one, shown in its console). Your own server's root is yours: left as it is.
if [ -z "$OWNER" ]; then
  rm -f /root/.ssh/authorized_keys /root/.ssh/authorized_keys2
  passwd -l root >/dev/null
fi

# The key lists, root-owned, outside the homes: sshd reads only these once the setup has installed its settings, and the
# maintenance account's from now on (its Match block here, which finalize.sh takes out again). Nothing goes in a home:
# on a server that's set up again, what's at a path in the desktop user's home is theirs to choose.
install -d -o root -g root -m 0755 /etc/ssh/metacomputer-keys
install -o root -g root -m 0644 "$DIR/keys-guest" "/etc/ssh/metacomputer-keys/$GUSER"
install -o root -g root -m 0644 "$DIR/keys-admin" "/etc/ssh/metacomputer-keys/$AUSER"
CONF=/etc/ssh/sshd_config.d/09-metacomputer-bootstrap.conf
printf '%s\n' "# metacomputer bootstrap: $AUSER's keys, until the setup ends (finalize.sh removes this file)." \
  "Match User $AUSER" "	AuthorizedKeysFile /etc/ssh/metacomputer-keys/%u" "Match all" | put 0644 "$CONF"
sshd -T -C "user=$AUSER,host=localhost,addr=127.0.0.1" | grep -x 'authorizedkeysfile /etc/ssh/metacomputer-keys/%u' >/dev/null \
  || { rm -f "$CONF"; fail "sshd doesn't take $AUSER's keys from $CONF: /etc/ssh/sshd_config needs its line 'Include /etc/ssh/sshd_config.d/*.conf' at the top, as Ubuntu's has it"; }

# Full sudo for the maintenance account until the setup ends: finalize.sh replaces it with the narrow rule. Run again
# (your own server: you run it, with your sudo, to set the server up again), it opens that window again.
printf '%s\n' "# metacomputer setup (bootstrap.sh): removed by finalize.sh when the setup ends" \
  "$AUSER ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/89-metacomputer-setup
chmod 0440 /etc/sudoers.d/89-metacomputer-setup
visudo -cf /etc/sudoers.d/89-metacomputer-setup >/dev/null
[ -z "$OWNER" ] || printf '%s\n' "$OWNER" > /etc/metacomputer/owner
# A setup that was cut off can have left its list of who signs in without your account, or without your keys: sshd would
# go by it from here on. It goes, and comes back whole with the setup.
if [ -n "$OWNER" ] && ! sshd -T -C "user=$OWNER,host=localhost,addr=127.0.0.1" | awk -v me="$OWNER" '
     $1 == "allowusers" { list = 1; if ($2 == me) on = 1 }
     $1 == "authorizedkeysfile" && /metacomputer-keys/ { theirs = 1 }
     END { exit theirs || list && !on }'; then
  rm -f /etc/ssh/sshd_config.d/10-metacomputer.conf
fi
# sshd reads the maintenance account's list from here on.
sshd -t
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
[ -s /etc/ssh/ssh_host_ed25519_key.pub ] || ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key
echo "bootstrap: accounts $GUSER and $AUSER ready"
echo "HOSTKEY $(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)"
