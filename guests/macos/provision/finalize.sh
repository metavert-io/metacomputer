#!/bin/bash
# metacomputer's macOS guest finalize: run once as root (the setup's sudo) after the Mac has checked the desktop,
# before the baseline.
#  - checks that sshd reads both accounts' keys from the root-owned lists in /etc/ssh/metacomputer-keys/ only, and
#    takes no passwords
#  - the setup admin's blanket sudo goes; it may run only metacomputer-admin without its password from now on. The
#    admin itself stays (D9): key-only over SSH, the SecureToken holder and Volume Owner, its password in the owner's
#    Keychain on the Mac (docs/macos.md)
#  - the desktop user has no sudo at all
#  - the payload goes
# metacomputer's command-line rules (scripts/strictargs.sh; this runs in the VM on its own, so they're here):
# exactly -h or --help shows the usage; an option, anything shaped like one, or a form it doesn't take is
# refused (exit 2), and nothing is done.
mc_usage="finalize.sh [ADMIN [GUEST_USER]]"
case "$*" in -h|--help) echo "usage: $mc_usage"; exit 0 ;; esac
for mc_a in "$@"; do case "$mc_a" in -*) echo "finalize.sh: usage: $mc_usage (nothing was run)" >&2; exit 2 ;; esac; done
case "$#:${1:-}" in 0:|1:*|2:*) ;; *) echo "finalize.sh: usage: $mc_usage (nothing was run)" >&2; exit 2 ;; esac
# end of the command-line rules
set -Eeuo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin
ADMIN="${1:-lume}"
GUSER="${2:-cua}"
case "$ADMIN:$GUSER" in *[!a-z0-9_:]*|:*|*:) echo "finalize: bad account names"; exit 1 ;; esac
for u in "$GUSER" "$ADMIN"; do
  f="/etc/ssh/metacomputer-keys/$u"
  [ -s "$f" ] && [ "$(stat -f '%u %Lp' "$f")" = "0 644" ] || { echo "finalize: $f isn't a root-owned key list"; exit 1; }
  # (macOS's sshd -T says its keywords in their own case: AuthorizedKeysFile.)
  t="$(sshd -T -C "user=$u,host=localhost,addr=127.0.0.1")"
  # Each look reads all of it (no grep -q): under pipefail, a program that's cut short counts as a no.
  printf '%s\n' "$t" | grep -ix 'authorizedkeysfile /etc/ssh/metacomputer-keys/%u' >/dev/null \
    || { echo "finalize: sshd doesn't read $u's keys from /etc/ssh/metacomputer-keys"; exit 1; }
  printf '%s\n' "$t" | grep -ix 'passwordauthentication no' >/dev/null || { echo "finalize: sshd takes passwords"; exit 1; }
  # As that account, never as root: ~/.ssh may be a link by now. (Its input isn't this script's, which is on ours.)
  home="$(dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
  [ -z "$home" ] || sudo -u "$u" rm -f "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2" </dev/null \
    || echo "finalize: couldn't take a key list out of $u's home (sshd doesn't read it)"
done
rm -f /etc/sudoers.d/89-metacomputer-setup
cat > /etc/sudoers.d/90-metacomputer <<EOF
# metacomputer: without its password, the setup admin may run only this fixed-verb script as root.
$ADMIN ALL=(root) NOPASSWD: /usr/local/sbin/metacomputer-admin
EOF
chown root:wheel /etc/sudoers.d/90-metacomputer; chmod 0440 /etc/sudoers.d/90-metacomputer
visudo -cf /etc/sudoers.d/90-metacomputer
visudo -c >/dev/null
if sudo -l -U "$GUSER" 2>/dev/null | grep -E '\(.*\)' >/dev/null; then echo "finalize: $GUSER can use sudo"; exit 1; fi
dseditgroup -o checkmember -m "$GUSER" admin >/dev/null 2>&1 && { echo "finalize: $GUSER is an admin"; exit 1; }
rm -rf /opt/metacomputer-payload
mkdir -p /var/lib/metacomputer
date -u +%Y-%m-%dT%H:%M:%SZ > /var/lib/metacomputer/finalized
echo "finalized: $ADMIN may run only metacomputer-admin without its password; $GUSER has no sudo"
