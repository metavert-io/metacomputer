# metacomputer: an EC2 Mac host's setup, one step at a time (providers/aws/machost.py Box.step). Sent on standard input
# to `/bin/zsh -s` in the host's account over SSH (the setup key, the pinned host key), after a header of MC_NAME='value'
# lines (MC_STEP and that step's values): nothing is ever on the command line. Never run on the controlling Mac.
# Not yet tested live (docs/aws.md).
#
# Steps:
#   boot      wait for the first boot's mark (machost.py user_data, run by ec2-macos-init as root)
#   facts     key=value lines: filevault, sip, arch, macos, console, keychain, sudo
#   checkout  clone the bundle the controller sent (its own commit) into MC_CHECKOUT; origin = MC_ORIGIN
#   install   ./install.sh --yes --no-build there (the VM runner and the gateway), with Homebrew on PATH
#   root      the only root step (sudo, which the account still has without a password until it ends):
#               - Apple TN3179's Local Network allow-list for the VMs' networks (the gateway's, NET_SUBNET, and the
#                 Virtualization NAT's): a headless host's launchd jobs reach VMs there only with it;
#               - automatic login for the account, with a password made here (never sent anywhere): Virtualization
#                 needs a logged-in session with its login keychain unlocked; that keychain made with the password,
#                 set never to lock;
#               - the account's sudo asking for that password from now on (a sudoers file read last, checked by visudo
#                 first), so nothing gets root through this account without it;
#               - a restart in a minute (the allow-list takes effect at a restart; the session logs in).
#   key-line  the account's authorized_keys replaced by MC_LINE alone (the host agent's restricted line), read back:
#             the setup key stops working.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
step="${MC_STEP:-}"

case "$step" in
  boot)
    n=0
    while [ ! -e "$MC_BOOT_MARK" ]; do
      n=$((n + 5)); [ "$n" -le "$MC_WAIT" ] || { print -u2 "the first boot's step didn't end"; exit 1; }
      sleep 5
    done
    print "boot=done" ;;
  facts)
    fv="$(fdesetup status 2>/dev/null || true)"
    case "$fv" in *"FileVault is Off"*) print "filevault=off" ;; *"FileVault is On"*) print "filevault=on" ;; *) print "filevault=unknown" ;; esac
    sip="$(csrutil status 2>/dev/null || true)"
    case "$sip" in *"status: enabled"*) print "sip=enabled" ;; *"status: disabled"*) print "sip=disabled" ;; *) print "sip=unknown" ;; esac
    print "arch=$(uname -m)"
    print "macos=$(sw_vers -productVersion)"
    print "console=$(stat -f %Su /dev/console 2>/dev/null || echo nobody)"
    if security show-keychain-info "$HOME/Library/Keychains/login.keychain-db" >/dev/null 2>&1; then print "keychain=unlocked"
    elif [ -e "$HOME/Library/Keychains/login.keychain-db" ]; then print "keychain=locked"; else print "keychain=missing"; fi
    if sudo -n true >/dev/null 2>&1; then print "sudo=yes"; else print "sudo=no"; fi ;;
  checkout)
    [ ! -e "$MC_CHECKOUT" ] || { print -u2 "$MC_CHECKOUT is there already"; exit 1; }
    git clone --quiet "$HOME/.metacomputer-checkout.bundle" "$MC_CHECKOUT"
    git -C "$MC_CHECKOUT" remote set-url origin "$MC_ORIGIN"
    rm -f "$HOME/.metacomputer-checkout.bundle"
    print "commit=$(git -C "$MC_CHECKOUT" rev-parse --short=12 HEAD)" ;;
  install)
    [ -x /opt/homebrew/bin/brew ] || { print -u2 "Homebrew isn't at /opt/homebrew (Amazon's macOS image has it)"; exit 1; }
    eval "$(/opt/homebrew/bin/brew shellenv)"
    cd "$MC_CHECKOUT"
    ./install.sh --yes --no-build </dev/null
    print "install=done" ;;
  root)
    net="$(sed -n 's/^NET_SUBNET=\([0-9.]*\/[0-9]*\).*/\1/p' "$MC_CHECKOUT/config/defaults.env" | head -1)"
    [[ "$net" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]] || { print -u2 "no NET_SUBNET in the checkout's defaults"; exit 1; }
    [ -x "$MC_PYTHON" ] || { print -u2 "$MC_PYTHON isn't there"; exit 1; }
    sudo -n /bin/zsh -s -- "$MC_ACCOUNT" "$net" "$MC_PYTHON" <<'ROOT'
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
acct="$1"; net="$2"; py="$3"; home="/Users/$acct"
# Apple TN3179: the Local Network allow-list (macOS 15.5 or later; system-wide, root's defaults; a restart applies it).
defaults write com.apple.network.local-network AllowedEthernetLocalNetworkAddresses -array "$net" "192.168.64.0/24"
defaults read com.apple.network.local-network AllowedEthernetLocalNetworkAddresses | grep -q "$net"
# A password for the account, made here and kept nowhere but where loginwindow reads it (/etc/kcpassword, root's only)
# and the login keychain it unlocks.
PW="$("$py" -I -c 'import secrets; print(secrets.token_urlsafe(18))')"
dscl . -passwd "$home" "$PW"
printf '%s' "$PW" | "$py" -I -c '
import sys
pw = sys.stdin.buffer.read()
key = [0x7d, 0x89, 0x52, 0x23, 0xd2, 0xbc, 0xdd, 0xea, 0xa3, 0xb9, 0x1f]
p = list(pw) + [0] * (12 - len(pw) % 12)
sys.stdout.buffer.write(bytes(b ^ key[i % len(key)] for i, b in enumerate(p)))' > /etc/kcpassword.new
chown root:wheel /etc/kcpassword.new; chmod 600 /etc/kcpassword.new; mv /etc/kcpassword.new /etc/kcpassword
defaults write /Library/Preferences/com.apple.loginwindow autoLoginUser "$acct"
kc="$home/Library/Keychains/login.keychain-db"
sudo -u "$acct" -H /usr/bin/security delete-keychain "$kc" >/dev/null 2>&1 || true
sudo -u "$acct" -H /usr/bin/security create-keychain -p "$PW" "$kc"
sudo -u "$acct" -H /usr/bin/security default-keychain -s "$kc"
sudo -u "$acct" -H /usr/bin/security login-keychain -s "$kc"
sudo -u "$acct" -H /usr/bin/security set-keychain-settings "$kc"
sudo -u "$acct" -H /usr/bin/security unlock-keychain -p "$PW" "$kc"
unset PW
# From now on the account's sudo asks for that password (which no one has): read last, so it's the rule that applies.
f=/etc/sudoers.d/zz-metacomputer-host
printf '%s\n' "# metacomputer: an EC2 Mac host's account asks its password for sudo once its setup is done." \
  "$acct ALL=(ALL) ALL" > "$f.new"
chown root:wheel "$f.new"; chmod 440 "$f.new"
visudo -cf "$f.new" >/dev/null
mv "$f.new" "$f"
/sbin/shutdown -r +1 >/dev/null
ROOT
    print "root=done" ;;
  key-line)
    [[ "$MC_LINE" == command=\"/usr/bin/env\ -i\ * ]] || { print -u2 "that isn't the host agent's line"; exit 1; }
    print -r -- "$MC_LINE" > "$HOME/.ssh/authorized_keys.mcomp"
    chmod 600 "$HOME/.ssh/authorized_keys.mcomp"
    mv -f "$HOME/.ssh/authorized_keys.mcomp" "$HOME/.ssh/authorized_keys"
    [ "$(cat "$HOME/.ssh/authorized_keys")" = "$MC_LINE" ] || { print -u2 "authorized_keys didn't read back"; exit 1; }
    print "key_line=done" ;;
  *) print -u2 "no such step: $step"; exit 2 ;;
esac
