#!/bin/bash
# metacomputer's macOS guest setup. Runs once as root over SSH (the build's admin, lume, with the setup's sudo), from
# the payload the build copied in (PAYLOAD), after mcomp-vm's first-login script fixed the owners of what its offline
# setup wrote (the pinned SSH host key, sshd's settings, the root-owned key lists). Nothing it installs comes from the
# network: Cua Driver's macOS build and a standalone Python are in the payload, checked on the Mac against their pins.
# It ends by writing /var/lib/metacomputer/provisioned, then restarts the VM into cua's desktop; on failure it writes
# /var/lib/metacomputer/failed and leaves the VM running so the Mac can read /var/log/metacomputer-provision.log.
#  - Software Update's own checks and installs off (new versions are a rebuild, or the admin's; docs/macos.md)
#  - the desktop user cua: standard (no admin, no sudo), autologin, in com.apple.access_ssh
#  - cua's first login without Setup Assistant's panes, desktop widgets, a screen lock or sleep
#  - Cua Driver (CuaDriver.app, Developer ID, notarized) with telemetry and its update check off
#  - the Python metacomputer's helpers run on (sh, put, inspect), first on every account's PATH
#  - the VIRTUAL COMPUTER marking, the guest firewall (pf, loaded at every boot from the next one), Spotlight off
# metacomputer's command-line rules (scripts/strictargs.sh; this runs in the VM on its own, so they're here):
# exactly -h or --help shows the usage; an option, anything shaped like one, or a form it doesn't take is
# refused (exit 2), and nothing is done.
mc_usage="provision.sh [PAYLOAD]"
case "$*" in -h|--help) echo "usage: $mc_usage"; exit 0 ;; esac
for mc_a in "$@"; do case "$mc_a" in -*) echo "provision.sh: usage: $mc_usage (nothing was run)" >&2; exit 2 ;; esac; done
case "$#:${1:-}" in 0:|1:*) ;; *) echo "provision.sh: usage: $mc_usage (nothing was run)" >&2; exit 2 ;; esac
# end of the command-line rules
set -Eeuo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin
PAYLOAD="${1:-/opt/metacomputer-payload}"
LOG=/var/log/metacomputer-provision.log
STATE=/var/lib/metacomputer
mkdir -p "$STATE"; chmod 755 "$STATE"
rm -f "$STATE/failed" "$STATE/provisioned"
: > "$LOG"; chown root:admin "$LOG"; chmod 640 "$LOG"
exec >>"$LOG" 2>&1
trap 'echo "FAILED at line $LINENO: $BASH_COMMAND"; date > "$STATE/failed"' ERR
step() { printf '=== %s\n' "$*"; }
# shellcheck source=/dev/null
. "$PAYLOAD/versions.env"
GUSER="${GUEST_USER:-cua}"; ADMIN="${ADMIN_USER:-lume}"
case "$GUSER:$ADMIN" in *[!a-z0-9_:]*|:*|*:) echo "bad account names"; exit 1 ;; esac
case "${VM_NAME:-}" in ''|*[!A-Za-z0-9._-]*) echo "bad VM name"; exit 1 ;; esac
case "${NET_GATEWAY_IP:-}" in ''|*[!0-9.]*) echo "bad gateway address"; exit 1 ;; esac
PY=/opt/metacomputer/python/bin/python3
OSV="$(sw_vers -productVersion)"; OSB="$(sw_vers -buildVersion)"

step "the guest's network, before anything changes (for the log)"
ifconfig en0 | grep -E 'inet |ether|status' || true
netstat -rn -f inet | grep -E '^default|^10\.' || true
scutil --dns | grep -m2 nameserver || true

step "Software Update: no checks, downloads or installs of its own"
# Its settings (softwareupdated rewrites its file after a scan, so they're written again at the end), and Apple's
# update catalog's names pointed nowhere in /etc/hosts, so nothing finds an update to fetch. (`softwareupdate
# --schedule` keeps saying "on": it no longer reads them.) A macOS update is a rebuild, or the admin's (docs/macos.md).
su_off() {
  for k in AutomaticCheckEnabled AutomaticDownload AutomaticallyInstallMacOSUpdates CriticalUpdateInstall ConfigDataInstall; do
    defaults write /Library/Preferences/com.apple.SoftwareUpdate "$k" -bool false
  done
  defaults write /Library/Preferences/com.apple.commerce AutoUpdate -bool false
  defaults write /Library/Preferences/com.apple.commerce AutoUpdateRestartRequired -bool false
}
su_off
if ! grep -q '^# metacomputer: no software updates' /etc/hosts; then
  { echo "# metacomputer: no software updates of its own (guests/macos/provision/provision.sh)"
    for h in swscan.apple.com swcdn.apple.com swdist.apple.com mesu.apple.com gdmf.apple.com updates.cdn-apple.com \
             su.itunes.apple.com osrecovery.apple.com; do printf '0.0.0.0 %s\n' "$h"; done; } >> /etc/hosts
fi
dscacheutil -flushcache 2>/dev/null || true

step "metacomputer's Python (for its own helpers: sh, put, inspect)"
rm -rf /opt/metacomputer/python
mkdir -p /opt/metacomputer
tar -xzf "$PAYLOAD/$MACOS_PYTHON_TARBALL" -C /opt/metacomputer --no-same-owner
chown -R root:wheel /opt/metacomputer; chmod -R go-w /opt/metacomputer
"$PY" -I -c 'import sys, ssl, json, hashlib; print("python", sys.version.split()[0])'
mkdir -p /usr/local/bin
ln -sfn "$PY" /usr/local/bin/python3
# Every account's zsh (SSH runs commands through the account's shell) finds it first: macOS's own python3 is a
# stand-in that asks to install Apple's developer tools.
install -o root -g wheel -m 644 "$PAYLOAD/rootfs/etc/zshenv" /etc/zshenv

step "metacomputer's helpers in the guest"
mkdir -p /opt/metacomputer/bin /opt/metacomputer/libexec /usr/local/sbin /etc/metacomputer
for f in "$PAYLOAD"/rootfs/opt/metacomputer/bin/*; do install -o root -g wheel -m 755 "$f" /opt/metacomputer/bin/; done
install -o root -g wheel -m 755 "$PAYLOAD/rootfs/usr/local/sbin/metacomputer-admin" /usr/local/sbin/metacomputer-admin
printf '%s\n' "$NET_GATEWAY_IP" > /etc/metacomputer/gateway
printf '%s\n' "$VM_NAME" > /etc/metacomputer/vm-name
printf 'BUILD_ID=%s\nCUA_DRIVER_VERSION=%s\nOS=%s %s\n' "${BUILD_ID:-}" "$CUA_DRIVER_VERSION" "$OSV" "$OSB" > /etc/metacomputer/build
chmod 644 /etc/metacomputer/*

step "the desktop user $GUSER (standard: no admin, no sudo)"
if ! id "$GUSER" >/dev/null 2>&1; then
  PW="$("$PY" -I -c 'import secrets; print(secrets.token_urlsafe(18))')"
  # sysadminctl makes the record; a later step of its own can be refused over SSH (it isn't let into protected
  # data), so the result is checked rather than its status.
  sysadminctl -addUser "$GUSER" -fullName "metacomputer" -UID 502 -shell /bin/zsh -home "/Users/$GUSER" \
    -password "$PW" 2>&1 | tail -2 || true
  id "$GUSER" >/dev/null || { echo "couldn't make $GUSER"; exit 1; }
  # Autologin: loginwindow reads the password from /etc/kcpassword (its own XOR form), root's only.
  printf '%s' "$PW" | "$PY" -I -c '
import sys
pw = sys.stdin.buffer.read()
key = [0x7d, 0x89, 0x52, 0x23, 0xd2, 0xbc, 0xdd, 0xea, 0xa3, 0xb9, 0x1f]
p = list(pw) + [0] * (12 - len(pw) % 12)
sys.stdout.buffer.write(bytes(b ^ key[i % len(key)] for i, b in enumerate(p)))' > /etc/kcpassword.new
  chown root:wheel /etc/kcpassword.new; chmod 600 /etc/kcpassword.new; mv /etc/kcpassword.new /etc/kcpassword
  unset PW
fi
[ -d "/Users/$GUSER" ] || createhomedir -c -u "$GUSER" >/dev/null
if dseditgroup -o checkmember -m "$GUSER" admin >/dev/null 2>&1; then dseditgroup -o edit -d "$GUSER" -t user admin; fi
dseditgroup -o checkmember -m "$GUSER" admin >/dev/null 2>&1 && { echo "$GUSER is an admin"; exit 1; }
for u in "$GUSER" "$ADMIN"; do dseditgroup -o edit -a "$u" -t user com.apple.access_ssh; done
id "$GUSER"

step "autologin as $GUSER"
defaults write /Library/Preferences/com.apple.loginwindow autoLoginUser -string "$GUSER"
defaults write /Library/Preferences/com.apple.loginwindow lastUserName -string "$GUSER"
defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false
defaults write /Library/Preferences/com.apple.loginwindow DisableScreenLock -bool true

step "$GUSER's first login: Setup Assistant's panes skipped, no widgets, no lock, no sleep"
# The skip settings device-management tools use (configuration, not a way around a protection): the per-user "seen"
# keys at this release, and the managed Setup Assistant settings (the same keys as a profile's), for every user.
# (As root in that home, which is given over at the end of the step: the account is new and nothing has run as it yet,
# so nothing of its own can be in the way. From its first program on, below, what goes into its home it writes itself.)
P="/Users/$GUSER/Library/Preferences"; mkdir -p "$P/ByHost"
SA="$P/com.apple.SetupAssistant.plist"
for k in DidSeeCloudSetup DidSeePrivacy DidSeeSiriSetup DidSeeTouchIDSetup DidSeeTrueToneSetup DidSeeScreenTime \
         DidSeeAccessibility DidSeeAppearanceSetup DidSeeActivationLock DidSeeApplePaySetup DidSeeAvatarSetup \
         DidSeeiCloudLoginForStorageServices DidSeeLockdownMode DidSeeIntelligence DidSeeSyncSetup DidSeeSyncSetup2 \
         DidSeeTermsOfAddress DidSeeWalletSetup DidSeeFileVault SkipFirstLoginOptimization; do
  defaults write "$SA" "$k" -bool true
done
defaults write "$SA" GestureMovieSeen none
defaults write "$SA" LastSeenCloudProductVersion "$OSV"
defaults write "$SA" LastSeenBuddyBuildVersion "$OSB"
defaults write "$SA" LastSeeniCloudStorageServicesProductVersion "$OSV"
defaults write "$SA" LastSeenSiriProductVersion "$OSV"
defaults write "$SA" LastSeenIntelligenceProductVersion "$OSV"
defaults write "$SA" LastPreLoginTasksPerformedVersion "$OSV"
defaults write "$SA" LastPreLoginTasksPerformedBuild "$OSB"
defaults write "$SA" MiniBuddyLaunchReason -int 0
defaults write "$SA" MiniBuddyShouldLaunchToResumeSetup -bool false
# Managed settings for cua as local MCX in its own account record (the "managed" domain a profile would set): macOS's
# ManagedClient writes /Library/Managed Preferences/cua/ from it at every login, so its Apple Account panes stay off.
# (A file put in /Library/Managed Preferences by hand is wiped at login; the per-user "seen" keys above alone don't keep
# its Apple Account pane away on 27.2.1: its launch reason 13 shows it anyway.)
for k in SkipCloudSetup SkipiCloudSetup SkipiCloudStorageSetup SkipSiriSetup SkipPrivacySetup SkipScreenTime \
         SkipTouchIDSetup SkipAppearance SkipAccessibility SkipTrueTone SkipIntelligence SkipAppleIntelligence \
         SkipFileVault SkipWallpaper SkipTOS SkipUnlockWithWatch SkipTermsOfAddress; do
  dscl . -mcxset "/Users/$GUSER" com.apple.SetupAssistant.managed "$k" always -bool true
done
# The same as a profile's SkipSetupItems (its MDM skip keys), for a release that reads only those.
dscl . -mcxset "/Users/$GUSER" com.apple.SetupAssistant.managed SkipSetupItems always "(AppleID, Privacy, SafetySettings, SafetyAndHandling, Siri, ScreenTime, iCloudStorage, iCloudDiagnostics, Diagnostics, Intelligence, Appearance, Accessibility, TermsOfAddress, Welcome, Wallet, Lockdown, AppStore, Biometric, Payment, Registration, Location, FileVault, TOS, UnlockWithWatch, Wallpaper)"
dscl . -mcxread "/Users/$GUSER" com.apple.SetupAssistant.managed SkipCloudSetup >/dev/null
UUID="$(ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}')"
defaults write "$P/com.apple.screensaver.plist" askForPassword -int 0
defaults write "$P/com.apple.screensaver.plist" idleTime -int 0
defaults write "$P/ByHost/com.apple.screensaver.$UUID.plist" idleTime -int 0
# Desktop widgets cover part of the marking: hidden on the desktop and in Stage Manager.
defaults write "$P/com.apple.WindowManager.plist" StandardHideWidgets -bool true
defaults write "$P/com.apple.WindowManager.plist" StageManagerHideWidgets -bool true
defaults write "$P/com.apple.WindowManager.plist" EnableStandardClickToShowDesktop -bool false
defaults write "$P/.GlobalPreferences.plist" AppleKeyboardUIMode -int 3
defaults write "$P/.GlobalPreferences.plist" NSDocumentSaveNewDocumentsToCloud -bool false
defaults write "$P/com.apple.assistant.support.plist" "Assistant Enabled" -bool false
# Only what this wrote: the rest of the home is macOS's (some of it is closed even to root over SSH).
chown "$GUSER:staff" "/Users/$GUSER/Library"; chown -R "$GUSER:staff" "$P"
pmset -a displaysleep 0 sleep 0 disksleep 0 >/dev/null 2>&1 || true

step "Cua Driver $CUA_DRIVER_VERSION -> /Applications/CuaDriver.app"
X="$(mktemp -d /var/tmp/mcomp-driver.XXXXXX)"
tar -xzf "$PAYLOAD/$MACOS_CUA_DRIVER_TARBALL" -C "$X" --no-same-owner
APP="$(find "$X" -maxdepth 2 -name CuaDriver.app -type d | head -1)"
[ -n "$APP" ] || { echo "no CuaDriver.app in $MACOS_CUA_DRIVER_TARBALL"; exit 1; }
rm -rf /Applications/CuaDriver.app
ditto "$APP" /Applications/CuaDriver.app
rm -rf "$X"
chown -R root:wheel /Applications/CuaDriver.app; chmod -R go-w /Applications/CuaDriver.app
codesign --verify --deep --strict /Applications/CuaDriver.app && echo "codesign: valid"
spctl -a -vv -t exec /Applications/CuaDriver.app 2>&1
codesign -dv /Applications/CuaDriver.app 2>&1 | grep -E '^(Identifier|TeamIdentifier)=' || true
ln -sfn /Applications/CuaDriver.app/Contents/MacOS/cua-driver /usr/local/bin/cua-driver
/usr/local/bin/cua-driver --version
# Its telemetry and its own update check off: in its settings (the app is started by LaunchServices, so the
# environment of an SSH command never reaches it), and in the environment of cua's session (a LaunchAgent).
for who in "$GUSER" root; do
  sudo -u "$who" -H env CUA_DRIVER_RS_TELEMETRY_ENABLED=0 CUA_TELEMETRY_ENABLED=0 CUA_DRIVER_RS_UPDATE_CHECK=0 \
    /usr/local/bin/cua-driver telemetry disable 2>&1 | tail -1 || true
done
# (As the user, whose home it is. The payload is root's alone, so the program comes on standard input.)
sudo -u "$GUSER" -H "$PY" -I - "/Users/$GUSER" < "$PAYLOAD/driver-settings.py" \
  || echo "couldn't write Cua Driver's settings for $GUSER (its update check is off in the session's environment only)"
for f in "$PAYLOAD"/rootfs/Library/LaunchAgents/*.plist; do install -o root -g wheel -m 644 "$f" /Library/LaunchAgents/; done

step "the VIRTUAL COMPUTER marking (menu bar and desktop picture), in $GUSER's session"
install -o root -g wheel -m 755 "$PAYLOAD/mcomp-mark" /opt/metacomputer/libexec/mcomp-mark
codesign --verify /opt/metacomputer/libexec/mcomp-mark
cat > /Library/LaunchAgents/io.metavert.metacomputer.mark.plist <<L
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>io.metavert.metacomputer.mark</string>
  <key>ProgramArguments</key><array>
    <string>/opt/metacomputer/libexec/mcomp-mark</string><string>VIRTUAL COMPUTER</string>
    <string>$VM_NAME · a metacomputer VM · not your Mac</string></array>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
L
chown root:wheel /Library/LaunchAgents/io.metavert.metacomputer.mark.plist
chmod 644 /Library/LaunchAgents/io.metavert.metacomputer.mark.plist
plutil -lint /Library/LaunchAgents/io.metavert.metacomputer.mark.plist

step "the guest firewall (pf), from the next boot"
install -o root -g wheel -m 644 "$PAYLOAD/rootfs/Library/LaunchDaemons/io.metavert.metacomputer.firewall.plist" \
  /Library/LaunchDaemons/io.metavert.metacomputer.firewall.plist
/opt/metacomputer/bin/guest-firewall check

step "Spotlight indexing off (a disposable computer)"
mdutil -a -i off 2>&1 | tail -1 || true

step "done"
su_off
date > "$STATE/provisioned"
# The restart into cua's desktop, once this command (and the SSH session that started it) has gone.
( sleep 5; /sbin/shutdown -r now ) >/dev/null 2>&1 &
