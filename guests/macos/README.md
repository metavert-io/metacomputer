# macOS

macOS on this Mac, or on a Mac host (made there by the host's own metacomputer: docs/hosts.md): a VM installed from
Apple's restore image with no network device, set up offline by mcomp-vm (revision 3), then over SSH on that Mac's
gateway; the owner approves Cua Driver once in the VM's own window. Its
words, accounts, checks and parts are its [manifest](manifest.json); people's docs are [docs/macos.md](../../docs/macos.md)
and the desktop skill's macOS notes (skills/metacomputer/MACOS-DESKTOP.md).

## What's where

```
manifest.json          its words and parts (lib/guestkit/manifests.py)
build.sh               its build steps (bash hooks, gs_macos_*): the restore image (pinned or latest) and the pinned
                       Python fetched and checked, mcomp-mark built from mark/main.swift, the install with no network
                       device, the first boot to the setup screen, mcomp-vm's offline setup (the setup admin's typeable
                       password, the overlay: the pinned host key, sshd's settings, both accounts' key lists), the
                       first-login script, the payload over SSH, how far it got, the password into the login Keychain
cli.sh                 its part of bin/metacomputer (gs_macos_cli_*): `metacomputer macos approve|consents|baseline`, what
                       `vm create --os macos` adds to a computer's settings (and asks once), `view --open`
provision/             the payload, copied over SSH into the VM after its first login
  provision.sh         the setup, as root: Software Update off, cua (standard, autologin), Setup Assistant's panes
                       skipped, widgets off, Cua Driver, the Python, the marking, the guest firewall; then a restart
  finalize.sh          the last step, once the build has checked the desktop: the admin's sudo narrowed to
                       metacomputer-admin (the admin is kept, key only: D9), the payload gone
  driver-settings.py   Cua Driver's own settings for cua (its update check off)
  rootfs/              the files it installs: guest helpers in /opt/metacomputer/bin (guest-status, session-ready,
                       driver-mcp, guest-firewall), metacomputer-admin, zsh's PATH, the LaunchAgents and the firewall's
                       LaunchDaemon
mark/main.swift        mcomp-mark: VIRTUAL COMPUTER in the menu bar and a desktop picture (a LaunchAgent in cua's session)
words.txt              the words a typeable password is made of
mdm/cua-driver.mobileconfig   a sample configuration profile for an organisation that enrols these VMs in its own MDM
                       (docs/macos.md, "If your organisation runs MDM"): untested, never installed by metacomputer
guest_inspect.py       `metacomputer inspect`'s snapshot (sw_vers, vm_stat, lsappinfo, ps, lsof) and its rendering
claims.tsv             its promises in the docs, pinned to its files (tests/test_doc_claims.py)
```

Not here (shared, unchanged): the hub and its guards, the gateway and its rules, the vault, the handoff gate. Not
supported yet (docs/macos.md): the vault's fills and tokens, storage, `metacomputer claude`, `record start`, bounded
mode, SSH certificates, computers elsewhere.

## Its tests

- `python3 tests/test_guests.py`: the package (manifest, parts, hooks, generated files, the lint).
- `python3 tests/test_doc_claims.py`: its claims.tsv rows (the sample profile's among them).
- `plutil -lint guests/macos/mdm/cua-driver.mobileconfig`: the sample profile is a well-formed property list.
- Live (a macOS VM; Apple's limit of two running applies): `metacomputer vm create NAME --os macos`, then
  `metacomputer --vm NAME macos approve` at your terminal on the Mac's screen.
