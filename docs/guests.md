# Guest operating systems

<!-- Made from guests/<name>/manifest.json by scripts/gen-guests.py: don't edit by hand (its --check, run by tests/test_guests.py, fails a copy that isn't current). -->

The operating systems metacomputer sets its computers up with. Each is a folder of its own, `guests/<name>/` ([guests/README.md](../guests/README.md)), listed in `lib/guestkit/registry.py`: what goes into a computer (its payload, `provision/`, and what a computer elsewhere gets besides, `remote/`), its own build steps and the programs that read it. A computer runs the guest its settings name (`GUEST`, written by `metacomputer vm create NAME --os OS`), else the default guest.

| Guest | Version | Architectures | Desktop | Display | Accessibility | First boot | Packages | Code |
|---|---|---|---|---|---|---|---|---|
| Ubuntu (default) | 24.04 (noble) | `arm64`, `x86_64` | XFCE | Xorg | AT-SPI | cloud-init | apt | [guests/ubuntu/](../guests/ubuntu/) |
| macOS | 27.2 | `arm64` | Aqua | WindowServer | AX API | first-login script | no packages | [guests/macos/](../guests/macos/) |

## What each provides

| Guest | Part | Kind | In the guest | What it is |
|---|---|---|---|---|
| Ubuntu | recorder | `ffmpeg-x11grab` | `/opt/metacomputer/bin/desktop-record` | the whole X display with ffmpeg, streamed to the Mac as it records (record start) |
| Ubuntu | input reset | `xinput` | `/opt/metacomputer/bin/input-reset` | removes the virtual pointer and keyboard pairs the driver's background input leaves |
| Ubuntu | fill reader | `at-spi` | `/opt/metacomputer/bin/secret-fill` | the focused field and its page, read through the accessibility bus as the fill account |
| Ubuntu | live view | `x11vnc` |  | x11vnc on the guest's 127.0.0.1:5900, reached through the Mac's gateway or an SSH tunnel |
| Ubuntu | guest firewall | `nftables` | `/opt/metacomputer/bin/guest-firewall` | one nftables table on a computer elsewhere; on this Mac the gateway is the boundary |
| Ubuntu | marking | `wallpaper` |  | the desktop picture says VIRTUAL COMPUTER, so a screenshot is never taken for a real one |
| macOS | recorder | `screencapturekit` |  | Cua Driver's own recorder (start_recording) under its Screen Recording consent; recordings --sync copies it out over SSH |
| macOS | input reset | `none` |  | none needed: the driver's background input leaves no devices behind on macOS |
| macOS | fill reader | `none` |  | not supported yet: secrets fill --human needs a reader through macOS accessibility (a later item) |
| macOS | live view | `window-and-loopback` |  | its window on this Mac's screen (no listener: view --open, approvals), and mcomp-vm's loopback live view on 127.0.0.1:VNC_PORT only, with the live-view password, for other devices |
| macOS | guest firewall | `pf` | `/opt/metacomputer/bin/guest-firewall` | a pf anchor in the guest: private ranges, link-local and every inbound port but SSH refused, a second layer behind this Mac's gateway |
| macOS | marking | `menu-and-desktop` |  | VIRTUAL COMPUTER in the menu bar and a generated desktop picture, from a LaunchAgent in cua's session |

## `metacomputer sh --read-only`

A guest whose manifest names a `read_only_confine` part runs every `--read-only` script through it (sent with each run, so its computers need no rebuild): it still reads files and reaches web ports, but it can't reach the desktop, another TCP port or another process, or write outside its own scratch folder, so an agent's run goes ahead while the user has the computer. A run it can't confine is refused, never run without it. A guest without one runs `--read-only` unconfined: a promise, not a sandbox, and an agent's run waits during a handoff ([docs/shell.md](shell.md), [SECURITY.md](../SECURITY.md)).

| Guest | `--read-only` | Its confinement |
|---|---|---|
| Ubuntu | confined | [guests/ubuntu/read_only_confine.py](../guests/ubuntu/read_only_confine.py) |
| macOS | unconfined |  |

## Accounts

Ubuntu:

- **desktop**: cua (GUEST_USER): the desktop and Cua Driver, no sudo
- **admin**: cuaadmin (ADMIN_USER): the setup's account, with full sudo until the setup ends
- **after setup**: kept for maintenance, key only; its sudo narrowed to metacomputer-admin (finalize.sh)
- **ssh**: key only: root-owned key lists in /etc/ssh/metacomputer-keys/, the host key made on the Mac and pinned

macOS:

- **desktop**: cua (GUEST_USER): a standard user with autologin, the desktop and Cua Driver, no sudo
- **admin**: lume (ADMIN_USER): mcomp-vm's setup admin, the SecureToken holder and Volume Owner, with full sudo until the setup ends
- **after setup**: kept for maintenance (D9), key only over SSH; its sudo narrowed to metacomputer-admin; its typeable password in your login Keychain
- **ssh**: key only: root-owned key lists in /etc/ssh/metacomputer-keys/, the host key made on the Mac and placed offline, pinned; both users in com.apple.access_ssh
