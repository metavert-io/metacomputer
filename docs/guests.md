# Guest operating systems

<!-- Made from guests/<name>/manifest.json by scripts/gen-guests.py: don't edit by hand (its --check, run by tests/test_guests.py, fails a copy that isn't current). -->

The operating systems metacomputer sets its computers up with. Each is a folder of its own, `guests/<name>/` ([guests/README.md](../guests/README.md)), listed in `lib/guestkit/registry.py`: what goes into a computer (its payload, `provision/`, and what a computer elsewhere gets besides, `remote/`), its own build steps and the programs that read it. A computer runs the guest its settings name (`GUEST`, written by `metacomputer vm create NAME --os OS`), else the default guest.

| Guest | Version | Architectures | Desktop | Display | Accessibility | First boot | Packages | Code |
|---|---|---|---|---|---|---|---|---|
| Ubuntu (default) | 24.04 (noble) | `arm64`, `x86_64` | XFCE | Xorg | AT-SPI | cloud-init | apt | [guests/ubuntu/](../guests/ubuntu/) |

## What each provides

| Guest | Part | Kind | In the guest | What it is |
|---|---|---|---|---|
| Ubuntu | recorder | `ffmpeg-x11grab` | `/opt/metacomputer/bin/desktop-record` | the whole X display with ffmpeg, streamed to the Mac as it records (record start) |
| Ubuntu | input reset | `xinput` | `/opt/metacomputer/bin/input-reset` | removes the virtual pointer and keyboard pairs the driver's background input leaves |
| Ubuntu | fill reader | `at-spi` | `/opt/metacomputer/bin/secret-fill` | the focused field and its page, read through the accessibility bus as the fill account |
| Ubuntu | live view | `x11vnc` |  | x11vnc on the guest's 127.0.0.1:5900, reached through the Mac's gateway or an SSH tunnel |
| Ubuntu | guest firewall | `nftables` | `/opt/metacomputer/bin/guest-firewall` | one nftables table on a computer elsewhere; on this Mac the gateway is the boundary |
| Ubuntu | marking | `wallpaper` |  | the desktop picture says VIRTUAL COMPUTER, so a screenshot is never taken for a real one |

## Accounts

Ubuntu:

- **desktop**: cua (GUEST_USER): the desktop and Cua Driver, no sudo
- **admin**: cuaadmin (ADMIN_USER): the setup's account, with full sudo until the setup ends
- **after setup**: kept for maintenance, key only; its sudo narrowed to metacomputer-admin (finalize.sh)
- **ssh**: key only: root-owned key lists in /etc/ssh/metacomputer-keys/, the host key made on the Mac and pinned
