# Ubuntu

The default guest: Ubuntu 24.04 with the XFCE desktop on Xorg, accessible through AT-SPI, set up by cloud-init on a
VM's first boot (on this Mac, from Ubuntu's official arm64 cloud image) or over SSH on a computer elsewhere (arm64 or
x86_64). Its words, accounts, checks and parts are its [manifest](manifest.json); people's docs are
[docs/install.md](../../docs/install.md), [docs/remote.md](../../docs/remote.md) and the desktop skill
(skills/metacomputer/DESKTOP.md).

## What's where

```
manifest.json          its words and parts (lib/guestkit/manifests.py)
provision/             the payload, copied as it is into every computer's setup
  provision.sh         the setup, run as root (cloud-init's runcmd on this Mac's VMs; over SSH elsewhere, with
                       MCOMP_TARGET=remote, or a provider's own target: sprite, vercel, cloudflare)
  finalize.sh          the last step, once the build has checked the desktop: the admin's sudo narrowed to
                       metacomputer-admin, cloud-init off, the bootstrap copies of the keys gone
  rootfs/              the files it installs (guest helpers in /opt/metacomputer/bin, metacomputer-admin, sshd,
                       LightDM, Xorg, XFCE, apt, dconf, Firefox's and Chrome's policies, Mozilla's APT source)
  templates/           files it fills in (LibreOffice's settings)
remote/                what a computer elsewhere gets besides (scripts/remote-build.sh, lib/remote.py)
  bootstrap.sh         its first step: the guest firewall, then the two accounts and sshd (cloud-init on a
                       provider's VM, your sudo over your own SSH on your server)
  rootfs/              the guest firewall (nftables), the idle stop, the dummy display, the uninstall
build.sh               its build steps (bash hooks, gs_ubuntu_*): the cloud image and the APT keys fetched and
                       verified, the VM's disk from the image, the NoCloud seed, how far the first boot got, the
                       image server's check at install
guest.py               the #cloud-config a provider's VM is given (user_data)
guest_inspect.py       `metacomputer inspect`'s snapshot (/proc, wmctrl, xprop, ss) and its rendering
live_view_reset.py     the live view's restart (parts.live_view_reset, sent by lib/live_view_reset.py as
                       `python3 -I -`): x11vnc restarted with session-init's flags when its viewers' input has piled
                       up in its socket (ss), it stands still, it runs without them or it holds 100 ended connections;
                       watched over from then on as session-init does (WATCH); one line back
read_only_confine.py   `metacomputer sh --read-only`'s confinement (Landlock, a seccomp filter, the run's end), sent
                       with every run: no rebuild (SECURITY.md, "`--read-only`, confined")
```

Firefox's and Chrome's files in the guest (rootfs/etc/firefox/policies/, rootfs/usr/lib/firefox/defaults/pref/,
rootfs/etc/opt/chrome/policies/, rootfs/etc/apt/sources.list.d/mozilla.sources, rootfs/etc/apt/preferences.d/mozilla,
and the APT keys build.sh fetches) are this guest's today; a browser package may take them later.

## Its tests

- `python3 tests/test_guests.py`: the package (manifest, parts, hooks, generated files, the lint), the `--read-only`
  confinement (its seccomp program in a BPF interpreter, its Landlock rules, every step failing closed, its run), and
  the live view restart's flags and its watch over the server against session-init's.
- `metacomputer sh --read-only --timeout 120 --file tests/live/read_only_confine_check.sh`: the confinement on a
  running computer, one line per check.
- `python3 tests/test_handoff.py`: the live view's restart as the handoff, `view --open` and `input-reset` run it
  (a stand-in guest).
- `python3 tests/test_remote.py`, `tests/test_sprites.py`, `tests/test_vercel.py`, `tests/test_cloudflare.py`: the
  setup over SSH, the bootstrap, the guest firewall and the providers' targets in provision.sh.
- `python3 tests/test_ssh_options.py`: the guest's sshd settings and key lists.
- `python3 tests/test_secret_fill.py`, `tests/test_storage.py`, `tests/test_termsafe.py`: the fill reader, the storage
  helper, the snapshot's rendering.
- `python3 tests/test_install.py`, `tests/test_build_refusals.py`: the VM build on this Mac with stand-ins.
- The VM suites (TESTING.md) run it for real.
