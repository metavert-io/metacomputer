# Guest operating systems

Each operating system metacomputer sets its computers up with is a folder here. A pull request for one guest should
change that folder and little else: shared code never names a guest (a test fails when it does: tests/test_guests.py),
and each folder has its own reviewers (`.github/CODEOWNERS`).

The list of guests, what each provides and where its code is: [docs/guests.md](../docs/guests.md) (made from the
manifests). A computer runs the guest its settings name: `GUEST` in config/vms/NAME.env, which `metacomputer vm create
NAME --os OS` writes (lib/guestkit/registry.py `of_computer`; scripts/lib.sh `MC_GUEST`, and `MCOMP_GUEST` for the
programs a command starts), else the default guest (`DEFAULT`). Only a VM of its own on this Mac runs another guest
for now. What a computer runs, as the listings, `--os`, `list_computers` and `health_report` say it, is
lib/guestkit/about.py's: its guest, and the version its guest reported when its build checked it (the build's record),
else the guest's release.

## What a guest's folder holds

```
guests/<name>/
  manifest.json        its words and parts (lib/guestkit/manifests.py says each field): label, version, codename,
                       family, article, arch (the first is this Mac's), lume_os (the runner's --os), desktop, display,
                       accessibility, first_boot, package_tool and package_name (what an EXTRA_PACKAGES name must be),
                       setup_time, arch_command, shell; accounts (the desktop user, the setup's admin and what it keeps
                       after the setup, how SSH signs in); health (its status program, the keys a build checks and the
                       event watcher reports, metacomputer status's rows, what an event says isn't ready); parts (where
                       each of the parts below is); settings (its own, in what a VM's guest is built from); provides
                       (the kind of recorder, input reset, fill reader, live view, guest firewall and marking it
                       brings); quirks; desktop_apps (optional: the apps that make up its own desktop, each its name
                       as list_windows gives it, its windows' exact titles and its kind, desktop or panel: a window of
                       one that shows no text and is shaped as its kind counts as read for every window's shield; the
                       hub trusts these windows by what a list says of them, which a program in the VM sets for itself,
                       so SECURITY.md puts one posing as the desktop out of scope); words (more words that name it, for
                       the lint); owners (CODEOWNERS)
  provision/           the payload: copied as it is into every computer's setup, so what lands in the VM is exactly
                       this folder's files, modes and names (with the build's keys, pins and settings beside them); its
                       setup ("entry") runs as root at the first boot or over SSH, and its last step ("finalize") once
                       the build has checked the desktop
  remote/              optional: what a computer elsewhere gets besides (its first step, "bootstrap", run at the first
                       boot or over your own SSH; its own firewall, "firewall")
  build.sh             optional: its own build steps, bash functions gs_<name>_<hook> (see Hooks); sourced, it runs
                       nothing
  guest.py             optional: its Python hooks (see Hooks)
  cli.sh               optional: its part of bin/metacomputer (see Hooks)
  <sources>/           optional: sources its build compiles into the payload (its manifest's parts.compiled), which
                       count in what a VM's guest is built from (lib/update.py guest_digest)
  claims.tsv           optional: its promises in the docs, pinned to its own files (tests/test_doc_claims.py)
  guest_inspect.py     the snapshot program `metacomputer inspect` sends to the guest, and renders here
  live_view_reset.py   optional (parts.live_view_reset): the program lib/live_view_reset.py sends to the guest before a
                       person takes over (opening a handoff, `view --open`, their own `input-reset`), which restarts a
                       live view server that has fallen behind on its viewers' input; one line back, numbers and fixed
                       words only
  read_only_confine.py optional: the program `metacomputer sh --read-only` runs a script through (its manifest's
                       parts.read_only_confine)
  README.md            its page for contributors: what's where, its tests
```

The framework is `lib/guestkit/` (the registry, the manifests and their checks, and guests.sh, what bash reads) and the
shared programs that call into the folders: `scripts/build-vm.sh` (a VM on this Mac), `scripts/remote-build.sh` (a
computer elsewhere), `scripts/fetch-artifacts.sh` (what a build downloads), `scripts/lib.sh` (`mc_guest`, `mc_gs_run`),
`lib/remote.py` and `lib/cloud/guest.py` (what a provider's VM is given at its first boot; the key lists every
computer elsewhere gets), `lib/update.py` (what a VM's guest is built from), `bin/metacomputer` (status, inspect, the
session's messages) and `install.sh`.

## Adding a guest

1. Its folder, as above. Start from the closest one (`ubuntu`).
2. One line in `lib/guestkit/registry.py` (`GUESTS`: its order is the order of listings, nothing else).
3. `python3 scripts/gen-guests.py`: docs/guests.md, lib/guestkit/guests.sh (what bash reads), bin/metacomputer's usage
   lines for the default guest and CODEOWNERS follow from the manifests.
4. A line in the CHANGELOG.

Its programs (each file in its folder that's executable, starts with `#!` or has a `__main__`: its setup, its finalize
step, its helpers in rootfs/, its snapshot program) also get a line each in tests/entrypoints.py and tests/acting.py,
like every program in the repository: what it takes and what it does to a computer are reviewed lines there, and
tests/test_help.py and tests/test_acting.py fail on a program that isn't listed.

The checks: `python3 tests/test_guests.py` (every folder's shape, the manifests and their parts, its bash only making
functions of its own, the generated files being current, the shared code reading the guest's words, and no guest named
in shared code), then the guest's own tests (its README says which).

A manifest's values reach generated shell, CODEOWNERS and the docs, so each is held to a whitelist of its own
(`lib/guestkit/manifests.py` check: a name, a version, a path in its folder, a status key, one line of printable
text...) and written quoted or escaped where it lands (`lib/gensafe.py`). `scripts/gen-guests.py` refuses a manifest
that fails, naming the guest and the field.

## Hooks

Shared code finds a guest's own behaviour by what its folder brings, never by its name:

- **bash** (`build.sh`, loaded by `scripts/lib.sh` `mc_gs_load` and run with `mc_gs_run HOOK`, with the calling
  script's variables): `fetch_image` (scripts/fetch-artifacts.sh: its image for a VM on this Mac), `lume_disk`
  (scripts/build-vm.sh: the new VM's disk), `lume_seed` (what its first boot is given, with the payload in it; a guest
  whose first boot takes no seed disk sets `BUILD_SEED=""`), `lume_progress` (one line: how far its setup got),
  `install_reach` (install.sh: its download site answers). Optional ones, run with `mc_gs_opt HOOK` only when the guest
  brings them: `fetch_dir` (first: its folder in .cache), `fetch_keys` (the keys its packages are signed by),
  `fetch_more` (anything else its builds take), `lume_create` (the VM itself, when the runner's plain `create` isn't the
  guest's way: an installer), `lume_first_login` (as root, once its admin's SSH answers), `lume_provision` (its setup
  started over SSH, for a guest whose first boot doesn't run it), `lume_done` (once the VM is finished, before its
  baseline).
- **Its part of the command** (`cli.sh`, sourced by bin/metacomputer: functions only, `gs_<name>_cli_HOOK`):
  `metacomputer <name> ...` for a computer that runs it (`cli_strict`, `cli_run`), what `vm create NAME --os <name>`
  adds to its settings (`cli_create_check`, `cli_after_build`), its live view (`cli_view`, when it isn't the VNC
  one), and what `vm delete` keeps of its own (`cli_delete_keeps`).
- **Python** (`guest.py`, loaded by `lib/guestkit/registry.py` hooks): `user_data(G, name, host_private, host_public,
  keys, bootstrap, firewall, egress, hostname, timezone)`, the first-boot data a VM a provider makes is given
  (lib/cloud/guest.py passes itself as G: `check_name`, `key_lists`, `MAX_USER_DATA`).
- **The snapshot** (`guest_inspect.py`): run in the guest (`python3 -I -`, standard library only), it prints the
  sections `metacomputer inspect` shows as JSON; here, `--render`, `--render-profiles` and `--json-out` show that
  JSON, escaped for the terminal.
- **The `--read-only` confinement** (`parts.read_only_confine`, optional): a program the Mac sends with every
  `metacomputer sh --read-only` run (lib/vm_shell.py `read_only_confine`), which the shell channel's VM half
  (lib/vm_shell_guest.py) writes beside the script and runs as `python3 -I PROGRAM --status-fd N -- bash --noprofile
  --norc SCRIPT ARGS`, never the script without it. Standard library only, at most 1 MB
  (`vm_shell_guest.MAX_CONFINE`). It confines the script before it starts and writes one line on the status
  descriptor: `ok ABI NETWORK` (NETWORK `web` or `none`) right before the script starts, or `fail STEP DETAIL` and
  exit code 97 when it can't (STEP one of the words the Mac has in `vm_shell.CONFINE_STEPS`; DETAIL is only the VM's
  diagnostics, `remote`, never the message). No line is a failure too. Once the script ends, it ends every process
  the run started within the VM half's grace (`vm_shell_guest.CONFINED_KILL_AFTER`) and writes `end clean`, `end kept`
  when its scratch folder couldn't all be removed in time, or `end left N` when some were still there (no end line is
  reported as unknown; the Mac says each but clean in its own words). The VM half starts it in a session of its own
  and stops it by its pid alone (SIGTERM, then SIGKILL after that grace): it ends the run's processes itself. A guest
  without one runs `--read-only` unconfined, and an agent's `--read-only` waits during a handoff there. Ubuntu's,
  `guests/ubuntu/read_only_confine.py`, says what it confines; its checks are in tests/test_guests.py and
  tests/live/read_only_confine_check.sh (on a running computer).
- **Words and checks** (`manifest.json`): what the build checks before it finishes and what it says while it waits
  (`health.build`, `desktop`), metacomputer status's rows, the hub's description of the computer, the event watcher's
  health report, the package names `EXTRA_PACKAGES` takes, and the command that says the guest's architecture.

Everything the guards decide stays shared and unchanged: the hub's guards, the vault, the handoff gate, the network
isolation (this Mac's gateway, a provider's rules), the secrets flow and the key lists every computer's SSH signs in
with.
