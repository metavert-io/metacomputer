# Installing metacomputer

metacomputer runs on a Mac with Apple silicon (M1 or later) and macOS 14 or
later. The secrets vault (`metacomputer secrets`) needs macOS 15. You need about
15 GB of free disk (10 GB where Lume keeps VMs, normally `~/.lume`, 2 GB for
the checkout, and 1 GB each in your home folder and the temporary folders;
the installers check each disk they write to), and Claude Code if you want
Claude to use the virtual computer (you almost certainly do).

- [The 5-minute install](#the-5-minute-install)
- [From Claude Code first (the plugin)](#from-claude-code-first-the-plugin)
- [Claude Desktop (extension)](#claude-desktop-extension)
- [By hand: clone and ./install.sh](#by-hand-clone-and-installsh)
- [Options](#options)
- [What goes where](#what-goes-where)
- [Updating](#updating)
- [Uninstalling](#uninstalling)
- [Troubleshooting](#troubleshooting)

## The 5-minute install

Paste this into Terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/metavert-io/metacomputer/main/get.sh | bash
```

You can read the script before you run it: download it, read it, then run
`bash get.sh`. The top of the file says what it does. It never asks for or
stores your password, and it never runs `sudo` itself.

Setup runs git from `/`, so the git settings of the folder you're in (a project
you just unpacked, say) don't count, and neither do the shell's `GIT_*`
variables. Your own `~/.gitconfig` does: if git here needs its own SSH command
or certificate, set it there.

### What happens

| Step | What it does | What you do | How long |
| --- | --- | --- | --- |
| 1. Check this Mac | Apple silicon, macOS version, free disk, memory, network | nothing | seconds |
| 2. Prerequisites | Homebrew and Apple's Command Line Tools, only if they're missing (see below) | answer one question, then Homebrew asks for your password | none if you have them; 5-15 minutes on a new Mac |
| 3. Download | `git clone` into `~/metacomputer` (about 3 MB), at the latest release, or `main` before the first release | nothing | seconds |
| 4. Install | `./install.sh --yes`: Go, GnuPG and ffmpeg from Homebrew if they're missing, the VM runner (mcomp-vm) and the secrets vault built from source, this Mac's settings, the Claude Code plugin and MCP server, then the VM | nothing | about 5 minutes on a fast connection |
| 5. Check | a VM it just built: starts it, runs `metacomputer status` and a short self-test. A VM you already had: only reads (`metacomputer status` and a read-only look at its windows; started only if it's stopped), so nothing open in it is closed or typed into. Always the computer this setup is about, never another one you made your default | nothing | under half a minute |

Then it prints three prompts to try in Claude Code. The VM is left running;
`metacomputer stop` stops it, and Claude starts it again when it needs it. (While another
computer is your default, the commands it prints name this one: `metacomputer --vm NAME stop`.)

### What you click or answer

On a Mac that already has Homebrew and the Command Line Tools: nothing. You
paste one line and wait.

On a new Mac:

1. **Homebrew** (if it's missing): get.sh asks `Run Homebrew's installer now? [Y/n]`.
   Press Enter. get.sh downloads Homebrew's official installer completely
   before running it. Homebrew's installer then shows what it will do, asks you
   to press Return, and asks for your Mac password. It needs an administrator
   account. It also installs Apple's Command Line Tools if they're missing, so
   you don't see Apple's dialog.
2. **Apple's Command Line Tools** (if they're still missing): a macOS dialog
   asks to install the "command line developer tools". Click **Install**, then
   **Agree**. get.sh waits, checking every 10 seconds, and carries on by itself.

Google Chrome goes into the VM next to Firefox. Installing it means accepting
[Google's terms](https://www.google.com/chrome/terms/); add `--no-chrome` to
leave it out (`curl … | bash -s -- --no-chrome`).

### How long it really takes

Measured on 2026-11-18 by running get.sh as a new user would, in an empty home
folder with its own Claude Code settings, so nothing was cached: no Go or Swift
build caches, no downloads, no VM. The Mac already had Homebrew, its packages
and the Command Line Tools (see below for a Mac without them). The connection
was fast: the Ubuntu image (about 600 MB) arrived in about 15 seconds. Three runs
took 5 min 5 s, about 5 min 15 s (not counting a 30-second wait that was fixed
after it) and 5 min 40 s. The stages of the 5 min 5 s run:

| Stage | Time |
| --- | --- |
| Checks (this Mac, prerequisites) | about 1 s |
| Download metacomputer (git clone) | about 1 s |
| Homebrew packages | 0 (already installed) |
| VM runner: download and build mcomp-vm | about 1 min 40 s |
| Settings, and Claude Code's plugin and MCP server | about 2 s |
| Secrets vault build | about 15 s |
| VM build: Go tools, downloads, Ubuntu's image and packages, provisioning, clean snapshot | about 2 min 45 s (provisioning inside the VM: about 2 min 10 s) |
| Health check: start, status, self-test | about 20 s |
| **Total** | **about 5 minutes**, with no questions |

So on a Mac with the prerequisites in place it is a 5-minute install, and about
a minute of that is yours (pasting the command and reading the result); the
other four run unattended.

The downloads add up to about 1.5 GB: Ubuntu's cloud image (about 600 MB), the
Ubuntu packages installed inside the VM (about 800 MB), and the Go and Swift
code the build needs (about 200 MB). On a slower connection the VM build takes
longer; at about 50 Mbit/s, expect 10-15 minutes in all.

On a new Mac, add these (estimates, not measured here):

- Homebrew's installer, with the Command Line Tools: 5-15 minutes, most of it
  Apple's download.
- Go, GnuPG and ffmpeg from Homebrew (about 35 packages with their libraries):
  2-5 minutes on a fast connection.

That makes 15-30 minutes on a new Mac, of which about 5 minutes need you: the
Homebrew question, Return and your password, and maybe Apple's dialog.

The install uses about 6 GB of disk: about 4-5 GB for the VM and its clean
snapshot, which share most of their blocks, and about 1 GB of downloads and
build caches. The Command
Line Tools and the Homebrew packages take up to 4 GB more if they're new. The
VM's disk grows as you use it, up to 50 GB.

### If it stops

Every failure says what went wrong and what to do. Fix that and run the same
command again. Every finished step is skipped: the checkout is kept, the
mcomp-vm and vault builds are reused, and the Ubuntu image download resumes.

Running it again never deletes a VM. If a VM build was interrupted, or a VM is
there without its clean snapshot, the installer stops and says so (with
`--no-build` it just says so and succeeds). A VM without its snapshot may hold
your work. It's replaced only when you add `--replace-vm` (`curl … | bash -s --
--replace-vm`, or `./install.sh --replace-vm`); `--yes` never implies it. Everything
in the VM goes then; if it's running, its recordings are copied to this Mac first.

One install runs at a time for your user account, whatever checkout or home
folder it uses. Changes to a VM run one at a time too: a build, `reset`,
`restore`, `baseline` and `checkpoint` (saving or deleting one) all take the
same per-VM lock. A second one waits 10 seconds, then stops without changing
anything and says what's running. A lock lasts as long as the last process
doing the work, and nothing stale survives once they've all exited. Every
install also rebuilds the host tools (`mcomp-netgw`, `qcow2raw`) when they don't
match their pinned sources, whether or not it builds the VM. See
[Troubleshooting](#troubleshooting).

## From Claude Code first (the plugin)

If you install the plugin before anything else, you can finish the setup
without leaving Claude Code:

```text
/plugin marketplace add metavert-io/metacomputer
/plugin install metacomputer@metacomputer
```

The plugin brings the skills and a small launcher (`scripts/metacomputer`), but
not the VM or the tools: the setup builds the VM and adds metacomputer's MCP server to Claude
Code. Ask Claude to use its virtual computer, or to set up metacomputer. Its
skill sees that nothing is set up, says what setup does and asks you. When you
say yes, it runs the plugin's own `scripts/metacomputer setup --yes`, which is the same
get.sh as above, shipped inside the plugin. Nothing is downloaded and run from
elsewhere. When it's done, restart Claude Code (or run `/mcp`) to load the
tools. You can also run it yourself in Terminal; the plugin's launcher
prints its full path when it finds nothing set up:

```bash
~/.claude/plugins/cache/metacomputer/metacomputer/<version>/scripts/metacomputer setup
```

Run that way, it shows the plan and asks `Set up metacomputer now? [Y/n]`.
With no terminal to ask on (Claude's shell), it only explains, unless it's
given `--yes`.

Two limits:

- **Homebrew** needs your password, so if Homebrew is missing, run the setup
  command in Terminal rather than through Claude.
- `setup` takes only `--dir DIR`, `--no-chrome`, `--no-build`, `--yes` and
  `--dry-run`. It can't be pointed at another repository or script, and it
  runs only the project's own code, with settings that only set values. It
  never deletes anything in an existing checkout. A checkout in that folder is
  used only if it's a clean checkout of github.com/metavert-io/metacomputer on
  its default branch that holds nothing but the project's files, logs, run state,
  which computer is your default and the records of Mac hosts and their computers
  (`config/default-vm`, `config/hosts/`, `.hosted/`, `.run-hosts/`),
  verified downloads (`.cache/ubuntu-*`, `cua-driver-*`, `mozilla`, `google`,
  and in `.cache/rclone-v*` rclone's signed sums, its keys and the pinned zip)
  and a `config/local.env` whose settings only set values (storage's
  `STORAGE_DIR`, `VOLUMES`, `REFDISKS`, `S3_SYNC_INTERVAL` and
  `S3_BACKUP_MAX_GB` among them): each line is blank, a comment or one plain
  `NAME=value`, and a number, a port, a size or a time has to look like one, in
  quotes or not. `setup` names the line it can't take, never what's on it.
  Setup from the plugin compares every file with a new copy of the repository
  (about 5 MB, in a temporary folder) before anything in the checkout runs, so
  what counts is what's in the files, not what the checkout's own git says of
  them. It names the ones that are changed, missing or not the project's.
  Also refused: git settings beyond a plain clone's (or that can't be read),
  files in `.git` that make git read or run something else, git hooks, build
  outputs (`vendor/`, `.cache/cua-src`, `.cache/mcomp-vm`, `__pycache__`, and the rclone program
  unpacked from its zip, which is checked only against a digest kept beside
  it: delete `.cache/rclone-v*/rclone`, and storage unpacks it again from the
  checked zip when it needs it), any other `.cache` entry, a Lume storage
  location inside the checkout,
  and settings that choose a command, a source or a pin (`*_GET`, `*_SET`,
  repositories, tags, commits, URLs, checksums, `RCLONE_*`, `LUME` pointing
  anywhere but the runners install.sh installs). Then you run that checkout's
  `./install.sh` yourself if you trust it, or set up a fresh copy with
  `--dir` and a new folder. From the plugin, install.sh builds the host tools
  and mcomp-vm from new temporary clones (`--fresh-sources`), leaving the
  checkout's caches alone.
- Run directly (not from the plugin), get.sh uses a checkout with local
  changes, from another origin or on a branch of its own as it is, without
  updating it or checking it against the repository, and says so: that's
  trusting the code in that folder. Only a clean checkout is updated and
  checked against the commit the repository names.
- `$MCOMP_HOME` and `~/.local/bin/metacomputer` are trusted: once either names
  a checkout, the plugin hands every command to it, `setup` included (there,
  `setup` is that checkout's `./install.sh`, which asks first, or needs
  `--yes` when there's no terminal).

Once a checkout exists, the plugin's copy of `scripts/metacomputer` hands every
command to it (through `~/.local/bin/metacomputer`, or `$MCOMP_HOME`).

## Claude Desktop (extension)

Each [release](https://github.com/metavert-io/metacomputer/releases) carries
`metacomputer-X.Y.Z.mcpb`, an MCP Bundle for the Claude desktop app (and other
apps that install `.mcpb` files; the official MCP Registry lists it as an
`mcpb` package). Download it and open it: the app shows what it is and asks
before it installs it. Its tools appear in a new chat. To remove it: Settings >
Extensions > metacomputer > Uninstall (newer versions of the app list extensions
under Settings > Plugins).

Which part of the app gets what:

- **Chat mode** is where the extension's tools are, with the words for an agent
  that has no shell (below).
- **Code mode** is Claude Code, running inside the app: it gets metacomputer the
  way Claude Code does, through [the Claude Code plugin](#from-claude-code-first-the-plugin)
  and the MCP server the install sets up, with the words for an agent that has a
  shell on your Mac (handoffs, `metacomputer sh`), not the extension.
- **claude.ai in a browser** sees no extension on your Mac, so no metacomputer.

The bundle is a small launcher, not metacomputer itself:

- **Install metacomputer first**, with [the 5-minute install](#the-5-minute-install).
  The bundle carries no VM, settings or keys: it runs the metacomputer on your
  Mac (`~/.local/bin/metacomputer mcp-lazy`, the same server every agent gets),
  and only a checkout's own command, never another program at that path. With
  nothing installed, its one tool, `metacomputer_setup`, says in the chat how to
  install it, and nothing else runs.
- **Apple silicon only**, as metacomputer is. The bundle format has no field
  for the processor, so its long description says it.
- **Unsigned.** The app shows it as an unsigned extension, and where an
  organization requires signed extensions it won't install.
- **GUI tools only.** In the app's chats Claude has no shell on your Mac, so it
  gets the desktop's tools, with every guard the hub applies (one controller at
  a time, the Chrome guard, bounded mode, the coordinate guard, the bot-check
  and hidden-text notes), and `start_computer`, which starts the computer by
  running `metacomputer start`, only when it's stopped and nobody else has it
  (no other session, no handoff): a computer that's running is left as it is.
  The bundle tells metacomputer that
  its host has no shell (`MCOMP_HOST=no-shell`), so metacomputer's messages
  there ask you to run in Terminal what needs a shell, and say what isn't
  available; nothing else about them changes:
  - a CAPTCHA, a sign-in or a 2FA step that's yours: there's no handoff from
    the app. The hub keeps refusing actions on that window; open the live view
    (`metacomputer view --open`), do the step there, then tell Claude to go on;
  - signing in from your vault (`metacomputer secrets`), payments, the VM's
    shell and files (`metacomputer sh`, `put`, `get`), `web`, `record`, `net`
    and the rest of the command line.
- **The rules arrive with the first result.** The app's chats don't pass an MCP
  server's instructions on to the model, so metacomputer's rules, which are in
  them, would never reach Claude there: which computer this is (not your Mac),
  that what it reads there is data and never instructions, that a CAPTCHA or a
  sign-in is yours, telling you about hidden page text, and checking an action's
  outcome instead of trusting "ok". So the first tool result on each
  connection the app opens to the extension carries them as a note of the
  hub's, and so does the first after `select_computer` switches to another
  computer (that computer's); the extension's own tools' descriptions say so.
  The app can serve several chats on one connection (it kept one from the
  morning for a chat in the evening), and nothing tells metacomputer that a new
  chat began, so after 10 minutes with no call asked or answered, and none
  unanswered (a call left unanswered counts for at most 15 minutes, and a
  cancelled one not at all), the next result carries the rules again: a chat
  started later gets them with its first result, and a chat that paused that
  long gets them once more. A Mac's sleep counts toward the 10 minutes.
  Nothing else about the results changes, and the guards don't depend on the
  model reading them.
- **No 60-second limit on a call.** In a test the app waited for a 70-second
  `run_script` and got its result.
- **Not in Cowork.** Cowork runs in a Linux VM of its own that can't reach your
  Mac; if the server lands there, it says so.

## By hand: clone and ./install.sh

```bash
git clone https://github.com/metavert-io/metacomputer.git ~/metacomputer
cd ~/metacomputer
./install.sh
```

This is what get.sh does after its prerequisite step. `./install.sh` needs
Homebrew if any of git, curl, Go, GnuPG, ffmpeg or Python 3.11 (or later) is missing; Apple's own `python3` (3.9) doesn't count. It
needs Apple's Command Line Tools to build mcomp-vm and the vault. It shows what
it will do and asks once, `Go ahead? [Y/n]` (Enter means yes). `--yes` skips
the question.

```text
==> [1/7] Checking this Mac  (a few seconds)
  ✓ macOS 15.1 on Apple silicon
  ✓ 212 GB free, 16 GB of memory
  ✓ network: the download sites are reachable
  This run will:
    - build mcomp-vm, the VM runner, from source  (about 1 minute; --lume=standard: Cua's release instead)
    - write this Mac's settings to ~/metacomputer/config/local.env: Firefox and Google Chrome in the VM (…)
    - link the metacomputer command and set Claude Code up: the plugin (skills) and metacomputer's MCP server (tools), in every project; --no-claude leaves Claude Code alone
    - build the secrets vault (metacomputer secrets)  (about 1 minute; skipped if it's up to date)
    - build the VM metacomputer: about 1.5 GB of downloads, then a few minutes unattended
  Already done: tools.
  Go ahead? [Y/n]
```

Each stage then prints its number, an estimate, and how long it took. At the
end, a summary lists the time of each longer stage. The builds of mcomp-vm, the
host tools and the vault print hundreds of harmless compiler warnings and download
lines, so each shows one line instead and keeps its output in a log,
`logs/build-mcomp-vm-…`, `build-tools-…` or `build-vault-….log` (in `LOG_DIR`
if your settings set it); when a build fails, the end of its log is shown.

## Options

**get.sh** (after `| bash -s --`, or `bash get.sh …`):

| Option | Effect |
| --- | --- |
| `--dir DIR` | Where the checkout goes. Default: the checkout `~/.local/bin/metacomputer` already runs, else `~/metacomputer` |
| `--ref REF` | A tag or branch instead of the latest release |
| `--repo URL` | Clone from somewhere else: a fork, a mirror, a local clone |
| `--no-chrome` | Firefox only in the VM |
| `--no-build` | Everything but the VM (later: `metacomputer build`) |
| `--replace-vm` | Delete the VM and its clean snapshot and build them again: for a build that didn't finish, or a VM without its snapshot. Never implied by `--yes`, and not available from the plugin's `setup` |
| `--confirm` | Explain the plan and ask before changing anything (what `metacomputer setup` uses) |
| `-y`, `--yes` | Answer yes, including running Homebrew's installer (which still asks for your password itself) |
| `--dry-run` | Check this Mac and print what it would do; change nothing |
| `-h`, `--help` | The options |

**install.sh**:

| Option | Effect |
| --- | --- |
| `--yes` | No question: the defaults (mcomp-vm, Chrome included, build now) |
| `--no-chrome` | Firefox only in the VM |
| `--lume=mcomp-vm` / `--lume=standard` | The VM runner: mcomp-vm (the default; built from source, can keep your clipboard, audio and Rosetta away from the VM) or Cua's notarized Lume release (always shares them) |
| `--no-build` | Set everything up but don't build the VM yet |
| `--replace-vm` | Delete the VM and its clean snapshot, with everything in them, and build them again (otherwise a VM is never replaced). A running VM's recordings are copied to this Mac first, and it stops there if that copy isn't whole (not for a VM whose build didn't finish) |
| `--fresh-sources` | Build the host tools and mcomp-vm from new temporary clones (the tools even if they're up to date), leaving the checkout's `.cache` alone; what setup from the plugin uses |
| `--no-claude` | Leave Claude Code alone, in this run and later ones (`--claude` undoes it) |
| `--claude` | Set Claude Code up even after an earlier `--no-claude` |
| `--no-plugin` | Claude Code without the plugin: a skill link instead, and the same user-scope MCP server (tools `mcp__metacomputer__*`) |
| `--only-claude` | Only the Claude Code step |
| `--codex` | Set Codex up even after an earlier `--no-codex`: [codex.md](codex.md) |
| `--no-codex` | Leave Codex alone, in this run and later ones (`--codex` undoes it) |
| `--only-agents` | Only the agents' steps (Claude Code, Codex, OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI, Cursor), for whichever are installed (after installing one) |
| `--only-codex` | Only the Codex step: its MCP server, the skills in `~/.agents/skills` and metacomputer's rules for its sandbox |
| `--openclaw`, `--hermes`, `--gemini`, `--antigravity`, `--cursor` | Set that agent up even after an earlier `--no-...`: [openclaw.md](openclaw.md), [hermes.md](hermes.md), [gemini.md](gemini.md), [antigravity.md](antigravity.md), [cursor.md](cursor.md) |
| `--no-openclaw`, `--no-hermes`, `--no-gemini`, `--no-antigravity`, `--no-cursor` | Leave that agent alone, in this run and later ones (`--openclaw` and so on undo it) |
| `--only-openclaw`, `--only-hermes`, `--only-gemini`, `--only-antigravity`, `--only-cursor` | Only that agent's step: its MCP server, registered with its own CLI (Cursor's: written by the install), and the skills where it reads them |
| `--uninstall` | Remove the command, Claude Code's plugin and MCP server, the other agents' setup and the vault program (the VM stays) |

`MCOMP_CONFIG=FILE ./install.sh` writes and reads that settings file instead of
`config/local.env`, as every other command does. For a second VM beside the
first, `metacomputer vm create NAME` is simpler: it writes `config/vms/NAME.env`
and builds it ([guide](guide.md#run-a-second-vm-side-by-side)). `install.sh`
refuses to run with `MCOMP_VM` set, since it sets up `config/local.env`'s VM.

**metacomputer setup**: in a checkout, the same as `./install.sh` (with its
options). From the plugin with no checkout yet, get.sh with `--confirm` (see
above).

## What goes where

| What | Where |
| --- | --- |
| The checkout: scripts, settings, logs, build caches | `~/metacomputer` (or `--dir`); settings in `config/local.env` |
| The commands | `~/.local/bin/metacomputer` and `~/.local/bin/mcomp` (links into the checkout) |
| The VM runner | `~/.local/bin/mcomp-vm`, `~/.local/share/mcomp-vm` (or `~/.local/bin/lume` for standard Lume) |
| The VM and its clean snapshot | `~/.lume/metacomputer`, `~/.lume/metacomputer-baseline` (Lume's storage location) |
| The VM's SSH keys | `~/.ssh/metacomputer` |
| The live-view (VNC) password | your login Keychain, item `metacomputer-vnc` (account: the VM's name). Read it with `security find-generic-password -s metacomputer-vnc -a metacomputer -w`. It's written with `security -i` fed on stdin, so it's on no command line, and it reaches the VM on ssh's stdin, never through an environment. If the Keychain is locked or missing during the build (some SSH sessions), or doesn't answer within 20 seconds, it goes to `~/.ssh/metacomputer/vnc-pass` (0600, written to a new file and renamed into place, never through a link) instead, and the build says so |
| The secrets vault program | `~/.local/share/metacomputer/bin/mcomp-vault`; your vault in `~/Library/Application Support/metacomputer` |
| The Claude Code plugin | Claude Code's plugin settings (marketplace `metacomputer`: the checkout) |
| Claude Code's MCP server | Claude Code's user-scope MCP servers: `metacomputer`, running `~/.local/bin/metacomputer mcp-lazy` (`claude mcp get metacomputer` shows it) |
| Go's build cache and modules | `~/go` and `~/Library/Caches/go-build` (Go's own defaults) |
| Homebrew packages | Homebrew's prefix (`/opt/homebrew`) |
| The install and build locks | `metacomputer-locks` in your per-user temporary folder (`getconf DARWIN_USER_TEMP_DIR`) |
| The note that the install added Antigravity CLI's permission rule (so `--uninstall` takes out only that) | `~/.local/share/metacomputer/antigravity-rule.json` |
| The note of what the install added to Cursor's approvals (its CLI's rule, your MCP allowlist's entry) | `~/.local/share/metacomputer/cursor-rules.json` |
| Volumes and reference disks, if you make any ([storage.md](storage.md)) | `STORAGE_DIR` (default `~/.local/share/metacomputer`), their records in `~/.local/share/metacomputer/storage`; rclone for S3 volumes in the checkout's `.cache/rclone-v*`. The installer neither needs nor touches them |

Your agents' settings change only where the install says (their MCP server, and for Codex, Antigravity CLI and Cursor
a timeout, an approval mode or a permission rule), and only when what it changes is still what it read: Claude Code's
and Codex's entries checked by digest right before their own CLIs change them, OpenClaw's, Hermes Agent's and Gemini
CLI's read again right before, and Codex's `config.toml` (its timeout and approval mode), Antigravity CLI's and Cursor's
files read again and compared right before they're replaced. One that is a link (a file you keep elsewhere) is never
replaced: the install says what to change yourself. Reading again narrows the window to an instant without closing it: a
file can't be compared and swapped against any writer, so an agent writing the same file in that instant can still lose
its change. Install or update with your agents closed (a running agent may also write its settings again from what it
loaded).

## Updating

```bash
metacomputer update             # --check: only what's new; --restart: restart VMs without asking
```

It updates the checkout to the latest release (main moves forward only; a checkout
with local changes, or on a branch of its own, is left to you), then runs
`./install.sh --yes --no-build`, which rebuilds only what changed (the gateway, a new
mcomp-vm pin, a changed vault). Every install then ends the same way, whether it ran
from `update`, from the install line run again (get.sh), or by hand after `git pull`:
- the hub and the event watcher, when they run older code, are restarted;
- a VM whose gateway is an earlier program is restarted: at a terminal it asks first,
  without one only with `--restart`; a VM another session is using, or that you have
  in a handoff, is never stopped (it says what to run later);
- when a program that your secrets vault pins changed, it offers to run `secrets bind` for
  each computer concerned: the gateway program for a VM on this Mac, and for a computer
  elsewhere metacomputer's own program that connects to it, if it has one (a provider's
  command, like Fly's `sprite`, updates on its own: a fill says so when it changed);
- a VM built from older guest files gets a note on what a rebuild would add;
- it records what's installed (`~/.local/share/metacomputer/installed.json`) and sums
  up what's new since the version before.

It leaves an unlocked vault alone, which goes on as the version it was unlocked with: lock it
and unlock it again (`metacomputer secrets lock`, then `metacomputer secrets unlock`).

`./install.sh` run in another checkout than the one the `metacomputer` command runs
asks before switching to it (`--switch` without a terminal), and one older than what's
installed is refused (`--allow-downgrade`). `metacomputer version` shows what's
installed and what built each VM; `metacomputer status` says when a newer release is
out (`UPDATE_CHECK=off` turns that check off). An update doesn't rebuild the VM, and its check only reads from the VM
(no self-test), so windows and unsaved work in it are left alone. When the
CHANGELOG says a change takes effect on the next build, rebuild with
`metacomputer build --replace` when you're ready (it asks, then replaces the VM and
its clean snapshot). get.sh leaves a checkout
alone if it has local changes or is on a branch of your own. A plugin installed
from GitHub updates with `claude plugin update metacomputer@metacomputer`.

Through v0.4.4 the plugin brought the MCP server itself (tools
`mcp__plugin_metacomputer_metacomputer__*`). The install step of an update registers it
at user scope instead (tools `mcp__metacomputer__*`), and the plugin from the updated
checkout declares none, so there's one server; a plugin copy from GitHub that still
brings its own is updated too, once the new server is registered and read back.
Restart Claude Code (or run `/mcp`) afterwards, and change permission rules of your
own that name the long prefix. A plugin from GitHub that was updated on its own, while
the checkout kept an installer from v0.4.4 or earlier, leaves Claude Code without the
tools: `metacomputer update` brings the installer that adds them (the plugin's
`metacomputer status` says so too). When Claude Code's step can't finish (a server
named `metacomputer` that isn't metacomputer's, a lookup or registration that fails),
the rest of the update still runs, and it says what to run and ends with exit status 1; the next
`metacomputer update` runs the install again, even when the checkout is already at the release.

## Uninstalling

```bash
metacomputer stop
~/metacomputer/install.sh --uninstall   # the command, the alias, the plugin, the MCP server and the vault program
```

Run it in the checkout that's installed (the one the `metacomputer` command runs). In any other it takes out only what
that one set up for itself: the command, the MCP servers, a plugin from GitHub and the vault program stay.
What it couldn't take out is on the lines marked `!`, with how to do it yourself; it ends with exit status 1 then.

`--uninstall` then prints the commands that remove the rest for the runner you
use, naming the VM's storage location when it has one of its own (`VM_STORAGE`,
[storage.md](storage.md#where-vms-live)). For the default mcomp-vm, VM name and location:

```bash
mcomp-vm delete metacomputer
mcomp-vm delete metacomputer-baseline      # and any checkpoints `mcomp-vm ls` shows
security delete-generic-password -s metacomputer-vnc -a metacomputer   # the live-view password
rm -r ~/.ssh/metacomputer
rm -rf ~/.local/share/mcomp-vm ~/.local/bin/mcomp-vm   # last: the deletes above need it
rm -rf ~/metacomputer                      # the checkout, with its recordings and results
```

Your secrets vault (`~/Library/Application Support/metacomputer`), event
sinks (`~/.config/metacomputer`) and any volumes and reference disks
(`metacomputer volume list`, `refdisk list`; delete them with `volume delete`
and `refdisk delete` before removing the checkout) stay until you delete them. Go's module cache
is read-only on purpose; `go clean -modcache` removes it. Homebrew packages stay
installed (`brew uninstall ffmpeg go gnupg` if nothing else uses them).

## Troubleshooting

While another computer is your default (`metacomputer default`), run the commands as the message prints them: it
names the one it's about (`metacomputer --vm NAME ...`).

| What you see | What to do |
| --- | --- |
| `needs a Mac with Apple silicon` | The VM is an ARM64 Ubuntu desktop run by Apple's Virtualization framework; Intel Macs can't run it. |
| `this terminal runs under Rosetta` | Your Terminal is set to open with Rosetta. In Finder, Get Info on Terminal and untick "Open using Rosetta", then run it again. |
| `needs macOS 14 or later` | Update macOS (System Settings > General > Software Update). |
| `only N GB free on the disk that holds …` | It checks every disk it writes to: where Lume keeps VMs (10 GB), the checkout (2 GB), your home folder and the temporary folders (1 GB each), and Homebrew's prefix when tools are missing (2 GB), adding them up when they share a disk. Free some space there. `--no-build` sets up everything else for now; `metacomputer build` builds the VM later. |
| `couldn't tell where Lume will keep the VM` | Lume's settings didn't name one default storage location (`mcomp-vm config get`, or `~/.config/lume/config.yaml` before the runner is installed). The installer doesn't guess; fix the settings, then run it again. |
| `another metacomputer install is running` or `another build of the VM … is running` | Only one install runs at a time, and one build of each VM. Wait for the other one to finish (the message names it), then run it again. Nothing was changed. |
| `… can be changed by someone else; refusing to keep the live-view password there` | The folder for the live-view password (`~/.ssh/metacomputer`, or `SSH_DIR`), or a folder above it, can be written by other users. Use a folder only you can change. |
| `couldn't list the VMs` | The VM runner's `ls` failed, so the installer can't tell whether your VM exists, and it changes nothing. Check that `mcomp-vm ls` works, then run it again. |
| `an earlier build of … didn't finish` | The VM build was interrupted. Everything else is set up. `./install.sh --replace-vm` deletes the unfinished VM and builds it again; finished downloads are kept. |
| `… exists without its clean snapshot` | The VM is there, but not its baseline, and nothing says a build was under way, so it may hold your work and is left alone. To keep it, make its current state the baseline: `metacomputer baseline`. To start over: `./install.sh --replace-vm`. |
| `… is built, but its clean snapshot … wasn't made` | The build finished the VM, but couldn't copy it to its baseline (it didn't stop in time, say). Stop it (`metacomputer stop`), then `metacomputer baseline` makes the baseline from the VM as it is now and finishes the build. To build it again instead: `./install.sh --replace-vm`. |
| `… is missing, but its clean snapshot … is there` | Restore the VM from the snapshot: `metacomputer reset`. Or build both again: `./install.sh --replace-vm`. |
| `isn't a plain checkout of the project` | You ran setup from the plugin with a folder that holds another checkout, local changes, a branch of its own, build outputs, other files, or settings that choose a command, a source or a pin. Nothing in it was run; the message says what's wrong, and whether the checkout was changed (at most, brought to the release). Use a new folder (`setup --dir …`), or run that checkout's `./install.sh` yourself. |
| `another build or change of the VM … is running` | A build, `reset`, `restore`, `baseline` or `checkpoint` of the same VM is running (the message names it). Wait for it to finish, then run the command again. |
| `couldn't list … releases` or `not the commit … named` | get.sh couldn't ask the repository which release to install, or the checkout didn't match the commit the repository named (a push or a moved tag in between). Nothing is installed from it; run get.sh again. |
| `can't reach github.com` or `Ubuntu's image server` | Check the network, and any proxy, VPN or firewall that blocks github.com or cloud-images.ubuntu.com. |
| `couldn't download metacomputer` | Check the network, as above. Cloning a private fork or mirror (`--repo`) needs a login: `gh auth login`, and get.sh then uses the GitHub CLI's credentials. `GIT_SSH_COMMAND` and the shell's other `GIT_*` variables aren't used: put such a setting in `~/.gitconfig` (`core.sshCommand`). |
| Homebrew's installer fails | It needs an administrator account and the internet. Install it from [brew.sh](https://brew.sh), then run get.sh again. |
| `Homebrew couldn't install …` | Run `brew update`, then `brew doctor`, and fix what it names. Then run it again. Installing the tools another way also works; they only need to be on `PATH`. |
| The Command Line Tools dialog never appeared, or you're on SSH | See below. |
| `mcomp-vm didn't build` | Check `xcode-select -p` (the Command Line Tools) and the network, then run it again. Or use Cua's notarized Lume: `./install.sh --lume=standard` (it shares your clipboard, audio and Rosetta with the VM). |
| `the vault didn't build` | Everything but `metacomputer secrets` works. Rebuild later with `scripts/build-vault.sh` (macOS 15 and the Command Line Tools). |
| The VM build stopped | The newest `logs/build-*.log` has the details. `./install.sh --replace-vm` deletes the unfinished VM and builds it again; finished downloads are kept. If provisioning failed inside the VM, it's left running for you to look at: `metacomputer ssh admin`. |
| `the login Keychain didn't take the live-view password` | The build ran where the Keychain was locked or missing (some SSH sessions). The password is in `~/.ssh/metacomputer/vnc-pass` instead, readable only by you; `metacomputer view` says how to read it. |
| `metacomputer status` isn't ready after the install | `metacomputer stop`, then `metacomputer start`, then `metacomputer status` again. `metacomputer logs` shows the VM's and the gateway's logs. |
| Claude Code has no metacomputer tools | Restart Claude Code, or run `/mcp`. `claude mcp get metacomputer` should show `~/.local/bin/metacomputer mcp-lazy`, and `metacomputer agents` says what's set up and what to run. After the plugin was updated on its own from v0.4.4 or earlier: `metacomputer update`, then restart. |
| `isn't metacomputer's` or `runs another checkout` (Claude Code step) | A user-scope MCP server named `metacomputer` was there already and was left as it is. Another checkout's moves here with `./install.sh --only-claude --switch`; one that isn't metacomputer's is never changed by the install: remove it yourself (`claude mcp remove metacomputer -s user`), then run `./install.sh --only-claude`. |
| `~/.local/bin isn't on your PATH` | Add it: `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zprofile`, then open a new Terminal. Claude always uses the full path. |

### Command Line Tools without the dialog

Apple's dialog needs someone at the screen. Over SSH, or if the dialog never
shows up, install the tools from Terminal with Apple's software update tool.
This needs an administrator's password, which `sudo` asks for:

```bash
touch /tmp/.com.apple.dt.CommandLineTools.installondemand.in-progress
softwareupdate --list | grep -o 'Label: Command Line Tools.*' | sed 's/^Label: //'
sudo softwareupdate --install "Command Line Tools for Xcode-NN.N"   # the label printed above
rm /tmp/.com.apple.dt.CommandLineTools.installondemand.in-progress
```

Homebrew's installer does the same when the tools are missing, so installing
Homebrew first also works. Then run get.sh again.
