# macOS computers

A macOS computer is a macOS virtual machine on this Mac (or on another Mac of yours that keeps VMs for this one:
[hosts.md](hosts.md), such as an EC2 Mac that metacomputer rents in your AWS account: [aws.md](aws.md#macos-an-ec2-mac-host),
not yet tested live) that your agent drives the way it drives an Ubuntu one:
through Cua Driver inside the VM, with every hub guard, on the same isolated network. It's for developing and testing
on macOS: your apps and installers, sites in Safari, documents in TextEdit, scripts.

```bash
metacomputer vm create mymac --os macos        # build it (at a terminal it asks two questions), then approve it
metacomputer --vm mymac macos approve           # the owner's three approvals, if you left them for later
metacomputer --vm mymac macos baseline          # keep the approvals in its baseline (approve does this), if you stopped before it
                                                #   (at your terminal; the one-time approval account goes first)
metacomputer --vm mymac start | stop | status | view --open | sh -c 'sw_vers' | put FILE | get PATH
```

You're responsible for having the right to run each operating system you use, macOS included: see the metavert.io
[Terms of Service](https://www.metavert.io/terms-of-service), §9.5.

On this page: [what you need](#what-you-need), [what a build sets up](#what-a-build-sets-up),
[the three approvals](#the-three-approvals), [setup help](#setup-help-and-what-it-trades),
[driving it](#driving-it), [the live view](#the-live-view), [a second macOS VM](#a-second-macos-vm),
[the admin account and updates](#the-admin-account-d9-and-macos-updates),
[if your organisation runs MDM](#if-your-organisation-runs-mdm), [what isn't supported yet](#what-isnt-supported-yet).

## What you need

- **An Apple-silicon Mac.** macOS allows **at most 2 macOS VMs running on a Mac at once** (whoever's they are);
  `metacomputer start` says so before it tries a third, and `vm create --from` before it copies anything.
- **mcomp-vm 0.7.2-mcomp.3 or later** (`./install.sh` installs it): it installs macOS with no network device and can
  set it up without ever booting it on NAT. The live view for your other devices, and approvals from a controlling Mac
  ([hosts.md](hosts.md)), need **0.7.2-mcomp.4 or later**: with an older runner the VM runs without that live view.
- **Disk, the first time:** about 26 GB for Apple's restore image, kept in `~/.local/share/metacomputer/ipsw`
  (`MACOS_IPSW_DIR`) for later builds: about 20 minutes at 20 MB/s. Then about 10 minutes to build.
- **Running:** a VM with 8 GB of memory takes about 10.4 GB of this Mac's memory; it uses about 31 GB of disk (80 GB
  sparse). Its baseline and its copies are APFS clones, nearly free until they differ.
- **Your screen, once:** the approvals happen in the VM's own window on this Mac's screen (in person, or through your
  remote desktop to it, such as Screen Sharing or Jump Desktop). A VM on a Mac host is approved from this Mac instead,
  through its live view ([hosts.md](hosts.md), "macOS on a host"; not yet tested live end to end).

## What a build sets up

- **The install:** from Apple's restore image (`MACOS_IPSW=pinned`: 27.2.1, checked against its SHA-256; or `latest`,
  the newest this Mac supports, not pinned), with no network device. The VM is stored with network "none", so a run
  that doesn't name this Mac's gateway is refused: it never falls back to NAT. Every boot is on the gateway, like an
  Ubuntu VM's: no LAN, tailnet or Mac services, the same egress rules and allowlists (`metacomputer net`).
- **The accounts:**
  - `cua`: the everyday user your agent works as, a standard user (no admin rights, no sudo), logged in automatically;
  - `lume`: the setup admin (mcomp-vm makes it). It's macOS's SecureToken holder and Volume Owner, so it's **kept**,
    reachable by SSH key only, with a short typeable password (four words and two digits) in your login Keychain
    (item `metacomputer-macos-admin`, account the VM's name), never shown. Without its password it may run only
    `metacomputer-admin` (power off, restart, status, logs). The build uses its full sudo, then narrows it. `vm delete`
    keeps that Keychain item, as it keeps the VM's SSH keys, and says how to remove it.
- **SSH:** key only, from root-owned key lists outside the homes (`/etc/ssh/metacomputer-keys/`), with the host key made
  on this Mac, placed before the first boot and pinned from the first connection; both accounts in `com.apple.access_ssh`.
- **Cua Driver** 0.53.0's macOS build (CuaDriver.app, Developer ID "Cua AI, Inc.", notarized), pinned by its SHA-256,
  with its telemetry and its own update check off.
- **A standalone Python** (python-build-standalone, pinned) in `/opt/metacomputer/python`, for metacomputer's own
  helpers (`sh`, `put`, `inspect`): macOS's own `python3` asks to install Apple's developer tools.
- **Marked as virtual:** an orange VIRTUAL COMPUTER in the menu bar and a generated desktop picture with the VM's name,
  so a screenshot is never taken for your Mac (macOS shows its "App Background Activity" notice for it once).
- **Quiet:** Software Update makes no checks, downloads or installs of its own (its settings off, and Apple's update
  catalog's names pointed nowhere in the guest's `/etc/hosts`); Setup Assistant's panes after the first login are
  skipped for `cua` through local managed settings in its account (no Apple Account: none is ever signed in), desktop
  widgets are off, no screen lock or sleep, Spotlight indexing off. One pane can't be skipped without device
  management: macOS 27's **Safety Settings**, asked once of every new account. You answer it in the approval sitting
  (`macos approve` says so), and the baseline keeps it answered.
- **A guest firewall:** a pf anchor in the guest, a second layer behind the gateway: private ranges, link-local (cloud
  metadata), CGNAT (tailnets), multicast and IPv6 refused, nothing in but SSH.

## The three approvals

macOS lets only a person grant an app the right to control the screen. Cua Driver needs three, once per VM (or once per
Mac: see [a second macOS VM](#a-second-macos-vm)):

1. **Accessibility** (System Settings > Privacy & Security > Accessibility): turn on CuaDriver.
2. **Screen & System Audio Recording** (the same pane): turn on CuaDriver.
3. **Direct screen capture:** once the other two are on, Cua Driver takes a test screenshot. macOS allows it (Screen
   Recording is on), records the approval, and then shows a notice: "CuaDriver is requesting to bypass the system
   private window picker and directly access your screen and audio." Click **Allow**. Its other button, Open System
   Settings, only opens Screen Recording's pane: it doesn't take the approval back. Turning CuaDriver off there does.

The first two ask for an administrator: the name `lume`, and its password, which metacomputer types for you (setup
help, below). `metacomputer --vm NAME macos approve` walks you through them at your terminal on the Mac's screen:

- it holds the computer for you until it ends: no agent's call reaches it, reads included (its hub stays stopped,
  and an agent's `sh`, `call` and the rest wait), so nothing can read the clipboard the setup shares or move the
  focus your password is typed into;
- it restarts the VM with its window on this Mac's screen, with the setup help on;
- it opens System Settings in the VM at the right pane (navigation only: you turn each switch on);
- when macOS's password box is open (your click opened it), press Return at your terminal: it types the password;
- it ticks each approval as Cua Driver's own check reports it, and starts Cua Driver's own guide for the third;
- once all three are on, it says so in the VM's window (a notice you only close) and at your terminal, and waits: press
  Return at your terminal when you're done in the window. Then it closes the window, takes the baseline (so a reset
  never asks again), turns the setup help off and starts the VM the usual way. (`q` and Return there stops before the
  baseline; the approvals stay on, and `macos approve` takes it later.)

Stop earlier whenever you like (`q` and Return, Ctrl-C, or close the terminal): it shuts the VM down first, so the
typing channel and the shared clipboard are gone before an agent can reach the computer again. The VM stays off
(`metacomputer --vm NAME start`); switches you've already turned on stay on, and `macos approve` goes on from there. If
the VM can't be shut down it stays held for you, and the command says so: `metacomputer --vm NAME stop --force` ends it.

From an agent, `macos approve` opens a handoff (`metacomputer handoff`) that asks you to run it in your terminal, and
waits for it. `metacomputer --vm NAME macos consents` shows the three as Cua Driver sees them. macOS may show its
notice again on a schedule of its own. If Cua Driver then refuses screenshots (`direct_capture_consent_required`), the
hub tells the agent to run `macos approve`, which hands you the VM.

`vm create --os macos` runs the approval step right after the build when you're at your terminal; an agent's (or
`--approve later`) says the command instead.

## Setup help, and what it trades

Paste into the VM doesn't work on a computer (clipboard sharing is off, on purpose), so two helps are on by default for
the approvals, and end with them:

- **type:** metacomputer types the setup admin's password into the VM's window, when you press Return at your own
  terminal. It goes through mcomp-vm's typing channel, an owner-only socket a setup run alone has. macOS can't tell its
  keystrokes from a real keyboard's, which is why it exists only during the setup, is never an MCP tool or offered to an
  agent, and types only letters, digits and hyphens on your cue.
- **paste:** the setup run shares your clipboard with the VM, so you can paste into its window. Anything in the VM could
  read what you copy meanwhile, and put text on your clipboard: after the setup it's off again, as on every computer
  (`--after-setup keep` keeps it: `SHARE_CLIPBOARD=on` in the VM's settings).
- **none** (`--setup-help none`): neither. A one-time approval account (an administrator with a real login shell and a
  short password shown only at your terminal) stands in for the setup admin, and is removed before the baseline: macOS
  refuses to delete accounts over SSH, so `macos approve` takes you to Users & Groups to delete it (if you don't, it's
  disabled, out of the admin group and without a shell). Leaving `macos approve` early disables it right away; the next
  one uses it again, with a new password, if a switch still needs an administrator. A `macos approve` that was killed
  outright leaves it on until the next one ends, or `macos baseline`.

At a terminal `vm create --os macos` asks once; agents and scripts pass `--setup-help type,paste|type|paste|none` and
`--after-setup off|keep` (the defaults: `type,paste` and `off`), and are never asked.

## Driving it

The hub, its guards and the MCP tools are the same as on an Ubuntu computer. The agent's notes for macOS are the
skill's [MACOS-DESKTOP.md](../skills/metacomputer/MACOS-DESKTOP.md); in short:

- `health_report` says the computer runs macOS (the hub's note), and the skill follows macOS's notes;
- an app's menus are disabled while it's in the background: `bring_to_front` first, then `invoke_menu`;
- Safari and TextEdit are driven by element tokens (`set_value` on Safari's address field, then Return); Safari is
  human mode only (the driver's page tools are Chromium's), and the hub paces it as it does Firefox;
- keys are Cmd's (`hotkey ["cmd","s"]`), and macOS's command-line tools are BSD's (`ls -lT`, `textutil`);
- Cua Driver ends only the apps it launched (`kill_app` refuses others, Finder among them);
- just after Cua Driver starts, its permission gate refuses with `permissions_pending`: the hub calls a read once
  more 8 s later; an action isn't sent again (its refusal comes back with the hub's note: call it again yourself);
- sign-ins are yours to do (a handoff): the vault's fills aren't on macOS computers yet.

Recordings: Cua Driver's own (`start_recording`, ScreenCaptureKit under its consent), copied to this Mac with
`metacomputer recordings --sync` or `get`. `metacomputer record` (the desktop recorder: `start`, `stop`, `status`) isn't
on macOS yet.

## The live view

Two, both of the VM's own display:

- **Its window on this Mac's screen** (mcomp-vm's native display: no network listener, the VM's own keyboard and
  pointer, the sharing flags honoured). `metacomputer --vm NAME view --open` opens it: a VM running without it restarts
  with it (its apps close; at your terminal it asks first). The approvals here happen in it.
- **Its loopback live view, for your other devices** (mcomp-vm 0.7.2-mcomp.4 or later): the VM's runner serves its
  display on this Mac's `127.0.0.1:VNC_PORT` only, with the live-view password, at every start (headless too; nothing
  in the VM listens). `metacomputer --vm NAME view --print` says how to reach it (an SSH tunnel from another device,
  the password's place), `view --tailnet` prints the command that would publish it to your tailnet (yours to run),
  `view --remember` saves its password for Screen Sharing. The runner checks on each start that Apple's VNC server
  still binds 127.0.0.1 only; when it can't (an older runner, the port taken, an Apple change), the VM runs without
  this live view and says so. It's Virtualization.framework's own VNC server, a private Apple class, held to loopback
  by mcomp-vm behind its own front door, which does the VNC handshake itself and lets only a viewer with the password
  reach Apple's server (SECURITY.md, "A macOS computer's live view"). A viewer that can't handle a change of the
  desktop's size may drop; the VM doesn't.

A VM on a Mac host has only the second, relayed to this Mac by the host's agent: `view --open` there opens it in Screen
Sharing here ([hosts.md](hosts.md)). The live view on this Mac was tested live on a macOS VM; the relay from a Mac host
isn't yet.

An agent's handoff on a macOS computer (`metacomputer handoff`) says this: the VM's own window on this Mac's screen,
`view --open` in Terminal there. `macos approve` from an agent hands over with its own steps instead: run it in Terminal
on the Mac's screen, and it ends the handoff itself once the three are on. Neither makes an input reset: the driver's
input leaves nothing behind on macOS.

## A second macOS VM

The approvals live on the VM's disk, so a VM copied from an approved baseline arrives approved:

```bash
metacomputer vm create mymac2 --os macos --from mymac      # no build, no clicks
```

It's an APFS clone of `mymac`'s baseline (nearly no disk until they differ), made itself: new SSH keys and host key put
in place by the source's admin, its marking renamed, then restarted and its three consents checked with Cua Driver's own
check (asked again for up to a minute while the driver starts in the copy, each ask at most 15 s; a no for all three is
its answer) before its own baseline is taken. Its setup admin's password is the source's (in its own Keychain item
too). The source must have been approved here (`macos approve` leaves a mark). macOS's limit of two running counts the
copy. When a step fails or you stop the command (Ctrl-C, closing the terminal), it turns the copy off, which answers to
the source's keys until its own are in place; `metacomputer vm delete` removes it. When something else cut it short (this
Mac's power, `kill -9`), stop the copy yourself if it runs: `metacomputer --vm mymac2 stop --force`.

A Cua Driver update is a new app with the same signature (Developer ID team YCK386LBJ7, `com.trycua.driver`): macOS
keys the consents to that signature, so a signed update keeps them; an unsigned or differently signed build would need
them again.

## The admin account (D9) and macOS updates

The setup admin stays, key-only, because it's the VM's SecureToken holder and Volume Owner: without it a VM couldn't be
administered at all (no FileVault, no new token users, no macOS updates on Apple silicon). Automatic updates stay off.
New macOS versions are a rebuild from a newer restore image (`MACOS_IPSW_*`), with the approvals once more. An in-place
update through the admin (`softwareupdate` with its password from your Keychain, after a checkpoint) is possible and
may come later; Cua Driver's approvals are keyed to its code signature, so they should survive it.

## If your organisation runs MDM

metacomputer has no managed mode of its own: an MDM needs your own Apple push certificate and server, which an
organisation that manages Macs already has. If yours does, enrol the macOS VMs as you enrol any Mac:

1. **Enrol** each VM the way your MDM takes a Mac by hand, with user-approved enrolment (Automated Device Enrollment
   doesn't apply to virtual machines): put your enrolment profile in the VM (`metacomputer --vm NAME put FILE`), open
   the VM's window (`view --open`), open the profile there and approve it in System Settings (General > Device
   Management), with the setup admin's name, `lume`, and its password (in your login Keychain as
   `metacomputer-macos-admin`; typeable by design). The VM reaches your MDM through this Mac's gateway, so it has to be
   one the internet reaches: the gateway refuses private ranges, so an MDM on your own network isn't reachable from it.
2. **Push a profile** for Cua Driver. The sample, [guests/macos/mdm/cua-driver.mobileconfig](../guests/macos/mdm/cua-driver.mobileconfig),
   sets:
   - **Accessibility** for Cua Driver, pre-approved (a privacy preferences, PPPC, payload: `com.trycua.driver`, its code
     requirement naming the Developer ID team YCK386LBJ7), so nobody clicks that switch;
   - **Screen & System Audio Recording** as `AllowStandardUserToSetSystemService`: macOS lets no profile turn screen
     recording on, so a person still turns it on once, but `cua` (a standard user) may, with no administrator password;
   - **`forceBypassScreenCaptureAlert`** (a restriction, macOS 15.1 and later): macOS's recurring screen-capture
     notice skipped;
   - **Setup Assistant's panes** after a login skipped (`com.apple.SetupAssistant.managed`), Safety Settings among them;
   - **Software Update** off: no automatic checks, downloads or installs (new macOS versions stay a rebuild). That
     also stops Apple's security data updates (XProtect, Gatekeeper, MRT: `ConfigDataInstall` and
     `CriticalUpdateInstall` false), as the guest's own settings do; an organisation that wants them sets those two
     keys true.
3. **Take a new baseline** once the profile is in (`metacomputer --vm NAME baseline`), so a reset comes back enrolled,
   with the profile. Enrol each VM itself: a copy made `--from` an enrolled VM would carry that VM's enrolment (we
   haven't checked what an MDM makes of two), so copy from an approved VM that isn't enrolled.

**It's an untested sample.** We have no MDM to try it with, so none of it has been run on a metacomputer VM. macOS
honours the privacy payload only from a profile an MDM installs (never one opened by hand), some payloads may need a
supervised Mac (`forceBypassScreenCaptureAlert`, and possibly the Setup Assistant skips), which a VM enrolled by hand
isn't, and we haven't checked which skip key macOS 27 takes for Safety Settings. Before you use it: replace
`com.example` with your organisation's identifier, give every `PayloadUUID` a new value (`uuidgen`), check the code
requirement on a reference VM (`codesign -dr - /Applications/CuaDriver.app`), and try it on one VM first. The profile
passes `plutil -lint`.

## What isn't supported yet

- The vault's fills and API tokens (`secrets fill`, `token`): they need a macOS fill reader and its accounts.
- Volumes and Mac folders, reference disks (`VOLUMES`, `REFDISKS`).
- `metacomputer claude`, `record` (`start`, `stop`, `status`), `web` with Safari, `input-reset` (none is needed),
  bounded driver mode (`DRIVER_MODE=bounded`), SSH certificates (`SSH_AUTH=cert`).
- `desktop-restart`: `metacomputer restart` restarts the whole computer instead.
- `browser profiles --new` and `--delete`: Safari's own profile is the one there is (`browser profiles` lists it).
- `metacomputer shot`: `metacomputer call get_desktop_state` saves Cua Driver's screenshot instead (in screenshots/).
- macOS computers in a cloud other than Amazon EC2's Mac hosts ([aws.md](aws.md#macos-an-ec2-mac-host); not yet
  tested live). Another Mac of yours can keep them for this one: [hosts.md](hosts.md).
