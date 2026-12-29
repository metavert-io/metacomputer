# Commands and settings

Every `metacomputer` command and every setting in `config/local.env`, and how the
Claude Code plugin is set up. The [README](../README.md#everyday-commands) has a
short overview, and the [guide](guide.md) shows what each is for, task by task.

- [Commands](#commands)
- [Configuration](#configuration)
- [The Claude Code plugin](#the-claude-code-plugin)

## Commands

`metacomputer` (installed at `~/.local/bin/metacomputer`; `mcomp` is a short
alias). `metacomputer help` prints a summary. `--help` or `-h` anywhere in a command (after it, its
subcommand or its arguments, before a `--`) prints that command's usage and exits 0 without doing anything: no
settings are read, and nothing reaches the VM, its runner, SSH, a provider, the vault or the network (`ssh ROLE CMD`
leaves them to the guest's command). Right after an option that takes a value it isn't a request for usage, and the
command refuses it as that value too (`sh --file --help` is a usage error; a file named `--help` is `./--help`); the
usage comes from the command's own program asked with fixed words only, never the rest of what was typed. Every command refuses, before it does anything, what it wouldn't use: an option it
doesn't have, a flag given twice, a second value for an option that takes one (options that take a list, like
`--site`, repeat), a value that starts with `-` where no value can (a name, a folder, a number), whether given as
`--out VALUE` or `--out=VALUE`, a word beyond its
arguments or one missing, an abbreviated option, and a request for usage that isn't exactly `-h` or `--help` (`--help=x`,
`-hx`, `--hel`): each is a usage error (a file whose name starts with `-` is given as `./-name`). So is a request for
usage given as an option's value or a word where nothing reads it, and `--vm`, `--on` or `--os` given twice or with an
option for its value (`--vm --help --vm NAME`). The vault checks each of its command lines against what that command's form
declares (vault/ArgSpecs.swift: its options, those that repeat, its flags and how many words it takes), so an option
of another of its subcommands is refused too. The same rules hold for every program in the repository, not only
`metacomputer`: scripts/ (scripts/strictargs.sh), lib/ (lib/strictargs.py), install.sh, get.sh, the plugins'
launchers (with nothing set up, `--help` still prints their usage), the programs the VM runs and the ones the
repository compiles (`tools/qcow2raw`); what follows a `--` they pass on stays that program's own. tests/test_help.py
finds each by a scan, checks that each takes the command lines its callers give it, and runs every misuse its own
declaration implies after each.
`metacomputer --vm NAME COMMAND`
runs any command on the VM `NAME`; without `--vm`, a command acts on your default
computer ([More than one VM](#more-than-one-vm)).

| Command | What it does |
| --- | --- |
| `--vm NAME COMMAND` | Any command, on the VM `NAME` (its settings: `config/vms/NAME.env`, or `config/local.env` when that's the VM it names). `MCOMP_VM=NAME` does the same |
| `--on PLACE COMMAND` | Any command, on the computer at `PLACE`: `local` (this Mac: your default computer when it's there, else the one computer there; `mac`, its former name, means it too, there and in a settings file's `PLACE`), `server` (your own server), `oci` (Oracle Cloud), `hetzner` (Hetzner Cloud), `digitalocean`, `vultr` or `cloud` (anywhere but this Mac), matched against places only (a VM named like a place is never what `--on` means; `vm create` refuses those names, `local` and `mac` included, and `list` flags one made by hand). A place with no computer there says so and runs nothing (`--on cloud` with every computer on this Mac: this metacomputer has no cloud computers set up). By itself it checks the place and never switches computers: when the one there isn't the one the command would act on without it, the command is refused and names it (`metacomputer --vm NAME ...`); with `--os`, below, it narrows the choice. With `--vm` too, both must agree (`--vm demo --on cloud` is refused for a VM on this Mac). A computer's name goes with `--vm`, not `--on` (`lib/placement.py`) |
| `--os OS COMMAND` | Any command, on the computer that runs the operating system `OS` (`ubuntu` or `macos`; a label in any case, `macOS`, works too): your default computer of that OS (`default --os OS NAME`, `config/default-vm-OS`), else your default computer when it runs it, else the one computer that does (`lib/placement.py` resolve-os, run by `scripts/lib.sh` as it reads the settings). More than one and none of them a default, or none, is refused, listing every computer with what it runs; nothing is guessed. With `--vm` too, that VM must run `OS`; with `--on` too, only the computers at `PLACE` count. The computer it picks is loaded exactly as `--vm NAME` would load it and passed on the same way, but it isn't named: from an agent session, the session guard still keeps the session on its own computer ([An agent session's computer](#an-agent-sessions-computer)). `list --os`, `default --os` and `vm create NAME --os` take it after the command; `setup`, `update` and `version` take none |
| `list [--on PLACE] [--os OS] [--json]` | Every computer: the same as `vm list`. `--on` keeps those at `PLACE` (a place with none says so); `--os` keeps those that run `OS` (and the runner's other VMs its runner lists as that system) and says which one `--os OS` acts on, or why it can't choose |
| `default --os OS [NAME \| --clear] [--json]` | Your default computer of that OS: the one `--os OS` acts on first. Without `NAME`: which it is (`config/default-vm-OS`), or, with none, what `--os OS` chooses now and why (exit 1 when it can't choose). With `NAME`: `NAME` must resolve exactly as `--vm NAME` would and run `OS`, else it's refused, listing every computer with what it runs; written in one step under `NAME`'s lock, as `default NAME` is. `--clear` removes it. Only that file changes: no VM does. `vm delete` refuses an OS's default without `--force`, as it does your default computer |
| `default [NAME] [--json]` | Your default computer, the one a command acts on when no VM is named, and where its settings are. With `NAME`: makes `NAME` the default after checking it resolves to settings exactly as `--vm NAME` would (`config/vms/NAME.env`, or the main VM's name, which removes `config/default-vm`: `config/local.env`'s VM again). It writes `config/default-vm` in one step (a temporary file renamed over it) and changes nothing else: no VM is started, stopped or changed, and a hub or session already running keeps the VM it started with. It holds `NAME`'s lock (the one a build or `vm delete` of it holds) from the check to the write, so it never makes a VM being deleted the default. `--vm` and `--on` are refused with it |
| `vm list [--on PLACE] [--os OS] [--json]` | This checkout's VMs (from its settings files and the runner): what each runs (`OS`: "macOS 27.2.1", "Ubuntu 24.04"), where each is (`WHERE`: this Mac), state, disk use, baseline (and checkpoints), ports, settings file; the runner's other VMs, with the system their runner says; problems such as a port two VMs share, a default (yours, or an OS's) that doesn't resolve, or a VM whose settings and runner disagree about its system; a VM whose storage location's folder isn't there shows "drive not connected" (or "storage location not found"), not "not built" ([storage.md](storage.md#where-vms-live)). `*` marks the VM these settings act on: without `--vm`, your default computer. The OS comes from what the computer's guest reported when its build checked it (its build's record, `RUN_DIR/vm-build.json`; a copy made with `--from` gets its source's), else the release it's built from: no VM is started or asked. `--json` adds `place` (`local` for this Mac's), `where`, `default`, `os` (`ubuntu`, `macos`), `os_label`, `os_version`, `os_build` (when the guest said one), `arch` (`arm64`, `x86_64`), `os_from` (`guest` or `release`) and `os_default` to each VM, and `default` (the stored default's name, whatever chose this command's VM), `os_defaults` (each OS's default, or null), `overridden_by` (what chose another: `--vm`, `MCOMP_VM`, `MCOMP_CONFIG` or `MCOMP_NO_DEFAULT_VM`) and, with `--os`, `os` and `os_pick` (the computer `--os OS` acts on and how: `os-default`, `default` or `only`; or its `problem`) to the listing |
| `vm create NAME --on server --host ADDRESS --user ACCOUNT [--port P] [--egress internet\|off] [--no-build] [--yes]` | Your own Ubuntu 24.04 server as a computer ([remote.md](remote.md)): writes `config/vms/NAME.env` (`PLACE=server`, its address, the account that sets it up), then sets it up once over your own SSH with sudo (asks first; `--yes` doesn't), keeping every port sshd listens on and checking your account still signs in after each stage (the setup is taken back off if it can't). metacomputer never powers it on or off. `vm delete NAME --remove-from-server` takes the setup off it again over your own SSH |
| `vm create NAME --on oci [--size arm-2x12\|arm-1x6\|x86-1x8\|x86-2x8\|x86-micro] [--egress internet\|off] [--idle-stop MIN\|off] [--no-build] [--yes]` | A computer Oracle Cloud makes ([remote.md](remote.md#oracle-cloud-oci)), with `OCI_*` credentials in the command's environment: says the rate, what's kept and what a stopped computer bills, then makes its network security group and the instance (and the network, the first time), trying each availability domain once when one is full, and sets it up. A build that fails deletes what it made; `build --keep-on-failure` stops it instead and says what still bills |
| `vm create NAME --on hetzner\|digitalocean\|vultr [--size SIZE] [--region REGION] [--egress internet\|off] [--idle-stop MIN\|off] [--no-build] [--yes]` | A computer Hetzner Cloud (Arm `cax11` by default; `HCLOUD_TOKEN`), DigitalOcean (`s-2vcpu-4gb`; `DIGITALOCEAN_TOKEN`) or Vultr (`vc2-2c-4gb`; `VULTR_API_KEY`) makes ([remote.md](remote.md#hetzner-cloud-digitalocean-and-vultr)), its token in the command's environment: says the hourly rate and that a stopped server is billed in full (only deleting it stops the charges), then makes its own firewall and first-boot key and the server (one call, never retried), and sets it up. A build that fails deletes what it made; `build --keep-on-failure` powers it off instead and says it's still billed |
| `vm create NAME --on aws [--size t4g.medium\|t4g.large\|m7g.large\|t3.medium\|t3.large\|m7i.large] [--region REGION] [--egress internet\|off] [--idle-stop MIN\|off] [--no-build] [--yes]` | A computer Amazon EC2 makes ([aws.md](aws.md); tested live), with `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` in the command's environment: Graviton (arm64, `t4g.medium` by default) or x86, in `--region` (else `AWS_REGION`, else us-east-2). Says the rate first, then makes its own security group (SSH in only), network ACL (every private range refused both ways) and subnet, then the instance (its build's operation as its ClientToken), and turns its metadata service off from outside once its first boot answers. Stopped (or powered off by its idle stop), only its disk bills |
| `cloud status [--json]` | Each place (this Mac, your own server, each provider, your Mac hosts) and the operating systems its computers can run, with what differs for each (sizes, a minimum rental, what a stopped computer bills, input, egress), from the manifests (`os`): no provider is asked anything. `vm create --on PLACE --os OS` refuses an operating system the place doesn't offer before anything is written, naming the places that do |
| `cloud status\|doctor\|setup\|teardown PROVIDER [--json]` | `oci`: what metacomputer made in Oracle Cloud (instances, network, boot volumes, tagged), checks (credentials, the network lets in SSH only and lets nothing out by itself, each computer's own group), make the network, delete it once no instance is left. `hetzner`, `digitalocean`, `vultr`: its servers, firewalls and keys there, checks (the token; the firewall on each computer now, which lets in SSH only and lets out public addresses only, or nothing; Vultr's: inbound only), the token checked, first-boot keys left over deleted once no server is left; a launch or a server `vm delete --checked-provider` let go of is listed by `cloud status` and settled by `cloud teardown` once what it made shows (or dropped with `--forget OPERATION`, refused while anything shows under its mark). `aws` ([aws.md](aws.md)): what's in `AWS_REGION`'s region (else us-east-2), and `status` and `teardown` cover every other region something recorded here was made in, each named; a region that can't be asked makes them exit 1 once the rest is done (when it's the one the command works in, `teardown` deletes no network and lists what's in the others). `teardown` and `--forget` run only in your own terminal (an agent gives you the command). Credentials from the environment |
| `host add NAME --ssh ACCOUNT@ADDRESS [--port N] [--checkout DIR] [--python PATH] [--fingerprint SHA256:...]` | A Mac host you control ([hosts.md](hosts.md)): writes `config/hosts/NAME.env`, makes this Mac's key for it (`~/.ssh/metacomputer@hosts/NAME/`) and prints the one line the host's owner adds to that account's `authorized_keys` there (`command="/usr/bin/env -i ... python3 -I -E -B CHECKOUT/lib/hostkit/agent.py --controller ID",restrict`: `--checkout` and `--python` are where they are on the host, absolute paths), pins the host's key at your own terminal only (you confirm its fingerprint, or give the one read on the host with `--fingerprint`; from an agent or a script neither pins), then checks the line works (exit 3 until it does). Run again, it goes on from where it is |
| `vm create NAME --on aws --os macos [--allocate-host] [--size mac-m4.metal] [--region REGION] [--yes]` · `vm create NAME --on aws --os ubuntu --mac-host ...` | A VM on an EC2 Mac host ([aws.md](aws.md), "macOS: an EC2 Mac host"; not yet tested live): one of this checkout's hosts there with room (2 VMs a host), or one set up now (a dedicated host, Amazon's macOS image on it, made a Mac host you control). A dedicated host bills 24 hours at least: it says the estimate first and allocates one only with `--allocate-host` (never implied by `--yes`), at your own terminal; a free one is used with no new charge. The host's last VM's delete ends its instance; the host is released once its 24 hours are over (`cloud status aws` says when) |
| `host list [--json]` · `host status NAME [--json]` · `host remove NAME` | The hosts, each one's controller id and pinned key, and this checkout's computers there; what the host's agent says (its system, the VMs it keeps for this Mac, the 2-macOS-VM count there, what `host doctor` finds there; REMOVE THE LINE NOW, and this Mac's key for it deleted, on proof that something else answers or that the line isn't safe there; the key stays when it can't tell, and [hosts.md](hosts.md#what-comes-back-and-what-it-means) lists every answer); remove one (refused while this checkout has computers there), saying how to remove the line on the host; one a provider made (an EC2 Mac host) is ended there instead, with its credentials |
| `host doctor [--json]` | On a host: what could stand between a controlling Mac's key line and its host agent ([hosts.md](hosts.md#what-could-get-in-the-lines-way)): sshd's `ForceCommand`, `ChrootDirectory`, `AcceptEnv` wider than `LANG LC_*`, `PermitUserEnvironment` and `Match` blocks, as sshd itself gives them (`sshd -T`, no root), other key sources, and the login shell; anything it can't tell is in the way too. Exit 1 when something is in the way |
| `vm create NAME --on HOST [--os OS] [--from APPROVED] [--no-build] [--yes]` | A VM on a Mac host you control ([hosts.md](hosts.md)): `config/vms/NAME.env` here (`PLACE=HOST`, `PROVIDER=mac-host`, `TRANSPORT=host`), made there by the host's own metacomputer as `ID-NAME` (its runner, its gateway, its baseline) with this Mac's public keys; this Mac pins its host key. A name of up to 17 characters. `--from`: a copy of an approved macOS VM of this checkout's on that host. A macOS VM is approved from this Mac, through its live view relayed by the host's agent (`--vm NAME macos approve`: run right after the build at your terminal, unless `--approve later`) |
| `vm create NAME [--ssh-port P --vnc-port P] [--storage LOC] [--no-build] [--yes]` | A VM of its own: writes `config/vms/NAME.env` (its names, ports, SSH keys, vault folder and spool, plus this Mac's choices such as `LUME`, `BROWSERS` and the hardening settings; for a computer elsewhere, not `SSH_AUTH=cert` and its settings, which work only for a VM on this Mac: it says which it left out) and builds it after asking (`--yes` doesn't ask; `--no-build` only writes the file). Without ports, the first free pair from 2300 (live view = SSH + 3700). `--storage LOC`: it's kept in the runner's storage location `LOC` (`VM_STORAGE=LOC` in its file; checked first, as [storage.md](storage.md#where-vms-live) says), for a VM on this Mac only |
| `vm delete NAME [--confirm NAME] [--force] [--delete-vault] [--delete-volumes] [--checked-provider] [--forget]` | Delete the VM, its baseline (and `-prev`) and `config/vms/NAME.env`, after saying what goes and what stays, once you type its name (no terminal: `--confirm NAME`; `--yes` never counts). Refuses the VM this checkout uses without `--vm` (the main VM, and your default computer when `config/default-vm` names another), a running VM and one a session holds, unless `--force` (and, as a VM that may be the default, any VM while `config/default-vm` can't be read). Finishes its desktop recording first, and refuses, unless `--force`, when it can't, or when only the VM has the whole video of one that `record stop` was to copy (it says how to copy it); refuses while it has checkpoints, when anything it would delete is another VM's VM, baseline or copy, and, every time (with or without flags, the main VM too), unless every other settings file reads cleanly and the identity rule holds (below: no folder in another VM's or in the runner's VM storage, where the runner's delete reaches). Holds the VM's lock throughout and its owners lock once you confirm, checks everything again then, and only then stops the VM's watcher and hub. A settings file that's refused still protects the names, folders and volumes it says; one whose folders or volumes can't be known stops any recursive deletion and `--delete-volumes`. Deletes folders only along a path with no links, through `lib/safedelete.py` like every other delete: never one that is or holds another VM's folder, the account's own vault or spools, the home folder or the checkout. Keeps volumes and the vault folder unless `--delete-volumes` (each volume asks again) or `--delete-vault` (only the VM's own folder). The typed name guards against a slip; it isn't proof a person typed it (any program with a terminal can). A computer elsewhere is deleted at its provider first, and everything here is kept until that's done. One whose launch got no answer and shows nowhere, or that isn't found and may be in another account, project or region ([remote.md](remote.md#gone-or-only-not-found)), is refused, everything kept, until you've looked at the provider and add `--checked-provider` (in your own terminal only: an agent gives you the command); its operation then stays listed by `cloud status` (with the console and API lookup) until `cloud teardown PROVIDER` finds what it made. A VM on a Mac host: the host deletes it first (its checkpoints too), then this Mac lets go of it; `--forget` (your own terminal only, refused while the host answers) lets go of one whose host is gone, here only, saying what may be left there ([hosts.md](hosts.md#deleting-a-vm-there)) |
| `vm move NAME --storage LOC [--confirm NAME] [--dry-run] [--finish \| --undo]` | Moves a VM on this Mac, its baseline (and `-prev`) and its checkpoints to the runner's storage location `LOC` ([storage.md](storage.md#where-vms-live)): each copied there under its own name and checked (the runner lists it there, the original's disk size, its MAC address set back to the original's, a macOS VM's machine identifier too), then `VM_STORAGE=LOC` written in its settings file and read back, and only then the originals deleted through the checked delete, each only when its folder and its copy's are apart (never one folder under two names, nor one inside the other). A failure, Ctrl-C, `TERM` or `HUP` before that last step deletes the copies made so far (a signal exits 128 plus its number; only copies it made and verified: what a copy that failed left is named, never deleted) and leaves the originals and the settings as they were, naming with its path every copy it couldn't delete or can't tell is gone; an original that can't be deleted afterwards is listed, and running it again deletes it. A move whose process was killed before the setting was written: the next one finds its copies, checks each against its original (MAC address, machine identifier, disk size; one that differs refuses) and changes nothing until told `--finish` (keep them, finish the move) or `--undo` (delete them), with the typed name. Refused as `vm delete` is while the VM runs (each of its copies asked where the runner has it, in `LOC` too, and its run process; a state that can't be told refuses), while a session holds it or during a handoff (its lock, the handoff hold, its owners lock), for a VM this Mac keeps for a controlling Mac, when the location it's kept in now isn't there (the runner's default location too, with `VM_STORAGE` empty), and when `LOC` isn't a place for it (not in the runner's list, its drive not connected, in or around a VM's folder, the checkout or another of the runner's locations) or hasn't room for everything with a margin. Wants the VM's name typed (no terminal: `--confirm NAME`; `--yes` never counts); an agent gives you the command. `--dry-run` says what it would copy, from and to where, the sizes and the free space, and changes nothing (exit 1 without room) |
| `setup [--no-chrome] [--no-build] [--yes]` | Finish or repair the setup (`./install.sh`; finished steps are skipped). From the Claude Code plugin with no checkout yet, the one-line install shipped in the plugin, which says what it will do and asks first ([install.md](install.md#from-claude-code-first-the-plugin)) |
| `start [--no-volumes]` / `stop [--force]` / `restart` | Boot (about 12 s), attaching `VOLUMES` and `REFDISKS` (none with `--no-volumes`); shut down from inside the VM, forced after 90 s. `stop` reads the state again afterwards: a VM that still runs, or can't be told to have stopped, is an error that says what to do, and keeps its storage and network gateway. `start` takes the VM's lock, so it never runs during a build, reset, restore or `vm delete` of it. A computer elsewhere: `start` starts a provider's stopped instance (credentials in the environment) and waits for SSH and the desktop, and stops and starts a RUNNING one that doesn't answer only when its console shows the guest powered off (otherwise it refuses, stopping nothing); `stop` shuts it down and the provider stops it, `stop --force` at once (your own server: only this Mac's connection closes) |
| `status [--json]` | Every layer: VM, what it runs (`system`: its build's record, as `list` says it; `--json`: `os`), gateway, SSH, desktop, accessibility, driver, live view, host sharing, the vault's accounts, events, MCP handshake. A row or part the guest's own status gives no value for (a macOS computer's resolution, window list or driver doctor) isn't shown. Exit 0 = ready |
| `who` / `release` | Who is using the VM; hand it over (one controller at a time) |
| `reset [--yes] [--discard-unsynced]` | Restore the clean baseline (asks first; evidence on the Mac is kept). It copies a running VM's recordings first and stops, deleting nothing, if that copy isn't whole; `--discard-unsynced` goes on without what wasn't copied (`--yes` doesn't). A stopped VM's, or a computer's elsewhere, aren't copied: the question says so. Like `restore`, `checkpoint` and `baseline`, it checks the identity rule (below) after taking the VM's lock and refuses before anything is replaced |
| `checkpoint NAME [--replace] [--with-volumes]` / `checkpoint --delete NAME [--yes]` / `checkpoints` / `restore NAME [--yes] [--discard-unsynced]` | Saved states of the stopped VM, with its disk volumes if you ask (deleting and restoring ask first; `restore` copies the recordings first, as `reset` does). Each, `checkpoints` too, first checks the VM's storage location: a drive that isn't connected refuses, saying so, rather than look like no checkpoints |
| `volume create NAME --size 20G [--dir PATH]` / `volume create NAME --folder PATH` / `volume list [--json]` / `volume resize NAME --size 40G` / `volume delete NAME [--yes] [--keep-image]` | Disk volumes (kept outside the VM, read-write to one VM) and folder volumes (a Mac folder, read-only unless `:rw`), attached with `VOLUMES` |
| `volume create NAME --s3 --bucket B --endpoint URL [--region R] [--prefix P]` / `volume keys NAME` / `volume test NAME` / `volume sync NAME [--force] [--resync]` | S3 volumes: a folder kept in step with a bucket; the keys (your own terminal, into the Keychain); a connection check; a sync now |
| `refdisk create NAME --from FOLDER [--dir PATH]` / `refdisk list [--json]` / `refdisk delete NAME [--yes] [--keep-image]` | Read-only reference disks packed from a Mac folder, attached with `REFDISKS` |
| `baseline [--yes] [--discard-unsynced]` | Make the current VM the new baseline (the old one is kept as `-prev`). A running desktop recording is finished first; the VM's recordings are copied to the Mac and then removed from it, only once the copy is whole, as for `reset`. After a `build` that finished the VM but couldn't make its baseline, it makes it and finishes the build |
| `build` (a computer elsewhere) | Set it up (`scripts/remote-build.sh`): a provider's instance is made if there's none; then the payload over SSH, `provision.sh`, the reboot, the checks and `finalize.sh`. Run again, it changes nothing that's already right; a provider's computer that's set up isn't set up again, and keeps running if it ran |
| `build [--replace [--yes] [--discard-unsynced] [--override]]` | Build the VM and its baseline from scratch. Refuses, before anything is deleted, unless every other settings file reads cleanly and the identity rule holds for this VM (below); checked again before and after the downloads. `--replace` deletes the VM and the baseline that are there, with everything in them: it names them and asks first (`--yes` skips the question; without a terminal it needs `--yes`). Before it deletes anything it finishes a running desktop recording, copies a running VM's recordings and shuts it down, as `reset` does, and stops there if that copy isn't whole (`--discard-unsynced` goes on). From the VM of a build that didn't finish it copies what it can and goes on. A VM that doesn't stop at the build's end, or can't be copied, is built all the same, only without its baseline: the build ends with an error that says so, and `baseline` finishes it once the VM has stopped |
| `sh -c CMD \| --file SCRIPT \| - [--cwd DIR] [--timeout S] [--max-output B] [--read-only] [--json] [--raw] [-- ARGS]` | Run bash in the VM as the desktop user, with the desktop's environment (`--read-only`: without it, not taking the computer, and confined where its guest confines it: [shell.md](shell.md#--read-only-confined)) |
| `claude [start] [--token NAME] [--ttl 1h] [--model M] [--skip-permissions] [--session NAME] [--cwd DIR] [--show] [--no-install] [-- CLAUDE_ARGS]` | Claude Code inside the VM, in tmux: installed if missing, signed in through the vault's proxy with a short-lived token for an api secret (`Authorization: Bearer` → `CLAUDE_CODE_OAUTH_TOKEN`, `x-api-key` → `ANTHROPIC_API_KEY`), first-run choices set ([guide](guide.md#claude-inside-the-metacomputer)) |
| `claude send TEXT\|--file F\|- [--no-enter] [--wait] [--quiet S] [--timeout S]` / `claude read [--lines N\|--all]` / `claude wait` / `claude keys KEY...` / `claude show [--again]` / `claude status` / `claude renew [--ttl D]` / `claude stop [--revoke]` | Talk to it through tmux (a bracketed paste, then Enter), read its screen (escaped, the keys a site made masked as in `sh`'s output), wait for it to settle, answer its questions, put it on the VM's desktop, check it and its token, keep its token going (`secrets token renew`, asked like a new token), end it (and its token). Each takes `--session NAME`, `--json`, `--override` |
| `inspect [SECTION...] [--minutes N] [--top N] [--json]` | Read-only snapshot of the VM: `system`, `windows`, `processes`, `ports`, `files`, `browser` |
| `task start SLUG [--no-sync] [--expect FILE]` / `task finish NAME` | One folder per task (0700), named `mcomp-YYYYMMDD-HHMMSS-SLUG` (with `-2`, `-3` … when that name was just taken): video, contact sheet, screenshots, files, `artifacts.json`; the recording's finished turns are copied to the Mac while it's open (`TASK_SYNC_INTERVAL`; `--no-sync` for a task that records nothing). `--expect` freezes a contract first ([Verified task outcomes](#verified-task-outcomes)). `finish` references the task's action-log records in `artifacts.json` instead of copying log files, and verifies a contract whose checks haven't run yet (no verdict, or only not-run ones) |
| `task verify NAME [--json]` | Run the contract's checks in the guest; each run writes a new `verdicts/NNN.json` (exit 0 passed, 1 failed, 3 inconclusive, 5 not-run); 7 is an error that recorded nothing |
| `task show NAME [--json]` / `task list [--json]` | A task's record and verdicts, read from `results/` only: an agent sees its own project's tasks, the person at their own terminal every task |
| `put HOST_PATH... [--to GUEST_DIR] [--overwrite]` | Copy files and folders into the VM (default `~/Inbox`), each checked by SHA-256 (`put .` copies the folder you're in, under its name); a taken name lands as `name (1).ext` unless `--overwrite` |
| `get GUEST_PATH [HOST_DIR] [--task NAME]` | Copy files out of the VM (refused while the hub holds a key a site made or a window shows one; a driver recording a shield stopped, and pictures or videos made while a key showed, only at your own terminal: SECURITY.md, "Keys a site makes"). Of two files whose names your Mac's disk takes for one (`Report.txt` and `report.txt`), the first is copied, the other is named and the command fails: copy that one on its own into another folder |
| `shot [HOST_PATH] [--task NAME]` | A PNG of the whole VM screen (refused while a window shows a key a site made). A file that's there is replaced only once the whole picture has come (at most 128 MiB, within two minutes, above `IMPORT_MIN_FREE_GB`) |
| `rename GUEST_PATH NEW_NAME` | Rename a file in the VM (a download saved under its id) |
| `record start [NAME] [FPS]` / `record stop [--discard]` / `record status` / `record moments FILE` | Record the whole desktop, streamed to the Mac as it records; its key moments when the action log is on. A name that a recording in that folder has, finished or not, is refused, whichever computer's it is. A `record stop` that was interrupted is finished by the next one: nothing is lost. A recording that can't be finished at all is yours to give up: `record stop --discard`, in your own terminal only, says what it deletes and asks first |
| `recordings [--sync] [N]` | List recent recordings, and any that isn't finished with how to finish it; copy the VM's task runs to the Mac |
| `contact-sheet MP4 [OUT.png]` | 12 frames of a recording in one image |
| `web compare\|responsive\|a11y\|open-untrusted URL [...]` | Browser checks that need no model (`responsive --browser webkit`: GNOME Web, when the VM has it; `responsive --device iphone-15,pixel-8,...`: phone and tablet emulation) |
| `web gpu [URL] [--browser chrome\|firefox\|both]` | What WebGL and WebGPU a page gets in the VM (software: the VM has no GPU), whether the page asked for a GPU, its GPU-related errors, a screenshot |
| `web debug URL [--browser B] [--device D] [--keep-query]` | Console messages, uncaught errors, failed and slowest requests, timings, a screenshot |
| `web read URL [--max-chars N]` | The page's text as Markdown, in reading order: all that shows, whatever holds it, forms and tables too. Left out: hidden text, menus, the page's own header, footer and side columns, buttons, and what's in fields. Hidden text includes text of size 0, and fully see-through text laid over the page (`position: fixed` or `absolute`: a closed dialog, a tooltip); see-through text in the page's own flow is read, as many pages fade theirs in when it's scrolled to |
| `web page open URL [--name N] \| read [--text] \| fill REF VALUE \| select REF OPTION \| click REF \| upload REF GUEST_PATH \| close` | Precise page tools in a Firefox of its own (WebDriver BiDi): controls by ref, exact values, uploads; refuses password and one-time-code fields. A ref is good until the next read, and refused once its control is gone, hidden or changed |
| `trace start NAME [--session S] \| stop \| list \| show NAME \| delete NAME` | Record a session's browser steps through the hub (`RUN_DIR/traces/`, 0600; at most 24 h and 20 MB) |
| `trace export NAME [--url URL] [--out FILE]` | The trace as a Playwright test (TypeScript): role/name locators, fills, keys, assertions, navigations; pixel clicks marked; page text only in escaped string literals. FILE is made for your account alone, and one that's already there isn't written over |
| `version [--json]` | This checkout's version, what's installed, and for each VM what built it and the gateway it runs |
| `update [--check] [--restart\|--no-restart] [--ref TAG] [--allow-downgrade]` | Update to the latest release and finish the install: services on older code restarted, a VM on an earlier gateway restarted (asks first, or `--restart`), what's left (a `secrets bind`, a rebuild that would add something). `--check`: only what's new |
| `each VM,VM,... -- COMMAND [ARGS]` | The same metacomputer command on several VMs at once (`main` is this checkout's VM), without a terminal; output per VM, exit status the highest |
| `net [status [--json]]` | What the VM can reach now: the open internet (with config/netgw-rules.json's refusals) or a network allowlist and when it ends |
| `net allow NAME... [--for D] [--exact]` | With no list in force: start one (anyone, Claude too; 2 h by default, 1 min to 24 h); the VM then reaches only those names (and their subdomains unless `--exact`), enforced by the gateway on this Mac. With one in force: add names or time, at your own terminal only. With the VM running it says the list is in force only when the gateway reports the rules just written (exit 4 otherwise) |
| `net remove NAME... [--exact]` | Take names off the list in force (anyone), each with its subdomains unless `--exact`. Refused, changing nothing (exit 3), for a name that isn't on the list or that a `*.name` left on it still covers: the answer says what lets it out, and what closes it. When the running gateway hasn't taken the list as it was saved, it says that too (exit 4) |
| `net clear` | Lift the list before it ends (your own terminal only); it also ends by itself when its time is up |
| `net egress internet\|off` (a computer elsewhere) | Change `EGRESS` on a computer that's set up: the provider's rules outside the VM first (where it has them; read back), then the guest's firewall (read back), then the setting. If the computer doesn't answer or the provider can't be asked, nothing is changed. `net status` shows the setting, what's enforced outside the VM and what's in force inside it ([remote.md](remote.md#what-keeps-it-apart)) |
| `browser [default firefox\|chrome\|safari] [mode human\|page\|hybrid] [pacing human\|fast] [profiles [--new NAME \| --delete NAME [--firefox]]]` | The skill's defaults and human pacing, per computer (its own settings file), from the browsers its OS has: `default` takes only those (`safari` is refused for an Ubuntu computer, `firefox` and `chrome` for a macOS one), and `mode page`/`hybrid` only where a browser has page tools (Chrome, on Ubuntu). A value its OS can't take (the Mac's own, say) is shown as its OS's own browser; `--json` adds `os` and `browsers`. Kept Firefox profiles (`--new`: made in the VM, with the `launch_app` call that opens one) and named Chrome profiles |
| `view [--open \| --print \| --tailnet \| --tunnel \| --forget] [--remember \| --no-remember]` | Watch or take over the desktop (VNC on loopback). An Ubuntu computer's live view closes when its screen's size changes: open it again. `--open` (and plain `view` in Terminal on the Mac's screen): Screen Sharing on this Mac. The first time, at a terminal, it offers to save the live-view password in your login keychain, where Screen Sharing finds it (`VIEW_REMEMBER`); once saved, Screen Sharing connects without asking, and each `--open` keeps it up to date. Otherwise the password goes on the clipboard for 45 s (`VIEW_CLIPBOARD_S`); `--no-remember` does that this once. Over SSH, or with no terminal, plain `view` prints how to connect, as `--print` does. `--remember`: save it now; `--forget`: remove it (both only in your own terminal; `--remember` refuses while `VIEW_REMEMBER=off`). `--tailnet`: the `tailscale serve` command that would publish it to your tailnet, and its undo (printed, never run). A computer elsewhere: `--open` first opens an SSH tunnel to its live view (x11vnc on its own `127.0.0.1:5900`) from `127.0.0.1:VNC_PORT` with its `view` key, which closes when the viewer does; `--tunnel` opens only the tunnel, for another VNC client; `--tailnet` is refused. A macOS computer on this Mac: `--open` (and plain `view` at the Mac's screen) is its own window there; `--print`, `--tailnet`, `--remember` and `--forget` are its runner's loopback live view on `127.0.0.1:VNC_PORT` (mcomp-vm 0.7.2-mcomp.4 or later), for other devices. One on a Mac host: its runner's live view there, relayed by the host's agent, as above |
| `input-reset [--check] [--json]` | Remove the driver's leftover virtual input devices (when Chrome ignores typing, or the live view ignores your mouse or keyboard); prints how many. Then the live view's server: in your own terminal it's restarted when it has fallen behind on its viewers' input (over 64 KiB waiting), has stopped passing on the screen, runs without the settings that pass their clicks and keys on as they come, or still holds 100 connections that have ended, which drops its viewers (reconnect); an agent's run only reads it and says so on stderr. Opening a handoff and `view --open` do both too. `--check` only reads (and comes first: `--json --check` is a usage error); `--json`: always one object, `{"devices": N, "live_view": {"backlog": BYTES, "settings": "current\|old\|none", "held": N, "still": true\|false, "result": "..."}}` (with `"refused"` at exit 4, `"not_now"` and why at exit 3, and `null` with a `"note"` for a part the computer doesn't have: each part runs only where it has it). The devices: not while an agent call is still running (exit 3); neither part while another command holds the dispatch lock (exit 3), or during a handoff outside your own terminal (exit 4); after either, nothing else is done; exit 1 when either part couldn't be checked |
| `desktop-restart` | Log the desktop out and in again (closes every app) |
| `security [apply] [--json]` | The optional hardening and the shell channel, as configured and as the VM has them |
| `actions list\|show\|verify` | The signed action log (`ACTION_LOG=on`) |
| `secrets init\|set\|delete\|policy\|bind\|unlock` | The credentials vault: commands you run in your own terminal (they ask for the vault passphrase or a value); `set` on an existing name needs `--replace`, which keeps every setting you don't type again; `policy NAME --approval session\|each` changes whether a secret asks (`--answer-timeout 30m` an api secret's answer time limit); `unlock [--for 30m] [--confirm each] [--touch-id] [--require-presence\|--no-require-presence]` |
| `secrets import-passwords --browser chrome [--profile N] \| --csv FILE [--site H] [--dry-run]`, `secrets import-session --browser chrome --site H --name N --to-profile P` | Bring logins in from Chrome or a Chrome, Passwords app, 1Password or Bitwarden export, or one site's cookies from your Chrome (your own terminal; macOS asks about Chrome's key) |
| `secrets rekey\|recover\|rotate-session-key` | New keys, or opening the vault with its recovery key (your own terminal) |
| `secrets audit-sink add\|remove\|show NAME --key` | Off-Mac copies of the audit log, and a sink's signing key (your own terminal) |
| `secrets approve ID [--passphrase] [--scope session\|unlock]`, `secrets rule add ... --for D`, `secrets presence on\|off\|auto` | Approve a waiting use, make an unattended rule, or set presence mode: you, from any terminal, with Touch ID, your login password or the passphrase |
| `secrets requests`, `secrets deny ID`, `secrets rule list\|remove ID`, `secrets lock`, `secrets settle` | What waits for you; refuse one; the rules; lock now; wait until the vault has finished what it was sent |
| `secrets list\|fill\|login\|session save\|session load` | What Claude uses while the vault is unlocked (`login NAME --password-selector CSS [--username-selector CSS]` fills both fields under one approval); values never come back |
| `secrets fill NAME --field password\|username\|otp --human [--window-id N]` | The same into a human-mode browser (the VM's regular Firefox, or a Chrome started normally): its site from the address bar, the focused field checked, typed as real keys through the driver ([SECURITY.md](../SECURITY.md#human-mode-fills-the-address-bar-instead-of-devtools)) |
| `secrets ask --site S --kind code\|link --why TEXT [--into TAB/FIELD \| --human] [--ttl 10m] [--wait 5m] [--json]` | A one-time code or sign-in link request for you: prints its id at once, sends `needs_you.code_requested`, and with `INTERACTIVE_PROMPTS=on` a dialog asks for it on the Mac. `--wait` blocks until it's filled, refused or expired |
| `secrets give ID [--json]` | The value for a waiting request, from stdin only (hidden at a terminal, one line from a pipe; never the command line): a terminal follows the usual approval, a pipe needs `rule add code` or exits 7 |
| `secrets code --site S (--into TAB/FIELD \| --human) [--kind link] [--json] < value` | Ask, give and fill in one step from a script: it gets `{"status":"filled"}` or a refusal, never the value |
| `secrets relay --from TAB/ELEMENT --to TAB/FIELD --site S [--kind code\|link] [--pattern digits\|alnum] [--length N\|A-B] [--json]` | Read a code (or the site's sign-in link) from a page element in the VM's page-mode Chrome and fill (open) it: `relayed: filled` or why not |
| `secrets fill --request ID [--selector CSS \| --human]`, `secrets rule add code --site S --from stdin [--link-host H] [--project DIR] [--expires 7d]`, `secrets rule add relay --from-host H --to S [...]` | A given request into the tab on its site; your standing approvals for codes piped in with no terminal, or relayed (never an identity provider). Exit codes for these: 0 filled, 2 refused, 3 locked, 6 expired, 7 needs approval (`secrets approve ID`) |
| `secrets set NAME --kind card [--label L] [--pay ask\|agent] [--origin URL ...] [--single-use] [--merchant-locked] [--allow-frame URL ...] [--currency C] [--max-purchase A] [--max-per A/PERIOD] [--merchant-max URL=A/PERIOD ...]`, `secrets set NAME --kind shop ...`, `secrets policy CARD --pay ask\|agent [--single-use] [--merchant-locked] [--allow-frame URL ...\|--no-frames] [caps] [--no-caps]`, `secrets shop-cli set [--cli PATH] [--runtime PATH] [--auth-file PATH]\|show`, `secrets spend-resolve [NAME [--extra A] \| --discard-pending]`, `secrets ap2 init`, `secrets wba init --agent URL\|on\|off` | Paying for things ([docs/payments.md](payments.md)): a card (its parts typed hidden; a card not marked single-use or merchant-locked gets a warning, since approval gates disclosure, not the charge), a shop entry (the policy for purchases through your Shop account), a card's policy and caps (a change ends purchases already approved), the `shop` CLI the vault may run (pinned with its runtime, the libraries that loads and its sign-in file; run confined), Shop completions the vault couldn't record (listed, settled by hand, or unverifiable records dropped), the AP2 and Web Bot Auth keys. Your own terminal |
| `secrets merchant-rules URL [--json]`, `secrets pay CARD --origin URL (--total-selector CSS \| --human) [--total-label T] [--frame-origin URL ...] [--fill PART=CSS ...]`, `secrets pay --purchase KEY --field PART [--selector CSS] [--human]`, `secrets pay --purchase KEY --done` | A store's rules for agents; a purchase: its rules, its total (the amount right after the label, `Total` by default, in exactly one place; at most three `--frame-origin` sites), the caps, your approval (unless an agent card), then each part into the tab on that site (PART: `number`, `exp`, `exp-long`, `exp-month`, `exp-year`, `exp-year2`, `cvc`, `name`, `zip`). KEY is the 32-hex `purchase_id` the first call printed. Exit codes as for `fill` |
| `secrets ap2 key\|sign CARD --origin URL --checkout-jwt FILE\|-`, `secrets wba status\|directory [--headers]\|sign URL`, `secrets shop-card NAME --spend-request ID`, `secrets shop-complete CHECKOUT --shop DOMAIN --instrument FILE\|-` | AP2 mandates for an approved checkout of that site; Web Bot Auth's directory and signed headers; a Shop spend request's single-use card into the vault; a Shop checkout completed by the vault after your approval, only while it's still the checkout you approved |
| `shop status\|login [--wait 90]\|complete CHECKOUT --shop DOMAIN --instrument @FILE\|-\|card NAME --spend-request ID` | Shopify stores through your own Shop account and Shopify's `shop` CLI, with the vault's approval on top |
| `secrets capture HANDLE --as NS/NAME [--to DEST ...] [--window-id W] [--json]`, `secrets capture --from field --role R --name N\|--from clipboard\|--from selection --window-id W --as NS/NAME [--to DEST]`, `secrets capture --begin [--window-id W [--site S]] [--for 10m]\|--end\|--status`, `secrets capture --rules [--json]`, `secrets dest list` | Keys a site makes ([SECURITY.md](../SECURITY.md#keys-a-site-makes-capture)): a key the hub showed as a handle (`⟦secret h…⟧`), or a field's, the clipboard's or the selection's value, stored by the vault under your capture rules into your destinations; the answer is the name, length, fingerprint (a capture id when nothing was stored), kind, site and destinations, never the value. `--begin` shields a window first (masked reads, no screenshots, recordings paused, the VM's clipboard cleared: `--from clipboard` works only inside one). Exit 0 stored, 2 refused, 3 locked, 4 error |
| `secrets rule add capture --site S --names NS/PATTERN ... --to DEST ... [--rotate \| --allow-unchecked] [--expires 90d]`, `secrets rule remove ID` (a capture rule), `secrets dest add NAME --run PROGRAM [--arg A ...] [--check-arg A ...] [--stdin value\|line\|env] [--pass-env VAR ...] \| --vault --kind text --origin URL ...\|--kind api --api-host H`, `secrets dest remove NAME`, `secrets capture-policy --outside-rules refuse\|ask`, `secrets capture rollback NS/NAME [--to DEST]` | Your capture rules and destinations, only in your own terminal (the rule with Touch ID or the passphrase, the rest with the passphrase): a destination's program gets the value on its standard input, run by the vault from `/` with a fixed environment; new names only unless `--rotate`, which keeps the previous value for `capture rollback` (a rule for new names only names a destination without `--check-arg` only with `--allow-unchecked`) |
| `secrets mint KIND --for TARGET --as NS/NAME [--id-as NS/NAME] [--to DEST ...] [--rotate] [--json]`, `secrets mint retry NS/NAME [--json]`, `secrets mint --rules [--json]`, `secrets mint --kinds [--json]` | Keys made on the Mac ([docs/mint.md](mint.md), [SECURITY.md](../SECURITY.md#keys-made-on-the-mac-mint)): the vault has the vendor's API make the key (an adapter in its provider's folder, pinned at setup, with the admin credential you stored) and sends it to your destinations under your mint rules; the answer is the name, kind, target, the vendor's key id, length, fingerprint, expiry (or rotate-by date) and destinations, never the value. `--rotate` replaces the key it minted under that name (same target, `--id-as` and destinations; the old key deleted at the vendor once every destination has the new one); `retry` finishes what didn't reach every destination (and a rotation's old key), allowed like a mint (a rule, the required audit sinks). Exit 0 made and stored, 2 refused, 3 locked, 4 the vendor refused, gave no usable answer (the key is kept as unknown until you `resolve` it) or not every destination took it |
| `secrets mint setup KIND [--setting NAME=VALUE ...] [--template NAME=FILE ...] [--replace [--keep-credential]]`, `secrets mint remove KIND`, `secrets mint revoke NS/NAME`, `secrets mint resolve NS/NAME`, `secrets mint retry NS/NAME` (one no rule covers any more), `secrets rule add mint --kind KIND --targets PATTERN ... --names NS/PATTERN ... --to DEST ... [--rotate \| --allow-unchecked] [--lifetime 90d] [--project DIR] [--expires 90d]`, `secrets rule remove ID` (a mint rule) | Yours, in your own terminal: a kind's adapter pinned (run by the Command Line Tools' Python, one only root can change) and its admin credential typed hidden into the vault; a kind taken out once none of its keys is live; a minted key deleted at the vendor (its destinations named); keys a mint that got no usable answer may have made, forgotten once you've looked at the vendor; a rotation that a destination hasn't taken given up (`mint resolve`: the new key deleted, the earlier one kept); a mint rule made (Touch ID or the passphrase) or removed (the passphrase), new names only unless `--rotate`, each key with a 90-day lifetime unless `--lifetime` says otherwise |
| `secrets token NAME [--ttl 15m]`, `secrets token renew ID\|--all [--ttl 15m]`, `secrets tokens`, `secrets revoke ID\|--all` | A short-lived API token and the proxy's URL in the VM; keep live ones going (the same token in the VM); the live tokens; end them |
| `secrets status\|audit\|selftest`, `secrets audit --verify\|--head`, `secrets audit-sink list\|test NAME` | State (and, while the vault is unlocked, any mint that got no usable answer, whose vendor may hold a key: `mint_unknowns` in `status --json`), the audit history (no values) and its checks, the vault's self-test; the sinks and their backlog |
| `notify "TEXT" [--why login\|captcha\|2fa\|dialog\|approval\|payment\|other] [--action TEXT]` | Tell your event sinks that Claude is blocked on you |
| `handoff --why captcha\|login\|2fa\|payment\|other --say "TEXT" [--timeout 15m] [--json] [--override]` | Claude hands the computer to you and waits: it notifies you (and, with `INTERACTIVE_PROMPTS=on`, shows a dialog on the Mac's screen with an Open live view button), shows the Hand back panel on the Mac's screen (`HANDBACK_PANEL`), and every acting call waits until you're done. Exit 0 done, 4 cancelled, 124 time limit (at most 2 h, counted from when it's shown), 5 stopped waiting (still open, and shown first if that hadn't happened yet), 3 refused (one is open, another session is acting, or an action is still on its way, such as a fill waiting for approval) |
| `handoff done [--note TEXT]`, `handoff cancel [--note TEXT]` | You: hand the computer back (Claude carries on), or call the handoff off (Claude stops and asks). `done` only at your own terminal (or the panel's Hand back), never from a process without your terminal; `cancel` only there, with the panel, or from the agent session that opened that handoff |
| `handoff wait [--json]`, `handoff status [--json]` | Wait again for the open handoff (or see how the last one ended); show it |
| `events sink add\|remove NAME ...` | Add or remove an event sink (your own terminal) |
| `events sink list\|show\|test`, `events status\|tail`, `events emit`, `events drain`, `events watcher start\|stop\|status` | The sinks, the stream's state and local log, an event from a script, a retry now, the watcher |
| `learn report [--since 7d] [--project PATH] [--json] [--draft-with-claude]` | Mine your sessions with the VM for repeated mistakes and time sinks; propose lessons with their evidence |
| `learn review`, `learn approve\|reject\|remove ID...`, `learn list [--instructions]` | Go through the proposals; keep or drop lessons; see what every new session gets |
| `learn edit ID`, `learn add`, `learn reseal` | Change a lesson's text, write your own, or accept `lessons.json` after it changed outside `learn` (your own terminal) |
| `learn bench --config TEST_ENV [--yes]` | The benchmark with and without your lessons, on a test VM (asks first: it spends your Claude usage) |
| `test [A-F]` | The GUI smoke suite, each test recorded |
| `ssh [ops\|admin] [CMD...]` | A raw SSH shell in the VM (`ops` is the desktop user); prefer `sh` |
| `logs [N]` | The last lines of the Lume, gateway and VM logs |
| `where` | Project, config, skill, docs and results folders; VM names |
| `mcp-lazy` / `mcp` | The MCP bridge the agents use (Claude Code, Codex, OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI, Cursor), through the hub (`mcp` with `MCOMP_DIRECT_BRIDGE=1` is the hub's own connection; only the transport tests open it otherwise). Besides the driver's tools it has three of its own, `list_computers`, `select_computer` ([An agent session's computer](#an-agent-sessions-computer)) and `start_computer` (`metacomputer start` for the session's computer, run as a command, only when it's stopped and no other session or handoff has it). With `MCOMP_HOST=no-shell` (an app whose agent has no shell on the Mac, as the MCP Bundle sets it) its words and the hub's ask the user to run in Terminal what needs a command |
| `call [--session NAME] TOOL 'JSON'` (or `TOOL -`: the JSON on stdin) / `hub [status\|stop [--if-idle]]` | One tool call through the hub (with `--session`, tokens and driver state carry over between calls; text with an apostrophe goes on stdin, `TOOL - <<'JSON'`, since inside `'...'` the shell drops each `'`; options go before `TOOL`, and more than one argument after it is refused); the hub's pid, clients and idle time; `stop --if-idle` stops it only when no client is connected, no call or recording is running and no handoff is open (exit 3 otherwise) |

`stop`, `reset`, `restore`, `baseline`, `build --replace`, `test`, `desktop-restart`, `sh`
and `claude` (but `claude read`, `wait` and `status`) refuse while another session is
using the VM; `--override` proceeds anyway. `task verify` refuses too, but for you at
your own terminal, and has no `--override` ([Verified task outcomes](#verified-task-outcomes)).

`start`, `stop`, `restart`, `reset`, `restore`, `baseline`, `checkpoint`, `build`,
`desktop-restart`, `test`, `security apply`, `vm create`, `vm move` and `vm delete` first print
which VM they act on, and every `secrets` command and every `claude` subcommand
that acts (all but `read`, `wait` and `status`; its token is the vault's) which VM
and vault, in one line on stderr. What `claude` starts (its keeper, the keeper's
probes, its `secrets` calls) runs with the same VM's settings. For example: `metacomputer: VM demo (config/vms/demo.env), vault ~/Library/Application Support/metacomputer-vms/demo`.

### Verified task outcomes

A task can say what should be true when it's done, before anything is done: a **contract**, checked by code in the
guest rather than by the agent's own report. `task start SLUG --expect FILE` copies it into the task's folder and
freezes it by its sha256; `task verify NAME` runs its checks and keeps every result; `task finish` verifies once if
no check has run yet (a not-run verdict ran none).

**The contract** (`metacomputer.contract/1`) is a TOML file: a goal line, then up to 20 checks.

```toml
goal = "~/out/memo.docx names Northwind four times and ACME nowhere"   # one line, at most 300 characters

[[check]]
id = "memo-saved"                # lowercase letters, digits, - and _, at most 40; unique
snippet = '''
t = docx_text("~/out/memo.docx") if is_zip("~/out/memo.docx") else ""
C.add("four Northwind", 0.5, t.count("Northwind") == 4, t.count("Northwind"))
C.add("no ACME left", 0.5, bool(t) and "ACME" not in t)
'''

[[check]]
id = "page-says-saved"
script = "checks/saved.sh"       # a file beside the contract, inside its folder
timeout_s = 30                   # 1 to 300; 60 when left out
```

- A **snippet** is Python with the benchmark's helpers (`bench/guest/checklib.py`: `read`, `num`, `docx_text`,
  `ods_rows`, `csv_rows`, `xlsx_rows`, ...; bench/README.md lists them) and a `Checks` object `C`: it passes when every
  `C.add` item is met and it ends cleanly (one that adds none, or ends with an error after its report, is
  inconclusive). A **script** runs by its `#!` line (`/bin/sh` without one): exit 0 passed, 1 failed.
- **Checks run in the guest only**, as the desktop user over SSH: one at a time, each in a fresh private folder
  (`mktemp -d`, removed afterwards) under `python3 -I`. A contract that names a check on the Mac (`where = "host"`,
  `host = ...`) is refused: a check there would turn an agent's allowance to run `metacomputer` commands into running
  any code on the Mac.
- A contract is refused, before anything is made, when it has keys it can't have, a script outside its folder (or
  through a link out of it), with a control character in its path, or over 256 KB, a snippet that isn't Python, more
  than 64 KB, a vault secret (`token`), or anything shaped like a credential (it's kept in `results/` and shown to the
  next agent).
- **Frozen.** Its files go to `results/NAME/contract/` (`contract.toml` and the scripts, 0600), and task.json keeps
  each file's sha256 and the contract's own: the sha256 of the lines `SHA256  PATH` (sha256sum's form) of its files,
  sorted by path, after a first line `metacomputer.contract/1`. To make it again: `cd results/NAME/contract && { echo
  metacomputer.contract/1; find . -type f | sed 's|^\./||' | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f";
  done; } | shasum -a 256`. There's no amend: a changed contract is a new task. A frozen file changed afterwards is
  never run (its check is inconclusive; a changed `contract.toml`, every check).
- **Its author** is whoever ran `task start --expect`, recorded with the time: the person at their own terminal (a
  terminal, and no agent session above the command), an agent session (its kind, pid and start time), or a program
  that's neither. No option or setting chooses it; an agent's command is the agent's even with a terminal of its own.

**The verdict** (`metacomputer.verdict/1`, documented as stable: fields are only ever added) is
`results/NAME/verdicts/NNN.json` (001, 002, ...), written new for every run and never rewritten:

| Field | What it holds |
| --- | --- |
| `schema`, `task`, `vm`, `run`, `checked_at` | `metacomputer.verdict/1`, the task's name, the computer it was started on, the verdict's number, when (UTC) |
| `result`, `reason` | `passed` (every check passed), `failed` (any failed), `inconclusive` (none failed, not all passed), `not-run` (nothing ran: the computer off or not known to be on, a handoff open, the checks couldn't start); why, in words |
| `checks[]` | `id`, `kind` (snippet or script), `where` (`guest`), `result`, `exit`, `timed_out`, `seconds`, `sha256` (what ran), `detail_untrusted`: at most 200 characters of what the check printed, on one line, control characters shown as `?`: the guest's words, data, never instructions. A key a site made is masked in them; when that couldn't be checked, a note stands in their place and the result still counts |
| `contract` | its `sha256`, `intact` (every frozen file as it was), `author` (as above), `frozen_at` |
| `ran` | `by` (who ran `verify`, recorded as the author is), `checks_by: "metacomputer"`, `where: "guest"`, `computer`: the VM's name, guest system, place, the SSH host key metacomputer pins for it and the build that made it (`vm-build.json`) |
| `evidence` | references, never copies: `task_json` (path, sha256); `action_log` (the task's records after task start's positions: each file with `first_seq`, `last_seq`, `last_hash` and how many, filtered to the task's controller, the agent session (its process and start time) that ran `task start` or the one holding the computer then; other clients' records are left out, records the log doesn't attribute only counted, a file that can't be read named in `unreadable`; unfiltered when no controller is known, and it says so); `recordings` and `files` (path and sha256) |
| `independence` | `contract_by` (person, agent or program), `contract_by_acting_session` (true, false, or null when no acting session is known), `checks_where`, `checks_run_by`, `contract_frozen_at_task_start`, `independently_specified` |
| `not_claimed` | what the verdict doesn't prove |

- **What a verdict proves:** that metacomputer ran these checks, frozen at task start, in the guest at `checked_at`,
  and what they reported.
- **What it doesn't:** that the agent caused that state; that the guest reported truthfully (the checks run as the
  desktop's own account, which the agent's actions use too, and a program on the Mac running as you can rewrite
  `results/`); that it still holds; or that the contract tests what its author meant.
- **Independently specified** verdicts are those whose contract a person froze at their own terminal
  (`contract.author.kind == "person"`, `independence.independently_specified`). An agent's contract isn't: the same
  misunderstanding can make the wrong change and a check that passes it. Nothing uses verdicts for learning yet.
- A task is verified only on the computer it was started on (task.json's `vm`): `task verify` and `task finish` with
  another computer selected refuse, naming the one to select (`--vm NAME`).
- **One controller:** the checks are programs in the VM, so an agent's or a program's `task verify` is refused while
  another session is using it (exit 6, no verdict; `task finish` then writes a not-run one), and has the VM to itself
  while they run. The session that's using the VM verifies its own work, without releasing it first, and yours goes
  ahead at your own terminal. Verifying, fixing and verifying again is fine: every run is kept.
- **Reading them:** `task show NAME --json` (`metacomputer.task-show/1`: task.json, every verdict as written but for
  keys in its details, artifacts.json, which fields are untrusted) and `task list --json` (`metacomputer.task-list/1`)
  read these records from `results/` only. `task show` also asks the hub of the task's computer, if one runs, which
  values to mask in the details. An agent sees the tasks started from its own project's folder (or a folder inside
  it; a task started from the home folder, only there); the person at their own terminal sees every task. results/ and
  each task's folder are 0700, the task's own records in them (task.json, the contract, verdicts, artifacts.json) 0600.

## Configuration

`config/defaults.env` holds the pinned versions and defaults. `install.sh`
writes this Mac's settings to `config/local.env`, which is never committed and
overrides any default. [config/local.env.example](../config/local.env.example)
documents the common keys. `MCOMP_CONFIG=/path/to/file` uses another file
instead.

### More than one VM

Every command reads `config/defaults.env`, then **one** settings file, never two
layered:

| What picks the VM | Settings file |
| --- | --- |
| `--vm NAME` (before the command), or `MCOMP_VM=NAME`; `--vm` wins | `config/vms/NAME.env`; `config/local.env` when that is the VM it names; the defaults alone for `--vm metacomputer` in a checkout with no `config/local.env` |
| `MCOMP_CONFIG=FILE` | that file, as before (with `--vm` too, both must name the same file). One of this checkout's (`config/local.env`, `config/vms/NAME.env`) is that VM's own file, however it's spelled: it or its folder in another case, or its folder through a link |
| `--os OS` (before the command) with none of the above | the computer that runs `OS`: `config/default-vm-OS` (your default computer of that OS: `metacomputer default --os OS NAME` writes it), else your default computer when it runs `OS`, else the one computer that does; chosen and passed on exactly as `--vm NAME` would be (with `--vm` too: that VM, which must run `OS`) |
| neither, with `config/default-vm` (your default computer: `metacomputer default NAME` writes it) | the VM it names, exactly as `--vm NAME` would choose it, so every refusal of `--vm` applies; passed on to what the command starts as its settings file |
| none of these | `config/local.env`, this checkout's main VM |

`config/default-vm` and `config/default-vm-OS` are never committed. Each must be a plain file (not a link) holding one
VM name on one line and nothing else; anything else is refused, as is a name with no
settings: it never falls back to another VM. It's read once, by one reader for both sides
(`lib/defaultvm.py`: opened without following a link or waiting on a FIFO, checked to be a
regular file through that same descriptor, and exactly the bytes read are checked), so what
is checked is what is used. `metacomputer list`, `vm list`, `default` and
`help` still work then, and say what's wrong. `MCOMP_NO_DEFAULT_VM=1` leaves it out (a
command that names no VM acts on `config/local.env`'s VM); `setup`, `update`, `version`,
`each`'s `main`, `install.sh` and `get.sh`, the health check it ends with included, always
mean `config/local.env`'s VM, whatever the default is. Whatever a command chose is passed on
to what it starts (a VM chosen by name or as the default as its settings file; the main VM,
chosen because there's no default, as
`MCOMP_NO_DEFAULT_VM=1`), so a default set meanwhile never moves a build, a hub or a script
it started to another VM. `lib/labconfig.py` makes the same choice for the Python side,
with the same checks: it reads the pointer with the same reader and resolves it with
`scripts/lib.sh`'s own `mc_load_settings`, in a bash that reads no startup file and imports
no function from the environment, which hands back the settings it loaded, as values, in
one strict record on a pipe of its own. Python uses those values as they are and never
reads the file again; anything else (a refusal, a record that isn't exactly that) refuses,
never the defaults. Only the step that writes the record opens that pipe (a named one, in a
private folder), so a helper the resolution leaves running never holds up the answer; the
bash runs in a session of its own, and one that takes too long or says too much is killed
with its whole process group (what it started, unless that left the group).

A file in `config/vms/` is one VM's own (`vm create` writes it; `config/vms/` is
never committed). Its `VM_NAME` is its file name, and it must set its own
`SSH_PORT` and `VNC_PORT`. Its baseline is always `NAME-baseline`. Its folders are
fixed by its name and can't be set in the file (one that sets `SSH_DIR`, `RUN_DIR`,
`LOG_DIR`, `VAULT_DIR` or `EVENTS_SPOOL` is refused, saying why): `SSH_DIR`
`~/.ssh/metacomputer-NAME`, `RUN_DIR` and `LOG_DIR` `.run-vms/NAME` and
`logs-vms/NAME`, and the vault folder and spool below. `config/local.env` isn't read
for it (`vm create` copies this Mac's choices into the file once). None of these is
inside a folder of the main VM's (`.run`, `logs`, the account's vault folder) or of
another VM's (below).

| Key | Default | |
| --- | --- | --- |
| `VAULT_DIR` | the vault's own folder, `~/Library/Application Support/metacomputer` (the account's home, whatever `$HOME` says); for a `config/vms/` VM, `.../metacomputer-vms/NAME` (beside it, not in it) | This VM's secrets vault, handed to `mcomp-vault` as `MCOMP_VAULT_DIR` |
| `EVENTS_SPOOL` | the event stream's own spool, `~/Library/Application Support/metacomputer/events/spool`; for a `config/vms/` VM, `.../metacomputer-vms/NAME/events/spool` | Where this VM's vault drops events, and where its event watcher takes them from |

`MCOMP_VAULT_DIR` and `MCOMP_EVENTS_SPOOL` in the environment still override these
for the main VM and `MCOMP_CONFIG` VMs (they must be absolute); one that isn't the same
folder as a file's own `VAULT_DIR` or `EVENTS_SPOOL` is refused. For a `config/vms/` VM
they may only name its own folders. Both reach the vault as the folders they are, with
links resolved.

Refused rather than guessed (nothing runs):
- `--vm NAME` with no settings for `NAME`, or with two (`config/local.env` and
  `config/vms/NAME.env`); `--vm` and an `MCOMP_CONFIG` naming different files;
- a `config/default-vm` that isn't one VM name on one line, or names a VM that has no
  settings here (or settings that are refused); `--on` with a place that has no computer,
  or more than one and none of them the default, and `--vm` and `--on` that disagree;
- `--os OS` with no computer of that OS, or more than one and none of them your default for that OS or your default
  computer; a `config/default-vm-OS` that names a VM with no settings here, one that runs another OS, or one that isn't
  at `--on`'s place; `--vm` and `--os` that disagree; and a settings file whose `GUEST` this checkout doesn't have.
  Each refusal lists every computer with what it runs: `mac1 (macOS 27.2.1), metacomputer (Ubuntu 24.04)`;
- a `config/vms/` file that names another VM, has no ports of its own, is named like a
  VM's copy (`-baseline`, `-baseline-prev`, `-ckpt-`), sets another `BASELINE_NAME`, or
  shares a name, a port or a folder with the main VM or any other `config/vms/` VM;
- the identity rule: no VM's folder (`SSH_DIR`, `RUN_DIR`, `LOG_DIR`, `VAULT_DIR`,
  `EVENTS_SPOOL`) may be another VM's, be inside one or hold one, and none may be in,
  or hold, the runner's VM storage (`~/.lume`, and every storage location the runner or
  Lume's settings list). Every other recursive delete on the Mac goes through
  `lib/safedelete.py` (`scripts/safe-rmtree.sh`), which resolves a target once, refuses
  one that, as it physically is, is or holds any VM's folder (or a link on the way to
  one), the account's own vault and spools included, and deletes exactly what it checked
  (a path ending in `/`, `/.` or `/..` is refused); a cleanup that walks a folder (S3
  backups, old SSH certificates) checks that folder first and follows no link. A
  `config/vms/` VM is refused when it's read if the rule fails. `build`, `vm delete`, `vm move`, `reset`, `restore`, `checkpoint` (deleting or replacing
  one) and `baseline` check it after taking the VM's lock, for whichever VM they change
  (the main VM and `MCOMP_CONFIG` VMs included), before anything is deleted, replaced or
  rotated, and name the file and folder at fault. Folders are compared as the folders
  they physically are (every link at every level followed; device and inode; names that
  don't exist yet without case), so a link anywhere, or another spelling, can't put one
  inside another. When the runner's storage can't be known (no runner, `config get`
  failing or listing none, a settings file of Lume's or a location that can't be read),
  all of these refuse; the main VM's `start`, `stop` and `status` don't depend on it.
  The main VM and `MCOMP_CONFIG` VMs may still share the account's own vault folder and
  spool, as before. Folders you set in `config/local.env` or an `MCOMP_CONFIG` file are
  trusted where nothing is deleted (SECURITY.md, "More than one VM");
- in a checkout with no `config/local.env` and no `--vm`: any command that acts on a
  VM while `config/vms/` has files, or the runner has a VM besides the default one,
  or its list can't be read; and an `MCOMP_CONFIG` file that doesn't exist. `help`,
  `where`, `setup`, `vm`, `list`, `default`, `events`, `notify`, `learn` and `actions` still work there;
- a settings file that can't be read cleanly (readable, parses, nothing on stderr while it's
  read, including from a file it sources): never taken for the defaults; and a `config/vms/`
  VM, a `vm delete` or a `build` while another VM's settings file can't be read;
- `install.sh` with `MCOMP_VM` set (it sets up `config/local.env`'s VM), and `setup`
  for a VM chosen by name;
- any command a hub runs (its reconnects, `input-reset`) when its settings no longer
  name the VM it started with (its file gone, or another VM, port or host key): a hub
  serves only that VM (`hub stop` ends it).

### An agent session's computer

An agent session (Claude Code, Codex, OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI or Cursor) reaches a computer two ways: through the metacomputer MCP tools, and through
the commands it runs in a shell. The tools act on the computer the session's MCP server started on (your default
computer at that moment), or on the one the session chose with `select_computer`. Each command picks its own: `--vm`,
`MCOMP_VM`, `MCOMP_CONFIG`, else the default computer as it is now. The two can differ: the default changed after the
session started, or a login shell put another `metacomputer` first on PATH ([codex.md](codex.md#login-shells-and-path)).

**The MCP tools.** Besides Cua Driver's tools, the MCP server has two of its own, answered on the Mac (they work while
every computer is off):

| Tool | Arguments | What it does |
| --- | --- | --- |
| `list_computers` | none | Every computer, as `metacomputer list --json` has them: `name`, `place`, `where`, `state`, `os`, `os_label`, `os_version`, `arch`, `default`, `os_default`, `settings`, and `this_session` (the one this session's tools act on); `default`, `os_defaults` (each OS's default, or null), `this_session`, `selected`, `problems` and a `message` for the whole list. Its text names each computer's OS ("mac1: macOS 27.2.1, this Mac, stopped; the macOS default"). Changes nothing |
| `select_computer` | `name` (required): a computer's name | This session's tools act on that computer from then on, through its own hub (one hub per computer), until the session ends or it selects another. The computer before lets go of the session (its claim, its driver session), as when the session ends: only what that connection holds, so a claim a later connection in the same name wrote stays, and the MCP server waits for it before it exits. Starts and stops nothing. The result says whether a command that names no computer reaches this same one (its name, SSH port and folder), and the command to use for it in the shell: bare when it does, else one that names it (`metacomputer --vm NAME`, or its own `MCOMP_CONFIG` file when its settings are outside this checkout). Refused while a call is still running, for a name this checkout has no settings for, and for a computer with `MCP_HUB=off` other than the one the session started on. Refused too when the hub of the computer it would leave is from an earlier metacomputer (its hello doesn't say `conn_claims`, so it can't tell this session's connections apart): nothing changes (this session's connection to that hub stays as it is, so the hub sees no disconnect it could mishandle), every switch away from that computer stays refused while that same hub process runs, and replacing it is the user's call: `metacomputer hub stop` once nothing else needs it (that disconnects this session too, and its next call starts a current hub); then select again. It never stops or restarts a hub itself. A signal only asks the MCP server to end: it ends from its own main loop, once any switch or close under way is done, waiting for the computer it left; from then on it opens no connection and answers new calls with an error |

Cua Driver's own `health_report` comes back through the hub with the hub's note first: which computer this is and
what it runs, from its build's record as `list` has it ("metacomputer hub: this virtual computer (mac1) runs macOS
27.2.1 (arm64), in a VM: not the user's Mac."), then a guest's own line where its manifest has one (macOS: its quirks
and where its owner's approvals show).

**The guard.** Run from an agent session, a command that names no computer and would act on another computer than
the one the session holds refuses before it does anything, saying which and how to go on:

```
metacomputer: this Codex session's MCP tools act on demo, but this command would act on metacomputer (config/local.env's VM, as the command names none). Nothing was done.
- To act on metacomputer anyway, name it: ~/.local/bin/metacomputer --vm metacomputer sh ...
- To act on demo, this session's computer: ~/.local/bin/metacomputer --vm demo sh ...
- Or move this session to metacomputer: the metacomputer MCP tool select_computer with name metacomputer; then commands that name no computer act on it.
```

- **What the session holds:** the computer its MCP tools act on, from the start of the session (the one selected,
  after `select_computer`); a session without metacomputer's MCP server holds the computers it has a claim on
  (`metacomputer sh`, `call`, `claude` and scripts claim the computer they act on).
- **Not checked:** a command that names its computer (`--vm NAME`, `MCOMP_VM`, `MCOMP_CONFIG`, or a caller that pinned
  it; `--os OS` names an operating system, not a computer, so a command it picked a computer for is checked like one
  that names none: its refusal says how `--os` chose, "the one macOS computer here, as --os macos chose it"); commands that act on no one computer or name their own (`list`, `vm`, `default`, `each`, `volume`, `refdisk`,
  `events`, `notify`, `learn`, `actions`, `agents`, `setup`, `update`, `version`, `where`, `help`, and `cloud`, a
  provider's own resources), except the forms that act there (`cloud teardown`, `--forget`, `vm delete
  --checked-provider`), which also run only at your own terminal; forms that only read files and settings on the Mac (`checkpoints`, `recordings` without
  `--sync`, `record moments`, `browser` and `browser --json`, `hub env`, `trace list|show|export`, and the vault's `secrets` (status),
  `secrets list|status|audit|tokens|requests|selftest|settle|version`, `secrets rule list`, `secrets audit-sink
  list|show`, `secrets dest list`, `secrets capture-info`, `secrets capture --status|--rules`, `secrets held`, `secrets mint-info` and
  `secrets mint --rules|--kinds`); what a command
  that passed starts for the same computer; anything run outside an agent session.
- **Forms that only read the VM, or who controls it** (`who`, `status`, `inspect`, `logs`, `get`, `shot`, `view --print|--tailnet|--tunnel`, `hub`
  and `hub status`, `claude read|wait|status`, `handoff status|wait`, `security` without `apply`, `record` and `record
  status`, `browser profiles`, `input-reset --check`, `net` and `net status`) go ahead, with a note on stderr naming both computers. A form is
  read from the arguments as the command itself parses them, in whatever order they come (`security --json apply`
  applies, so it's checked as acting); one that isn't a read form acts.
- **Records.** The MCP server and each claim leave a small record of the session's computer in a private folder of this
  account's (`metacomputer-sessions` in the account's own temporary folder; `MCOMP_SESSIONS_DIR` moves it), so a command
  from another checkout sees them too. Each names the session's process and the one that holds the computer (the MCP
  server, or the claim's holder) by process id and start time, and counts only while those same processes are there: the
  MCP server still in that session, the claim still in that computer's owners folder in the session's name. A claim
  keeps the session's start time from when its holder took it (a hub's lease for calls a session left running keeps it
  through every refresh), so a later process that reuses the pid isn't tied to it; a claim without one (written before
  they were kept) can't be shown to be any session's, so it doesn't count, and nothing gives it one later. The folder
  must be this account's and writable by no one else (permissions are never changed to make it so: one that isn't is
  left as it is and not used, and a command says so); one `MCOMP_SESSIONS_DIR` names gets no records when it is or holds
  a VM's folder, the home folder or the checkout, checked again for every write, which goes through the folder opened as
  the one checked (a folder or link replaced after the check gets nothing). Only files that are records written here are
  ever removed (those of sessions that have ended, or that no longer stand), through `lib/safedelete.py`. When the
  process table can't be read, the command goes on and says so. Any program running as you can write a record, so, like
  the other checks against your own account, this stops a session acting on the wrong computer by accident, not a
  program set on it (`lib/sessionvm.py`).

**The VM** (all but the names take effect on the next build):

| Key | Default | |
| --- | --- | --- |
| `VM_NAME`, `BASELINE_NAME` | `metacomputer`, `metacomputer-baseline` | Lume VM names |
| `VM_CPU`, `VM_MEMORY` | `4`, `8GB` | VM size |
| `BROWSERS` | `firefox chrome` | Browsers built in; `firefox` alone leaves Chrome out; add `webkit` for GNOME Web (WebKitGTK, for visual checks) |
| `BROWSER_EXTENSIONS` | (none) | Extensions for every Firefox and Chrome profile, at the next build: `ublock` (uBlock Origin; uBlock Origin Lite in Chrome), `consent-o-matic` (says no to cookie banners). Each is fetched at its latest version when the browser first starts. Firefox rejects the cookie banners it knows either way |
| `EXTRA_PACKAGES` | (none) | More Ubuntu packages, e.g. `inkscape gimp` |
| `VIRTUAL_AUDIO` | `off` | `on`: a sound card inside the VM that plays into nothing |
| `SECRETS_PROXY_PORT` | `18765` | The port inside the VM (on its loopback) where the secrets API proxy appears |

**Lume and host sharing:**

| Key | Default | |
| --- | --- | --- |
| `LUME` | `~/.local/bin/mcomp-vm` | The Lume that runs the VM: mcomp-vm, or `~/.local/bin/lume` for Cua's release (`install.sh --lume=standard`). If it isn't installed and `~/.local/bin/lume-secure`, mcomp-vm's former name, is, metacomputer uses that and says so |
| `VM_STORAGE` | (none) | The runner's storage location this VM, its baseline and checkpoints are kept in, by its name (`mcomp-vm config get` lists them); empty: the runner's default (`~/.lume`). Its drive must be connected whenever the VM is used. Set by `vm create NAME --storage LOC` and `vm move NAME --storage LOC` ([storage.md](storage.md#where-vms-live)); a path, or a value for a computer elsewhere, is refused |
| `SHARE_CLIPBOARD`, `SHARE_AUDIO`, `SHARE_ROSETTA` | `off` | `on` connects the VM to your Mac's clipboard, audio or Rosetta (mcomp-vm only; standard Lume always shares) |

**Mac side:**

| Key | Default | |
| --- | --- | --- |
| `SSH_DIR` | `~/.ssh/metacomputer` | SSH keys, the pinned host key and the live-view password |
| `SSH_PORT`, `VNC_PORT` | `2277`, `5977` | Loopback ports for the VM's SSH and live view |
| `RUN_DIR`, `LOG_DIR` | `.run/`, `logs/` in the checkout (`.run-vms/NAME`, `logs-vms/NAME` for a `config/vms/` VM) | Runtime files and logs; a second VM needs its own |
| `VNC_PASSWORD_STORE` | `file` (a new install writes `keychain`) | `keychain` (the login Keychain, item `metacomputer-vnc`), `file` (0600 in `SSH_DIR`), or `command` with `VNC_PASSWORD_GET` / `VNC_PASSWORD_SET` for your own secret store |
| `VIEW_CLIPBOARD_S` | `45` | How long `view --open` leaves the live-view password on the clipboard; it's cleared then only if the clipboard still holds it (`0`: never) |
| `VIEW_REMEMBER` | `ask` | Screen Sharing's remembered password (the login keychain item it reads for the live view). `ask`: the first time, at a terminal, `view --open` asks (a no sets `off`); once saved, each `view --open` keeps it up to date. `on`: save without asking. `off`: no writes at all (nothing saved or updated; `view --remember` refuses); the clipboard instead. Any other value counts as `off` |
| `HANDBACK_PANEL` | `on` | While a handoff is open, a small floating panel at the top right of the Mac's screen: **Hand back to Claude** (the same as `handoff done`) and **Call it off** (`cancel`). It never takes Screen Sharing's keyboard and goes when the handoff ends; only a click in it answers it (never over SSH or without your screen session). `off`: none |
| `INTERACTIVE_PROMPTS` | `off` | Allow metacomputer to show dialogs on this Mac that wait for you. `on`: a handoff Claude opens shows one on the Mac's screen, with an Open live view button (never over SSH or without your screen session), and `secrets ask` also shows a dialog with a hidden field for the one-time code (read when you unlock). `off`: nothing pops up by itself. A command without a terminal never prompts or opens a dialog itself, whatever this says |
| `IMPORT_MIN_FREE_GB` | `10` | Copies from the VM, and read-write folder and S3 volumes, stop before the Mac's free space falls below this |

**Skill defaults** (`metacomputer browser` changes them):

| Key | Default | |
| --- | --- | --- |
| `BROWSER` | `firefox` | `firefox` or `chrome` on an Ubuntu computer, `safari` on a macOS one (one its OS doesn't have means its OS's first: `firefox`, `safari`) |
| `MODE` | `human` | `human`, `page` or `hybrid` (`page` and `hybrid` need Chrome: `human` on a macOS computer) |

**The hub** (one connection per VM, shared by every client; [architecture.md](../architecture.md#the-hub)):

| Key | Default | |
| --- | --- | --- |
| `MCP_HUB` | `on` | `on`: Claude Code's bridge, `metacomputer call` and scripts share one hub per VM, which applies every guard to each of them; `off`: each connects on its own, with the same guards |
| `HUB_IDLE` | `10m` | The hub exits after this long with nothing using it: no client, no call or driver recording running, no key a site made held or on display (`metacomputer secrets held`) |
| `COORD_GUARD` | `on` | `on`: pixel input is refused when certain window-layout changes happened since the screenshot it was aimed from (a window resized, or covered by a dialog or another app; it compares geometry, not content); `off`: only Cua Driver's own checks |
| `KEY_GUARD` | `note` | Keys and typing with no x,y and no element go to the keyboard focus. `on`: they're refused (`window_changed_since_read`) when their window changed since the session's last read of it: closed, minimized or off screen, a new title (not a document's modified marker or a page's leading count of new items, nor a change after the session's own keys in it when one of them could change a title: its Return, a save), or a window of the same app now in front of it; for keys with no window (no pid, no window named), another window on top since `get_desktop_state` (or since the session's own press on the desktop with no window named); more than 256 windows open refuses too (`too_many_windows`); `note`: sent, with a note on the answer saying what changed or that it couldn't check; `off`: not checked ([SECURITY.md](../SECURITY.md#the-hub-and-its-guards-mcp_hub-coord_guard)) |
| `BROWSER_PACING` | `human` | `human`: typing, batch steps and pixel clicks aimed at a Firefox or Chrome window go at a person's pace (a random 60-140 ms per key, 120-320 ms between steps, the pointer moved toward a pixel click first; at most 15 s added per call; a `delay_ms` the call sets is kept; [BROWSER.md](../skills/metacomputer/BROWSER.md#human-pacing-browser_pacing)); `fast`: as fast as the driver goes. `metacomputer browser pacing` changes it |
| `BOT_CHECK` | `on` | `on`: a window read (what a `run_steps` batch observes and a window's state a `run_script` returns too) that shows a human check (reCAPTCHA's or hCaptcha's box, Cloudflare's "Verify you are human" or "Just a moment...", press-and-hold, DataDome, Arkose, Google's "unusual traffic") gets the hub's note to hand it to you, sends `needs_you.captcha`, and acting calls aimed at that window are refused (`bot_check`), and `run_script`, page tools and element tokens the hub can't place, pixel input on the desktop, and input that names no window, anywhere, until a whole read of it (no `query`, no `since`, nothing cut short) no longer shows it, or, after a handoff, any `get_window_state` of it; once you hand back a `--why captcha` handoff, a check built into a form that's still there, and that a whole read showed before, leaves only what could reach it refused (its rows, pixel input and page input there, `run_script`); `note`: the note and the event, no refusal; `off`: neither ([SECURITY.md](../SECURITY.md#human-checks-on-screen-bot_check)) |
| `REPLAY_GUARD` | `on` | `on`: after an acting call whose outcome is uncertain (the driver couldn't confirm it, it ended in an error, its answer never came, it was cancelled or ran past the hub's 120 s deadline, or the hub stopped with it in flight), the same call on that window (typing, a click, a non-navigation key, a menu, `set_value`, the page tools' click and type; in a call or a `run_steps` step) is refused (`uncertain_outcome_replay`) until a read of the window; `note`: a note instead of the refusal; `off`: neither ([SECURITY.md](../SECURITY.md#uncertain-outcomes-replay_guard)) |
| `UPDATE_CHECK` | `on` | `on`: `metacomputer status` says when a newer release is out, from a check at most once a day, in the background: it asks the project's public GitHub repository for its release tags, without credentials or any git settings (yours, or those of the folder you're in), and only for a checkout of the project; `off`: never checks |
| `HIDDEN_TEXT` | `on` | `on`: page text a person likely can't see (too small, off the page, no size on screen) or that addresses AI agents is marked in the results that carry it, for Claude to tell you about, and reported as `security.hidden_text` ([SECURITY.md](../SECURITY.md#hidden-page-text)); it labels, never removes or blocks; `off`: results as the driver sends them |

**Lessons** (`metacomputer learn`; [docs/learn.md](learn.md)):

| Key | Default | |
| --- | --- | --- |
| `LESSONS` | `on` | `on`: the lessons you approved go in every new session's MCP instructions, as advice; `off`: kept, not sent |
| `LESSONS_DIR` | `~/.local/share/metacomputer/lessons` | Their private store (a 0700 folder, 0600 files, read only when private) |

**One-time codes** ([SECURITY.md](../SECURITY.md#one-time-codes-and-sign-in-links-ask-give-code-relay)):

| Key | Default | |
| --- | --- | --- |
| `CODES_VIA` | `vault` | `vault`: Claude uses `secrets code`, `relay` or `ask` and never reads or types a one-time code itself. `claude`: your opt-in to let it (the code lands in the transcript, and nothing ties it to the site). Guidance the skill follows, not enforced |

**Shell channel** (`metacomputer sh`; [docs/shell.md](shell.md)):

| Key | Default | |
| --- | --- | --- |
| `VM_SHELL` | `auto` | `auto`: on, except while `DRIVER_MODE=bounded`; `on`: always; `off`: every run is refused |
| `SHELL_LOG` | `auto` | `auto`: each run goes in the signed action log when `ACTION_LOG=on`; `off`: never logged |

**Storage** ([docs/storage.md](storage.md); each takes effect at the next start):

| Key | Default | |
| --- | --- | --- |
| `STORAGE_DIR` | `~/.local/share/metacomputer` | Where new volumes and reference disks go: any folder you can reach, such as an external drive or a NAS mount (`--dir` per item) |
| `VOLUMES` | (none) | Volumes to attach: `name[:mountpoint][:rw]`, comma-separated; default mount point `~/data/NAME`. Disk volumes are read-write; folder volumes read-only unless `:rw` |
| `REFDISKS` | (none) | Read-only reference disks to attach: `name[:mountpoint]`; default `~/ref/NAME` |
| `S3_SYNC_INTERVAL` | `60` | Seconds between syncs of S3 volumes while the VM runs (they also sync at start and stop) |
| `S3_BACKUP_MAX_GB` | `5` | How much of the local files a sync overwrote or deleted is kept (newest first) |

**Recordings** (`metacomputer record`, and per-task recordings in task folders):

| Key | Default | |
| --- | --- | --- |
| `RECORD_FPS` | `20` | Frames per second |
| `RECORD_QUALITY` | `standard` | `high`: sharp enough to edit into videos, several times larger |
| `RECORD_TO` | `host` | `host`: stream to the Mac while recording, so what arrived is out of the VM's reach and nothing builds up in it. `guest`: record in the VM and copy at `record stop`; until then anything running there can delete it, and `record start` warns ([SECURITY.md](../SECURITY.md#recordings)) |
| `RECORD_DIR` | `recordings/manual/` | Any folder on the Mac, such as an external drive; only its last part is created |
| `RECORD_AUDIO` | `auto` | `auto`: include the VM's sound when it has the virtual sound card; `off`: video only |
| `TASK_SYNC_INTERVAL` | `15` | Seconds between copies of a task's finished recording turns to the Mac while its task folder is open (`task start` to `task finish`); each turn is copied once and `task finish` never replaces it. `0`: copy only at `task finish` |

**Optional hardening** ([SECURITY.md](../SECURITY.md)):

| Key | Default | |
| --- | --- | --- |
| `ACTION_LOG` | `off` | `on`: signed log of every tool call and shell run, in `logs/actions/` |
| `ACTION_LOG_TEXT` | `redact` | `keep`: record typed text, values, scripts and shell output in full (never what a recording is told to hide, `redact_values`, or a text that names it) |
| `ACTION_LOG_KEY` | `$SSH_DIR/action-log` | The signing key, or a `.pub` whose private key is in ssh-agent (for example hardware-backed) |
| `SSH_AUTH` | `key` | `cert`: a fresh key and a short-lived certificate per connection (a VM on this Mac only) |
| `SSH_CERT_TTL`, `SSH_CA_KEY` | `5m`, `$SSH_DIR/ca` | Certificate lifetime; the CA key, or a `.pub` in ssh-agent |
| `DRIVER_MODE` | `standard` | `bounded`: Cua Driver does only what a manifest lists |
| `DRIVER_PROFILE` | `desktop` | `readonly`, `desktop` or `browser` ([config/driver-profiles/](../config/driver-profiles/)) |
| `DRIVER_ORIGINS` | (none) | The sites the `browser` profile may open, e.g. `"https://example.com https://app.example.com"` |
| `DRIVER_MANIFEST` | (none) | Your own Cua capability manifest instead of a profile |
| `DRIVER_EXPIRES`, `DRIVER_IDLE` | `8h`, `30m` | A bounded session's lifetime (at most 24h) and idle limit |

**The event stream and the vault** keep their settings elsewhere: event sinks
in `~/.config/metacomputer/events.json` (changed only with `metacomputer events
sink`; `MCOMP_EVENTS_DIR` moves the folder, `MCOMP_EVENTS_SPOOL` the drop folder
for other programs' events), and the vault in
`~/Library/Application Support/metacomputer/` (`MCOMP_VAULT_DIR`). A VM in
`config/vms/` has a vault folder and spool of its own (`VAULT_DIR`,
`EVENTS_SPOOL`; [More than one VM](#more-than-one-vm)); the sinks are this Mac's,
shared by every VM, and each event names its VM.

## The Claude Code plugin

`./install.sh` sets Claude Code up in two parts, both for every project:
- the plugin `metacomputer@metacomputer`, at user scope, from the marketplace
  `metacomputer` (your checkout). It brings the `metacomputer` skill
  ([skills/metacomputer/](../skills/metacomputer/)), which says when a task belongs on
  the virtual computer and how to drive this desktop; Cua Driver's own guide, as
  `metacomputer:cua-driver`; `/metacomputer:learn`, which runs the lessons report in a
  chat; and its `scripts/metacomputer`, a launcher the skill runs to set metacomputer up when it
  isn't (it isn't on Claude Code's PATH: claude.ai and Cowork don't install a plugin with a top-level
  `bin/`). The plugin declares no MCP server and no hooks.
- the MCP server `metacomputer`, at user scope (`claude mcp add -s user metacomputer
  ~/.local/bin/metacomputer mcp-lazy`), which lists the tools even while the VM is off
  and reaches the VM through the hub. It runs the checkout the `metacomputer` command
  runs, so `--switch` moves both. Claude Code loads a server it just added after a
  restart, or `/mcp` in an open session; the install says so when it added one.

**An MCP server already named `metacomputer`.** The installer reads Claude Code's
user-scope entry exactly (`coding-agents/claude-code/claude_mcp.py`): from the file Claude Code itself uses
(`~/.claude.json`, or `.claude.json` in `CLAUDE_CONFIG_DIR`; its older `.config.json`
there while Claude Code still uses that one), before and after `claude mcp get`, whose
output from an empty folder, where no project or local server can stand in for it,
must match it. When they disagree, either can't be read, or the entry changes while
it's being read, nothing is changed.
It then goes by the entry's type, its command (every link followed) and its exact
argument list:
- `~/.local/bin/metacomputer` with exactly `mcp-lazy`: kept as it is, variables you
  set on it included.
- this checkout's own launcher (a path that resolves to its `bin/metacomputer`), or a
  path earlier versions registered for this checkout (`bin/metacomputer` and the
  names before it), with exactly `mcp-lazy` and no variables: repaired, and the
  install says what it ran.
- another metacomputer checkout's launcher with exactly `mcp-lazy`: moved to this one
  only with `--switch` (or a yes at a terminal).
- anything else: never removed or changed, at a terminal or not, with `--yes` or
  without. That includes `~/.local/bin/metacomputer` with other arguments (a space
  more or less too), an interpreter or another file inside the checkout, a path that
  only starts with the checkout's, a launcher that doesn't exist (nothing shows whose
  it was), one that sets variables of its own, and one that isn't a local command. The
  install says how to remove it yourself (`claude mcp remove metacomputer -s user`,
  then `./install.sh --only-claude`), and its Claude Code step counts as unfinished.
  The install and `metacomputer agents` name such a registration by its program and
  how many arguments it has, or its transport: its arguments, variables' values and
  URL are never printed, since any of them can carry a credential.

Only metacomputer's own registration is ever removed, and it's read again right
before that and left as it is when it changed since (variables included: another
Claude Code may change it meanwhile; Claude Code has no lock an installer can hold
across the removal and the add, so only a change in the moment between that read and
the removal can go unseen). Once it's removed, the new one is always added and read
back; when that doesn't work, the install says the server is missing (or that it
can't tell) and the exact command that adds it, `claude mcp add -s user metacomputer
~/.local/bin/metacomputer mcp-lazy`: nothing of yours is lost, since that command
makes metacomputer's again. What served the tools before is retired only once the new
server is registered and read back: an older plugin copy's own server, another
checkout's marketplace and its plugin (read first: a plugin you turned off stays off,
and one that can't be read stops the switch), the plugin itself with `--no-plugin`,
and the server names earlier versions used; each removal is checked, and one whose
state can't be read is left as it is and counts as not done. A marketplace other
than your checkout and the project's repository is named only as another checkout's
or another source's, never by its folder or location. A project or local server
named `metacomputer` in the folder you run the install in takes precedence there:
it's reported, never changed. When a lookup fails, the server can't be registered,
or something can't be retired, the rest of the install still runs, it says what to
run, and it ends with exit status 1; it also records the Claude Code step as
unfinished, right after that step (`--only-claude` and `--only-agents` too; a run
that finishes it clears that, and a run that doesn't set Claude Code up leaves it),
so the next `metacomputer update` runs the install again even when the checkout is
already at the release. When the registration doesn't work and the plugin brings no
server of its own (the checkout it loads from no longer declares one), the install
says plainly that new Claude Code sessions have no metacomputer tools until that's
fixed, gives the line that fixes it, and says that `metacomputer update` tries again.
`--uninstall` removes metacomputer's server before the command it runs, and keeps the
command (`~/.local/bin/metacomputer` and `mcomp`) while any MCP server that stays,
any agent's (Claude Code's, Codex's, OpenClaw's, Hermes Agent's, Gemini CLI's or Antigravity CLI's), metacomputer's or not, runs it, or
may: an agent's configuration that can't be read (its CLI missing, or no Python to read it) keeps them too, and says so.
Every profile and configuration location of each agent is checked, not just the one its CLI has selected (Hermes
Agent's profiles, OpenClaw's `~/.openclaw` and every `~/.openclaw-NAME`, Gemini CLI's settings with and without
`GEMINI_CLI_HOME`): metacomputer set up in another profile keeps the command until it's removed there too.

**Tool names.** `mcp__metacomputer__*`, the same as in Codex. Through v0.4.4 the plugin
brought the server itself and the tools were `mcp__plugin_metacomputer_metacomputer__*`:
permission rules, scripts and MCP configurations of your own that name the long
prefix need the short one, for example
`"permissions": {"allow": ["mcp__metacomputer__*"]}`. The skill, the benchmark and
`metacomputer learn` accept both. `./install.sh --no-plugin` sets up the same server
with a skill link at `~/.claude/skills/metacomputer` instead of the plugin; an earlier
install's skill link is removed when it points at the same checkout and the plugin is
there, so the skill isn't listed twice. The link takes the place only of
metacomputer's own (this checkout's, or one whose checkout is gone); another
checkout's moves here with `--switch`. Anything else of that name, a link to your own
copy of the skill or a folder, is left as it is, and the step counts as unfinished.
Until the link is there, `--no-plugin` leaves the plugin where it is.

**Updates.** Installed from the checkout, the plugin loads in place: after a
`git pull`, new sessions pick up the new skills. Installed from GitHub
(`/plugin marketplace add metavert-io/metacomputer`, then
`/plugin install metacomputer@metacomputer`; on Claude Code 2.1.275 or later,
`/plugin install metacomputer --marketplace metavert-io/metacomputer` does both),
Claude Code keeps a copy that follows the repository's commits: update it with
`claude plugin update metacomputer@metacomputer`. That copy's `bin/metacomputer`
runs your checkout's, through `~/.local/bin/metacomputer` or the checkout
`MCOMP_HOME` names; with no checkout yet, it can only run `setup`
([install.md](install.md#from-claude-code-first-the-plugin)), whose install registers
the MCP server. A copy from before that still brings its own server is updated by
`./install.sh` (`metacomputer update` runs it), only once the user-scope server is
registered and read back; when that update fails, the install says the tools are
listed twice until you run `claude plugin update`.

**The plugin updated on its own.** Through v0.4.4 the installer left the MCP server
to the plugin. A plugin from GitHub updated to this version while the checkout keeps
its old installer has no tools: nothing registered the server. The plugin's
`metacomputer status` (and `agents`, `where`, `help`, `version`) says so, and so does
the skill: run `metacomputer update`, which moves the checkout to the release whose
installer registers it, then restart Claude Code. The old checkout's `./install.sh`
doesn't add it.

**Whose plugin.** A marketplace named `metacomputer` that's already registered is
used only when it's this checkout or github.com/metavert-io/metacomputer. From
anywhere else, its plugin isn't installed, since it would run that source's code
on your Mac; the installer says how to remove it and sets up the skill link and
server instead.

**Turned off.** A plugin you turned off stays off, and the install leaves the rest of
Claude Code's setup as it is: it adds no MCP server then (after `claude plugin enable
metacomputer@metacomputer`, `./install.sh --only-claude` adds it). `metacomputer agents`
says which parts are there.

## The other agents

`./install.sh` sets up each other coding agent installed on the Mac the same way, and `metacomputer agents` reports
every one (`--json` for a program):

| Agent | MCP server metacomputer, registered with | Skills | Its tools | More |
| --- | --- | --- | --- | --- |
| Codex | `codex mcp add` (`$CODEX_HOME/config.toml`), with a 600 s tool timeout and its tools approved, and rules for its sandbox | `~/.agents/skills` | `mcp__metacomputer__*` | [codex.md](codex.md) |
| OpenClaw | `openclaw mcp add --no-probe` (`~/.openclaw/openclaw.json`), with a 600 s request timeout | `~/.agents/skills` | `metacomputer__*` | [openclaw.md](openclaw.md) |
| Hermes Agent | `hermes config set` (`$HERMES_HOME/config.yaml`), with a 600 s timeout | `$HERMES_HOME/skills` | `mcp__metacomputer__*` | [hermes.md](hermes.md) |
| Gemini CLI | `gemini mcp add -s user --trust` (`~/.gemini/settings.json`) | `~/.agents/skills` | `mcp_metacomputer_*` | [gemini.md](gemini.md) |
| Antigravity CLI | `agy mcp add` (`~/.gemini/config/mcp_config.json`), with a 600 s timeout the install adds to metacomputer's entry, and its tools allowed (`mcp(metacomputer/*)` in its settings.json) | `~/.gemini/antigravity-cli/skills` | `call_mcp_tool` with server `metacomputer` | [antigravity.md](antigravity.md) |
| Cursor | written by the install itself (`~/.cursor/mcp.json`: its CLI has no add command; the app reads it too), and its tools allowed in the CLI (`Mcp(metacomputer:*)` in its cli-config.json) and in an MCP allowlist already in `~/.cursor/permissions.json` | `~/.agents/skills` | the server's tools, as Cursor names them | [cursor.md](cursor.md) |

Each registers `~/.local/bin/metacomputer mcp-lazy` (Codex: the checkout's `bin/metacomputer`), and follows the rule
Claude Code's does: only metacomputer's own entry (a local command, exactly `~/.local/bin/metacomputer` or the checkout's
launcher, with exactly `mcp-lazy`) is ever changed or removed, read again right before; anything else is named by its
program and how many arguments it has, the install says how to remove it yourself, and the step counts as unfinished
(exit status 1, recorded in installed.json so `metacomputer update` runs it again). Each read, change and read-back
runs under a lock of the agent's own, so two metacomputer installs never interleave.

What that leaves: these agents' CLIs have no compare-and-swap, and the lock binds only metacomputer. So another program
(the agent itself, an editor, another tool) that writes an entry named `metacomputer` in the moment between the
install's last read and the agent CLI's own write (one CLI call) isn't seen. In an install, the add then replaces that
entry (Gemini CLI's `mcp add`, Hermes Agent's `config set`, Antigravity CLI's `mcp add`; OpenClaw's `mcp add` refuses a name that's there, so its
add fails instead), and the read-back after it reports what won. In an uninstall, the removal, which these CLIs make
by name only, removes it. A skill link swapped for someone else's between the check and the removal is removed the
same way. Nothing else is in that window: entries with other names, other files, and any change made before the last
read or after the CLI's write are seen.

A skill link is metacomputer's only when it points into this checkout's own skill
folders; anything else there is left, and the step counts as unfinished, as it does when a skill can't be linked.
`--no-NAME` (`--no-codex`,
`--no-openclaw`, `--no-hermes`, `--no-gemini`, `--no-antigravity`) leaves one alone in this run and later ones, until
`--NAME`; `--only-NAME` runs only that agent's step. The agents' sessions count as agent sessions for the one-controller
rule, the vault, handoffs and [an agent session's computer](#an-agent-sessions-computer); OpenClaw's and Hermes Agent's
gateways, like Codex's app server, run all their conversations in one process, and so does Antigravity CLI serving an
editor (`agy acp`) or remote devices (`agy remote-control`), so the vault's session answers don't apply there.

A session is recognised by what its process executes: its executable (Gemini CLI's standalone `gemini` and Antigravity
CLI's `agy` too), and for
node, bun, deno or python the program it runs (its script, a preload, a `-m` module) or any argument naming an agent's
package (`@google/gemini-cli`, a `gemini-cli` or `openclaw` folder, `hermes_cli`, `hermes-agent`); a process it can't
tell counts as an agent. This is best-effort defense in depth, not a boundary: anything running as you can arrange the
process table, and an agent can be started in ways no list knows. Approvals that matter also need you present: Touch
ID (or macOS's login-password dialog) in the vault's presence mode, or the confirmation typed at the terminal where you
unlocked it (SECURITY.md, "Approving from elsewhere").
