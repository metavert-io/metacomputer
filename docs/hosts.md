# Mac hosts you control

A Mac host is another Mac of yours that runs metacomputer and keeps VMs for this one: a Mac mini in a closet, a
rented Mac, the Mac at the office. This Mac stays the controller (the hub with all its guards, the vault, recordings,
the action log and the CLI run here); the VMs, macOS or Ubuntu, run on the host, behind the host's own gateway.

```bash
metacomputer host add mini --ssh you@mini.example.com          # prints one line for the host's authorized_keys
metacomputer host status mini                                   # once its owner has added the line
metacomputer vm create work --on mini                           # an Ubuntu VM on the host
metacomputer vm create mac1 --on mini --os macos                # a macOS VM there (you approve it from here)
metacomputer --vm work start | status | sh -c 'uname -a' | view --open | stop
metacomputer list --on mini                                     # the computers there, with what they run
```

## How it's put together

```
this Mac (the controller)                         the host (its account's sshd, key only)
  hub, vault, CLI, recordings                      authorized_keys: command="/usr/bin/env -i ... agent.py ...",restrict
  ssh -> the VM (its own keys, its pinned key)       lib/hostkit/agent.py (its forced command, clean environment)
    ProxyCommand: ssh -> the host  ===========>       relays bytes to 127.0.0.1:PORT, the VM's own gateway
      (this Mac's key for the host,                     -> the VM's sshd (no host LAN, tailnet or host services)
       the host's pinned key)                         runs the host's own metacomputer for create, start, stop...
```

- **This Mac's key for the host** (`~/.ssh/metacomputer@hosts/NAME/controller`, made by `host add`) can do one thing
  on the host: run its host agent, which does only a fixed list of operations (below). No shell, no terminal, no port,
  agent or X11 forwarding.
- **The VM's own keys** are made on this Mac too, one per role (the desktop user's shell, Cua Driver's MCP server,
  maintenance, the vault's fill and API-proxy accounts). Only their public halves go to the host, which puts them in the
  VM's root-owned key lists beside its own. The VM's host key is pinned on this Mac from its build, as `mcomp-NAME`.
  So everything metacomputer does in the VM (the hub, `sh`, `put`/`get`, recordings, the live view, the vault's fills)
  is SSH from this Mac to the VM, end to end: the host relays it and can't sign in as this Mac.
- **The VM is the host's**, made and kept by the host's own metacomputer: its runner, its disk, its gateway, its
  baseline and checkpoints, its 2-VM limit for macOS, its handoffs and locks.

## Setting up the host

On the host (in person, or over your own remote access to it):

1. Install metacomputer as usual (`./install.sh`; `metacomputer setup`): the VM runner and the gateway are what the
   host needs. For macOS VMs, an Apple-silicon Mac.
2. Turn on Remote Login (System Settings > General > Sharing > Remote Login) for the account that will keep the VMs, if
   it isn't on already. Key-only SSH is best; nothing about sshd's settings changes for this. It must be the Mac's own
   sshd that answers this Mac's connection: an SSH server that doesn't read `authorized_keys` (Tailscale SSH, say)
   would ignore the line's forced command and its `restrict`, so reach the host's sshd (its tailnet address with
   Tailscale SSH off, or its LAN address).
3. Nothing in that sshd's settings may stand in the line's way: no `ForceCommand` or `ChrootDirectory`, `AcceptEnv`
   no wider than `LANG LC_*` (macOS's own) and `PermitUserEnvironment no` (the default), as sshd itself gives them for
   that account (`sshd -T`), no `Match` block but by `User` or `Group` (one by address, host or port makes the
   answer depend on the connection, so it's refused whether it holds for this one or not), `UseDNS no` (the default:
   with yes, sshd may match the controller by its resolved name rather than its address), and every settings file
   readable by it. `metacomputer host doctor`, run
   there, checks it ([below](#what-could-get-in-the-lines-way)); `host add` refuses a host that doesn't pass.
4. The account's login shell is `/bin/zsh`, `/bin/bash` or `/bin/sh`, and nothing it reads for every command
   (`~/.zshenv` for zsh) prints anything: sshd runs the forced command through that shell, and its output would land in
   the relayed SSH.

On this Mac:

```bash
metacomputer host add mini --ssh you@mini.example.com [--port 22] [--checkout DIR] [--python PATH] [--fingerprint SHA256:...]
```

It makes this Mac's key for the host and prints **the line** the host's owner adds to that account's
`~/.ssh/authorized_keys` on the host (one line; wrapped here):

```
command="/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \"SSH_ORIGINAL_COMMAND=${SSH_ORIGINAL_COMMAND-}\"
\"SSH_CONNECTION=${SSH_CONNECTION-}\" \"MCOMP_ENV_PROBE=${MCOMP_ENV_PROBE-}\" /opt/homebrew/bin/python3 -I -E -B
/Users/you/metacomputer/lib/hostkit/agent.py --controller k3x9q2",restrict ssh-ed25519 AAAA... metacomputer-controller-k3x9q2
```

`--ssh`'s address is an IP address or a DNS name: not a scoped (`%zone`) or link-local one, which would be whoever
answers on one of this Mac's links. `--checkout` is the host's metacomputer checkout (`/Users/ACCOUNT/metacomputer` unless given) and `--python` its
Python 3.9 or later (Homebrew's, `/opt/homebrew/bin/python3`, unless given): absolute paths, as the line names them.

Then it reads the host's SSH host key and shows its fingerprint for you to check on the host itself (there:
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`); you type `yes`, or give the fingerprint you read there with
`--fingerprint`. Pinning is yours to do at your own terminal, `--fingerprint` too: from an agent or a script, `host add`
prints the line and stops before it reads the host's key (a fingerprint on its command line could come from the same
unauthenticated read). Nothing is ever pinned on trust. The key is
pinned as `mchost-NAME` in this Mac's folder for the host; a host that answers with another key later gets nothing.
Then it checks the line works (the agent's `hello`). Run it again once the line is there: it goes on from where it is
(the same key, the same id).

Run on a host that's set up already, it changes none of its settings (which provider made it, for one a provider did).

### What comes back, and what it means

`host add` and `host status` ask for the agent's `hello` with a probe variable, and take the host as set up only when
the agent itself answers, whole, with this Mac's id and nothing in the line's way. This Mac's key for the host is
deleted only on proof: that the line isn't safe there, or that something else answers it.

| What comes back | What it means | What happens here |
|---|---|---|
| The agent's `hello`, with this Mac's id; its own check finds nothing in the line's way | It works | Nothing to do |
| "Permission denied", no connection, or no answer before the key got in | The line isn't there yet, or the host can't be reached: nothing ran with the key | The key stays. Try again once the line is there |
| A `hello` whose check found something in the way (a stop of `host doctor`'s: a `ForceCommand`, a wider `AcceptEnv`, another login shell), or the probe variable got through the host's sshd | The line isn't safe there | **REMOVE THE LINE NOW**: the key is deleted |
| Another program's answer: it ends well without the agent's `hello`; the `hello` has another line's id; words on its standard output, then a failure; or it takes the request for a program (`no such file or directory: mchost/1`) | Something else answers this Mac's key | **REMOVE THE LINE NOW**: the key is deleted |
| The connection drops once the key got in, or no answer in 60 seconds | Nothing either way | The key stays. Try again |
| The agent's own refusal: it couldn't list the host's VMs, the host has no runner, its Python is too old, it was started with variables its line doesn't give it | The agent answers, but can't work | The key stays. It says what the agent said |
| The line's Python or checkout isn't there, its code doesn't load, or it was killed | The line runs, but not to its end | The key stays. It says what the host said |
| A `hello` whose check couldn't be made (launchd or `sshd -T` gave no answer), or with no check in it | The agent answers, but nothing says whether the line is safe | Not taken as set up. The key stays |
| A `hello` of another version's protocol, or something printed after it | The agent answers, but not as this Mac's version expects | The key stays. It says which |

For all but the first, `host add` exits 3 (1 with REMOVE THE LINE NOW), and `host status` 1.

**REMOVE THE LINE NOW** comes first, with why. `host add` then doesn't save the host. When this checkout has computers on
it, or a provider made it for this Mac, its settings stay but the key goes all the same: those computers can't be
reached until the host is safe again and `host add` runs again, which makes a new key and line (the same controller id,
so they're its computers again). A provider's host has nobody to add a line, and it bills until it's ended:
`metacomputer host remove NAME` ends it.

`metacomputer host list` shows the hosts; `metacomputer host status NAME` asks the host's agent (its system, the VMs it
keeps for this Mac, how many macOS VMs run there of the 2 macOS allows, and what `host doctor` finds there).

## The line, and what it allows

`command="..."` is the line's forced command: whatever this Mac asks, sshd runs only the host agent
(`lib/hostkit/agent.py --controller ID` in the host's checkout), with the request in `SSH_ORIGINAL_COMMAND`.
`restrict` takes away everything else that key could do: no terminal, no port forwarding (local, remote or `-W`), no
agent or X11 forwarding, no `~/.ssh/rc`. The id is this Mac's on that host: it's in the line, never in a request.

The agent starts with a clean environment, and never through bash. sshd hands the line to the account's login shell,
which expands its three variables (the request, its peer's address for the log, and host add's probe: below) and
nothing else; `/usr/bin/env -i` then starts the host's Python with only those and a fixed PATH, isolated (`-I -E -B`:
no `PYTHON*` variable, no user site-packages, not the script's folder on its path), and the agent by its absolute path.
So nothing sshd passes on from the connecting Mac (its `AcceptEnv`: `BASH_ENV` and the like, if it takes them) reaches
the agent or anything it runs. The agent does nothing when it sees a variable its line doesn't give it: a line that
isn't the one `host add` printed.

The agent takes a request of the form `mchost/1 OPERATION WORDS...`, single spaces between lowercase letters, digits,
`-`, `/` and `=`, 160 characters at most, and nothing else: no quotes, no shell, no paths, no options. The operations
(lib/hostkit/words.py):

| Request | What the host does |
|---|---|
| `hello` | its system, this controller's id, how many of its VMs it keeps for it, its 2-macOS-VM count, its login shell, what `host doctor` finds there, whether host add's probe variable got through sshd, and its features (what it takes beyond `mchost/1` as it began: `runner_vnc`, `admin_password`, `approved`; this Mac checks them before making a macOS VM there or asking `approved`, and asks you to update an older host first) |
| `list`, `status NAME`, `id NAME` | this controller's VMs there, with what they run; one of them; the host's id for it |
| `create NAME OS [from=NAME]` | a new VM, `ID-NAME` there, made by the host's own `vm create` and build, with this Mac's public keys, the live view's password and, for a macOS VM, its setup admin's password on stdin: OS `ubuntu` or `macos`; `from=`: a copy of an approved macOS VM of this controller's there |
| `start NAME`, `stop NAME [force]`, `delete NAME` | the host's own `start`, `stop`, `vm delete` of it |
| `checkpoint NAME list`, `checkpoint NAME save\|restore\|delete LABEL` | its checkpoints, the host's own way |
| `approved NAME` | for a macOS VM its owner approved from this Mac: the host's own `--vm ID-NAME macos baseline`, which checks the three approvals itself (its own SSH to the VM) and only then takes its baseline, kept as approved |
| `ssh NAME`, `view NAME` | a relay of its SSH, or its live view, on the agent's stdin and stdout, to the VM's own port on the host's 127.0.0.1: its gateway's (SSH; an Ubuntu VM's VNC), or its runner's loopback live view (a macOS VM's) |

- A VM's name in a request is up to 17 lowercase letters, digits and dashes (so `ID-NAME` fits the host's own rule
  for a new VM's name); a checkpoint's name up to 40.
- Every VM the agent acts on is in this controller's own list on the host, `.hosted/ID/vms.json` (0700): the host
  owner's VMs and another controller's are never seen, started, relayed to or deleted through it, whatever they're
  called. A VM it didn't make is never adopted: a name the host already has settings, a runner VM or keys for is
  refused.
- A VM is acted on only while it's still the one the agent made for this controller: its settings carry the line
  the host's `vm create` wrote with the agent's id for it, and its pinned host key is the one its build pinned
  (recorded at create). One that isn't (deleted on the host and another made under its name, its settings replaced,
  it rebuilt) is taken off this controller's list, with nothing done to it, and the request is refused. When its
  settings or its pinned key can't be read, the request is refused and the list stays as it is. A request
  that changes the VM (create, start, stop, delete, a checkpoint) makes that check, and runs every step, under the
  host's own lock on it (the one its build, start, `vm delete` and checkpoints take; a copy's source's too), passed on
  to each step: none of the host's own commands can delete, rebuild or replace the VM between the check and a step.
  Nothing it does meanwhile waits on this Mac: a step's output goes on only as this Mac takes it (the rest is dropped
  past 256 KB), and each step has a deadline, so a controller that stops reading can't keep the host's lock.
- A create checks everything before it writes anything (the keys, the live view's password, the name free in the
  list, the host's settings, its runner and its keys folders), and one change at a time goes to each VM: create,
  delete, start, stop and checkpoints share its lock (`.hosted/ID/NAME.lock`), and another meanwhile is refused.
- A relay goes only to the port of that VM's own gateway (the host's `mcomp-netgw` for it, checked by its pid file,
  its command line and its listening socket, and once connected, that it's the process that accepted the connection:
  nothing is relayed before), or, for a macOS VM's live view, of its own runner (checked the same way: its pid file,
  `RUN_DIR/lume.pid`, its command line, `run ID-NAME` with `--vnc loopback --vnc-port` that port, and its socket; a
  runner that serves no live view, an older one, gets nothing relayed), only while the VM runs, and never while the host's owner holds that VM
  (approving it, or a handoff there): never to another program on the host. A relay that's running when they take it
  is closed within seconds (the agent looks again every 2 s while it lasts, whatever either side does: nothing in the
  relay blocks, so a side that stops reading can't hold it open; what it holds for a side, 256 KB at most each way, is
  dropped, not delivered).
- Everything it's asked is logged on the host (`logs/host-agent.log` in its checkout, 0600, a JSON line each: when,
  which controller, from which address, what, how it ended), refused requests too. No key, password or stdin goes in
  it.
- What it does, it does with the host's own metacomputer (argument lists, never a shell), in the host account's own
  environment (nothing sshd or this Mac passed on) and with no default computer (every command names its VM, so the
  host's own default, even one that doesn't resolve, never decides or blocks one of this Mac's), so the host's locks,
  handoff gate, sitting gate and 2-VM limit hold for this Mac's VMs as for its own.
- A VM it makes gets none of the host's own settings but its runner: the host's `vm create` writes its file as a VM
  kept for this controller (whose it is and the host's id for it, `SSH_AUTH=key`, no clipboard, audio or Rosetta
  shared, its live view's password in a file), and metacomputer's defaults for the rest, whatever the host's own
  `config/local.env` says (`SSH_AUTH=cert`, `DRIVER_MODE`, sharing, sizes).

## What could get in the line's way

The line's `env -i` protects the agent; it can't protect what runs before it. sshd runs a key's forced command through
the account's login shell, after its own settings, so these on the host can pre-empt or undermine the line:

- **`ForceCommand`** (anywhere, or in a `Match` block that applies to the account): sshd runs it instead of every key's
  own command, the line's too. The agent never runs, and whatever that is gets this Mac's key. A `Match` block that
  applies to the account can set any of what follows, and wins.
- **`ChrootDirectory`**: the line's absolute paths aren't there.
- **`AcceptEnv` wider than `LANG LC_*`, or `PermitUserEnvironment` that isn't `no`**: the connecting Mac's variables
  (or `~/.ssh/environment`) reach the login shell before the line's command, and any one that shell reads is a way in:
  `BASH_ENV=$(command)` runs in bash (its value is expanded: no file is needed), `ZDOTDIR` or `HOME` in zsh. Even one
  taken by name counts (`AcceptEnv BASH_ENV SHLVL`, which a probe variable can't show), so `host add` doesn't rely on
  its probe alone: the host's agent reads the settings of the sshd that runs it, and `host add` refuses a host where
  they're wider than macOS's own.
- **Another source of keys**: an `AuthorizedKeysCommand`, an `AuthorizedKeysFile` elsewhere, or another line for the
  same key earlier in the file (sshd uses the first that matches, with its options).
- **The login shell**: it must be `/bin/zsh`, `/bin/bash` or `/bin/sh` (others are refused). Before the line, zsh
  reads `ZDOTDIR` and `HOME` (its `.zshenv`) and `/etc/zshenv`; bash reads `BASH_ENV`, `SHELLOPTS` and `BASHOPTS` (with
  `PS4`, code), `ENV` as sh, and `HOME` (`~/.bashrc`, when it sees sshd started it); `/bin/sh` runs the shell
  `/private/var/select/sh` names (bash in sh mode unless changed). `/etc/ssh/sshrc`, which sshd runs before every
  command (`restrict` keeps only `~/.ssh/rc` from running), and the shell's own startup files must print nothing.
- **Tailscale SSH** (or any SSH server that doesn't read `authorized_keys`): it ignores the line altogether.

`metacomputer host doctor [--json]`, run on the host, doesn't read sshd's settings itself: it asks sshd for them
(`sshd -T`, sshd's own configuration dump, for this connection), so quoting, `Include`, `Match` and its patterns are
sshd's own. Which sshd: the listener among the agent's parents, with every `-f` and `-o` of its own command line, in
order (sshd takes the last `-f`), or an sshd among them whose own command line is there (an `sshd -i -f ...` a
launchd job started): its arguments, never another's; with neither (sshd started by launchd for each connection),
Remote Login's own (launchd's `com.openssh.sshd`, which runs `/usr/sbin/sshd -i` with no settings file or option of
its own), but only when it's the one launchd job (the system's, the GUI session's or the account's) that runs an
sshd. It says **stop** for any of the above, and whenever it can't tell: parents it can't read, a command line it can't
read exactly (a value with a space in it, a relative `-f`), another sshd job in launchd (which one served this
connection can't be told), a launchd job it can't read (one launchctl says is gone since it was listed, as
Spotlight's short-lived workers, isn't a job), a launchd domain it can't list (only launchctl's own answer
that the domain isn't there, as for an account with no GUI session, counts as one with no jobs), an `sshd -T` that fails, an `Include` whose folder the
account can't list (root's sshd may see files there it can't), an `Include` with a wildcard in a folder's name (as
in `/etc/ssh/sites/*/*.conf`: folders the account can't list may hold files root's sshd reads, and sshd says nothing
when some others matched), or any `Match` block with a criterion other than
`User` and `Group`, whether it holds for this connection or not (one evaluation speaks only for this connection: a
block that holds can hide what another connection gets), or a `Match` or `Include` line it can't read whole in what
sshd says of it (one of about 1,000 characters or more, which sshd cuts there; on an sshd before 10.0, as older
versions of macOS have, a `Match` line with a single quote, a backslash or an `=`: write its names as they are, or
whole in double quotes). Then **check** (another key source) and
**note** (which sshd, what the login shell reads). The agent's `hello` carries the same findings, and `host add` and
`host status` refuse a host with any stop, or with no findings at all: REMOVE THE LINE NOW when the check found
something, "not working yet" when it only couldn't tell ([above](#what-comes-back-and-what-it-means)). Run at a terminal
there, not through sshd, it checks Remote Login's own.

`sshd -T` as the account (no root) needs a host key it can read: the system's are root's only, so it stops with "no
hostkeys available"; the check makes a throwaway one for each run (`-h`, which changes nothing checked). Every
settings file has to be readable by the account (macOS's are). It can't see Tailscale SSH, what the shell's startup
files print, or settings edited since the listener started (it reads the files as they are now): **restart Remote
Login after changing sshd's settings** (System Settings > General > Sharing > Remote Login, off and on; or restart the
listener), then run `host add` again. `host doctor` and `host add` say so too.

What it takes, then, is a stock-like sshd: Remote Login's own (or one listener whose `-f` and `-o` it can read), with
`AcceptEnv` no wider than `LANG LC_*`, `PermitUserEnvironment no`, no `ForceCommand` or `ChrootDirectory`, `UseDNS no`,
`Match` blocks by `User` or `Group` only, and `Include`s whose folders it can list, named without wildcards (a
wildcard in the file's name, as macOS's own `sshd_config.d/*`, is fine). Anything else is refused, saying which.
Custom launchd wrappers that start sshd under another name aren't detected (its sshd is taken for Remote Login's):
use stock Remote Login, or a listener whose command line shows its `-f`.

## Making and using VMs there

```bash
metacomputer vm create NAME --on HOST [--os macos] [--from NAME] [--no-build] [--yes]
```

- `config/vms/NAME.env` here says where it is (`PLACE=HOST`, `PROVIDER=mac-host`, `TRANSPORT=host`); the build asks the
  host's agent to make it. The host's output is shown here as it comes (escaped). Then this Mac pins its host key and
  keeps the host's id for it (`.run-vms/NAME/remote.json`) and what it runs (`vm-build.json`), so `list`,
  `list_computers`, `health_report` and `--os` say it without asking the VM.
- Hosts are places: `--on HOST` and `list --on HOST` take a host's name, and `--os macos --on HOST` picks the macOS
  computer there. A host isn't part of `cloud`.
- `start`, `stop`, `status`, `sh`, `put`, `get`, `record`, `recordings --sync`, `call`, `view`, the hub's tools and
  `secrets` work as for any computer reached over SSH. `checkpoint NAME` (stopped), `checkpoints`, `restore NAME` and
  `checkpoint --delete NAME` are the host's. `restore` finishes a desktop recording first, but copies no other recording
  from the VM (`recordings --sync` does, while it runs).
- **The live view**: `view --open` or `view --tunnel` listens on this Mac's `127.0.0.1:VNC_PORT` and carries each
  connection through the host's agent to the VM's live view there (its own password, made here and given to the host at
  create): an Ubuntu VM's VNC, through its gateway; a macOS VM's runner's loopback live view (mcomp-vm 0.7.2-mcomp.4 or
  later on the host), which serves its display on the host's 127.0.0.1 only, with no window on the host's screen. A
  second view while that relay is open uses it again (its 20 s counted afresh); `stop` and `vm delete` close it.
- **The vault** binds it by the host and the VM: the tunnel is this Mac's ssh to the host (`lib/hostkit/vault-tunnel`,
  pinned by its contents, with its words pinned too: this Mac's key, the host's pinned key, `ssh NAME`), the VM's host
  key, and the host's id for the VM, which the vault asks for (`id NAME`) before every connection. A VM made again
  under the same name (on that host or another) has another id and another host key, and gets nothing until you bind
  it again.
- Not from here (the host's own): `reset` and `baseline` (its baseline is the host's), `net` (its network is the
  host's gateway: no host LAN, tailnet or host services, whatever its settings; egress and allowlists are the host
  owner's to set there), volumes and Mac folders, its size (`VM_CPU`, `VM_MEMORY`: metacomputer's defaults on the
  host).

## macOS on a host

- **The approvals are made from this Mac**, through the VM's live view: `metacomputer --vm NAME macos approve` (in
  Terminal on this Mac's screen; `vm create` runs it right after the build at your terminal, unless `--approve
  later`). It holds the VM for you here (its hub stopped, no agent's call reaches it), starts it on the host if it's
  off, opens its live view in Screen Sharing through the host's agent, opens System Settings in the VM at each pane,
  and, when you press Return at your terminal with macOS's password box open, types the setup admin's password
  into the live view, through a connection of its own to the host's agent (never this Mac's port, which another
  program could take; this Mac made that password at create and gave it to the host's build; it's in your login
  Keychain here, `metacomputer-macos-admin`, account NAME). Once the three are on and you press Return, the host's
  agent checks them itself and takes the VM's baseline there, kept as approved (`approved NAME`; `macos baseline` here
  asks for it again), so copies of it arrive approved. From an agent, `macos approve` opens a handoff that asks you to
  run it in your terminal here. The host's owner can still approve it on the host's own screen (`metacomputer --vm
  ID-NAME macos approve` there), and must for a VM made by an earlier version (this Mac doesn't have its setup admin's
  password: `macos approve` here says so). **Not yet tested live end to end:** the relayed live view, the password
  typed through it and `approved` have run only in the no-VM tests, never from a controlling Mac to a real Mac host
  (the live view's front door itself was tested live on a local macOS VM).
- **Copies** (`vm create NAME --on HOST --os macos --from APPROVED`) are made on the host from an approved macOS VM of
  this Mac's there: no clicks, no download. A copy holds its source's lock from before it reads the source until its
  own keys are in place (the source's keys and its admin's sudo are what put them there), so the source can't be
  deleted, rebuilt or replaced under it. `--from` is only for a guest whose VMs are copies of an approved one
  (macOS): for an Ubuntu VM it's refused before anything is written, here and by the host's agent.
- **Its settings here** are its guest's own, as for a macOS VM on this Mac (`vm create --os macos` runs the guest's
  create check: `GUEST=macos`, `ADMIN_USER=lume` and the rest its computers are given), with the hosted ones.
- **The 2-VM limit** is the host's: every macOS VM running there counts, the host owner's own and other controllers'
  too. `start` is refused past it, saying which run.

## What the host's owner sees and does

- Their `metacomputer list` shows each VM as `ID-NAME` (`config/vms/ID-NAME.env`, whose first lines after its ports
  say which controller it's kept for and its id), and they can do with it anything they can do with their own: start,
  stop, look at it, delete it. They
  can see and do everything in it (they own its disk and its hypervisor): **a host is trusted with what runs in its
  VMs**, the vault's fills into them included.
- `.hosted/ID/vms.json` lists what the agent keeps for each controller; `logs/host-agent.log` says everything it was
  asked. Their own `metacomputer vm delete ID-NAME` of one also removes its entry there and its keys folder
  (`~/.ssh/metacomputer-ID-NAME`, the controller's public keys with it), as the agent's delete does; its plan says so.
- The host keeps its own keys for each VM (it builds and stops it), and the controller's public keys beside them.

## Deleting a VM there

`metacomputer vm delete NAME` asks the host first: its agent deletes the VM's checkpoints (each with the host's own
`checkpoint --delete`), then the VM with the host's own `vm delete` (its baseline, settings and keys there). Only once
the host has deleted it does this Mac let go of it: its identity (so its vault binding and every token made for it
stop working), its live view's relay, its settings. A host that refuses (a checkpoint that won't go, a handoff there)
leaves everything here as it was, so the same command can run again.

A host that's gone, or can't be reached any more: `metacomputer vm delete NAME --forget`, at your own terminal (an
agent gives you the command; it's refused while the host's agent answers). It lets go of the VM here only (its
identity, tokens, vault binding and settings) and says what may be left on the host (`ID-NAME`: its disk, baseline,
checkpoints, settings and keys, and its entry in `.hosted/ID/vms.json`) and how its owner removes it there. Then
`host remove` goes ahead.

## Removing a controller

- On the controller: delete its VMs there first (`metacomputer vm delete NAME` deletes them on the host too), then
  `metacomputer host remove NAME`, which removes this Mac's settings and key for the host and says what's left there.
- On the host: remove the line (the one ending in `metacomputer-controller-ID`) from that account's
  `~/.ssh/authorized_keys`. From then on that key gets nothing there. VMs it left are the host owner's to delete:
  `metacomputer vm delete ID-NAME`. A macOS VM's setup admin's password stays in the host's login Keychain until
  `security delete-generic-password -s metacomputer-macos-admin -a ID-NAME` there, as for any macOS VM.

## A host a provider makes for you

A provider can make a Mac host for this Mac: Amazon EC2 rents an EC2 Mac as a dedicated host, sets it up and registers
it here as `ec2-mac-N` ([aws.md](aws.md), "macOS: an EC2 Mac host"). It's a host like any other (`--on ec2-mac-N`,
`host status`), with one more setting, `HOST_PROVIDER`, and its life is the provider's: the delete of this Mac's last
VM there ends it, and `host remove` of one ends it there (with the provider's credentials) rather than only forgetting
it here, even before its settings exist (a setup cut off: the provider's own record, `.run-hosts/NAME/remote.json`,
says whose it is). `vm delete --forget` of its last VM ends nothing there and says so, with the command that does. A VM
there says its host is billed by that provider (`status`, `rates`), not "nothing is billed". The line, the agent and
everything above hold as they are.

## What isn't supported yet

- Host-side recordings: recordings are made in the VM and copied out over its SSH, as on any computer.
- Moving a VM between hosts, or between this Mac and a host.
- A host's own network rules from the controller (egress, allowlists).
