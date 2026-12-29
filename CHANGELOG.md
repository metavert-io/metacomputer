# Changelog

All notable changes to metacomputer are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.12.0] - 2026-12-29

### Changed

- **A weaker promise: not every program that metacomputer installs is pinned** (PRIVACY.md, the README, the plugin's
  page). These are the current version when they're installed, which the pages didn't all say: the VM's packages from
  Ubuntu, Mozilla and Google, Homebrew's own installer and the packages it installs, and, if you ask for them, browser
  extensions and Claude Code in the VM. What is installed, and how it's checked, is as before.
- **`volume delete` asks before it deletes an S3 volume**, and says how many older versions of files go with it: the
  ones that its syncs kept, which may be nowhere else. A script needs `--yes`.
- **`build --replace` refuses while another session is using the computer**, with `--yes` too, as `reset` does, and
  also while you have the computer yourself (a handoff). Ask before you take over; `--override` goes ahead.
  `./install.sh --replace-vm` stops there as well, and names the command to go on with.
- **`get --task` and `shot --task` take only the name of a folder in `results/`**: no `..` and no leading `/`.
- **`get` stops once nothing has arrived from the virtual computer for two minutes**, as the other copies do.
- While the vault is locked, `metacomputer secrets audit-sink list` also shows a sink that hasn't received anything yet.
- **A weaker promise: the firewall on your own server doesn't cover your containers and virtual machines there**
  (docs/remote.md, SECURITY.md). The pages said that only SSH comes in and nothing goes out to private addresses. That's
  so for the server itself, and never was for what it only passes on: a port that a container of yours publishes can be
  reached from outside, and nothing limits where the container connects to. What your agent runs there can't use this
  (its account has no `sudo` and isn't in Docker's group). Give containers and virtual machines a server of their own.

### Fixed

- **Your clicks in the live view arrive as you made them** (session-init, `guests/ubuntu/live_view_reset.py`,
  `lib/live_view_reset.py`; SECURITY.md "Handing the computer to you", docs/guide.md "When Claude needs you"). On an Ubuntu
  computer, the live view's server read everything that a viewer had sent between two pictures. On a busy computer a click's
  press and release could then reach a page in the same instant, which some pages ignore, and a viewer that had stopped reading
  held up everyone's clicks for up to 20 seconds. Each viewer has threads of its own in the server now (`-threads -sb 0 -rfbwait
  20000`): your clicks and keys go in as they come, and the picture answers a click sooner. A viewer that takes nothing for 20
  seconds is dropped; until then the others' picture stands still, but not their clicks and keys.
- **After a quiet minute, the live view's picture is there at once.** Once nothing had moved for a minute, the server used to
  rest for about 2 seconds at a time, and whoever connected then, or was watching, waited for the end of that rest to see the
  screen change. It doesn't rest that long any more. On a still screen that takes 2 to 3% of one processor while someone is
  connected (0.1% before).
- **The live view closes when the size of the computer's screen changes, and its server is looked after.** With threads, the
  server would stand still for good after such a change, so it's started again: open the live view again. The desktop's session
  also looks every 5 minutes, and starts the server again when it's gone, when it stands still, or when it still holds 100
  connections that have ended (300 while someone is connected; each can leave a thread and two open files behind). A server
  that's still there when the desktop logs in again is ended first.
- **A computer built by an earlier version gets all of this without a rebuild.** Opening a handoff, `metacomputer view --open`
  and `metacomputer input-reset` in your own terminal restart a server that runs with other settings, once after each start of
  the computer, and say so in one line (reconnect if your viewer was open). They also restart one that has stopped passing on the
  screen, or that still holds 100 connections that have ended. In `input-reset --json`, `live_view` has `settings` (`current`,
  `old` or `none`), `held` (a number) and `still` (`true` or `false`) now, and no longer `allinput`. A build that sets the live
  view's password again starts the new server once the old one has ended, and ends one that doesn't within 3 seconds. Tests:
  `tests/test_guests.py` ("the live view's restart program"), `tests/test_handoff.py`, `tests/test_install.py`, and on a real
  computer `tests/test_input_vm.py` L (30 clicks from a viewer that takes every picture while a film plays; the screen's size
  changed while someone watches; the first picture after a minute with nobody connected).
- **The suites that need a real computer pass on a busy Mac too** (`tests/test_input_vm.py`, `tests/test_options.py`,
  `tests/test_hidden_text_vm.py`, `tests/test_vault_codes_vm.py`, `tests/test_web_vm.py`). They ask a read of a window for up to
  15 seconds, click a field once it's in the window's list, count an app as launched once its window is there, and count a
  page's events once all have arrived. The stand-in computers of `tests/test_recording.py` no longer take the settings file of the
  run they're part of.
- **The agents' settings files are written whole or not at all.** With no room left on the disk, a settings file that the
  install was changing (Cursor's, Antigravity CLI's, Codex's) stays as it was.
- **Codex's `config.toml` stays a link when it is one**, and what's saved in it while the install or a benchmark runs isn't
  lost. For a link, the install says which two lines to add to the file yourself. After a session, a benchmark puts the file
  back exactly as it was; one with Windows line ends (CRLF) lost them.
- **An empty `settings.json` of Antigravity CLI's counts as one that isn't there**: the install puts metacomputer's rule in
  it, instead of asking you to add the line yourself.
- **Your own link or folder at `~/.claude/skills/metacomputer` stays** when metacomputer is installed without the plugin.
  The run says to move it away if you want metacomputer's skill there, and ends with exit 1. A link into another checkout
  of metacomputer moves to this one with `--switch`, or when you say yes. Until metacomputer's own link is there,
  `--no-plugin` leaves the plugin where it is.
- **Uninstalling a spare checkout leaves what the installed one uses**: the secrets vault's program, and the Claude Code
  plugin from GitHub.
- **A settings file of this checkout that `MCOMP_CONFIG` names is that VM's own, however it's spelled**: the file or its
  folder in another case, or the folder through a link. It could be taken for a separate file: `vm list` showed the VM
  twice, and `stop` ended the main VM's network instead of its own.
- **The commands for the VM's runner that `install.sh --uninstall` and a VM that won't stop tell you to run name the VM's
  storage location**, when it has one (`VM_STORAGE`), so they reach that VM.
- **`setup` from the plugin takes a checkout that has a default computer or Mac hosts.** It refused one as holding files it
  didn't know.
- **`get.sh`'s lines and errors no longer end in the name of an option**, and its colours end where they should.
- **A script run through a link to the checkout (`scripts/build-vm.sh`, say) finds the VM's running gateway.** It left it
  running, on the VM's ports.
- **`metacomputer update` stops your main computer's idle hub from any agent session.** From one whose tools act on another
  computer it was refused, and the hub went on with the older code until it ended by itself. What an update couldn't do,
  it now says why in one whole line.
- **`restore` rolls back all of a checkpoint's volumes, or none.** Every snapshot is copied before one takes the place
  of a volume's image. While one can't be copied, no volume changes, the computer isn't replaced, and the message says
  so. One that's stopped in the last step says which volumes are rolled back already: run it again. On a drive that
  isn't APFS there has to be room for all the copies at once.
- **A checkpoint saved again keeps its old volumes until the new ones are there**
  (`checkpoint NAME --replace --with-volumes`). When one can't be copied, the checkpoint there was stays as it was, and
  nothing of the new one is left behind. On a drive that isn't APFS there has to be room for both; where there isn't,
  delete the old checkpoint first.
- **A checkpoint that isn't whole can't be restored.** When a save over an old one (`--replace`) or a delete is stopped
  or fails half way, the computer and the volumes in it may not belong together. `checkpoints` marks it and `restore`
  refuses it: save it again, or delete it.
- **`checkpoint --with-volumes` holds every disk volume that `VOLUMES` lists, or isn't saved.** One that can't be
  found, or whose record can't be read, used to be left out; now it's named.
- **Each checkpoint has its own snapshots of its volumes.** Two computers whose names and checkpoints read the same
  once joined (`lab` with `a-b`, `lab-a` with `b`) shared one file. Where an earlier version did that, the file belongs
  to the checkpoint that was saved last. Restoring the other one is refused, and the message says how to go back to it
  without its volumes.
- **`checkpoint --delete` deletes the snapshots of volumes while the computer runs, too.** Earlier versions left them
  there, and a checkpoint saved later by the same name, without volumes, brought them back when it was restored. What's
  left of such a checkpoint, or of a save that was killed, is now shown by `metacomputer checkpoints`, and
  `metacomputer checkpoint --delete NAME` removes it.
- **A checkpoint whose list of volumes can't be read isn't taken for one without volumes.** `restore`,
  `checkpoint --delete` and `volume delete` stop, name the file and say what to do.
- **A volume can be used after a restore, however that ended**: one that was stopped or killed, or that ran out of
  room, could leave a volume that everything refused.
- **`volume delete`, `refdisk delete` and `checkpoint --delete` stop while the drive isn't connected.** They used to
  say "deleted", with the files still on the drive. Connect it and run the command again. If the drive is gone for
  good, `--keep-image` gives the item up (new for `refdisk delete`).
- **Deleting an S3 volume deletes its private folder on this Mac, or the volume stays** and the message says why: run it
  again. Where the folder is locked, it says what unlocks it; a sync says so too, and no longer ends a `stop` half way.
  A sync that waits or begins meanwhile ends, and no longer brings the volume back. Keys that can't be taken out of the
  Keychain are named. `volume create --s3` refuses a name whose earlier private folder is still there: with what's in
  it, the new volume could have deleted files.
- **A folder or a file that a program replaces while an S3 sync reads it is no longer deleted in the bucket.**
- **A file or folder renamed only by case (`report.txt` to `Report.txt`) goes across an S3 sync**, from the VM and from
  the bucket. It used to be deleted on the other side. A volume whose syncs have failed since such a rename goes on
  after `metacomputer volume sync NAME --resync`. One that's locked on the other side can't be renamed there: it stays
  as it is, and every sync tries again.
- **An S3 sync says how many files it left for the next one, and `volume sync` names them**: one that's being written
  just then, that can't be read, or that couldn't be renamed on the other side. It used to say only that it was done.
- **An S3 bucket with two names that are one to a Mac's disk (`README.txt` beside `readme.txt`) is no longer synced**,
  because one of the files would be written over the other. The sync stops and names the two: rename one in the bucket,
  then sync again.
- **A new S3 volume on an empty bucket goes on syncing.** Once a first sync had found no file on either side, every
  later one failed. A volume that's stuck this way goes on by itself, or asks for `--resync` when both sides hold files
  by now. One whose local copy holds files no longer waits for `--resync` when the bucket is empty.
- **The message that asks for `volume sync NAME --resync` says what becomes of the older copies.** For a volume on a
  whole bucket (no `--prefix`), older copies in the bucket are lost, unless versioning is on there;
  `metacomputer volume test NAME` says whether it is.
- **Checking or enlarging a large volume is no longer cut off after 10 minutes**, which could leave it damaged. `start`
  waits longer for larger volumes, and says after a minute that it's still at it: let it finish. A computer built by an
  earlier version still cuts it off, until you rebuild it (`metacomputer build --replace`; volumes stay). Until then,
  don't enlarge a large volume on a slow drive.
- **An event goes into the local log and a sink's backlog whole or not at all**, so a disk that fills up in the middle of
  one no longer spoils the next one too. One that an earlier version left half written is counted as dropped, and the
  backlog's count gets back to 0. The records that `metacomputer learn` keeps of its changes are written the same way.
- **What couldn't be recorded is told later.** When an event couldn't be recorded (the disk was full, or another program
  had the event state for too long), the blocked connections, the VM's health, the files in the spool, the count of what a
  limit held back, and a change of a network allowlist that a computer elsewhere has at its provider are kept for a later
  look. The end of such a list is told as its end then, with `EGRESS=off` too.
- **A sink whose backlog can't be written holds up nothing else.** It doesn't get the events that come meanwhile, later
  either: each is in the local log and noted, and `metacomputer events status` shows the last of these notes. When an event
  could be queued for no sink, `metacomputer notify`, `events emit` (not with `--quiet`) and `events sink test` say so and
  fail, and a hand-over says that nobody was notified.
- **A spool folder that can't be written, or can't be closed to other users, no longer keeps other events from being
  recorded.** Its files wait there until it can be. One that you closed for writing stays so.
- **A pipe in the place of `events.json` no longer holds up commands**, nor those that keep an action log.
- **A full disk no longer makes an honest action log read as changed.** A record goes in whole or not at all; a call whose
  record has no room isn't sent, and its connection ends there. A log that a full disk damaged under an earlier version
  still reads as changed.
- **`metacomputer sh` says so when its action log has no room**: the run is refused (exit 125) before anything runs, or,
  when only its result can't be logged, the output is shown and the run is said to be unlogged (exit 255).
- **The version that a collector gets is your metacomputer's**, also when it runs in a git hook or in a shell with
  `GIT_DIR` set.
- **A VM that doesn't answer `metacomputer web` no longer keeps you from taking over.** The command waits at most 35
  seconds for the VM, 20 for closing its windows, and reads at most 1 MB of an answer; then it ends and says so, and
  `metacomputer handoff` opens. A file name in the VM that isn't UTF-8 no longer stops `web open-untrusted`.
- **Input for a program that has only just started waits until the hub knows which program it is** (`app_unknown`): sent
  too early, it could go to Chrome in a way that stops its keyboard. The refusal says what to do: list the windows, then
  send it again.
- **A `run_script` that names Chrome's window by its id, or an element in it, is refused like one that names Chrome**, for
  the same reason. A number below 65,536 counts as an id only beside `window_id`: a pause of 500 stays a pause. Chrome is
  driven with single calls or `run_steps`.
- `approve ID --passphrase` works for a request whose text is over 300 characters.
- **A one-time code that was never sent isn't used up**, when the computer's provider refused or couldn't be asked, say:
  `metacomputer secrets fill --request ID` can try again until the request expires. The answer names the request, and the
  audit log has the refusal, also when the computer isn't running (exit 2 now, as for other refusals; it was 4).
- **When a provider names another computer than the bound one as a use connects**, that's a refusal: exit 2 and `denied` in
  the audit log, where it was an error (4). `session save` and `session load` say why, and so does a purchase in a
  human-mode browser.
- **A load of cookies you imported ends before you're asked to approve it** when the computer's provider names another
  computer or can't be asked, or the computer doesn't answer.
- **`metacomputer secrets approve ID` says when the code it approved wasn't filled**, or its link not opened, and why. The
  request stays approved until it expires: `metacomputer secrets fill --request ID` can try again.
- A one-time code that runs out of the unlock's time says that the vault locked (exit 3), not that its request expired.
- **After Cloudflare stopped a computer by itself, `start` brings back its newest snapshot, a checkpoint's or the
  baseline's too**, not only that of the last stop. Computers you have already get this as well: `start` looks for the
  newest one. There it can't always tell whether a checkpoint is newer than the snapshot of the last stop, or than a
  checkpoint that you restored. It then goes back to that one, and `status` and `start` name the checkpoint, with the
  command that goes back to it.
- **On Cloudflare, idle stops that failed are counted from the last connection.** Only three in a row with no connection
  in between leave the end to Cloudflare's own timeout, which saves nothing. This is in the computer's Worker too: only
  computers made from this version on have it.
- **A `net egress` that fails on a sandbox service says what's true**: that the setting wasn't changed, and the command
  that shows what's in force. `net status` also shows what the next start has when that's something else.
- **The command that a refused `net allow --exact` or `net remove --exact` gives you for your own terminal keeps
  `--exact`** (Fly Sprites and Vercel Sandbox).
- **The commands in the messages about a computer in a sandbox service name it** (`metacomputer --vm NAME start`), so
  that they're right when it isn't your default one.
- **`vm create --on sprites` also refuses a link that leads to a path with a space in it**, before anything is made: the
  vault goes by the path that the link leads to. Put the command itself in a folder without spaces, as the message says.
- **A new server that its provider doesn't show yet isn't taken for gone.** `vm create` waits for it, a minute at most.
  When it doesn't show, the failed build's clean-up looks for another minute, then names the server, keeps its record and
  its firewall, and says that it may still come up, and bill. `vm delete` and `cloud teardown` go by the same rule, and
  `metacomputer status` says `unknown`, never `absent`, for a computer whose build was cut off after its launch.
- **`metacomputer status` and `net status` say why when a computer's provider can't be asked**, and `status`, `stop` and
  `start` work for a rented computer that has no address on record.
- **`build --keep-on-failure` keeps the computer's firewall with it**, the one that its own build made. You can set the
  computer up again and turn its egress off; before, both failed for a server whose launch hadn't finished on this Mac. A
  Droplet like that gets its firewall before it's stopped, unless that firewall was renamed or given to something else
  meanwhile: the build says so then.
- **A failed build's clean-up runs to its end** when the terminal is closed, when Ctrl-C is pressed again and when the
  computer doesn't answer, and the build's log says how it went. It takes a minute or two at most providers.
- **A new Droplet that names no DNS server yet gets DigitalOcean's documented one**, where its names didn't resolve
  before.
- **A `net egress` that fails at the provider says what's true.** A provider's answer can be lost after it took the new
  rules, so the message no longer says that it didn't take them. It names the command that shows what's in force.
- **A `cloud teardown` that was cut off is finished by the next one.** The launch it was ending no longer stays listed until
  `--forget`, and the firewall left behind no longer stops every teardown. A server that has ended by itself counts as gone
  while the provider still shows it.
- **An EC2 Mac host that couldn't be ended isn't called ended.** `metacomputer host remove` fails then, says why and what
  may still run and bill, and keeps the host's record. Run it again; the next command that asks Amazon EC2 tries too.
- **An EC2 Mac host that keeps no VM of yours is named, with what it bills and the command that ends it**: by the
  `vm create` that failed there, and by each later command that asks Amazon EC2. So is one whose end was cut off.
- An EC2 Mac host gets this checkout's commit also when `GIT_DIR` is set in your shell.
- **Lock the vault and unlock it again after an update** (`metacomputer secrets lock`, then `metacomputer secrets
  unlock`). An unlock that's still running goes on as the version it was started with. From this version on, what a later
  version stored in the vault stays there when such an unlock saves it. The unlocks of v0.11.0 and earlier drop it.
- **`import-session` fails when none of the cookies can be opened.** It used to say that it had saved the session, and
  with `--replace` an empty one took the place of one that worked.
- **`import-session` doesn't write over a session that was saved, changed or deleted while it waited for you.** It says
  so and saves nothing: look at the session, then run it again.
- **`session delete` says when a file of the session couldn't be deleted**, and where it is (exit 1).
- **`session save` saves nothing when the program that asked goes away before the whole profile has come.** With
  `--replace`, part of a profile could take the saved one's place.
- **The same password export imported again brings no second copy of a 2FA code.** Copies that an earlier version stored
  stay: `metacomputer secrets list` shows them, and `metacomputer secrets delete NAME` removes one.
- **A busy Mac isn't taken for a computer that's off.** The look at which program listens on a computer's port has 45
  seconds now, not 15. When it can't tell, the message says so and to try again, instead of "nothing listens on
  127.0.0.1:PORT: is the VM running?".
- **A `session save` or `session load` that was stopped or ran out of time is always an error** (exit 4). It could end as
  a refusal (exit 2, `denied` in the audit log).
- The `needs_you.approval_waiting` event for a session's load says "session load of NAME", with `session_load` in its
  data, also when it's for some of the session's sites or for another computer. It had internal words there.
- **A locked file no longer stops an S3 volume's whole sync.** A new one is synced like any other. One that the bucket
  changed or deleted is left as it is and named by `volume sync`; unlock it and the next sync takes it along.
- **`volume test` during a sync no longer mixes up what the two read from rclone,** such as the list of files that changed
  on both sides.
- **`put --overwrite` deletes what was there only once the new one is in place.** When that fails, the old file or
  folder is still there, and the message says what is where.
- **`vm move` interrupted right as it writes the new place** no longer deletes copies that the settings already name.
- **A disk that fills up can't cut the settings file short.** `browser default`, `mode` and `pacing`, `net egress`,
  the live view's question and `vm create` write it whole or leave it as it was, and say so.
- **With `RECORD_TO=guest`, `record start NAME` refuses a name whose earlier video only the virtual computer has whole**:
  copy it first with `recordings --sync`, or pick another name.
- **`record stop` gives a message, not a Python error,** when the drive goes away as the video is converted.
- **The command that a refused `net allow --exact` tells you to run** keeps `--exact` and names the computer.
- **`put` says so when it can't read the virtual computer's answer** about where the files are, instead of a Python error.
- **`metacomputer sh` answers a usage error in words** when `--json` stands only after `--`, where it's the script's own.
- **A Shop checkout ends with a `payment.end` record**, whatever came of it, as the docs said: a rule in your log tool that
  waits for that event sees these checkouts now. Saving a spend request's card has an event too, `payment.card`.
- **Every kind of rule is shown whole**: in `metacomputer secrets rule list` and its `--json`, in `capture-info` and
  `mint-info`, and in the answer when you make one. A rule that names many sites or names was cut short. Look through your
  rules once if you have long ones.
- **The vault's messages that ask you to bind, start or build a computer name it** (`metacomputer --vm NAME secrets bind`), so
  the command is right when it isn't your default one. They also give the form for a computer whose settings file is
  elsewhere (`MCOMP_CONFIG=FILE metacomputer secrets bind`).
- **`metacomputer secrets presence off` or `auto` counts after the Mac's clock was set back, in a log that was cut back too.**
- **An update says which computers' vaults to bind again when metacomputer's program that connects to them changed** (one at a
  sandbox service, or on a Mac host), and offers to do it. It no longer asks that for a computer elsewhere because the gateway
  on your Mac changed. A provider's own command, like Fly's `sprite`, updates on its own: there a fill says when to bind again.
- **An audit sink that took a notice, and not the record after it, gets that record** at the next try.
- **`metacomputer learn report` keeps the proposals you edited and the ones a model drafted**, until you approve or reject
  them, and says which it kept. A new draft with the name of a kept one gets a number after it (`-2`).
- **A lessons folder that's a link to nowhere is said.** `metacomputer status`, `security` and `learn list` used to show it
  as a store with no lessons. A link to a private folder of yours goes on working.
- **`bench.py run` deletes only its own run's folders.** A run id is one folder's name: one with a `/`, `.` or `..` is
  refused before anything is touched. Reports on earlier runs work as before.
- **`bench.py remetric` replaces a run's results whole or not at all**, so one that's stopped halfway loses nothing.
- **A benchmark run records this checkout's commit** when it's started from a git hook, too.
- **`metacomputer test --run-id` takes an id with spaces or quotes**, and refuses one that leads out of `results/`.
- **`metacomputer claude` refuses a value for an option that takes none** (`--wait=no`, say). It used to count as the option
  being on.
- **`metacomputer secrets shop-card` refuses an answer of Shop's tool that names another file than the one it was told to
  write.** The card itself was always read from the right one.
- **The hub no longer slows down with every purchase it has seen**, and most large answers are checked faster.
- **JSON text in an answer stays readable as JSON when a number in it is hidden as a card number**, also with no purchase
  open, and the rest of it stays as it was written. Long decimals have such digits by chance.
- **A vault build started from another repository's git hook checks the payment rails' files against this checkout.**
- **A new key that was deleted again is never sent on by a later `mint retry`**, also when the disk was full or the vault
  stopped just then. The answer says when the vault's record couldn't be put back, and what to run.
- **A store that was given a key and didn't confirm it is named, for minted and for captured keys.** The answer,
  `mint --rules` and `capture --rules` say that it may have the key (`may_hold` with `--json`), and so does `mint revoke`.
  The key is kept, so that `mint retry`, or the same capture again, can finish. On a rotation both minted keys stay
  active until every store has the new one, and a capture keeps the value before it for `capture rollback`.
- **What each store got is written down before the next one gets anything**, so after a crash, `mint revoke` and
  `capture --rules` still name every store that has the key, or may.
- **`secrets capture rollback` waits for a capture of the same name that's under way**, and a capture is refused while a
  rollback or another capture of that name runs. A rollback says when its record can't be written, and Ctrl-C stops it
  between stores.
- **`secrets mint` stopped with Ctrl-C takes its question with it** and makes no key. Once the vendor was asked, the mint
  goes on to its end: the command waits for what became of it, or says where to look (exit 5).
- **A key that takes a login's name in the vault says which 2FA codes belonged to that login** and don't any more, for a
  mint, a capture and `capture rollback`, as `set --replace` does. The audit log has it too (`totp_unlinked`).
- **`metacomputer secrets mint resolve NS/NAME` gives up a rotation that a store never took**: the new key is deleted at the
  vendor and the old one stays. It names every store that has the new key, or may: the vault keeps no copy of the old one,
  so put that back there yourself, or rotate again once the store works. (`mint revoke` in that state ends both keys.)
- **After a rotation that didn't reach every store, `capture --rules` lists the ones that may still have an earlier value**
  (`earlier_in` with `--json`), and `capture rollback` sends to them too.
- The vault's longer answers come whole, with the command to run at their end.
- **A VM on a Mac host stays yours when the host can't read its files for a moment.** When the host couldn't read the
  VM's pinned host key just then (permissions, a disk error, a build writing it), it took the VM off your list for
  good, and `vm delete` here then forgot a VM that was still on the host's disk. Now it refuses that request and
  changes nothing; `host status` lists the VM as `unknown` until its files can be read. Update metacomputer on the
  host. A VM lost this way before is still there: the host's owner sees it in `metacomputer vm list` and deletes it
  with `metacomputer vm delete`.
- **`vm create --from`, macOS: a copy that isn't finished is turned off.** When a step failed, or you stopped the
  command, the half-made copy went on running with the original's SSH keys, and `vm delete` refused it. Now it's
  turned off, and `metacomputer vm delete NAME` removes it. The setup admin's password doesn't stay behind in a file
  either. After a power cut or a `kill -9` it can still run. If you have one from an earlier version, `metacomputer vm
  list` shows it: stop it (`metacomputer --vm NAME stop --force`) and delete it.
- **Your own server: a setup that's right isn't taken back by mistake.** Depending on timing, the setup could stop with
  "the new SSH settings would lock … out" though your account was let in, and put the server's own settings back. If
  that happened to you, build again (`metacomputer --vm NAME build`).
- **Your own server: a setup that's cut off leaves you your access.** The setup's files for sshd and the network went in
  one after the other, for a moment without your account on the list of who signs in: had the power gone just then, or
  the disk filled up, the server's next start could have kept you out. Each file goes in whole now, in an order that
  lets your account in at every step, and sshd is asked about all of them before the first one goes in. Your keys are
  also read from where sshd reads them now: a server that keeps them outside the homes (`AuthorizedKeysFile
  /etc/ssh/keys/%u`, say) can be set up too.
- **Your own server: taking the setup off leaves your SSH settings as you have them.** It copied the files in
  `/etc/ssh/sshd_config.d` back from the day of the first setup, over what you had changed or taken away since. Now it
  takes out metacomputer's own files and nothing else. A server that an earlier version set up still has that version's
  program: use `metacomputer vm delete NAME --remove-from-server`, which brings this one's, or look at that folder
  after you ran the server's own.
- **A server that you took the setup off can be set up again.** metacomputer's accounts there had expired for good, so
  the build stopped after its first step.
- **Your own server: the way back is there from the first step.** When your account couldn't sign in after the setup's
  first step, the program that takes the setup back wasn't on the server yet. It's the first thing that goes there now,
  and the build's last words say whether taking the setup back worked.
- **Your own server: metacomputer's firewall stays off once it's been taken off.** After a setup that failed and took
  itself back, or one taken off within three hours of a setup with `--egress off`, it could load itself again.
- **A setup waits when something else is using `apt`.** A server that was updating itself just then stopped the setup
  with "Could not get lock". Now it waits for its turn, 15 minutes at most.
- **A metacomputer installed under a private umask sets up computers that work.** With `umask 077`, say, the modes of
  its own files went to the computer's folders (`/`, `/etc`, `/usr`, `/opt`), and no account but root could use the
  computer any more; the build of a Fly Sprite, a Vercel sandbox or a Cloudflare container stopped. If that happened
  to a server of yours, run `chmod 755 / /etc /usr /usr/lib /usr/local /opt` as root in its console, then build again.

### Security

- **Only `--yes` on the command itself answers for you** in `reset`, `restore`, `checkpoint --delete`, `baseline` and the
  other commands that ask first. Nothing in the environment does any more. If a script of yours counted on that, give the
  command `--yes`.
- **A question that gets no answer counts as a no**: Ctrl-D, or a terminal that's gone, in `get.sh`, in `install.sh` and
  after an update. `get.sh --confirm` then ends with nothing changed.
- **An uninstall that can't take back an approval of metacomputer's tools says so** (Cursor's CLI and allowlist,
  Antigravity CLI). It names the line to take out, and the file, and ends with exit 1 instead of saying that it's done.
- **Uninstalling takes the rule for Cursor's CLI out of the file it was added to**, also when Cursor's settings folder
  (`CURSOR_CONFIG_DIR`, `XDG_CONFIG_HOME`) is another one by now.
- **`scripts/check-public.sh`, the check before a push, looks at every tracked file**, whatever its name, links and files
  that aren't text included, and fails when there's a file, a deny-list or a part of the history that it couldn't read.
  `-a` also takes in the commit that's checked out when it's on no branch, and needs gitleaks now: `brew install gitleaks`.
- **`scripts/release.sh VERSION --tag` runs that check on the commit it tags**, not on the checkout it's started from.
- **What a VM sets off by itself has a limit of its own in the event stream**: blocked connections, marked page text and
  what the folder watcher undoes. Every other security event keeps its places in the family's limit (10 in 10 minutes).
  So up to 10 more security events for each VM can reach a sink in 10 minutes. A phone's own limit (10 in 10 minutes, 30
  an hour) is as it was, so there they can still make other events late.
- **A secret in a sink's URL or header that's written with `%XX` is hidden from events in its decoded form too.** While
  `events.json` can't be read, the last known sinks' secrets stay hidden as well.
- **`metacomputer events status` and `events sink list` say why a delivery failed in metacomputer's own words, or the
  system's.** They don't quote the sink's URL, a header or what its server sent (a collector's message about records it
  refused is still shown, cleaned like an event). `events sink add` refuses a URL with a space, or a character that isn't
  ASCII, in its path or query: no request can be made with one. Write it as `%XX`.
- **A change of your sinks that was interrupted is announced too, and so is an edit of `events.json` made after it.** The
  interrupted change is finished, or dropped if it was never written, before anything else is done with the sinks. A link
  in place of `events.json` was never read; it's announced now, like any other file that can't be.
- **An entry in `events.json` that isn't a sink (one without a kind or a URL, or with a `/` in its name, say) keeps no event
  from the others.** It's left as it is, and named in the announcement of the edit, by `metacomputer events status` and by
  `events sink list`: correct it or take it out. A name with a `/` may be a sink's address, so it's said to be there, not
  shown. If you added a sink by hand under such a name, give it another one: it gets no events until then.
- **A window that shows a CAPTCHA is off limits for every tool that acts in it** (`BOT_CHECK=on`, the default): its
  program's menus, replayed recordings and tools a newer driver adds too, until you've done the check. Showing or
  moving the window, opening or ending a program and reading a page still work.
- **Keys, typing and dragging that name no window wait while a window shows a CAPTCHA**, since they go wherever the focus
  is. An agent that works in another window meanwhile names that window (`window_id`); the refusal says so. A mouse button
  that's down can still be let go where it is. A program or a title counts as the window with the CAPTCHA while the window
  list can't tell which window it is.
- **A CAPTCHA counts as gone only when a read shows all of the window without it, or the window has gone on to another
  page.** "Error: Sign up" is still the page "Sign up", and "Step 3 of 3" the page "Step 2 of 3". When the driver left a
  part out, the hub's note says to read the window again with a larger `max_elements`. A window read as a list of elements
  is looked at for CAPTCHAs too.
- **An element's description is checked for hidden instructions as closely as its label and its value.**
- **Keys a site makes: a random string of any length is hidden**, a credentials file in base64 say. One of more than
  8,192 characters gets no handle, since the vault stores nothing that long: copy it out of the window yourself. An answer
  of many megabytes with dozens of such strings in it isn't passed on, since hiding them all would hold everything up: ask
  for less of it at a time. Where two hidden values run into each other, the second one's handle says how much of it is
  left there (`the last 14 of 57 chars`); it still stands for all of that value.
- **Keys a site makes: a label such as "Secret key" counts for the next two rows' own words too**, not only for their
  values: a cell of a table, say. What reads as a name stays: a button, a link or a file called `open-settings-page-2`.
- **`metacomputer web page read` leaves out what's typed in every field that `web page fill` refuses**: a one-time code's
  by its name or label too, and one typed in a part of the page that can be edited without being a field, also where that
  part stands in a heading, a link or a label. `web page fill` refuses a field inside such a part as well.
- **`metacomputer web --task NAME` takes the name of a folder in `results/` only.** If a script of yours gave it a path
  somewhere else, give it a name and copy the report from there.
- **With `ACTION_LOG=on`, a message that the VM sends in metacomputer's own name goes nowhere**; the first on a connection
  is noted in the log (`protocol_error`).
- **While you approve a computer (`metacomputer macos approve`), everything an agent asks of it waits**, not only its
  calls, and a call that was on its way when you began isn't sent. With `ACTION_LOG=on` the agent is no longer told to wait
  for a handoff then.
- **An agent's or a program's `metacomputer task verify` waits its turn.** It's refused (exit 6, no verdict) while another
  session is using the computer, and holds the computer while its checks run. Verify when that session is done, or run
  `metacomputer release` first. The session that did the work goes ahead as before, and so do you at your own terminal.
- **Saving a sealed browser session asks every time.** What you allow covers that save alone, and its question no longer
  offers `NAME session` or `NAME unlock`. Nor does the question for an identity provider's page, where they never reached
  further than that one use.
- **A question shows all of what you'd allow, or isn't asked.** A use whose sites and computer don't fit in macOS's dialog
  is refused, and says so: ask for fewer sites at a time (`session load NAME --site HOST`). Loading a session into another
  computer names both computers in every place you can approve it. The questions for a one-time code and for a capture
  outside your rules name the computer and who asks, and a mint's names who asks. Inside tmux or screen a long question is
  no longer cut short.
- **An unattended rule can't be for `/`, your home folder or a folder above it**, whichever program asks for the rule:
  name the project's own folder.
- **`rule add` stopped with Ctrl-C makes no rule**, and takes macOS's dialog with it. A yes that comes just as the vault
  locks makes none either. Nor is one made for a secret or a session that you replaced, deleted or changed before the rule
  was written, whether you confirm it with Touch ID or with the passphrase: ask again.
- **A capture outside your rules is checked again after your answer**, as a mint already was: a destination you removed or
  replaced, a name you stored or `--outside-rules refuse` set while the question waited counts. While a capture or a mint
  for a new name is under way, a secret that you store in the vault by that name is never replaced. If you store it before
  anything was sent, nothing is captured or made.
- **A one-time code isn't sent once its request has expired, or the rule behind it has ended**, also when that happens
  while a computer's provider is being asked about it. When only the rule has ended, the request waits for you. A step
  that's still running when its request expires ends then, also while `metacomputer secrets relay` reads the page that a
  code comes from. Stopping the command (Ctrl-C) while a code is checked or sent ends its request and drops the code,
  whatever that step is waiting for.
- **Unattended rules from before their secret or session was deleted or replaced are removed** when you first type the
  passphrase after the update, which names each one. v0.10.0 and earlier kept them until they expired. The vault doesn't
  say whose account a rule was made for, so a rule also goes when you only gave the same account a new password. If you
  still want it, make it again with `metacomputer secrets rule add`.
- **The connection brokers of Vercel and Cloudflare computers listen in your account's own temporary folder**, no longer
  in the shared `/tmp`, and each end makes sure that the other is your account's before anything is said: a program whose
  account can't be told is refused too. If your vault is bound to such a computer, run `metacomputer --vm NAME secrets
  bind` again after this update: until then the vault refuses to use it. One that was running during the update needs
  `metacomputer --vm NAME start` first, which replaces its broker: connections open to it are cut, and your agent's tools
  connect again by themselves.
- **A change of a Vercel computer's network waits for a session that's still starting**, about a minute, and is refused
  when it goes on starting: make it again once `status` says that the computer runs (a start from a checkpoint takes
  minutes). Whether it lets out more, and so runs only at your own terminal, is judged then, on what that session has.
  The policy is read back from the running session itself, not only from the sandbox. Restoring a checkpoint waits the
  same way.
- **`net remove` never says it closed a name that stays open** (Fly Sprites, Vercel Sandbox and Cloudflare). A name that
  isn't on the allowlist, or that a `*.name` left on it still covers, is refused (exit 3) and nothing changes; the answer
  gives the command that closes it. A script that removes names which may be gone already has to expect that. On Fly
  Sprites and Vercel, `net remove NAME --exact` takes off the name itself and leaves its subdomains.
- **`vm create --on cloudflare` goes on only with a Worker that it read back as its own.** When Cloudflare shows none
  within 20 seconds of the upload, the build stops there and says so.
- **When a `net egress` on Cloudflare fails halfway, the next start lets out no more than what's in force or what you
  asked for**, and a name whose `net allow` or `net remove` failed halfway counts as let out in `net status` until a
  later change has worked. This is in the computer's Worker, which is uploaded when the computer is made. One made
  before this version doesn't have it: there the error says what the next start has, and `net status` how to go back.
- **What holds a computer at a provider is the firewall that's on it now.** `metacomputer net status`, `net egress` and
  `cloud doctor` read every firewall that Hetzner Cloud, DigitalOcean, Vultr, Amazon EC2 or Oracle Cloud applies to the
  computer, added up, not one found by its name. When its own was taken off, `net status` says `none` or `unknown` and
  why, `net egress` changes nothing and says how to put it back, and `cloud doctor` fails. It fails too when a second one
  is on it.
- **At Oracle Cloud the security lists on a computer's subnet count too.** Metacomputer sets none that lets anything out.
  When one does, `net status` says `other`, `cloud doctor oci` says what it lets out, and `net egress` and a build fail
  instead of reporting what the computer's own group says. `metacomputer cloud setup oci` sets metacomputer's own list
  right again; take any other one off the subnet in Oracle Cloud's console.
- **A setup's downloads close after 3 hours also while a download or a connection hangs.** The build ends what hangs,
  closes the computer's own firewall and the provider's rules, and stops there. One case was never covered, and the pages
  say so now: a build that's killed outright (`kill -9`) closes nothing. The provider's rules then stay open until the
  computer is built again or deleted, or `metacomputer net egress` sets them.
- **What a provider calls its things reaches your terminal with control characters written out**, and the address it
  gives for a computer is recorded, shown and connected to only if it is one.
- **`SSH_HOST` is an address or a DNS name, and nothing more.** One with a `%zone` is refused: give the computer's own
  address or its DNS name.
- **An error that metacomputer doesn't expect from a provider is one line that says where it stopped.** It never quotes
  what the provider sent, and nor does the error of a connection that failed. What Oracle's SDK reports is put into words
  with anything like a credential removed, and a credential it doesn't take is named by its setting (`OCI_FINGERPRINT`,
  say): `metacomputer cloud doctor oci` shows it as a failed check.
- **Credentials are taken out of the whole of a provider's message, and only then is it cut to length**, at Hetzner Cloud,
  DigitalOcean, Vultr, Amazon EC2 and Oracle Cloud.
- **`vm delete` and a failed build's clean-up delete only the firewalls and keys that the computer's record names**, at
  Hetzner Cloud, DigitalOcean and Vultr too: one that only has its name may belong to another Mac. So a firewall that no
  record on this Mac names stays, and `cloud teardown` says where to look for it and delete it yourself.
- **A server that a launch was just answered with is deleted only once the provider shows it as that launch's.** This is
  for one that can't be recorded on your Mac, or that its firewall can't be put on. When it can't be checked it's left
  alone, and the build says that it may be running, and billing.
- **A sealed browser session and the vault's record of it change together.** When `session save --replace` or
  `import-session --replace` fails or is stopped on the way (a full disk, say), the session you had stays whole and can
  be loaded, or the new one is there whole: never one's cookies under the other's sites and approval. A load sends only
  what was sealed with that record. While the new file can't take the old one's place, `session policy --approval each`
  is refused and names the file.
- **SQLite itself says whether the tables of a browser's database are ordinary ones**, before `import-passwords` and
  `import-session` read them. A database with others is refused.
- **A capture never replaces a key that the vault made** (`secrets mint`), or its id, with `--rotate` or without. It's
  refused before anything is asked, and the message names the key. To capture under that name, end that key first
  (`metacomputer secrets mint revoke NS/NAME`). A capture and a mint of the same name no longer overlap.
- **2FA codes stay with their login's account.** When a captured key, or the rollback of one, takes the name of another
  account's login, that login's codes belong to no login from then on, as after `set --replace`. It's said and recorded.
- **When the vault can't finish looking at which program listens on a computer's port, it sends nothing there.** What an
  unfinished look had found by then used to count.
- **Every computer's keys, vault, event spool, logs and running state stay on the Mac,** wherever its settings put them.
  A folder that is, holds or is in one of them can't be shared or packed into a reference disk; before, only this
  computer's keys and the usual places were refused. A share like that you have already is refused at the next start:
  share a folder of its own. When a settings file in `config/` can't be read, no folder is shared until it's fixed. A
  computer whose settings file is elsewhere counts only while `MCOMP_CONFIG` names it.
- **A volume's record that can't be read stops what depends on it.** It used to count as no volume. Now no folder is
  shared and no disk volume or reference disk is made until it's fixed or moved away, and the message names the file.
- **The folder watcher goes on when it's told to end while the virtual computer runs,** and a start right after a crash
  gets a watcher of its own instead of counting on the old one.
- **The last check of what the virtual computer wrote is made, however long it takes.** `stop` waits for it (minutes, for
  a very large folder) and says so. If the watcher ended without it (a crash, a restart of the Mac), `stop` or the next
  start that attaches the folder read-write checks it late: what's new or changed since the virtual computer started is
  quarantined, your own changes too, and links that lead out, sockets, FIFOs and locked files are named for you to look
  at. Nothing is deleted. Until that check can be made, this computer
  doesn't attach the folder read-write.
- **A folder attached read-only is refused unless the Mac's side refuses the change.** Any other error no longer counts
  as a refusal. A virtual computer has this once it's rebuilt: `metacomputer build --replace`.
- **Nothing is deleted while `config/vms/` can't be read,** and a link on the way to a folder in use is known by either
  Unicode form of its name.
- **What rclone prints isn't kept on the disk.** The file an earlier version left (`rclone-run.out`) goes with the
  volume's next sync or test.
- **Names and S3 settings are checked to their last character:** a line break at the end is refused.
- **`metacomputer inspect` masks more ways of giving a password** in command lines, on Ubuntu and macOS computers: the
  value after an option (`--password X`), `-u NAME:X`, `Authorization` and `Cookie` headers, and `NAME:X@` in an address,
  also with quotes or spaces in it. Where it can't tell where the value ends, it masks the rest of the line. A password
  stuck to a one-letter option (`mysql -pX`) can't be told from any other word and still shows.
- **The messages of `get`, `put`, `recordings --sync` and `task finish` mask secrets**, as `sh` does with its output,
  in what they quote from the virtual computer: its errors, and the names of files. So do the list of `recordings` and
  `desktop-restart`'s error. Where that can't be told, the words aren't shown.
- **`net remove NAME` says so when the name stays open** because an entry such as `*.example.com` covers it, on this Mac
  as at the cloud services, and names the entry to remove. It ends with exit 3; before, it said that nothing changed and
  ended with 0.
- **What `desktop-restart` and the macOS setup quote from the virtual computer is always escaped**, also when the output
  goes to a file or an agent.
- **`metacomputer ssh` opens only the two accounts it documents.** Any other name is a usage error (exit 2).
- **A record that another program wrote in the vault's log can't pass for a verified one at a syslog collector.** Its time
  goes into the message's header, a CloudEvent's `time` and OTLP's time only when it is a time. Otherwise the header has `-`,
  the CloudEvent has no `time`, and OTLP's is 0 (unknown).
- **An audit sink notices when the vault's log was cut back, deleted or replaced while the vault was locked.** It gets an
  `audit_tamper` notice before the next record, the unlock terminal says `AUDIT LOG CHANGED`, and until there is a next record
  `metacomputer secrets audit-sink list` says that the log ends too early. Of a place that an earlier version saved, only a
  log that ends before it is noticed, until the sink's next record. Without a sink, records cut off the end while the vault was locked
  still can't be noticed.
- **An audit sink's saved place that was deleted or changed on this Mac is noticed too.** The unlock terminal says so, the sink
  gets an `audit_tamper` notice, and all its events are sent again (a receiver drops repeats by their `id`). For a sink you
  already have, this holds from its next delivery on. If you go back to an earlier version and then update again, you may get this
  notice once although nothing is wrong. An older copy of a sink's place, put back together with a log cut to match, still can't
  be noticed on this Mac: compare with what the sink received.
- **New records in the vault's log are numbered above every one used before**, so every audit sink gets them, also after an old
  line was copied to the log's end or the log was cut back. A cut-back log keeps a gap in its numbers, which
  `scripts/verify-audit.py` reports. If the log changes while the vault is unlocked, one use that needs a required sink is
  refused; the next goes on.
- **The parts of a card wait for the required audit sinks too**, not only the purchase. If a sink can't be reached once a
  purchase has started, the part isn't typed, and the answer says which parts were filled before it. The purchase stays open:
  ask for the same part again when the sink is back. Each part sends a required sink a `begin` record of its own.
- **A receiver's answer is read up to 64 KB**, however much an audit sink's receiver sends. An OTLP collector whose answer is
  longer counts as having accepted nothing.
- **A record with a day that doesn't exist as its time no longer stops a sink**: it's sent without a time.
- **What the ssh behind a VM's API tokens says no longer goes to a file that grows while the tunnel is open.**
- **Lessons and terminals no longer hide characters you can't see.** Tags, soft hyphens and other characters that a reader
  doesn't see are left out of lessons, also of the ones approved before, and `metacomputer call` and `sh` write them out on
  a terminal. A lesson you approved stays approved.
- **`metacomputer task start --expect` looks through a contract for every key format metacomputer knows** before it saves
  one, and for connection strings with a password for another machine. A test's own database on this machine, a password
  that's an everyday word (`postgres`) and one that a script fills in (`${PW}`) are fine. Contracts that were saved before
  go on working.
- **`metacomputer sh --json` gives a stream's SHA-256 only when the stream is shown whole with no secret hidden in it.** For
  output over `--max-output` it's left out: hash the file in the VM instead. `stdout_bytes` and `stderr_bytes` are still
  there.
- **`metacomputer claude send` pastes text only.** Control characters but line breaks and tabs are left out, and a text of
  nothing else is refused.
- **`metacomputer trace export --out` makes a file for your account alone, and never writes over one that's there.** Give
  another name, or delete the old file first.
- **A draft by `metacomputer learn report --draft-with-claude` that names a guard is dropped**, and more wordings against
  one are known. It goes by a list of words, so read a draft before you approve it.
- **What a contract or a computer says is printed with its control characters written out**, in `metacomputer task`'s
  refusals and in what `bench.py` prints and reports.
- **Credentials are taken out of the whole of a provider's message, and only then is it cut to length**, at Vercel,
  Cloudflare and Fly's Sprites too.
- **While a purchase is open, card details are hidden in more of the forms a page shows them in**: an expiry as `2030-11`,
  `11 / 2030` or `1130` in a field or a row named for it, what stands below a field that names a part ("Month" and "Year"
  under "Expiry date"), a month of one digit where its row is called "Month", and a value in a row with no name of its own when
  one of the four rows before it is its label; a label that names several parts counts for each row after it. Such
  a row can now be hidden by mistake too, a bare "09" soon after "Card expires" say;
  the hub keeps a purchase's masks for as long as it runs.
- **A card number spread over several fields is hidden when it's divided as cards are** (in fours, or 4-6-5 and 4-6-4
  digits), whatever stands between the fields, and also when a page shows each part twice. Parts right beside each other are
  hidden however the number is divided. Digits divided some other way with other text or fields between them aren't hidden any
  more: they matched row numbers, prices and dates by chance, on nearly every longer page.
- **JSON text is masked by its fields' names however long it is.** JSON text with more than 2 million values isn't passed
  on once a purchase has been open; ask for less of it at a time.
- **If the file that says which purchases are open can't be read as the vault writes it, the hub hides whatever looks like
  a card detail**, instead of taking it that none is open.
- **An AP2 purchase isn't signed when its key was replaced while the approval was waiting.** Ask again: the new key signs.
- **Shop: the proxy for its command-line tool connects only to public ranges of IPv6.** On a network that reaches IPv4
  sites through a local-use translation prefix (`64:ff9b:1::/48`), it can't connect that way.
- **A store on the virtual computer's own `localhost` has its rules shown as "not checked" whatever its scheme and port**,
  at a short address such as `127.1` too: this Mac's own `localhost` is never asked in its place.
- **`metacomputer secrets set --kind api` and `secrets dest add --vault --kind api` refuse an `--api-host` that can't be a
  host**, as they do for sites. A key saved earlier with one gets no token until you set it again with the right host, and a
  destination saved earlier with one takes no key until you add it again; the refusal says so.
- **A fill that runs out of time ends, whatever step it's at**, and one that runs out with the value on its way no longer
  says that nothing was typed. In human mode that comes with this update; in page mode it comes with the computer's image, so
  rebuild your computers to get it.
- **A recording that a secret stopped, whose folder isn't known, stays out of every copy**, wherever under
  `~/metacomputer-runs` it is: until you delete `capture-quarantine.jsonl` in the computer's run folder, `task finish` and
  `recordings --sync` copy nothing from there, except at your own terminal. When the folder is known, only that one stays.
- **`secrets capture --from clipboard` and `--from selection` say when the VM's clipboard couldn't be cleared** (with
  `--json`: `clipboard_cleared`). Put something else on it then.
- **A page whose address holds another address** (a sign-in page's `next=https://...`) counts as its own site, for masking
  and for hidden text.
- **Making or removing a capture rule, and unlocking, say when the hub couldn't be told your rules' sites**, on a full
  disk for example. Until it's told, a new rule's site doesn't get its stronger masking.
- **An id, a name or a new key with a line break after it isn't taken** when keys are made or captured.
- **A Mac host's check reads every `Match` line as that Mac's sshd does.** `host doctor`, and `host add` and
  `host status` with it, missed a `Match` block on a host whose sshd is older than 10.0, one whose line is very long,
  and a criterion after some quoted names. They now read them all, and refuse a host with a `Match` or `Include` line
  they can't read whole. A group's name with a space, in single quotes, is no longer a reason to refuse one. Update
  metacomputer on the host, then run `metacomputer host status NAME` here: if it's refused now, `metacomputer host
  doctor` there says which line it is.
- **A Mac host's check looks at every launchd job.** `host doctor` passed over a job whose label has a space in it, so
  a host with an SSH server of its own under such a label could pass on Remote Login's settings.
- **A Mac host's relay looks whether the host's owner has the VM before its first byte.** An approval or a handoff
  that began there while a connection was being set up had the controller's traffic beside it for up to two seconds.
- **macOS: the one-time approval account doesn't outlast an approval you leave.** With `--setup-help none`, stopping
  `macos approve` (`q`, Ctrl-C, closing the terminal) left its account in the VM as an administrator, and the next
  `macos approve` showed a password that didn't work. Now leaving in any of these ways switches the account off, and the
  next approval gives it a new password. If you ever stopped one with an earlier version, run
  `metacomputer --vm NAME macos approve` (or `macos baseline`) once more: it switches off what's left. The account's
  password is also no longer an argument of a program in the VM while the account is made. The account is only made for
  a switch that's off (`macos approve` waits up to a minute for Cua Driver to say), and a VM that doesn't answer when
  it's asked about the account isn't taken for one without it.
- **`sh --read-only` leaves a file's flags alone on newer kernels too.** On a computer with Linux 6.17 or later, a
  read-only script could still change the flags of the files its account owns, through a system call that the
  confinement didn't know. It's refused now, on every computer from the next run (no rebuild).
- **Your own server: taking the setup off ends what still runs in the desktop.** `metacomputer vm delete NAME
  --remove-from-server` turned metacomputer's firewall off and left the desktop's programs running, with the server's
  whole network open to them, until the next restart. Now it locks metacomputer's accounts and ends the desktop first.
  If an account can't be locked, it stops there with the firewall still on, and says so: run it again.
  If you took the setup off a server with an earlier version, restart that server once.

## [0.11.0] - 2026-12-28

### Added

- **`metacomputer secrets held` and `metacomputer secrets release HANDLE|--all`: what holds the computer, and ending a
  hold now** (`lib/capture.py`, `lib/hubguards/capture_requests.py`, `lib/secretmask.py`; SECURITY.md "Keys a site
  makes (capture)", the skill's SECRETS.md). `held` lists each live handle (what it looked like, the rule that found it,
  its window, its age, when it ends; never a value), the windows still on display and a `--begin` shield; `release`
  drops a handle's value (and a handle read there that holds the same secret in another form, escaped, say) and takes it,
  in every form, from what its window's display saw, from every window's, and from another window's where only a call
  about several windows showed it: each ends only when nothing else it saw keeps it on, a value whose handle is gone
  included (`--all`: every handle and every window, every window's display
  included). It remembers the value for the hub's life by its window and a salted digest: read again in that window it's
  masked, at any strength, but makes no
  new hold or display (another window, or a restarted hub, holds it as before; so does that window under a `--begin`
  shield begun later, and every window once the value is captured, whichever form was released); at most 256 values, then
  a release is refused, as is one the hub couldn't find again there (too long, say): nothing is released then. This is how a false positive that keeps showing ends.
  Both are the owner's, at their own terminal: the command refuses without one or under an agent session, and the hub
  refuses a request from a process with no terminal, whose ancestry can't be read whole or that is an agent session or
  has one above it (`owner_terminal_peer`); neither is an MCP tool. Asking never starts a hub or restarts one on other
  settings, and says so where it can't tell (`MCP_HUB=off`). A release is recorded in
  `hub.log` and, with `ACTION_LOG=on`, in the signed action log (`secrets_release`: handle, kind, rule, window, and each
  window taken off display). Tests:
  `tests/test_secret_capture.py` (refused outside the owner's terminal at the command and at the hub, fails closed on a
  process with no terminal, a missing one, a bad pid or an agent's own; other settings, no hub, `MCP_HUB=off`; `held`'s
  fields; what a release ends and what it leaves; one release
  and `--all`, `get` going ahead after; a released value read again in its window, in another window, after a
  restart, the caps; the records), `tests/test_tasks.py` (the refusals' records, through the commands themselves),
  `tests/test_session_guard.py`, `tests/entrypoints.py`.

### Changed

- **A weaker promise: `reset` and `restore` don't copy the recordings of a computer elsewhere first** (SECURITY.md
  "Recordings"). The pages said that both copy a VM's recordings to this Mac, and stop when that copy isn't whole. They do
  that for a running VM on this Mac, but never did for a computer at a provider or on a Mac host: only its desktop
  recording is finished first, and what else it recorded is lost. The question they ask says so now, with the command that
  copies them. And where a checkpoint or a baseline stops the computer (Vercel), its desktop recording is finished before
  that too, and no longer cut short.
- **A refusal caused by a key a site made says what holds the computer and what to do** (`lib/secretmask.py` why(),
  `lib/hubguards/site_secrets.py`, `lib/capture_gate.py`, `lib/vm_shell.py`). The hub's screenshot note and its
  refusals (a zoom, the desktop, `run_script`, a recording), `get`, `task finish` and `shot`, and `sh`'s note when
  every long random string in its output was masked now name each live handle, what it looked like, the rule that
  found it, its window and how long ago ("hk7q2mf, a labelled secret (a label nearby) found 4 min ago in window 7, held
  while reads show it"), the windows still on display and a `--begin` shield, and say the owner can run `metacomputer
  secrets held` / `secrets release` in their own terminal, naming the computer when a bare command would reach another (or wait for the hold's end, as before). When the hub runs older code than this
  install and can't answer, the refusal (and `sh`'s withheld output) says so and to run `metacomputer hub stop`, then
  `metacomputer hub start`, instead of only "no answer from the hub". `metacomputer update` no longer stops a hub on
  older code while it holds a key a site made or a window shows one (the hub's status now says `secrets_held` and
  `secrets_shown`): it says so instead, as for a hub in use. `get` still refuses for the whole computer while a value is
  held (a script in the VM could write it to a file in another form). The hub parity corpus changes only in these
  words and fields, in eleven steps (`tests/fixtures/hub_parity/corpus.json`, recorded again and checked line by line:
  every other step is as it was; the ages in them are normalised like the hub's other durations, and two runs give it
  byte for byte).
- **`build --replace` asks before it deletes anything** (`scripts/build-vm.sh`; docs/commands.md). It deleted the VM and
  its baseline, with everything in them, as soon as it was run. Now it names them, says what's lost and asks, as `reset`
  does. `--yes` skips the question; without a terminal it refuses unless given `--yes`, so a script that runs it needs
  that now. `./install.sh --replace-vm` works as before.
- **A release's test suites run side by side** (`scripts/release.sh`, `tests/test_release.py`): a third of the processors
  at once, between two and six. One after the other, they had grown to more than three hours. A suite that fails runs once
  more on its own at the end; that run decides, and the pull request names a suite that passed only then. When one fails,
  the logs of both runs are kept. And where a version's list of changes is longer than GitHub takes in a pull request's or a
  release's text, that text says where to read it; the last step failed there before.

### Fixed

- **What the skill and the docs say about sign-ins and cloud computers is true again** (the skill's SKILL.md and SECRETS.md,
  README.md, SECURITY.md, docs/guide.md, docs/commands.md, docs/moving-from-spaces.md). The skill told agents that every
  computer is on this Mac and that there's none in the cloud: it now says how to pick the one there. The
  sign-in steps said a saved login can be filled only in page-mode Chrome: they start with human mode now (`metacomputer
  secrets fill NAME --field password --human`, in the VM's Firefox), as the rest of the skill does, with page mode as the
  other way, and say what each can't do (human-mode fills need `SSH_AUTH=key`, and take no `text` secret). A fill that
  finds no page-mode Chrome says to add `--human`, where it can be. The page for people coming from Cua Spaces no longer promises MCP
  tools. `tests/test_doc_claims.py` fails when a page says any of this again.
- **The Claude desktop extension takes the signals that end it before it starts metacomputer's command**
  (`coding-agents/claude-code/mcpb/index.cjs`). One that came in the instant the command started ended the extension's own
  process and left the command running. `tests/test_mcpb.py` sends it one right then.
- **A page-mode Chrome no longer closes while it's in use** (`lib/mcp_hub.py`; SECURITY.md "Handing the computer to you").
  Cua Driver gives a browser it launched two owners, the session the launch named and its connection's own, which a call
  that names no session runs in, and closes the browser once either has gone five minutes without a call. The hub's own
  questions name none, so about five minutes after its last one Chrome could close under the agent, or under you during a
  handoff. Once a call has run in that second session, the hub now reads there too (`list_windows`, never input), at most
  once a minute, as long as calls run or a handoff is open. A browser nobody uses still closes after five minutes. Tests:
  `tests/test_hub.py`, and K of `tests/test_input_vm.py` on a real computer.
- **Tests that failed by chance on a busy Mac wait for what they need** (`tests/waits.py`). Those that started a program,
  slept for a second or so and sent it a signal now wait until it says it's up; those that say a command returns at once
  give it far longer than it needs, and far less than what it mustn't wait for; and the suites that commit and then clone
  turn git's background maintenance off in their own repositories.
- **A rented computer stays on while Claude works inside it** (the guest's `idle-stop`; docs/remote.md). Its idle stop
  didn't see a tmux session nobody was connected to, which is what `metacomputer claude` runs Claude in there, and
  powered the computer off after `IDLE_STOP` minutes, in the middle of the work. Any tmux session of the desktop's account
  counts as use now, and so does a look that couldn't be made. A session left open keeps the computer on too: end it when
  you're done (`metacomputer claude stop`). A computer you already have keeps its old idle stop: delete it and make it
  again to get this one, or turn the old one off while Claude works in it (`metacomputer --vm NAME ssh admin 'sudo
  metacomputer-admin idle off'`; `idle 15` turns it back on).
- **`build` of a computer that's set up leaves it as it was** (`scripts/remote-build.sh`, the providers' `build.sh`;
  docs/remote.md). Building a Vercel or Cloudflare computer again, one that was set up and running, said it was set up
  already and then stopped it at once, with whatever ran in it; on Cloudflare a network error on the way was enough. Now
  a build stops only a computer it started itself, and shuts it down as `stop` does when it's one of yours, set up. When
  nothing answers whether a computer is set up or runs, at any provider, the build says it couldn't tell and changes
  nothing. A computer whose finished setup is in this Mac's record isn't started to look.
- **Browsers open again after a sandbox's stop** (the guest's new `desktop-prepare`; docs/vercel.md, docs/cloudflare.md,
  docs/sprites.md). A browser that was open at a stop leaves a lock on its profile, and takes it for another computer's
  afterwards. On Vercel, Chrome's stayed; on Cloudflare too, the page-mode profiles' and Firefox's kept ones; on a
  Sprite, after a restore, every profile's, and the X server's own old lock could keep the desktop from coming back. A
  start clears them all now, and LibreOffice's, when nothing of the desktop runs. A computer you already have keeps its
  old start script: make it again to get this, or, with Chrome closed, clear its locks yourself (`metacomputer --vm NAME
  sh -c 'rm -f ~/.config/google-chrome/Singleton* ~/.local/state/cua-driver/browser-profiles/*/Singleton*'`).
- **Setting up your own server leaves alone what's on it** (the guest's `bootstrap.sh`, `provision.sh` and
  `finalize.sh`, `scripts/remote-build.sh`; docs/remote.md "Your own server"). The setup removed every snap with its data
  and some packages, switched services off and changed how the server updates itself, and nothing said so. It takes
  nothing off now, and leaves services and updates as they are; a settings file of yours that it writes over is kept in
  `/var/lib/metacomputer/replaced`. Before its first change it looks for what its firewall, SSH settings and desktop would
  end there (a website, a database, a folder on a NAS, another account's SSH key and the like) and for what it can't work
  with (an `AllowUsers` line without its accounts, say), and when it finds any it names it and stops with nothing changed.
  docs/remote.md now says what the setup changes, and what taking it off again doesn't put back. What to do: read that
  before you give metacomputer a server. Automatic updates aren't switched on for you there any more: when yours are off,
  run `sudo apt update && sudo apt upgrade` now and then. On a server that an earlier version set up, `sudo rm
  /etc/apt/preferences.d/metacomputer-no-snap` lets snapd be installed again (`build` does that too); the data of the
  snaps it removed is only in your own backups.
- **The action log is signed to its end however its connection ends** (`lib/actionlog.py`, `lib/mcp_relay.py`,
  `lib/mcp_hub.py`; SECURITY.md "Signed action log"). A connection the hub had to kill (its driver stopped reading, or
  its relay took longer than 3 seconds to sign) left its log without a final signature, which `actions verify` can't tell
  from a log someone cut short; and a relay told to end while it was signing hung until it was killed. A second process
  for each logged connection, the follower, now finishes the log once the relay is gone: a result for each call that had
  none, the end and the final signature. `actions verify` says when it did. It checks the whole chain first and signs
  only what the relay told it, right before writing each record, so a log changed in between stays as it is, unsigned.
  The relay itself ends at once when it's told to or when the VM's side closes (with no follower, one that couldn't be
  started or was killed, it still signs the end itself when either side closes); the hub closes a connection's input only
  between two writes to it, and ends the connection when one is stuck; the opt-in `actions` events come from the
  follower (with none, from the relay), one for each record, a killed connection's too. Only with `ACTION_LOG=on` (off by
  default).
- **Half a character no longer ends the connection when the action log is on** (`lib/actionlog.py`). JSON can hold half
  of one (an emoji cut in two, `"\ud83d"`), UTF-8 can't: a call or an answer with one in it couldn't be recorded, and the
  driver's connection ended for every client. It's recorded as the escape it was; `actions list`, `show` and `verify`
  read such a log.
- **`actions list`, `show` and `verify` read a log whatever was done to it, and print nothing in it raw**
  (`lib/actionlog.py`). A byte that isn't text, or a record of another shape, ended them with an error (`verify --all`
  before the files after it, and before its event); now `verify` says the file was changed and goes on. An error's text
  in a log comes from the VM, and `show` printed its control characters as they were, which could rewrite what's on the
  screen or set the clipboard: they're escaped, and each record stays on one line.
- **Two action logs never share a file** (`lib/actionlog.py`; SECURITY.md "Signed action log"). A log's file was named by
  the second and the process, so a command that wrote two within a second (`metacomputer claude start`: one for each
  step) put both in one, and `actions verify` said that file was changed though nobody had touched it. The next log of a
  name now gets `TIME-PID_2.jsonl`, then `_3`, whatever the process or the clock; and the day's folder and the time in
  the name are one look at the clock, so a log begun at midnight is where its name says. `actions list`, `show` and
  `verify`, and what else reads the logs, take both forms. A file that two logs share already still reads as changed: its
  second log's records look like ones added later.
- **Changing a network allowlist that a computer's provider holds sends its events** (`lib/netpolicy.py`,
  `lib/remote.py`; docs/events.md). `net allow`, `net remove` and `net clear` sent none on Vercel Sandbox, Cloudflare
  Containers and Fly Sprites: the one they tried was refused, and nothing said so. They send what a VM on this Mac
  sends (`security.net_allowlist_started`, `net_allowlist_changed`, `net_allowlist_lifted`: counts, never the names; a
  warning when more is let out), only when the list changed, and `net egress` sends the last one when it ends a list. A
  change whose answer from the provider got lost, or that was made at the provider, is sent too, at the latest with the
  next `net` command that reads the list (`net status`, say).
- **A stopped Fly Sprites computer that something still keeps awake, and billing, sends its warning** (`lifecycle.stopped`).
  That event was refused too. An event that a command couldn't send is now a line of `metacomputer events status`.
- **`metacomputer learn`: a session format that fails leaves nothing behind in another agent's session**
  (`lib/transcripts.py`). Each agent's format is tried on every session file; one that had changed what was read so far and
  then failed left that in, so the session could be counted under the wrong agent. The file is now read again without that
  format, and the report still names the agent whose sessions weren't read.
- **A call's result in the action log is the answer its client got** (`lib/mcp_relay.py`). A hostile VM could answer a
  call before it was sent (the next call's id can be guessed): the client took that answer, while the log had it before
  the call, or had another one. The relay drops an answer that nothing waits for, and notes the first on a connection
  (`protocol_error`). An answer the hub passes on to no one (it isn't one result or one error, as an object) is in the log
  as a malformed one. More answers count as that now (`lib/hubguards/__init__.py` answer_ok): one with no result or error,
  with an error that isn't an object, or with `params`. Their call ends at once with the hub's words, where it could wait
  until its client gave up.
- **A call is in the action log, or it isn't sent** (`lib/mcp_relay.py`). A call with just under a million values passed
  the hub's limit, went over it with the session the hub adds, and reached the VM with no record: the relay passed on what
  it couldn't read. Such a message (or one nested more than 100 levels deep, a batch, a call with no id) now goes nowhere:
  its client gets an error, and the log notes it with whose it was (`protocol_error`).
- **A refusal outside the hub for a key a site made is in the signed action log** (`lib/capture_gate.py`). With
  `ACTION_LOG=on`, the hub's refusals of tool calls were recorded (the relay's `refused` notes), but `get`, `task
  finish` and `shot` refused by `capture_gate check` left no record; now each is a `capture_refused` event (what was
  refused and what held it, or why that couldn't be told, never a value). With `ACTION_LOG=off`, the default, nothing is recorded, as before:
  `metacomputer actions show latest` shows the last file a run with it on wrote.
- **A value a `--from` capture took stays masked, in every form, for as long as it could show** (`lib/secretmask.py`
  CaptureState.taken, `lib/hubguards/capture_requests.py`; SECURITY.md "Keys a site makes (capture)"). No detector finds
  such a value, and the hub looked for it only as it is and only while a handle held it. The driver writes a value in its
  tree JSON-escaped, so one with a quote, a backslash or a line break still showed there (`pass \"phrase\"`), and a whole
  read with only that row took its window off display. Once its handle was gone (expired, pushed out by newer captures,
  released, or its window on another site), a page that still showed it showed it in full, in any form. Now the hub keeps
  salted digests of every form it can show in, never the value, for as long as a handle holds it, a window that showed it is
  on display or the owner released it in some window. Each form is masked in reads, in what `sh` and `inspect` pass on and
  in the hub's own answers: as its handle, or as `[secret hidden by metacomputer]` when it has none (a window that shows
  another site gives it a handle of that site). A release is the released window's alone, as documented: another window that
  shows the value holds it. A field that shows another form of such a value is captured as that field shows it, after a
  release too, however often the page repeats it; the last check that a vault's answer doesn't hold the value looks for
  every form. A `--from` capture refuses a value longer than the vault stores (8,192 bytes) before the hub holds it, and one
  more than the 256 such values it looks for at once. Tests: `tests/test_secret_capture.py` (each form, sites that change,
  expiry, newer captures, releases, the capture's own read, the limits, what's forgotten and when; through the hub and the
  vault), `tests/release_model.py` (a value no detector finds, four ways, in windows that change sites).
- **Keys a site makes: fewer false alarms** (`lib/secretmask.py`, `lib/capture_gate.py`; SECURITY.md "Keys a site
  makes (capture)"). The driver's own text after a page that said "Keys" (its popup or dialog follow-up, `call
  get_window_state(pid=1482, window_id=12345678)`) was taken for a labelled secret, and since the driver repeats it in
  every read, the hub held it for good: screenshots withheld, `run_script` and `metacomputer get` refused, `sh` output
  masked strongly, until the hub was restarted. Now a `name=value` token whose name is lowercase words (`window_id`,
  `element_index`) is passed over when its value is digits alone or a driver's id, and otherwise masked when either the
  whole token or its value qualifies (as before; a known format covering only the start of the value leaves the rest
  judged too); a value of digits alone is never a labelled secret (known formats still match everywhere). In a
  command's output outside the hub (`sh`, `inspect`) while a value is held or shown, every long random string is
  judged by its pieces: a file's name, a slug, a version or a date joined by `-`, `_`, `.` or `/`
  (`erdos-504-FG-TASK3-claude.zip`, also after a `name=`) is no longer masked, while hex ids, hashes, base64, codes in
  groups or of many numbers, words each with a number and a key's shape still are (the hub's reads on a rule's site or in a shield mask
  such a run as before). **Weaker, said so:** a key made of words (a passphrase) in `sh`'s output while a value is held
  is masked only next to a label (a `name=` pair next to a label is still masked, a run of words or not). Detection
  reads the text as it's replaced, the hub's brackets taken out: a key next to a `⟦` was found but never masked, and is
  now. Tests: `tests/test_secret_capture.py` (a
  must-mask table and a must-not-mask table in three modes, a read, a read on a rule's site or in a shield, a
  command's output: the driver's words and ids, research files' names, slugs, versions, dates, hashes and hex ids
  without a label; a known format covering only part of a value; nested values, separate fields, the hub's brackets,
  10,000 values in one message); `tests/test_doc_claims.py` pins SECURITY.md's new words.
- **A capture never stores the hub's own words, and a result that showed a key loses its own screenshots**
  (`lib/hubguards/capture_requests.py`, `lib/secretmask.py` unmask, `lib/hubguards/site_secrets.py`). A `--from
  field|clipboard|selection` capture whose value held the mask's words or a handle the hub couldn't put back (its value
  pushed out by 64 others in the same read, or its page moved on) went to the vault as if it were the key; a value
  holding the mask, a card mask (`[card number hidden by metacomputer]` and the others, which run first), the cleared
  clipboard's words, a handle or a handle's brackets is now refused, whatever the route, and `unmask` says when a
  handle in a text isn't live. A result from no one window that showed a key too long for a handle kept its
  screenshot, since nothing stayed on display after it; such a result now loses its own screenshots too. A key read
  from no one window (a script's result, the clipboard, a batch) ended every window's shield when its handle went (as
  on main), so a handle pushed out by 64 others, dropped as its window moved on, past its time, or a key too long for
  a handle lifted it while the key could still be on screen. Every window's shield now ends on reads alone: a list of
  every window after the last such read, then a whole clean read of each window it listed; a batch's own windows (its
  steps' and its observation's) go on display themselves too. A read of a window on display is checked at the
  strength it went on display with, so a key that keeps its screenshots withheld is masked in its text too. A handle
  seen again counts as new among the 64 the hub keeps, and values a `--from` capture took have a bound of their own
  (16) that keys a read found never push out. The action-log relay masks a read of a capture rule's site strongly
  from its first read. What one search remembers is bounded (a message of millions of distinct tokens took gigabytes),
  a token over 8,192 characters with its `=` padding is never a key, and a handle on a site with a long host is put
  back. A field with no value is said to be empty, and whether a message newly shows a key is decided as it's masked,
  under the hub's lock. Tests: `tests/test_secret_capture.py` (a page that shows the mask's words, a handle pushed out
  in the same read, a long key's result with a screenshot, `unmask`'s strict form, every window's shield past 300
  seconds and how it ends, a batch's windows, card masks by every capture route, a captured value among 70 found
  keys, a whole read after `--end`, what a message newly shows with a capture or a list meanwhile, the action log on a
  rule's site, a million distinct tokens). Every window's shield ends on the values it saw, kept as salted digests: a
  whole read of each window an unfiltered list names that shows none of them, then another list (a hash, a UUID or a
  file's name in a window no longer holds it; a value it saw is masked wherever it shows meanwhile), and the note on a
  withheld screenshot names each window left and why. Replies count in the order their requests were sent (a slow read
  sent before a key showed can't end its display), a popup no list shows keeps its own display through a list, a list
  with a `pid` of 0 (or any filter, or no window at all) ends nothing, a batch is masked at the strength of every window
  it names (a nested target, its steps', its observation's) and a result from no one window strongly under any
  `--begin`, a `--from clipboard` capture's own read is its window's, a handle pushed out earlier in the same message
  gets a fresh one, the action log remembers each window's site, and a rules file that can't be read counts every
  site as a rule's. Only a well-formed reply is bound to the call it answers (the driver's own request with a call's
  id ends no display), a step aimed by an element token names its read's window, and while a capture rule exists the
  action log keeps no text of a result whose call names no window (the clipboard, a script), or that aims at a window
  by an element token, a pid, an app or a name, and only a well-formed reply changes what it knows of a window's site.
  A reply to a request older than the one that last set a window's site, or began a `--begin` shield, changes
  neither; a batch aimed by pid names that app's windows; a `--from` capture stops the driver's recording. What a reply
  says of a window's site or of listed windows changes the hub's state only once the reply was checked; a call's
  windows include those named by pid, app or title in `wait_for`, `expect` and its observation, and a one-window read
  is masked at the strongest of them; the action log keeps each window's site in call order, judges a reply on what it
  knew before it, and holds an element token even beside a window id; the hub's own window lists (the coordinate
  guard's too) count only from well-formed, non-error replies; forgotten sites are bounded like seen ones. A capture's
  own read learns a site only from a checked reply that isn't an error; a window id beside a pid, app or name decides
  the target; names are trimmed and case folded and matched against the titles the hub saw, and one that matches no
  window makes the result checked strongly while any rule or display exists; the action log counts every window a
  one-window read's call and result name, and holds a result with no record of its call (setting no site); a reply
  older than a window's last site makes no handle for its stale site. Only a read of one window whose call and result
  name no other window binds a handle to that window's site or sets it: a batch's, a script's or the clipboard's
  handles are tied to no window or site and a capture of one refuses until a whole read of its window shows it; an
  older reply with no site of its own is stale too, and a `--begin` shield's site binds only later replies; a window's
  title or an element token the hub can't place makes the result checked strongly while any rule or display exists.
  A handle is bound only to the site its own clean read showed (never one the hub remembers, nor a `--begin`
  shield's): a filtered read, an http/file/data/about:blank page or a tab's snapshot binds none, and a site-less handle
  is refused while its window shows a site. Strength counts every site a call touches, a page-mode snapshot's with no
  window id included; a tab's snapshot (`tab_id`/`target_id`) sets no window's site in the hub or the action log; a
  pid or app without a window id is always unresolved; the hub's own words are masked with what every window's shield
  saw, strongly while a shield or hold is on. A site-less handle's capture also refuses when its window can't be read
  whole now, and takes the handle again after that read; a tab's snapshot is unsure (strong while a rule or display
  exists) and held in the action log (any call carrying a tab or target id: every tab tool's too); the capture read
  works when either the whole tree or the browser's answer does (a terminal, page-mode Chrome), and from round 14:
  the address bar counts on a cut tree, a bind read's active tab gives the site (read before masking; strength counts
  every tab it lists, and the action log holds such a read when any of them is on a rule's site; a list of more than
  256 tabs fails closed in both), "no site" needs the browser route to
  say the window isn't a browser's, errors, setup refusals, timeouts and url-less answers fail closed, a reply about
  another window doesn't count, and `--from field|selection|clipboard` refuse when the read can't say (`--from field`
  takes its site only from the tree read that showed the field, never the browser's answer); a bind read listing more
  than one tab binds no handle to the active tab's site (a key in another tab's title or url); the handle a
  capture goes on with is a copy of the one it checked (a read meanwhile binding it to a site changes nothing the
  capture records); the clipboard's, a script's, `parse_visual_regions`' and the desktop's results are unsure; a `--begin` shield's site
  counts only for calls that name its window (or none); the hub's own words are masked with no allowance for words.
  Every window's shield now finds
  what it saw by an exact search of every string (a keyed hash of each value's first 8 characters at every position,
  confirmed by its salted digest; values up to 64 KiB, 32 lengths, 16 million characters a message, past which reads
  don't end it): a key in a URL path, escaped quotes, brackets or a passphrase of words is masked and keeps its window
  from counting. A list counts only once its own reply was checked (a key in a window's title ends nothing), a list
  sent before a clean read's reply arrived doesn't end it, a read that isn't whole doesn't undo a whole one, a value
  only the shield still knows gets a fresh handle inside `--begin` or a capture's own read (so it can be captured),
  `sh` and `inspect` mask it too, and a window a filtered list or `launch_app` showed counts as listed. The shield keeps
  its values in linear time (65,536 in about 0.1 s under the lock) and stops at its limit; a message its search can't
  finish (32 Mi characters, 100,000 checks, 32 MiB hashed) isn't passed on, `sh`'s output included, and a list that
  isn't ends nothing; a kept value is also found escaped as the driver's markdown rows and JSON write it, or with its
  line breaks as spaces; a window id that left a list and came back is read again. Every candidate place counts toward the
  search's cap before anything is cut or hashed; a kept value's forms go both ways (CRLF as LF, JSON escapes read
  back, non-ASCII as `\uXXXX`), the value as seen kept as such even when it's another value's form, and up to 320
  lengths are kept (45 multiline quoted values in the worst case). Forms are kept as a prefix hash, a length and a
  digest, never as text, and made only while the shield has room and within 8 Mi characters a message (past either:
  full); a kept value is also found where a page shows the hub's handle brackets, and an escaped `\b` or `\f` fails
  closed. Values the shield already holds take none of its room, a value that can't be searched for still counts
  toward the budget, and a read of one window makes no forms for the shield while it's off. A value seen with LF line
  breaks is also found with CRLF ones. A browser tab's call (a `tab_id` or `target_id`, a batch's step too) gets no
  picture while any shield is on or the hub holds any value, whatever window id it names: its screenshot is turned off
  before it goes and taken out of its result, and a screenshot file or a zoom it asks for is refused (its note only
  when it asked for a picture). A key a browser tab's call showed keeps every window's shield on whatever reads show
  (a read of a browser window shows only its active tab): it ends only on a checked list of every window that shows no
  window of that tab's browser (its pid from the bind read that minted the target, the hub's own for the window; a
  target bound before that pid was known gets it from the next list), or, when the hub can't tell the browser, on a
  restart; the desktop recording's blanking and `get` see it throughout. A key a bind read shows in its tabs' urls or
  titles does the same; a batch with a tab step, or a tab call naming a window, also needs the window reads; at most 64
  browsers are kept (a pid of 0 is one the hub can't tell), and a tab call's screenshot file or zoom is refused while a
  value is held. Any reply of a page tool holds its browser, not only a clean read (one naming a pid and no window:
  that pid, when its reply names the same or none; one naming no window otherwise: one the hub can't tell; and it
  needs the reads too); a window's pid the call or its reply disagrees with (a reused window id) is learned from the
  next list sent after that read, and a bind read on such a window keeps its target; a browser known only by a window
  that a complete list no longer names is the pid its reply named (gone once no window has it), or without one can't
  be told; a list that names no window changes no target or window record, and a reconnect clears them under the
  lock the reader takes, a reply an old connection's reader finishes afterwards changing none (its tab call holds a
  browser the hub can't tell, and its desktop read doesn't count). Any answer to a call that went out on a driver
  connection a reconnect replaced is now withheld whole before any check, guard or step sees it: its client gets an
  error saying so (a JSON-RPC error for a call other than tools/call), nothing of the driver runtime the hub keeps
  changes, a key in it starts every window's shield as for a browser the hub can't tell, a capture waiting on it
  fails, and the action log records it as withheld (no text; a note made during a reconnect's handshake waits for the
  new connection). Every message is judged by the connection it was read from, so a replaced connection can't answer
  a current call or send requests and notifications; a connection
  whose bounded session ended has 15 seconds to finish and sign its log before it's ended; and a
  reconnect starts the next runtime under the lock a message holds while it's looked at; `browser_prepare` and
  a tab call naming a pid, window, app or element token aren't a tab's call alone. On a real Ubuntu computer the desktop window (no accessibility tree) and the panels' autohide strip
  (only the window's metadata) never read whole, so every window's shield from a key read outside one window never
  ended there: a guest's manifest now names the apps of its own desktop (`desktop_apps`; Ubuntu: the desktop and the
  panels), and a read of one of their windows (by the hub's own list) that shows no text counts as read for every
  window's shield alone: no element but its frame's line, or only the driver's metadata fallback (the window itself,
  its one action), each with the listed title and nothing more, as the live computer answers. Such a window needs one
  of its app's exact titles and its kind's shape (the desktop the only window of its app, at 0,0, the largest, every
  other window overlapping it and stacked over it, so a window partly off-screen doesn't stop it; a panel only as a
  strip of at most 8 px), by the hub's own record from a list sent after the shield started, and the list that ends
  the shield must still show it so (an expanded panel is read again); its read must be as whole as a read without a
  tree can be (the strip's actions absent, none or `activate`), and the hub's record of windows goes by request order
  and is pruned by whole lists. The exemption trusts these windows by what a list says of them (app name, which is
  the window's own WM_CLASS, title, place and stacking), which a program in the VM sets for itself: SECURITY.md puts
  one posing as the desktop out of scope, beside an agent setting out to move a key. A check that a desktop window's
  pid runs the manifest's root-owned program, asked in the guest over SSH, was tried and removed: the desktop user can
  forge its answer or run the real program with its own libraries, the stock desktop shows that user's wallpaper and
  icons anyway, and the check let the guest stall the hub (a process and a thread per pid, unbounded output) and could
  leave the shield stuck on (a failed answer kept until a reconnect). `desktop_apps` entries are objects now: app,
  titles, kind.
- **The vault's audit log no longer records a question nobody answered as a no** (`vault/Approvals.swift`,
  `vault/Server.swift`; SECURITY.md "The audit log"). A use that waited for your approval and got no answer in time, or
  whose vault locked, whose terminal closed or whose program went away while it waited, was recorded `each:no`, as if you
  had refused it. It's `each:none` now, and the reason says what happened ("nobody answered in 120 s"), in the command's
  answer too; `each:no` is an answer that said no. The skill's SECRETS.md tells agents the two apart.
- **An audit log that can't be read is never taken for an empty one** (`vault/Sinks.swift`, `vault/Server.swift`,
  `vault/Commands.swift`; SECURITY.md "The audit log", "A vault file put back to an older copy"). Past 1 GiB the log isn't
  read, and then `audit-sink test` said "Sent: … has every event", and an unlock skipped its check for a vault file put
  back to a copy from before `presence on`. Now each sink says it can't deliver and why, in the unlock terminal,
  `audit-sink list` and `audit-sink test` (a required sink already refused uses then), and the unlock keeps presence mode
  on and says why; `--no-require-presence` still turns it off for one unlock.
- **An audit sink removed while it failed leaves nothing behind** (`vault/Server.swift`). One added again under its name
  waited out the old one's backoff (up to a minute) with the old error shown, and the unlock process looked at the vault
  twice a second until it ended.
- **Two tasks started with one name in the same second each get their own** (`bin/metacomputer`, `lib/tasks.py`). The
  second was refused, and its cleanup removed the first one's still empty folders in the VM. Now it takes the next name
  (`mcomp-…-SLUG-2`), as when anything else in the VM has the name, and a start removes only folders it made.
- **A verdict is there whole or not at all** (`lib/tasks.py`). `task verify` ended while it wrote one left part of it
  under its number, which read as an unreadable verdict from then on.
- **A task's action-log records are its controller's by process and start time** (`lib/tasks.py`, `lib/mcp_hub.py`,
  `lib/mcp_relay.py`, `lib/vm_shell.py`). They went by the process number alone, so a later session that got the same
  number would have had its calls referenced as the task's. The log now records both (`claude_start`).
- **The action log keeps a vault use's `request_id`** (`lib/actionlog.py`), so its record can be matched to the approval
  in the vault's audit log.
- **A new computer never gets compiled Python from this checkout** (`guests/*/build.sh`, `providers/*/build.sh`,
  `scripts/remote-build.sh`). A test run could leave a `__pycache__` beside the guest's programs, and the build copied it
  in, with the names of folders on this Mac.
- **An AWS computer is tried in every zone that offers its size** (`providers/aws/adapter.py`; docs/aws.md). EC2 can have
  no room for a size in one availability zone while another has some, and `vm create --on aws` asked only the first one.
  It now goes on to the next when EC2 says the zone is full, says so again to the same request (which would name the
  instance, had there been one), and the operation's tag shows none, so never a second one. Each zone has a subnet and
  network ACL of its own; with every zone full it names them.
- **An interrupted `record stop` loses nothing** (`bin/metacomputer`, `lib/recording.py`; SECURITY.md "Recordings"). Run
  it again and it goes on where it was: `metacomputer recordings` and `record status` say when a recording is unfinished.
  The next `record start`, `stop`, `reset` and `restore` finish it first, and so does `vm delete`. With `RECORD_TO=guest`,
  a recording waits for a VM that can't be reached; if that VM is reset, restored, built again or cleared for a new baseline
  first, `record stop` finishes it with what came to this Mac, and when nothing did, its name is free again. One that can't
  be finished at all, because its drive won't come back, say, is yours to give up: `metacomputer record stop --discard`,
  in your own terminal only, says what it deletes and asks first. ffmpeg never goes on by itself after the command is
  gone. When only the video says when such a recording ended, its description file says so (`end_estimated`) and its event
  gives no length or number of key moments.
- **`vm delete` stops when a desktop recording would be lost with the computer** (`scripts/vm-commands.sh`,
  `bin/metacomputer`): when it can't be finished, and when only the computer has its whole video (`RECORD_TO=guest`, and
  `record stop` couldn't bring it to this Mac). It says where the video is and how to copy it; `--force` deletes the
  computer anyway. What this Mac has of an unfinished recording stays then, and `record stop` finishes the main VM's
  without the computer.
- **Computers that record into one folder keep their recordings apart** (`bin/metacomputer`, `lib/recording.py`,
  `scripts/vm-commands.sh`; SECURITY.md "Recordings"). A name is one recording's from `record start` on, with
  `RECORD_TO=guest` too: a second start by that name says so, on whichever computer. What there is of an unfinished
  recording is its own computer's, and `metacomputer recordings` names every file that no computer here has a record of.
- **`metacomputer shot` saves a whole picture or changes nothing** (`lib/shot.py`). A picture that was there is replaced
  only once the new one has come whole; one that's cut short, too big (128 MiB), too slow (two minutes) or without room
  above `IMPORT_MIN_FREE_GB` is given up on, with the reason. A folder, a pipe or a device is refused as its destination,
  and a link's own target gets the picture.
- **A description file from the VM can't stop a listing** (`lib/recording.py`). `metacomputer recordings`, `record moments`,
  `task finish` and the copy before a reset, a restore or a baseline read at most 4 MB of one, and a recording whose
  description is bigger, nested too deep or damaged shows without one. `record moments` takes the description file too.
- **`web page` acts on the control its last read listed, or refuses** (`lib/page_guest.py`; SECURITY.md "Browsers of
  their own"). After a page was read again, a ref such as `e1` could still reach the control that had it before (one the
  page had hidden since, say) instead of the one listed now. Each read now takes the earlier marks off first, and a
  click, fill, choice or upload is refused, with "read the page again", when the ref isn't one of the last read's, when
  no element or more than one has it, or when that element is hidden or isn't what was read any more (its kind, its name,
  the words a button or a link shows). A page kept open by an earlier version works on after one new read. Tests:
  `tests/test_page_guest.py` (the page's side in a real headless Chromium, when one is found).
- **`web read` gives all the text a page shows** (`lib/page_guest.py`; docs/commands.md). It read headings, paragraphs,
  lists and tables only, in the page's main part: words right in a `div`, a section, a definition list or an element of
  the page's own were left out, and so was everything in a form, and nothing said so. It now goes through the page as
  it's shown, in reading order and each piece once, open shadow roots included, inside the same limits (`web page read
  --text` too). Words in boxes with a gap between them are read apart ("12 $40"). Hidden text, menus, the page's own
  header, footer and side columns, buttons and what's in fields stay out as before, and now in a paragraph, a list and a
  table's cells too; an article's own header, notes and footer are read now, as is text beside the main part. Tests:
  `tests/test_page_guest.py`.
- **`SSH_CERT_TTL` is read as ssh-keygen reads it** (`scripts/lib.sh`). With `SSH_AUTH=cert`, `90` (seconds) counted as
  five minutes here, so a command's later connections could come with a certificate that had run out, and `1h30m` or
  `08m` ended a command at its second connection. For a lifetime this can't work out (`1h30m`, `1d`) each connection now
  gets a new certificate.
- **`vm create --on sprites` refuses a path to Fly's command that nothing could use afterwards** (`SPRITE_CLI`,
  `providers/sprites`; docs/sprites.md). With a space or the like in it, the computer's settings were written and then no
  command could reach it. It says so before anything is made, and what to do: put the command itself (a copy, not a
  link) in a folder without spaces, and set `SPRITE_CLI` to its path there.
- **Setup checks the computer it set up, not your default one** (`get.sh`, `install.sh`, `scripts/build-vm.sh`;
  docs/commands.md, "More than one VM"). With another computer as your default (`metacomputer default NAME`), the check
  after an install started, read or tested that one, and the self-test closes windows. It's always this checkout's own
  computer now, from an agent's session that holds another one too, and what setup says to run next names it
  (`metacomputer --vm NAME ...`) while another is your default. A default whose settings are gone no longer stops an
  install.
- **A human-mode fill works on a page whose address holds another address** (`vault/Human.swift`). A sign-in page like
  `example.com/login?next=https://...` was refused in Firefox and in a normally started Chrome, as if the address bar
  didn't name the page's site.
- **A single-use card's new number can be used at once** (`vault/PaymentServer.swift`; docs/payments.md, "Add a card, in
  your own terminal"). After `set --replace` it has a purchase of its own, also while one with the old number is still
  open, and that one's end leaves it in the vault.
- **This Mac's key for a Mac host is deleted only on proof** (`lib/hostkit/hosts.py`, `lib/hostkit/doctor.py`;
  docs/hosts.md, "What comes back, and what it means"). One dropped connection, one slow answer or an agent that couldn't
  list the host's VMs made `host status` and `host add` say REMOVE THE LINE NOW and delete the key; getting back in took
  the host's owner and a new line. That now happens only when the answer shows that the line isn't safe there, or that
  something else answers it. Anything else leaves the key, says what came back, and says to try again. One thing is weaker
  than before: when the host's own check of its SSH settings couldn't be made, or its answer has none, the host still
  isn't taken as set up, but the key stays. An EC2 Mac host's setup also asks again for a minute before it gives up a host
  that has been paid for.
- **A Mac host a provider made stays that provider's** (`lib/hostkit/hosts.py`). `host add` run again on an EC2 Mac host
  dropped the setting that says who made it, so `host remove` only forgot it here, and `status` and `rates` said nothing
  was billed, while it went on billing. `host add` now keeps every setting, and a host that lost this one is its
  provider's again. When such a host's line turns out unsafe, its settings stay, with the command that ends the host.
- **A computer that isn't found with the credentials you gave isn't taken for deleted** (`lib/remote.py`, each
  provider's adapter; docs/remote.md, "Gone, or only not found"). A provider says "not found" of a server in another
  account, project or region too, so `vm delete` run with other credentials forgot a computer that went on running, and
  billing. A computer's record now keeps where it was made (Oracle Cloud's region, tenancy and compartment, Vercel's
  team and project, Cloudflare's account ID; never a key or a token), and a command for another one is refused, naming
  what to put back. An EC2 computer is looked for in the region it was made in, whatever its settings say since. Where
  the credentials don't say whose they are, and for every computer made before this version, a server that isn't found
  counts as gone only while something else recorded for it (its firewall, its key) is still found, or once your Mac has
  seen it end: a `vm delete` that's cut off after that is finished by the next one, and at Fly a delete that gets no
  answer is followed by a look for the Sprite. Otherwise `status` says `unknown`, and `start`, `stop`, `vm delete` and a
  failed build's clean-up change nothing and say why. If you deleted a server and its firewall by hand: `metacomputer vm
  delete NAME --checked-provider`, in your own terminal. If you use more than one account, project or region at a
  provider, look there once for a server you thought was deleted.
- **`vm delete` changes nothing on your Mac until the provider has deleted the computer** (`scripts/vm-commands.sh`). It
  removed the computer's identity and API tokens and locked its vault first, so when the provider refused, or couldn't
  be reached, the computer went on running cut off from its vault.
- **A firewall that isn't there is no longer read as `EGRESS=off`** (`lib/cloud/vps.py`): for a DigitalOcean Droplet
  whose firewall was deleted, `net status` says `unknown` for what's enforced outside, not `off`.
- **An answer from Vercel or Fly without the sandbox, snapshot or Sprite asked for is an error**, not "there is none"
  (`providers/vercel/api.py`, `providers/sprites/cli.py`).
- **An EC2 Mac host is looked after whatever region your commands work in** (`providers/aws/machost.py`,
  `providers/aws/remote.py`, `lib/remote.py`; docs/aws.md). For a host set up outside `AWS_REGION`'s region, the commands
  metacomputer printed (`cloud teardown aws`, `cloud status aws`, `--forget`) worked in another one: they didn't list or
  release the host, which went on billing after its 24 hours. `cloud status aws` and `cloud teardown aws` now cover every
  region something recorded on your Mac was made in, and say which each thing is in; the first command that asks EC2 once
  a host is due releases it, wherever it is; `--forget` finds its record in any region; and a command printed for one
  region names it. When one of those regions can't be asked, the two commands do the rest, say so and exit 1; when it's
  the one they work in, `cloud status aws` still lists the others, and `cloud teardown aws` deletes no network, lists
  them too and gives the command for one alone. If you've ever ended an EC2 Mac host outside your usual region, run
  `metacomputer cloud status aws` now: it lists what's still there.
- **An EC2 Mac host that isn't found isn't taken for gone.** Another AWS account's key finds none of it either, and the
  record of a host that went on billing was dropped. Its settings, its key and its record now stay, and `host remove`,
  `cloud status aws` and `cloud teardown aws` say why and how to go on; its record keeps the account's number, to name
  it. If you've looked in the EC2 console and it isn't there: `metacomputer cloud teardown aws --forget OPERATION`, in
  your own terminal. The record of a host that a command released says so, and goes by itself. `host remove` without
  credentials now changes nothing, and a host's record that can't be read is listed. If you use more than one AWS
  account, look once under Dedicated Hosts in each.
- **`vm create` for a computer elsewhere works with `SSH_AUTH=cert` in this Mac's settings** (`scripts/vm-commands.sh`).
  It always failed: it copied the setting, which only a VM on this Mac can have, into the new computer's settings, where
  it's refused; for a VM on an EC2 Mac host, only after a host had been picked or set up. The certificates' settings are
  now left out (such a computer has key files of its own), and `vm create` names what it left out for any computer
  elsewhere, as it does for a VM on this Mac. A new VM's settings are also written and loaded once before an EC2 Mac
  host is picked or set up for it, so settings that would be refused cost nothing.
- **`vm create` copies `OCI_PYTHON` into a new computer's settings**, like this Mac's other choices: without it, a
  computer at Oracle Cloud didn't find Oracle's SDK. One made before this version needs the line in its own file,
  `config/vms/NAME.env`.
- **A computer is called stopped only once it has stopped** (`scripts/lib.sh` vm_stopped_or_die, `lib/remote.py`;
  SECURITY.md "More than one VM"). `stop` could say `stopped`, and let the VM's storage go, while the VM ran on or its
  state couldn't be read; `reset`, `restore`, `baseline`, `vm delete` and `build --replace` could then go on with it
  running. Now each reads the state again after a stop. When the VM still runs, or that can't be told, the command ends
  there and says what to do: nothing is deleted, copied or replaced, and the VM keeps its storage, folder watcher and
  network gateway. A computer elsewhere has stopped only when its provider, or its Mac host, says so.
- **A running VM is always asked to shut down before it's stopped, even when the VM runner is too busy to answer**
  (`scripts/lib.sh` vm_stop, vm_kill). On a busy Mac the runner sometimes calls a running VM stopped, or says nothing
  about it. A stop took that for "not running": it never asked the VM, or cut its shutdown short and pulled the plug, and
  a `build` could end at its last step because of it. Now a VM is stopped only when the runner says so and the VM's own
  process is gone (for one started by hand: when the runner says so twice). A command that needs the VM running (`sh`,
  `put`, `record`, `handoff` and others) asks such a runner again for 3 s before it gives up, and the message for one
  that couldn't look says to try again in a moment. `view --open` opens even then, and `task finish` stops there: it no
  longer says the VM is off and goes on with nothing copied from it.
- **`baseline` needs a VM to copy, and saves a running desktop recording first** (`bin/metacomputer`). With no working VM
  it moved the baseline aside and then failed; now it refuses and changes nothing. A desktop recording that's running is
  finished and saved before the VM is copied, as `reset` and `restore` already did.
- **Two files in the VM whose names differ only in case, or in how an accent is written, no longer become one on the
  Mac** (`lib/guest_import.py`, `lib/recording.py`; SECURITY.md "Recordings"). A Mac's usual disk takes such names for
  one, so `get`, `task finish` and `recordings --sync` kept the later file in place of the first and counted both. Now
  the first stays, the other is left out and named, and the copy says it isn't whole (`get` and `recordings --sync`
  exit with an error; `reset` stops before it deletes anything): copy that file on its own into another folder. A file
  that was copied before and whose folder or name is in another case since is still that file, as long as its contents
  are the same.
- **`build --replace` saves a running VM's recordings before it deletes the VM** (`scripts/build-vm.sh`,
  `bin/metacomputer`; SECURITY.md "Recordings"). They went with it, unsaid. Now it first does what `reset` does: it
  finishes a desktop recording, copies the recordings to this Mac and shuts the VM down, and it stops with nothing
  deleted when that copy isn't whole (`--discard-unsynced` goes on without what's missing). `./install.sh --replace-vm`
  copies them too. From the VM of a build that didn't finish, which often can't be reached, both copy what they can and
  go on. A VM that couldn't be saved, stopped or deleted keeps its keys and is reached as before.
- **A `build` that couldn't make the baseline leaves a finished VM, and `metacomputer baseline` finishes the build**
  (`scripts/build-vm.sh`, `bin/metacomputer`, `install.sh`; docs/commands.md). When the VM didn't stop at the build's end,
  or couldn't be copied, the VM was fine, but `start` refused its volumes and reference disks ("built before storage
  support"), `version` and `list` couldn't tell what built it, its private host key stayed on the Mac, and the installer
  took it for an interrupted build. Now what the Mac keeps of a VM is settled as soon as the VM is finished, the build
  says that only the baseline is missing, and `metacomputer baseline` makes it once the VM has stopped. A build that
  fails before that claims nothing of the VM, nor keeps an earlier VM's record.
- **A benchmark never takes a VM you use for its test VM** (`bench/bench.py`, `lib/learn.py`; bench/README.md). Every
  task resets the VM, so `bench/bench.py` and `learn bench` refuse your main one. But with a default computer chosen
  (`metacomputer default`) they took that one for it, and the VM your `config/local.env` names could be reset. Now that VM
  is refused whichever computer is the default, and so are your default computer and an operating system's; while it can't
  be told which those are, every VM is. `--allow-main-vm` still lets `bench/bench.py` use one of them.
- **Stopping a benchmark ends the agent's session too** (`bench/bench.py`, `lib/learn.py`; bench/README.md). After Ctrl-C
  the headless session went on by itself: it spent until its budget was used up, and what its launcher had changed in
  Codex's settings stayed. Now Ctrl-C, `kill` and a closed terminal end the session first, with the programs it started,
  then put those settings back and stop the VM, and `learn bench` waits for all of it. A `metacomputer` command under way,
  such as a reset, isn't cut off by a Ctrl-C at the terminal any more: it ends first, and the run says that it's waiting.
  What a session leaves running when it ends by itself, or at its time limit, is ended before its task is checked.
  `run.json` says when a run was interrupted.
- **What says to rebuild or restore a VM names that VM** (`status`, `start`, `checkpoint`, `volume create`,
  `secrets bind`, `claude`, `update`, the event for an interrupted build). Beside other VMs, some said
  `metacomputer build --replace`, which is the main or default VM's; now it's `metacomputer --vm NAME build --replace`.
  So does the installer, in all it says to run for its VM (`baseline`, `reset`, `build`, `ssh admin`, `start`), while
  another VM is your default computer.
- **`put .` copies the folder you're in, under its name, and `put` takes names that start with `-` or `@`**
  (`lib/guest_put.py`; docs/storage.md). `put .` and `put ..` sent everything and then failed the check, and with
  `--overwrite`, from a folder with no files in it, could empty the folder in the VM instead. Each item now has one name,
  used for the check, the copy and the move, and the VM's half moves nothing else.
- **Stopping `metacomputer claude` while you're asked for its token really stops it** (`lib/vm_claude.py`,
  `lib/vm_shell.py`; docs/guide.md). After its first look at the VM it no longer noticed Ctrl-C, an agent's time limit or
  a closed terminal, so an approval given later still made the token and started Claude Code (or renewed it). Now the
  command ends there, and nothing starts. `metacomputer sh` ends the same way, for any of the three, before its script is
  sent and while its output is checked or shown: exit 130, saying whether the script had run (`--json`: `cancelled`).
- **A one-time code or a payment asked for while the vault is locked no longer reads as a changed audit log**
  (`vault/Sinks.swift`, `vault/PaymentRails.swift`; SECURITY.md "The audit log, and sending it off this Mac"). `secrets ask`,
  `code`, `relay`, `pay`, `ap2 sign`, `shop-complete` and `shop-card` record their refusal then without the vault's key, as
  a fill does, but `audit --verify` failed on it and the audit sinks got an `audit_tamper` notice in its place. They're
  counted as unverified now, like a fill's, in logs that already hold them too.
- **A `run_steps` step's `delivery_mode` can be null** (`lib/batch_steps.py`; SECURITY.md "The call as the driver reads
  it"): the step takes its batch's mode, as one that leaves it out does. For a mode that isn't one, the hub says which step
  it's in and sends nothing. What the hub checks before input (a browser that ignores background input, a computer that
  has none, input devices that were reset) goes by the mode the driver runs the step in, for the batch and for each of its
  steps.
- **A restart of the hub for other settings no longer cuts off a client that connected meanwhile** (`lib/mcp_hub.py`).
  What uses the hub is looked at again when the restart is made. If something does, the restart is off, instead of being
  made as soon as no call is running, and the client that wanted it is told why within a second or so. A client that
  connects just as the hub ends waits for the next one.
- **A session you released doesn't take the computer back by reading** (`lib/hubguards/controller.py` renew_claim;
  SECURITY.md "The hub and its guards"). After `metacomputer release`, or once another session has taken over from one
  that went idle, the earlier session's reads leave its claim alone, so the session that has the computer isn't refused
  for it and one `release` is enough. The `controller_connected` event comes with its next acting call, not with a read;
  two steps of the hub parity corpus change with that (`tests/fixtures/hub_parity/corpus.json`), and no other. A read no
  longer fails when its claim can't be written.
- **A human check that comes up during a batch is noticed** (`lib/hubguards/human_checks.py` window_reads,
  `lib/botcheck.py`; SECURITY.md "Human checks on screen"). What `run_steps` observes, after a step that failed too, and
  a window's state a `run_script` returns get what any window read gets: the note to hand the check to you, the event
  and, with `BOT_CHECK=on`, the window's mark. When an answer holds several windows, each is looked at on its own, and
  one whose process the read doesn't say is matched by the driver's window list. A check known by its page's title
  ("Just a moment...") is recognised with the browser's name after it, and a read of what changed no longer counts a
  check it lists as gone. Page text in the read after a failed step gets the hidden-text check too.
- **A computer's volumes stay its own whatever language or time zone your programs run in** (`lib/procinfo.py`,
  `lib/storage.py`; docs/storage.md). Whether a volume was in use was told by its computer's start time as `ps` words it,
  which reads differently in another language or time zone, or not at all when `ps` fails for a moment: a volume in use
  could then look free, and another computer attach it, and the watcher over a shared folder could take a running
  computer for one that had stopped. It goes by the kernel's own start time now, and what can't be told counts as in
  use. Records from earlier versions are still read. A start whose locks can't be handed to the computer stops it again
  and says so.
- **So do the disk space set aside for a copy or a recording, a session's claim, and `metacomputer update`**
  (`lib/storage.py`, `lib/owners.py`, `lib/update.py`). Space in use no longer looks free again when `ps` fails, a claim
  whose session can't be signalled from here still counts, and `update` tells which running programs are older in every
  language.
- **A volume, a reference disk or an S3 volume on an external or network drive goes on working when the drive is
  connected again or the Mac restarts** (`lib/storage.py`; docs/storage.md). macOS may give the drive another number
  then, and every start, sync, checkpoint, resize and delete refused what was on it ("it was replaced"). They're known by
  the drive's own UUID now. There's nothing to do: what an earlier version made is recognised by what's on it, and its
  record brought up to date at the next start (an S3 volume's at its next sync). Something nothing was ever saved on may
  not be recognised; the refusal now says what to do then. A `volume delete` that refuses, or can't delete one of the
  volume's files (it's locked, say), no longer deletes the others first.
- **`metacomputer start` on a computer that's already running no longer powers it off when it has a volume, a shared
  folder or a reference disk** (`bin/metacomputer`, `lib/storage.py`; docs/storage.md). `start` took what was mounted
  already for a failure and stopped the computer, with whatever was open in it. With everything attached as it started,
  nothing changes now; if something isn't, or it can't be checked (the computer doesn't answer, the Mac's storage locks
  can't be read), `start` says so and leaves it running: `metacomputer restart` attaches its storage again. Only a
  read-write folder whose watcher can't run still stops it. With only S3 volumes attached read-only there's nothing to
  protect: `start` says when nothing keeps them in sync, and a watcher that fails later no longer powers the computer
  off. After a restart from inside the computer, `start` still mounts its storage again. A `ps` or a VM runner that gives
  no answer for a moment no longer makes a running computer look stopped, or its network gateway look gone, which
  restarts it. When one whose gateway is gone doesn't stop, `start` now says so, and leaves its storage locked to it and
  its folders watched.
- **A program that makes and removes files in a shared folder no longer gets the computer powered off** (`lib/storage.py`;
  docs/storage.md). A lock link, a socket or a scratch file (an editor's, a browser's, a build's) that vanished while the
  watcher over a read-write folder was looking at it counted as a failure of the watcher, which stops the computer. It's
  left to the next look, two seconds later, and a file that took its name meanwhile is left alone. In a folder the
  computer made read-only, a link out of the shared folder, a FIFO or a socket is now taken out like any other.

### Security

- **metacomputer runs nothing from the folder it's started in** (`scripts/strictargs.sh`, `get.sh`, the plugins' launchers,
  `lib/procinfo.py`, `lib/storage.py`, `lib/update.py`; SECURITY.md "Started from any folder"). A coding agent starts it in
  the project you have open, whoever wrote that. Programs and Python modules are now looked for in absolute folders only:
  an empty or a relative entry of `PATH` or `PYTHONPATH` is left out, for metacomputer and for all it starts, and the
  others stay as you set them. The Python inside its scripts runs isolated (`-I`), the C library is loaded by its full
  path, and git is told which folder to work in. If you had a program that metacomputer needs only in a relative `PATH`
  entry, name that folder in full. Tests: `tests/test_any_folder.py` (new).
- **A recording gets its own name only once it's checked for keys a site made** (`bin/metacomputer`, `lib/recording.py`,
  `lib/secretmask.py`; SECURITY.md "Recordings"). Until then its files have private names in the recordings' folder,
  readable by you alone, and metacomputer lists, copies and describes none of them. When the check can't be made yet (no
  room, or no ffmpeg that runs, to blank a stretch, or the drive went away), the recording waits there until `record stop`
  can finish it, and it says what to do. The hub's record of when a key was on screen now lasts as long as an unfinished
  recording needs it (30 days at most); where it doesn't reach back to a recording's start, the whole recording is
  blanked. So recordings' names no longer start with a dot.
- **A recording whose copy from the VM stops part-way is checked too** (`RECORD_TO=guest`). What arrived is blanked where a
  key was on screen, or removed when it can't be, and the VM's own copy is quarantined.
- **A video copied from a computer is judged by the whole time it was being recorded** (`lib/capture_gate.py`,
  `lib/guest_import.py`; SECURITY.md "Keys a site makes (capture)"). `recordings --sync`, `task finish` and the copies made
  while a task runs leave out a video when a window showed a key at any time while it was being recorded, or when its
  length can't be read and a window had shown one before it ended. More kinds of video are recognised, and what's left out
  is named, with why. The length is read with ffprobe, which comes with ffmpeg. When ffprobe is missing or too slow, a video
  this Mac has already isn't deleted: it's named, and the command says it couldn't check everything.
- **`task finish` checks the pictures and videos this Mac already has of a task** (`bin/metacomputer`), also with the
  computer off, or with the task's folder quarantined there. A video it can't check gets no contact sheet.
- **`metacomputer shot` checks again once its picture is here**: one taken while a window came to show a key isn't kept.
- **ffprobe and ffmpeg open a video from the VM as that one file** (`lib/capture_gate.py`, `lib/recording.py`; SECURITY.md
  "Recordings"). They're told its format, from its first bytes, and may open no other file or address: for its length in
  `metacomputer recordings` and `task finish`, a contact sheet, the MP4 made at `record stop` and the blanking. A `.mp4`
  that isn't a video shows no length and gets no contact sheet, and `metacomputer recordings` and `task finish` take at most
  a minute to read the lengths of all their videos.
- **A purchase's total counts as shown only when a person can see its digits** (the VM's `secret-fill`; SECURITY.md
  "Paying for things", docs/payments.md). Each digit and currency sign of the total, with its points and commas, is now
  looked at where the browser draws it: big enough, not cut short by an ellipsis, with enough left of it once every
  colour, opacity and filter around it is taken together, clearly lighter or darker than what's behind it, in the order
  it's read, and with nothing over it, a layer that lets clicks through included. What can't be told isn't shown (light
  text on a picture with no colour of its own, say), and the purchase is refused, as before. This is for ordinary pages,
  whose layout may hide, fade or cover a total; it isn't proof against a page built to deceive (SECURITY.md "Accepted
  limits"). Ordinary totals read as they did (split into spans, beside words for screen readers, light on dark), and one
  in a gradient cut to its own text is shown now too. It takes effect on a computer's next build: rebuild one you pay
  from when you're ready (`metacomputer build --replace`, which replaces it and its clean snapshot). Tests:
  `tests/test_secret_fill.py` (in a real headless Chromium, when one is found).
- **The inner Claude's screens are masked like the output of `metacomputer sh`** (`lib/vm_claude.py`, `lib/vm_shell.py`;
  SECURITY.md "Claude inside the VM"). A key a site made is hidden on every screen `metacomputer claude` shows (`start`,
  `read`, `wait`, `send --wait`, a failed step's), and a line says how many were (`secrets_hidden` with `--json`). A
  screen that can't be checked is withheld and a note says why; what the step did still counts. With `ACTION_LOG=on`,
  `claude keys` that spell something out are recorded as how many they were.
- **`metacomputer task verify` masks keys a site made in what its checks print** (`lib/check.py`, `lib/tasks.py`;
  SECURITY.md "Verified task outcomes") before a line of it is cut and saved; where the VM had cut a detail already, the
  word at the cut is left out. Details that can't be checked are replaced by a note, and the result still counts. `task
  show` masks the ones saved before, asking the hub of the computer the task ran on, whichever is selected; their files
  keep what they had, so if a check of yours printed a key, delete that task's folder in `results/`.
- **The action log keeps less of what's typed** (`lib/actionlog.py`; SECURITY.md "Signed action log"). The answer to a
  page's dialog, the value a check compares, and typed text sent as a number, a list or JSON in one string are
  recorded as their size, like other typed text. What a recording is told to hide (`redact_values`) is never recorded,
  not with `ACTION_LOG_TEXT=keep` either, nor kept in a trace (`metacomputer trace`); a script or other text that
  names it is recorded as its size. Logs and traces written before keep what they had: if you had `ACTION_LOG=on` and
  passwords in `redact_values`, keep `logs/actions/` as safe as those passwords, or delete the files you don't need.
- **Keys a site made are looked for in every field** (`lib/secretmask.py`; SECURITY.md "Keys a site makes (capture)").
  One in a field named like an id, or written after two slashes, is masked like any other, and so is one that stands as
  the user's name in an address. Only the driver's own ids, by their exact form, the labels your agents give their own
  sessions and cursors, and the host of an address are left as they are. A key at the start of a line is found in JSON
  text too, where the line break is written as `\n`, and so is one after a character an address writes as a code (`%3D`)
  or after a terminal's colour; the handle holds the key without that code's letters. (Where a backslash may be the
  text's own, as in `C:\new`, the key is masked with them.) The end of a password after
  `password=` no longer shows when it goes on after a `!` or a dot and a label stands on a line before it. A command
  line that `metacomputer inspect` cuts short (`guests/ubuntu/guest_inspect.py`) ends at a whole word.
- **Card details are masked however a page names their field** (`lib/cardmask.py`; SECURITY.md "Paying for things"):
  with hyphens, underscores or capitals in it, when it names two parts at once, and when the value is nested deeper in
  it, however deep. JSON sent as text is checked by its fields' names and as text too, not as one or the other, and
  stays valid JSON: a mask no longer cuts a line break written as `\n` in two, or takes an index for a security code. A
  card number with a terminal's colour in the middle is found. A
  picture or a sound is told by its own bytes, so text that calls itself one is checked like any other, and text sent
  as base64 is checked as that text. The bytes of another file in a text (a PDF as base64, in a page's data: URL, say)
  are seldom damaged now while a purchase is open. Less counts as a card detail inside such data (64 or more of
  base64's characters in a row) than in other text: a card number only when it passes the card check (now and then a
  file's own digits do), and an expiry or a postal code with letters only after a word that names it.
- **`setup` from the plugin compares every file with a new copy of the repository** (`get.sh --confirm`;
  docs/install.md). When the folder already holds a checkout, it no longer asks that checkout's own git which files are
  the project's: it downloads a new copy (about 5 MB, into a temporary folder) and names each file that's changed, missing
  or not the project's before anything in the checkout runs. It also refuses a checkout with files in its `.git` that make
  git read or run something else. One you've used goes ahead as before, its settings, recordings, logs and caches kept,
  now also when a recording or a note has an accent in its name.
- **`setup` from the plugin reads a checkout's settings file exactly as bash will** (`get.sh --confirm`;
  docs/install.md). Each line has to be blank, a comment or one plain `NAME=value` with no control characters, and a
  number, a port, a size or a time has to look like one, in quotes too: some files that did more than set values passed
  before. When it refuses, it names the line and what's wrong with it, never what the line holds. Settings files as
  install.sh writes them, with accents or spaces in quotes, go on working, and it now takes the example's newer settings
  (`REPLAY_GUARD`, `BOT_CHECK`, `UPDATE_CHECK` and the like), which it used to refuse.
- **A setting is checked again where it's used, whoever wrote the settings file** (`scripts/lib.sh`,
  `scripts/build-vm.sh`, `scripts/remote-build.sh`, `guests/*/build.sh`, `bin/metacomputer`). The numbers a build, a
  recording or the live view works with (`VM_DISK_BYTES`, `MCOMP_RECORD_WAIT` and the like) have to be whole numbers, and
  what goes into a new computer's setup (its accounts, ports, packages and versions) plain characters. One that isn't is
  refused by name, and a build refuses before it changes anything, `build --replace` included. Setup's disk-space check
  never reads part of a folder's name as a number either, and what `install.sh` is told on its command line
  (`--replace-vm`, `--no-claude`), the space it says a build needs and how its steps went aren't the settings file's to
  change.
- **Setup asks a repository the same from any folder** (`get.sh`, `install.sh`, `scripts/build-tools.sh`;
  docs/install.md). Its git runs from `/`, so the git settings of the folder you start it in no longer count, nor do the
  shell's `GIT_*` variables. Your own `~/.gitconfig` does: if you set `GIT_SSH_COMMAND` or `GIT_SSL_CAINFO`, put it there
  (`core.sshCommand`, `http.sslCAInfo`). `setup` from the plugin also refuses a checkout whose git settings it can't read,
  and one with settings beyond a plain clone's before any command they name runs.
- **The daily check for a newer release takes no git settings from the folder you're in** (`lib/update.py`;
  docs/commands.md, `UPDATE_CHECK`). `metacomputer status` starts it from wherever you are; it now runs from `/`, and as
  before with none of your own git settings or credentials.
- **The vault never takes an agent for you at your terminal** (`vault/Mint.swift`, `vault/Server.swift`; SECURITY.md,
  "Keys made on the Mac (mint)"). Who may ask for a mint or capture rule, or renew another requester's token without a
  question, goes by the program that asks as well as by what's above it.
- **A store's rules file or a long page text no longer holds up the unlocked vault**
  (`payments/merchant-rules/vault/MerchantRules.swift`, `vault/Payments.swift`; docs/payments.md, "Merchants' rules for
  agents"). What a purchase reads of either is bounded now, and so is the time `secrets lock` and the unlock's end may
  have to wait for it. A rules file of more than 2,000 lines or 2,000 sentences is "can't tell", like one past 256 KiB,
  and a sentence past 300 characters is never a permission.
- **A price's currency is never guessed from the card** (`vault/Payments.swift`; docs/payments.md, "A purchase, step by
  step"). Yen and yuan share the sign `¥`, and a plain `$` can be several dollars, so the currency of the card's caps no
  longer settles what a page means. `¥1,200` is refused, and so is a plain `$` for a card whose caps are in another
  dollar currency than USD, unless the page says which it is beside the amount: `¥1,200 JPY` and `$7.50 CAD` read now.
  Any other plain `$` still reads as US dollars.
- **Changing the currency of a card's caps keeps every cap** (`vault/Payments.swift`; docs/payments.md, "Approvals, agent
  cards and caps"). `secrets policy CARD --currency` needs each cap again in the new currency and names the ones you left
  out, which were dropped without a word before: if you've changed a card's currency, check its caps with `secrets list`.
  `--merchant-max` for one store leaves the other stores' caps as they were. What a card spent in another currency than its
  caps can't be counted toward them: the purchases those caps cover are refused until it's older than the caps' period, and
  `policy` says so when you set them.
- **`secrets audit --verify` fails when the audit log is gone or its beginning is missing** (`vault/Server.swift`;
  SECURITY.md, "What each check proves"). With the log gone, `audit --head` and plain `audit` say so and fail too.
- **A record in the audit log counts only while its line is exactly what the vault wrote**, its canonical JSON
  (`vault/Util.swift`; SECURITY.md, "What each check proves"), so every program that reads the log sees the same record. For
  a line that isn't, the audit sinks get an `audit_tamper` notice, and `scripts/verify-audit.py` refuses it. That script
  also counts lines without a hash at the log's start, and says that nothing proves them.
- **The audit log goes on after a bad line.** A line that isn't a record never ends the unlock, and half a line, left when
  the power went, no longer takes the next record with it.
- **Only the last `presence on|off|auto` setting in the audit log counts** (`vault/Approvals.swift`; SECURITY.md, "Presence
  mode"). An unlock compares it with the vault file's, to notice a file put back to an older copy. Older settings copied
  behind it never loosen it.
- **`policy NAME --approval each` ends what was allowed before it** (`vault/Approvals.swift`; SECURITY.md, "Unattended
  rules"). Approvals given with `NAME session` or `NAME unlock` and the secret's API tokens end at once. The command names
  each unattended rule that still covers the secret, and how to remove it. `session policy` does the same for a sealed
  session.
- **An approval or a rule is for the secret it was given for** (`vault/Server.swift`, `vault/Import.swift`,
  `vault/Capture.swift`; SECURITY.md, "Who is asking, and how long an approval lasts" and "Unattended rules"). Another
  secret that gets the name after a `delete`, or another account's put there with `set --replace`, asks. A rule that names a
  deleted or replaced secret is removed with it, and the command says so. The same goes for a session replaced with
  `import-session --replace`, and when a captured or minted key, or a rollback, puts one for another site or API host under
  the name. And a secret replaced, deleted or made to ask while its question waits isn't used: the answer says to ask again.
- **`secrets set --replace` keeps the secret's protections** (`vault/Commands.swift`; SECURITY.md, "Setting it up"). Only
  what you type again changes. What you left out went back to its default before: `--approval each`, `--project`, an API
  secret's `--api-path-prefix` and `--answer-timeout`, and a card's single use, merchant lock and payment forms. If you've
  replaced a secret, look at it with `secrets list`. The command lists what it kept and what changed now, and names apart
  whatever allows more than before. A change made in another terminal while you type the value isn't undone.
- **Changing the Mac's date doesn't move the end of an unlock** (`vault/Util.swift`; SECURITY.md, "Setting it up"). The
  unlock, API tokens, one-time code requests, purchases and the vault's waits go by the time that has passed, sleep
  included, so a Mac that slept past the end still locks the vault when it wakes. An unattended rule gets no more time when
  the date is set back while the vault is unlocked.
- **Setting a computer up does nothing as root in the desktop user's home** (the guest's `provision.sh`, `finalize.sh`
  and `bootstrap.sh`, the sandboxes' own; SECURITY.md "A computer elsewhere"). Every file and folder there is made and
  changed as the desktop's account, and SSH reads the accounts' keys from root's lists from the first step on. When
  something in the home is in the way (a link, or a folder that account may not write in), the setup stops before it
  installs anything and names it. What to do: update metacomputer before you set up a server of yours again that has been
  used. (A computer a provider makes, and a VM on this Mac, are set up once.)
- **The API proxy sends a key only to the path it checked** (`vault/Proxy.swift`; SECURITY.md "API keys: short-lived tokens
  through a proxy"). What `--api-path-prefix` allows is now held to the address that's really sent, byte for byte. A
  request from the VM with a `#` in its address, a `.` or `..` segment with a `;` parameter, or a character a URL can't
  hold as it is (`[`, `{`, `"`) is refused, and its answer says why. A program that sent such a character as it is had it
  escaped by the proxy before: it has to percent-encode it itself now (`%5B` for `[`).
- **An import gives a password only the sites it was saved for** (`vault/Import.swift`; SECURITY.md "Bringing logins in: Chrome,
  CSV exports, a site's cookies"). `secrets import-passwords` takes each saved address as one site, whatever its path holds;
  only Bitwarden's exports, which list several addresses in one cell, name several. If you imported logins before, look at the
  sites `secrets list` shows for them, and set one that has a site it shouldn't again with the right ones and all of its other
  settings, as `secrets list` shows them (`secrets set NAME --kind password --origin https://SITE --username USER --approval
  each|session --project FOLDER --replace`, with `--origin` and `--project` once for each it has).
- **Importing again never puts one site's password on another site's login** (`vault/Import.swift`). A stored login's password
  changes only when the new one was saved for every site that login covers, and so does a 2FA code, by its own sites. One that
  doesn't fit is left as it is; the summary names it, says why, and prints the command to change it yourself: all of its
  settings are on it, so only the value changes. A saved login is matched by any of its addresses, not only the first; one that
  `--site` leaves out brings nothing in. `--dry-run` says the same beforehand, comparing with what's stored while the vault is
  unlocked. An update keeps the login's approval and is recorded with it and its own sites, a secret made while an import waits
  is no longer overwritten, and very many logins for one long host no longer hang it.
- **The Python that gets a mint's admin credential is the one that was checked** (`vault/Mint.swift`; SECURITY.md "Keys made on
  the Mac (mint)"). Only root may be able to change every folder and link on the way to it, as it's named, and the program
  they lead to is what `mint setup` keeps and what runs, not the name. macOS's own `/usr/bin/python3`, which only starts
  another Python, is refused. Kinds set up without `--python` go on as they are; one whose Python doesn't pass says to run
  `metacomputer secrets mint setup KIND --replace --keep-credential`.
- **A key a mint may have made is never forgotten** (`vault/Mint.swift`; SECURITY.md "Keys made on the Mac (mint)"). Revoking a
  mint that was cut off before its vendor answered dropped the note of the key that may exist there. It stays listed now,
  with what it was for, its name at the vendor and when, in `mint --rules`, and `secrets status` says so too, until you've
  looked there and run `mint resolve`. A revoke writes down each key it deletes, so one that stops halfway goes on when you
  run it again. `mint setup --replace` and `mint remove` count a key minted while they waited for you, a mint makes nothing
  once its kind was changed under it (its adapter, Python or template too), and a key the vendor made for another target than
  the one asked for is kept as unknown, never delivered. If you revoked a mint that got no answer before this version, look at
  the vendor for a key named "metacomputer NS/NAME" and the time.
- **An odd answer from the virtual computer fails only its own call** (`lib/mcp_hub.py` driver_list,
  `lib/hubguards/__init__.py` answer_ok; SECURITY.md "The hub and its guards"). The handshake and the tool, resource and
  prompt lists are checked before the hub uses or saves them: one of the wrong shape, or a tool list with no tools in
  it, isn't used and the one from before stays, and a saved copy that's damaged, of the wrong shape or without its
  tools, from an earlier version too, is passed over and replaced at the next connection, with nothing to delete by
  hand. An answer whose structured part isn't an object is malformed like the others the hub passes on to no one. A
  driver recording counts as running until the driver says it isn't, or has given no word on it ten times in a row, a
  minute apart: a look at it that gets no answer in time, or an error, doesn't end the hub in the middle of it.
- **Nothing in the driver's lists speaks in the hub's name** (`lib/hub_notes.py` reserve, `lib/mcp_hub.py`; SECURITY.md
  "Hidden page text"). Words that open like the hub's notes and keys named like its own are marked as the virtual
  computer's in tool, resource and prompt lists and in the handshake too, as in every other answer: fresh from the
  driver, from a saved copy, and in what the bridge answers before its first call. An answer the hub can't finish
  marking is withheld (the client gets only the hub's words), and the marking takes work in proportion to the answer.
- **The hub stays while it holds a key a site made, or a window still shows one** (`lib/mcp_hub.py` in_use; SECURITY.md
  "What holds the computer, and ending a hold"). Its exit when idle (`HUB_IDLE`) and its restart for a client with other
  settings look at the same things as `metacomputer hub stop --if-idle` now, so neither drops the key or ends the
  window's shield. That client is told what keeps the hub; `metacomputer secrets held` lists it, and `metacomputer secrets
  release` ends it. The hub's idle time starts then, so what you released stays released for the next client. On a cloud
  computer that pauses when nothing is connected, the hub's connection keeps it running until then.
- **A very long answer is checked for hidden text as far as the check reads** (`lib/hidden_text.py`; SECURITY.md "Hidden
  page text"). More rows, windows or blocks of text than its limit no longer end the check early: what's inside the limit
  is looked at and marked, and so is what follows the list, until the check's totals or its time are used up. The note
  still says what was left out ("Scan incomplete").
- **A macOS computer's approval holds it until its setup run is closed** (`guests/macos/cli.sh`, `lib/owners.py`,
  `bin/metacomputer`; SECURITY.md, docs/macos.md). Leaving `metacomputer macos approve` early (`q`, Ctrl-C, closing the
  terminal, an error) now shuts the computer down before agents can reach it again, and says so; start it again with
  `metacomputer --vm NAME start`. If it can't be shut down it stays held for you, and the command names what ends it. (With
  `--setup-help none` there's nothing to close, and it goes on running.) The hold doesn't depend on the language or time
  zone the programs run in, and a check of it that fails refuses the agent's command.
- **In the VM, storage goes onto the folder opened for it, its flags already set** (the guest's `storage-helper`;
  SECURITY.md, docs/storage.md). Folders moved in the VM while its storage is being attached change neither a mount's
  flags nor which mounts are taken off again when an attach fails, and a mount that isn't where it belongs in the end
  fails it. A computer has this once it's rebuilt: `metacomputer build --replace` (its volumes are kept).
- **Every record of the signed action log reaches a sink for `actions`** (`lib/actionlog.py`, `lib/events.py`;
  docs/events.md). Only the driver's connections' did: the records of `metacomputer sh`, `claude` and `secrets`, and of a
  refusal outside the hub, were in the log on this Mac and never sent, though the page said each record was. Each is now
  an event, once, holding what the others hold (never arguments, output, or which secret or site), sent by a process
  beside the command, so the command doesn't wait for a sink. A sink added while a connection is open gets its records
  from then on (they began with the next connection). Nothing sends the earlier ones: `metacomputer actions list` has them.
  Only with `ACTION_LOG=on` and a sink added with `--families all,actions` (or `actions`).
- **`metacomputer actions verify` checks a log with the key it's given, however the option is written**
  (`lib/actionlog.py`; SECURITY.md "Signed action log"). Written as `--key=PUB`, the key was taken and then not used: the
  log was checked with this Mac's own key, and could be reported OK though the key named never signed it. `--key PUB`
  always worked. If you've relied on a check written with `--key=`, run it again. The key is now the one public key in its
  file, whatever comments are around it; a file with none, or that isn't there or can't be read, is an error (exit 2) and
  nothing is checked. A private key saved as `.pub`, or a comment above the key, made a log nobody had touched read as
  changed. `actions list --days=N` goes back N days, not always 7, and `show` and `verify` read a file named after `--`.

## [0.10.0] - 2026-12-23

### Added

- **A VM's own storage location: `VM_STORAGE`, `vm move NAME --storage LOC`, `vm create NAME --storage LOC`**
  (docs/storage.md "Where VMs live", docs/commands.md). A VM, its baseline (and `-prev`) and its checkpoints can be kept
  in one of the runner's storage locations other than its default (an external drive, say), named in its settings
  file; empty, the default, changes nothing. With it set, every runner call about that VM's own names (create, clone,
  run, stop, delete, get, set, ls) names the location, since the runner takes a bare name to the first location in its
  settings that has it; reset, restore, checkpoints and the baseline stay in it. The location is checked where it's
  used: in the runner's list, its folder there now (a drive that isn't connected refuses, saying so, before anything
  is built, copied, started, deleted or its checkpoints listed), not a VM's folder or the checkout, in one or around
  one, not another of the runner's locations under a second name (a link, one inside the other: refused, naming it),
  and none of the VM's copies kept in another location; a path in its place is refused when the settings are read.
  `vm move` copies each into the location under its own name, checks each copy (listed there, the original's disk
  size, the original's MAC address set back on it, and a macOS VM's machine identifier), writes `VM_STORAGE` and reads
  it back, and only then deletes the originals through the checked delete, each only when its folder and its copy's
  are physically apart (device and inode, links followed); a failure, Ctrl-C, TERM or HUP before that deletes its
  copies (only those it made and pinned; naming, with its path, any it couldn't delete or can't tell is gone, and what
  a copy that failed left) and leaves the originals and the settings as they were. A move whose process was killed is found by the next one, its copies checked against their
  originals (MAC address, machine identifier, disk size), and finished (`--finish`) or undone (`--undo`) only when
  asked. It's refused while any copy of the VM runs (asked where the runner has each, and in the destination) or its
  state can't be told, a session holds it or a handoff is open, for a VM kept for a controlling Mac, and while the
  location it's kept in now (the runner's default too) isn't there; it wants the name typed (`--confirm NAME`), and
  `--dry-run` shows the copies, sizes and free space, refusing without room for everything and a margin. `list` and
  `vm list` show the location (a STORAGE column, `storage` fields in `--json`) and "drive not connected" for a VM
  whose location's folder isn't there, and the event stream has `lifecycle.vm_moved`. A macOS VM made `--from` an
  approved source clones it from the source's own location. `install.sh` measures the space and finds the VM in
  `VM_STORAGE`'s location when it's set. Folder volumes and reference disks are refused at, inside or around every
  storage location the runner lists (failing closed when the list can't be read, or a location in it isn't absolute,
  has `..` or can't be read). Every delete a move makes goes through one check that finds both folders again from
  the runner's settings just before it. A settings file in a folder under `config/vms/` is refused (it's neither a
  VM's own nor a file of its own), and so is `MCOMP_CONFIG` beside `MCOMP_VM` when that names the main VM with no
  `config/local.env`; with `config/vms/` there but impossible to enter, the settings are refused, saying so, whichever
  file would be chosen. The parsing of the runner's `config get` is one function now (`mc_lume_locations`), used by
  the identity rule, `vm_dir` and the new check. Tests: `tests/test_vm_storage.py`.

## [0.9.0] - 2026-12-22

### Added

- **`metacomputer sh --read-only` is confined on Ubuntu computers** (SECURITY.md "`--read-only`, confined";
  docs/shell.md). It was a promise, not a sandbox: the script ran as the desktop user and could reach the desktop. Now
  the VM runs it only through the guest's confinement program (`guests/ubuntu/read_only_confine.py`, the manifest's new
  `parts.read_only_confine`), which the Mac sends with every run, so existing computers get it with no rebuild. The
  script gets Landlock (reads everywhere, writes only in a fresh scratch folder, its `$TMPDIR`, removed after; TCP
  connects only to ports 80 and 443 on kernels whose Landlock can limit them, and no IPv4 or IPv6 socket at all on older
  ones) and a seccomp filter (no Unix sockets, so no display, session or accessibility bus; no IPv4 or IPv6 socket but
  TCP, UDP and ping, so no MPTCP or SCTP, and no `listen`; no `ptrace`, `process_vm_*`, io_uring, BPF or
  `perf_event_open`; signals only to its own process group; no `chmod`, `chown`, times or attributes). Nothing it starts
  outlives the run: all of it stays in one session, which the confinement's parent leads (so the kernel can't continue a
  process the end has stopped), and which the end stops and then kills, and a run whose end ran out of time, or whose
  scratch folder couldn't all be removed in time, says so; what's left stays confined. It fails closed: a run it can't
  confine (a kernel without Landlock, or with one older than ABI 3, Linux 6.2) is refused with exit 125 (`kind`
  `confine`) and nothing runs. `--json` and the action log's result say how a run was confined (`confined`: its Landlock
  ABI, its network and how its end went: `clean`, `left`, `kept` or `unknown`). `tests/live/read_only_confine_check.sh`
  checks it on a running computer (`metacomputer sh --read-only --timeout 120 --file
  tests/live/read_only_confine_check.sh`). macOS computers keep the unconfined `--read-only`, and say so.
- **The key guard: keys and typing aimed at a window that changed since the session read it** (`KEY_GUARD`, default
  `note`; `lib/hubguards/key_guard.py`; SECURITY.md "The hub and its guards", architecture.md, DESKTOP.md).
  `type_text`, `press_key` and `hotkey` with no x,y and no element go wherever the keyboard focus is. The hub now keeps
  the window's state from its own window list at each read a session makes (`get_window_state`; `verify_state` and a
  `run_steps` observation, with a list asked for as they return; `get_desktop_state`'s windows; a read that ends in an
  error keeps nothing), with titles only as digests, and before such keys compares it with the live list: the window
  gone, minimized or off screen; its title changed (not a document's modified marker or a page's leading count of new
  items, and not after the session's own keys in that window when one of them could change a title, its Return or a
  save: plain typing never excuses it); a window of the same app now in front of it; for keys with no pid and no
  window, another window on top (after the session's own press on the desktop with no window named, launch or window
  switch, compared with the list right after it; not checked where the window list gives no stacking order). Desktop scope with a pid or a window
  is that window's input, and checked as it. `KEY_GUARD=note` sends the keys and puts what changed in front of the
  answer; `on` refuses before anything is sent (code `window_changed_since_read`, hint "read the window again", the
  read to make next with the refused window's own pid, none when it isn't known); `off` records nothing. More than 256
  windows open: `on` refuses (`too_many_windows`, as the coordinate guard), `note` says it couldn't check. Keys with x,y
  stay the coordinate guard's; typing aimed at an element isn't checked. In a batch, key steps after a step that can
  open a window or change a title (a click on a button, link or menu item by role, Return, Space, Ctrl+T/Tab/R,
  Alt+Left/Right, the coordinate guard's steps) aren't checked. Measured on 274 recorded sessions (4,679 driver calls,
  1,951 batches): `on` would have refused 7 of 864 checkable key calls, each after the agent's own change and none
  wrongly aimed, so the default is `note`. Which field has the focus inside a window isn't in the driver's reads, so
  that stays unchecked (SECURITY.md, "Where it ends"). The window layouts the coordinate guard keeps now carry each
  window's pid and title digests; the coordinate guard counts press_key's modifiers list with its key (Ctrl+S given as
  key `s` with modifiers `ctrl`), and its live window list is dated when it was asked for. `bench.py --key-guard`
  (`BENCH_KEY_GUARD`, default `off` as earlier runs) passes `MCOMP_KEY_GUARD` and records it in the run and its
  report. Tests: `tests/test_hubguards.py` and `tests/test_hub.py`'s key guard checks; `tests/test_hub_parity.py`'s
  corpus is recorded again with the key guard at its default (`note`).
- **Uncertain outcomes are reconciled, never replayed: the hub enforces it** (`REPLAY_GUARD=on`; SECURITY.md,
  "Uncertain outcomes"). "Never resend to make sure" was only words in the hub's instructions. Now, when an acting
  call's outcome is uncertain, its result gets the hub's note, and the same call on that window is refused
  (`uncertain_outcome_replay`, nothing sent) until a read of it. Uncertain: the driver's `effect` is `unverifiable`,
  `suspected_noop` or `partial` (where it gives nothing structured, a `run_steps` step's or a failed batch's words
  that it wasn't verified, only in the driver's fixed forms and with quoted names taken out line by line, since the
  driver doesn't escape them: a line of its own that keeps a quote it can't pair counts as uncertain; a batch's
  read of a window, which begins only at the driver's own line, is the VM's text, where the driver's words still
  count; a batch's text whose step lines and read aren't one whole sequence (numbered from 1, each once and in order,
  up to the last step's, the read after that, no step-shaped line in the read) is unclear, every covered step
  uncertain; a batch's
  answer that leaves a step out, repeats one or can't be matched to the steps counts as uncertain, and so do a
  structured step it reports as not ok and a failing step that failed in its `action` or `expect` phase or names
  none, but not one that failed at `wait_for` or `find`, before anything was sent); it ended in a JSON-RPC error
  after it was sent; its answer never came (the driver connection dropped, a write failed, the answer was too complex
  or withheld); its client cancelled it or went away (counted while it runs, for at most 30 minutes from when it was
  sent); it ran past the hub's new 120 s deadline (counted while it runs, with no time limit while its client waits;
  then the driver's answer decides); or the
  hub stopped with it in flight, which a marker in `RUN_DIR/hub/inflight/` (when and which places, none of its
  arguments; written under a temporary name and renamed; one that can't be read marks every place) tells the next
  hub, for every client, for up to 30 minutes. Covered: typing, clicks, keys other than navigation, `invoke_menu`,
  `set_value`, `browser_click` and `browser_type`, as calls and as `run_steps` steps, across both, with human
  pacing's added moves and typing runs mapped back to the caller's steps; navigation keys and scroll are exempt.
  "The same call" is an HMAC with a key each hub draws at random, over the canonical arguments without the session
  label: nothing is kept in clear. A mark is kept per place (each window a step could have run in, a browser tab, a
  process), and a read of that place ends it (`get_window_state`, `verify_state`, `get_browser_state` and the tabs it
  lists, a screenshot, `zoom`, `get_desktop_state`; not `get_accessibility_tree`, `list_windows` or
  `parse_visual_regions`), as long as its client was still waiting for it; so do a batch's own `observe` and a `zoom`
  after its last action (the only read step the driver runs: it skips one between actions), and its
  `expect`/`wait_for` after the step on that step's own window. It runs first of the guards a read of the window
  satisfies (before the coordinate guard, the key guard and the bot check), so when one of them would refuse the same
  call too, the replay guard's refusal is the one given. The action log gets
  `uncertain_outcome` and `replay_refused` records, with no text. `note` notes the repeat instead of refusing; `off`
  turns it off; the hub's instructions to its clients say which. Measured first on 277 recorded sessions (2,604
  acting calls, 5,705 acts): the guard would have refused 10 calls (0.38%) in 8 sessions, each costing one read (3
  of them repeating a step whose batch failed in its `action` phase; 7 with a batch's checks counted only on the
  step's own window before the phases counted), and 17 if a batch's own checks didn't count as reads; of 325 steps
  repeated within a batch, 280 were navigation keys or scroll. The idea is the one known as
  reconciliation instead of replay. `tests/test_hubguards.py` covers each source, the restart markers, the reads,
  batches, exemptions and modes, and that no hash, mark, marker or record holds the call's text.

### Changed

- **A weaker promise during a handoff: an agent's confined `sh --read-only` goes ahead while the user has the
  computer.** It was refused, since an unconfined script could reach the desktop. On a computer whose guest confines
  it (Ubuntu) it can't, so it runs, and it no longer waits for the dispatch lock a handoff takes. A run whose
  confinement fails in the guest is still refused during a handoff, and on a guest that doesn't confine it (macOS) an
  agent's `--read-only` is refused as before, re-checked under the dispatch lock.
- **On Ubuntu, `--read-only` scripts can do less:** `chmod`, `touch`, `cp -p`, `tar x` restoring file times (`tar
  xmf` doesn't), and writes anywhere but `$TMPDIR` fail (with "Operation not permitted" or "Permission denied"), as do
  `kill PID` and job control's `kill %N` (signal the script's own group with `kill 0`, or use `timeout`, which does),
  `listen` and sockets other than TCP, UDP and ping (MPTCP, SCTP, raw), and any signal that stops or continues a
  process (`kill -STOP`, `kill -CONT`, Ctrl-Z, `fg`, `bg`; `timeout` still ends its command), and joining another
  process group (a `set -m` pipeline's later processes stay in the shell's group, and bash says so). `clone3` and
  `timer_create` say ENOSYS (glibc's threads and `timeout` fall back without them). Below Landlock ABI 6, `raise()`
  and `pthread_kill` work only with SIGURG; from ABI 6 (Linux 6.12), `kill -0` to a process outside the run is
  refused. A computer whose kernel's Landlock is older than ABI 3 (Linux 6.2) refuses `--read-only`. Run a script
  that needs them without `--read-only`, which takes the computer.

- **A new tagline: "Give your agents a computer of their own."** (`coding-agents/listing.json`, synced into the plugin
  marketplaces and `server.json`; the other listings take it at the next release). The README's introduction now leads
  with where the computer runs and what it's for.
- **The hub's guards are modules in a pipeline, for contributors; nothing they decide changed** (`lib/hubguards/`;
  CLAUDE.md, TESTING.md). Each guard is a module: `controller.py` (one controller, the user's handoff, the owner's
  sitting), `runtime_ids.py` (the hub's snapshot ids), `bounded.py`, `coordinate.py`, `human_checks.py` (the bot-check
  gate), `chrome_guard.py`, `devices.py` (foreground-only input, the driver after an input reset), `human_pacing.py`,
  `tracing.py`, `hidden_marks.py`, `cards.py`, `site_secrets.py` and `capture_requests.py`, with `targets.py`, the model
  of where a call's input goes that they share. `lib/mcp_hub.py` keeps the transport, the clients, the driver sessions
  and the dispatch, and runs the guards at fixed points (every call, acting calls, right before the send, every message
  from the VM, a call's result and answer, the hub's own text), in the order `lib/hubguards/registry.py` lists: the
  order they ran in before, fixed and tested (`tests/test_hubguards.py`). Adding a guard is its module and its line at
  each point it plugs into. `tests/test_hub_parity.py` replays a corpus recorded against v0.8.0's hub (218 steps: every
  guard allowing and refusing, card numbers, keys a site makes, hidden text, a handoff, bounded mode) and every answer,
  driver message, event and note is byte for byte the same. The code digest a hub records (`metacomputer update`
  compares it) covers `lib/hubguards/` too. `lib/mcp_hub.py` went from 5,440 lines to 3,068.
- **For contributors: each payment rail is a folder of its own**, `payments/<rail>/` (payments/README.md): Shop (with
  `metacomputer shop`'s program, was lib/shop.py), AP2 mandates, Web Bot Auth and merchants' rules for agents. A
  folder holds the rail's manifest, its Swift (`vault/*.swift`, which scripts/build-vault.sh compiles into the vault
  for each registered rail, and whose files its source hash covers, so `metacomputer update` rebuilds the vault when a
  rail changes), its page and its own checks. The framework is lib/paykit (the registry, an explicit list; the
  manifests) and vault/PaymentRails.swift (the interface the core calls); the core keeps the generic card fill and
  every decision a purchase makes (cards, caps and the spending record, approval per purchase, the agent card, typing
  into a checkout), and a rail calls it. A manifest names the rail's commands and requests, never one of the core's,
  and its route, never one the core writes; the build refuses a link anywhere on a rail's way, two rails naming one
  request, and a registry without a rail the core needs (`NEEDED`), each before anything is compiled, and passes over
  what a Mac or an editor leaves in a rail's folder. A new rail is its folder, one registry line and a CHANGELOG line;
  `scripts/gen-payments.py` makes docs/payments-rails.md and CODEOWNERS' lines from the manifests.
  `tests/test_payments.py` (new, no VM) checks the folders, the build, the generated files, the rails' requests as the
  vault evaluates them and that no shared code names a rail; `tests/test_payments_parity.py` compares the vault's and
  the CLI's outputs, the audit log and the AP2 mandates with another checkout's, replacing only what differs on every
  run and verifying every signature first (lifetimes the vault sets are compared, rounded; every complete JSON
  document in an output, pretty-printed too, parsed first; absolute times compared as their offset from the start of
  the run they're in, signed and in text too, or in a record outside a run from its own time, so how they relate
  survives; every time in a record but a named event time as a signed offset, never erased; a JSON document normalised
  once, never passed through the text rules again; a signature's parameters read in any order, quoted, JSON-escaped
  or bare; a terminal's clock time never matched inside a timestamp; and a purchase key as the whole value it is).
  Nothing a person or an agent sees changes.

### Fixed

- **A form whose human check is built into the page can be filled after you hand the computer back** (`BOT_CHECK=on`;
  `lib/hubguards/human_checks.py`, `lib/botcheck.py`, `lib/owners.py`; SECURITY.md "Human checks on screen"). A sign-up
  or contact form's "I'm not a robot" box stays on the page whether it's ticked or not, so every read marked the window
  again and its form stayed locked, even after `metacomputer handoff --why captcha` and your Hand back. Now, when you end
  such a handoff with Hand back, `handoff done` at your terminal or Enter where it waits (the handoff's record, which
  only those routes of yours end as done; a cancel, the time limit or the agent's own cancel clear nothing), each window
  marked then, whose mark started at most 30 minutes before the handoff opened (at its last read, or at an earlier
  hand-back that kept it), counts as cleared by you, if a whole read of it (no
  `query`, no `since`) showed the check: a later read that shows the same check, with the same title and site and only
  the texts that whole read's marks matched (at most 8, kept in memory), gets a note saying you handled it at that time
  and to hand the computer back for the check and the submit, instead of a mark. A narrow read never replaces what a
  whole one showed; a window no whole read showed the check in stays marked after the hand-back, and until a whole read
  shows the check each note says so and to read the window whole before handing it over again.
  Only what could reach the check stays refused there: its widget's rows by element token, from the whole read that
  handed the token out (the rows under the check's own frame inside the page, or under its container when the page
  draws it, and the rows above it up to the page; a frame row named for the check is the widget with its rows, never
  the form around it), a token from a read the hub didn't see whole or a row it couldn't
  place, pixel input aimed at the window (a click with no point and `parallel_mouse_drag`'s drags too), a page tool's
  input there, `run_script`, and what the hub can't place. Scrolling, keys to the focused element, a page's scroll,
  navigating it and answering its dialog aren't refused (a stated limit). The rows are read in the role names the
  driver writes on each guest (`check box`, `heading 2`, `AXCheckBox`); a line it can't read makes only its own rows,
  and those under it, unknown. The clearance stays through the hub's own reconnect after the handoff's input reset
  (the widget's rows come from the next whole read). A change of title, site, kind or wording, the window going, a new
  driver runtime, 30 minutes or a change of `BOT_CHECK` ends it, and the next read that shows a check marks the window
  again. The skill and the hub's instructions say how to work such a form: read the window whole and hand over first
  ("look it over and hand back"), fill it through element tokens from a whole read, then hand over again for the check
  and the submit. `BOT_CHECK=note` and `off` are unchanged. Tests: `tests/test_hub.py` ("a human check the person
  handled" and its routes, through the real input reset and reconnect), `tests/test_botcheck.py` (what the marks
  matched, the widget's rows on Linux and macOS role names and on lines it can't read; a fixture with a real widget's
  rows on an invented form), `tests/test_hubguards.py`, `tests/test_doc_claims.py`; the parity corpus's hub
  instructions recorded again.
- **While a window is marked for a human check, the calls that could still reach it are refused too** (`BOT_CHECK=on`;
  `lib/hubguards/human_checks.py`, `lib/hubguards/targets.py`, `lib/mcp_hub.py`; SECURITY.md "Human checks on
  screen"). An element token from that window's read is refused whatever `window_id` the call names, directly or in a
  `run_steps` step; each of `parallel_mouse_drag`'s drags is read for its window; a page tool (`browser_click`,
  `browser_type`, `browser_navigate` and the others) is matched to the window an exact bind of `get_browser_state`
  bound its target to (a snapshot call never moves a target to another window), and one whose target the hub didn't
  see bound is refused while any window is marked; `run_script`, whose calls the hub doesn't read, is refused while any
  window is marked, and so are pixel input aimed at the desktop (a click with or without a point, a drag, typing at
  x,y, a batch step), which lands on whatever window is there, and an element token whose read the hub can't place
  (out of its memory, or a read that named no window). A mark that ends (30 minutes on, its window gone) takes what its
  reads showed of the check with it; while a `--why captcha` handoff that opened within 30 minutes of a mark is open,
  the mark's age counts only until the handoff opened, a mark the hand-back couldn't clear counts its 30 minutes from
  the hand-back (a read without the check after the handoff still lifts it), and a handoff record that can't be read
  holds every mark. A `--why captcha` handoff you hand back counts as a handoff since every mark older than its
  opening, so a read without the check then lifts those even when no call met the handoff while it was open. The mark
  also stays through the hub's own reconnect after an input reset, where
  it was dropped with that connection's ids before. Tests: `tests/test_hub.py` ("a human check the person handled:
  routes", "a human check: a missed hand-back, the desktop, page targets, a mark's end, tokens it can't place", "a
  human check's mark: its 30 minutes and the handoff"),
  `tests/test_hubguards.py`.
- **Empty rows a long form has off-screen aren't reported as hidden text** (`lib/hidden_text.py`; SECURITY.md "Hidden
  page text"). The driver gives a row with no name or value of its own (an empty section or list item) its own
  off-screen note as its label, so on a long form each such row was reported as hidden text quoting that note. That
  note, word for word with at most 8 characters of whitespace around it, isn't page text any more; text a page puts
  after "off-screen:" still is, and so is a label or value that only starts like the note, carries an invisible
  character or runs on past padding of any length. Tests: `tests/test_hidden_text.py` ("the driver's off-screen note
  on rows without text of their own", the padded and invisible-character copies).
- **The live view takes your clicks and keys again when its server has fallen behind** (`lib/live_view_reset.py`,
  `guests/ubuntu/live_view_reset.py`, session-init; SECURITY.md "Handing the computer to you", docs/guide.md "When
  Claude needs you"). x11vnc read a viewer's input more slowly than a viewer sends it, so a Screen Sharing window left
  open for days piled megabytes of pointer motion and update requests into its socket: the picture kept updating, but
  each click or key waited behind hours of old input (and input from earlier handoffs could still land later in whatever
  window was in front). New builds start x11vnc with `-allinput`. On every VM, built before this too, opening a handoff
  and `metacomputer view --open` now restart x11vnc with `-allinput` when more than 64 KiB is waiting in a viewer's
  socket or it runs without it, through a program sent over SSH (the guest manifest's new optional part
  `parts.live_view_reset`; macOS's live view has none), and say so in one line: the restart drops every viewer and the
  input queued for it, so reconnect if yours was open; the handoff checks it right after its announcement, before the
  dialog, the panel and the instructions (nothing to click while it runs; its time limit counts from then, and until
  then its record has 100 s more, so a short limit can't run out meanwhile; a stop before then shows it all first, and
  announces it if that hadn't happened). From an agent, `view --open` decides under the dispatch lock: nothing during a
  handoff, only a read while another session is using the computer. `metacomputer input-reset` in your own terminal
  does the same (an agent's only reads it and says what you can run; it looks at the handoff again under the lock, and
  isn't run once the devices' part said not now or that you have the computer), runs each part the computer has, and
  takes `--json` (always one object; `--check` comes first). Failing to run it is a note, never a reason a handoff
  doesn't open; an answer that doesn't come in time after a restart was asked for says the server may have restarted.
  Tests: `tests/test_handoff.py` (the guest's answer, the handoff, `view --open` and `input-reset` with a stand-in
  guest), `tests/test_guests.py` (the manifest part, session-init's `-allinput` and the restart's flags matching it).
- **A Shop purchase waits for the required audit sinks, as a card purchase does** (`payments/shop/vault/ShopServer.swift`;
  SECURITY.md "The audit log, and sending it off this Mac" and "Paying for things", docs/payments.md "The audit trail").
  With a required audit sink (`secrets audit-sink add NAME ... --required`) every use must reach it before it goes ahead,
  and card purchases and AP2 signatures did; a Shop checkout (`metacomputer shop complete`) and a spend request's card
  (`metacomputer shop card`) never asked the sinks, so a checkout could be approved and completed while the required sink
  was down, with no record reaching it first. Now a Shop checkout is refused unless every required sink has acknowledged
  its record before it's approved and again right before it's counted and completed, and a spend request's card is read
  only after they have its record. Tests: `tests/test_vault_payments.py` section 15 (a sink that's down: nothing
  approved or completed, Shop's CLI not run for a card; one that goes down while the approval waits: nothing counted or
  completed; back up: completed, its record acknowledged twice).
- **Nothing of a Shop purchase outlives the unlock** (`payments/shop/vault/ShopServer.swift`, `vault/PaymentServer.swift`
  lockingProblem and lockDeadline; SECURITY.md and docs/payments.md, "Paying for things"). Each run of Shop's CLI had a
  fixed time limit (two minutes for a read, three for the completion) and never looked at when the unlock ends, so a
  checkout approved shortly before then, whose second read was slow, was still counted and completed after the vault's
  time was up; an agent entry's checkout could cross it during its first read too. Now each run ends with the unlock at
  the latest (an absolute end, fixed before it starts; work that has expired by then is never started) and as soon as
  the vault starts locking (a `lock`, or its time up, watched on every turn of the run's wait), nothing is approved,
  counted or completed once the vault is locking (it was locked, or its time ran out), and the instrument is written to
  the CLI only while the vault is still unlocked, checked right before it goes; a run the vault stops early (its time
  up, a refused release) is now ended before its standard input is closed (`vault/Guest.swift` runProcess, for every
  program the vault runs), so it never reads an empty input it could act on. A completion stopped once any of the
  instrument was written settles nothing (Shop may have done something): its entry waits for `spend-resolve`, as after
  a timeout. One the vault refused before the CLI started, or stopped before a byte of the instrument went, sent nothing:
  it's `failed`, and its entry isn't blocked. Tests: `tests/test_vault_payments.py` section 15 (20-second unlocks with a
  slow stand-in: a second read and a first read running past the unlock's end, nothing approved, counted or completed; a
  completion still running, never taken as completed and its entry blocked until settled; a slow step right before the
  instrument goes, which is then never written, the completion failed) and section 16 (S4: a run that expired before its
  spawn never starts; `lock` during a completion answered at once and the run stopped; the vault locking right at the
  instrument's release: nothing written, failed, the entry's next checkout completes).
- **`lock` is answered while a program runs even when 16 requests already wait** (`vault/Server.swift`
  lockDuringStep; SECURITY.md "Bringing logins in"). While the vault waited on a program it held at most 16 waiting
  connections and stopped taking more, so with 16 requests queued behind a slow step a `lock` waited behind the step
  again (and could time out). Now, past the 16, a connection is taken only to look for a control request (`lock`,
  `revoke`, `disconnect`, each only restricting), answered at once; anything else there is told the vault is busy.
  Tests: `tests/test_vault_payments.py` section 16 (T5: 16 requests held behind a Shop completion, then `lock`:
  answered at once, the run stopped, the 16 answered when the vault locks).
- **Nothing goes out after a `lock` is answered** (`vault/Guest.swift` runProcess, `vault/Server.swift`,
  `vault/PaymentServer.swift`, `vault/Codes.swift`, `vault/Capture.swift`, `vault/Mint.swift`; SECURITY.md "Bringing
  logins in"). A `lock` answered while the vault waited on a program (the page check before a card part, say) set the
  vault locking, but the checks that came after it looked only at the unlock's time and signals: the step went on and
  the card part was typed after the lock had said it was done. Only a run of Shop's CLI watched the lock. Now every
  program the vault runs for a request is held to the vault's locking and its end (none starts, and none is given any
  more of its input), and every check before a value, a card part or a code goes out, and every reservation (so nothing
  is signed or completed), refuses once the vault is locking. A mint the locking stops before any of its request
  reached the adapter is "not created" (its reservation restored), never an unknown key the owner has to resolve.
  Tests: `tests/test_vault_payments.py` section 17 (T1: `lock` during the page check before a card part: answered at
  once, and no part of the card written); `tests/test_secret_mint.py` (M3: a create the vault's locking stops before
  the adapter runs, the test build's MCOMP_VAULT_TEST_LOCK_BEFORE_MINT: not made, no record, the same mint goes ahead
  after a new unlock).
- **The vault's runner watches each program until it exits, and `lock` is answered while one runs** (`vault/Guest.swift`
  runProcess, `vault/Server.swift` lockDuringStep; SECURITY.md "Bringing logins in" and "Paying for things"). For every
  program the vault runs (ssh for a fill, a code or a relay, a mint adapter, a capture destination, Shop's CLI), the wait
  ended once the program closed its outputs, and a final wait for it had no time limit: a program that closed them and
  ran on kept the unlock process waiting past its deadline, with nothing stopping it. And a `poll()` failure other than
  an interruption ended the wait without killing the program, so its input was closed (it could read a cut-off value as
  whole) and the vault then waited for it with no limit. Now the program is watched until it exits, bound by its deadline
  (an absolute end fixed before it starts; work already past it is never started), signals and its requester throughout,
  a failed wait ends the run like a signal (killed before its input closes), and the last wait for it is bounded. And a
  `secrets lock` sent while the vault waits on a program is answered at once and takes effect (it waited behind the
  program, and could time out after 15 seconds); a run of Shop's CLI stops there, other programs end their step within
  their own time limit. Tests: `tests/test_vault_payments.py` section 16 (S4: a stand-in that closes its outputs and runs
  on, killed at the deadline; a failed wait before the instrument goes, the CLI never reading it; `lock` during a slow run,
  answered at once).
- **A Shop purchase with no shop entry stored is counted and settled like any other** (`vault/PaymentServer.swift`
  reserveAccountCompletion, settleAccountCompletion; `payments/shop/vault/ShopCommands.swift` spend-resolve;
  SECURITY.md and docs/payments.md, "Paying for things"). With no `--kind shop` entry, `metacomputer shop complete` holds
  a checkout to the defaults (every purchase asks you, no caps): the documented setup after `shop-cli set` and `shop
  login`. Those purchases skipped the spending record entirely, so a successful one never reached it, and a completion
  that timed out after Shop may have charged left no marker: the next purchase went ahead, after a restart too. Now the
  defaults are counted, marked and settled exactly like a stored entry, under an id of their own: the reservation and
  its unresolved marker are sealed in the vault before the CLI completes anything, a definite outcome settles it, and
  one that isn't known blocks the next Shop purchase until you settle it with `spend-resolve --shop-defaults` (the
  listing names it `your Shop account (no shop entry)`, with that command), also after you add a shop entry. Of the
  two ways to close this, requiring a stored shop entry before any Shop purchase would have broken that documented
  setup, so the defaults keep working and get the same accounting instead; a shop entry stored while a purchase through
  the defaults waits for its approval refuses that purchase's reservation (it would now be held to another policy).
  Tests: `tests/test_vault_payments.py` section 15 (a vault with no shop entry: a completed checkout fills a spending
  record with room for one entry, so the next is refused before anything is asked; a completion still running when the
  unlock ran out blocks the next purchase after a new unlock until `spend-resolve --shop-defaults`, which the listing
  names, and then it goes ahead).
- **Which unsettled Shop completions hold a purchase is decided in the vault's core, and each is settled once**
  (`vault/PaymentServer.swift` accountMarkers, accountMarkerSelection, pendingSpendProblem, settleCompletion;
  `payments/shop/vault/ShopCommands.swift` spend-resolve; SECURITY.md and docs/payments.md, "Paying for things"). A
  purchase was held only by its own entry's unsettled completions, so storing a shop entry let purchases go ahead past
  an unsettled one through the defaults (with no entry stored), and removing an entry did the same past its own; a
  stored entry named `shop` (the name the docs suggest) made the defaults' unreachable by `spend-resolve shop`, whose
  meaning was decided in the rail's folder. Now the core decides: a Shop purchase is held by its entry's own, the
  defaults' and a removed entry's unsettled completions (each may have charged the same Shop account), while another
  stored entry's hold only that entry; `spend-resolve` settles a stored entry's by its name, the defaults' with
  `--shop-defaults` and any one by its reservation's id (`--reservation ID`), and its listing gives each one's exact
  command. And an outcome that arrived after you settled a completion by hand (`spend-resolve NAME --extra 5` while
  Shop's CLI was still answering), or the other way round, added its extra amount a second time and could exhaust a cap:
  a completion is now settled once, by its reservation's id, and an extra amount goes in only in the write that ends its
  marker. Tests: `tests/test_vault_payments.py` section 16 (a defaults' completion still holding purchases after an
  entry named `shop` is stored, settled with `--shop-defaults`; a removed entry's holding another entry's purchases,
  settled by its reservation id; a completion settled by hand while the CLI was still answering, its later report adding
  nothing).
- **A Shop checkout whose currencies disagree is refused before it's approved** (`payments/shop/vault/ShopServer.swift`
  checkoutTerms; SECURITY.md and docs/payments.md, "Paying for things"). The vault read a checkout's own currency and
  ignored the one its payable total names, so a checkout saying USD with its total in EUR was approved against USD caps
  and completed; only the check of what Shop says it charged noticed, after the charge. Now, at both reads, every
  currency the checkout's totals name must be text and the checkout's own (as the completion's answer and an AP2
  checkout are held to); a total in another currency, or a currency that's a number or null is refused before anything
  is asked or approved (one with no currency of its own was refused already). Tests: `tests/test_vault_payments.py`
  section 15 (a payable total in EUR, a currency that's a number or null, a subtotal in EUR, no currency: refused, never
  completed; the same currency in lower case: completed), and section 16 (S6: a payable total that turns EUR only at the
  second read, after the approval: refused there, nothing counted or completed; T6: only that read's parsed subtotal
  given another currency, through the test build's MCOMP_VAULT_TEST_SECOND_READ_CURRENCY, so the shared currency rule
  is what refuses).
- **A Shop answer's odd currency field is never echoed** (`payments/shop/vault/ShopServer.swift` shopCurrencies;
  SECURITY.md and docs/payments.md, "Paying for things"). The warning for a completion whose currencies disagree named
  every currency string in Shop's answer, so a subtotal's `currency` holding anything (a card number or an
  instrument's token echoed back) went to the response, the unlock terminal and the audit record. Now it names only
  values shaped like a currency code (three letters), and says "an invalid currency" for anything else. Tests:
  `tests/test_vault_payments.py` section 16 (T4: a subtotal currency that's a long run of digits, in none of the
  response, the terminal or the audit log).
- **What a Shop completion says it charged is held to the checkout's currency rule** (`payments/shop/vault/ShopServer.swift`
  shopCurrencies; SECURITY.md and docs/payments.md, "Paying for things"). The check after a completion compared only the
  answer's own currency and its payable total's, so an answer whose subtotal (or another total) named a different
  currency, or one that's a number or null, still counted as verified and its marker went. Now one function holds every
  read of a Shop answer to the same rule: its own currency, as text, and every currency it and any of its totals name
  the same one. A completion that fails it is `completed_unverified`, and its entry buys nothing until it's settled.
  Tests: `tests/test_vault_payments.py` section 16 (S5: a subtotal in EUR, or a subtotal currency that's a number or
  null, beside a USD total).
- **In /agents.md, a spaced ellipsis or a stray mark isn't dropped** (`payments/merchant-rules/vault/MerchantRules.swift`
  rulesBlocks). "Agents may buy. . .", "Agents may buy; ." or "Agents may buy. !" read as the permission alone: the
  parts after it were empty once their mark was off, and dropped. Now such a part is kept as it is, which no rule
  recognises, so the file is "can't tell". Tests: `payments/merchant-rules/tests/cases.json` (three "unclear"; every
  earlier decision the same) and the selftest.
- **In /agents.md, an ellipsis or a closing ";" isn't a permission** (`payments/merchant-rules/vault/MerchantRules.swift`
  rulesBlocks; docs/payments.md "Paying for things"). "Agents may buy..." or "Agents may buy;" before a documentation
  link read as permission (the marks were taken off). Now only one closing full stop or exclamation mark is taken off,
  and a ";" only where it split a block; "...", "…" and a ";" that ends a block or a heading stay, so the sentence is
  never a permission. Tests: `payments/merchant-rules/tests/cases.json` (three "unclear"; every earlier decision the
  same) and the selftest.
- **In /agents.md, "check out" a thing is looking, and a sentence that leads on isn't a permission**
  (`payments/merchant-rules/vault/MerchantRules.swift` permissiveClauses, rulesBlocks, parseAgentsMD; docs/payments.md
  "Paying for things"). "Agents may check out our catalog and compare prices." read as checkout permission, and so did
  "Agents may buy:" or a heading "## Checkout is open to agents:" before a link (their closing ":" was taken off). Now
  "check out" counts only on its own ("Agents may check out." still allows), only a full stop, an exclamation mark or
  the ";" a sentence was split at is taken off (a ":" or "," stays, so the sentence is never a permission), and a file
  past 256 KiB (what's read) is "can't tell". Tests: `payments/merchant-rules/tests/cases.json` (five "unclear", two
  "allowed"; every earlier decision the same) and the selftest.
- **An /agents.md allows card entry only with an explicit checkout permission** (`payments/merchant-rules/vault/
  MerchantRules.swift` parseAgentsMD, rulesBlocks; SECURITY.md and docs/payments.md, "Paying for things"). A file
  holding only a title, a documentation link or a contact line ("# Checkout Policy for AI Agents" then "Docs:
  https://..."), or one asking its permission as a question ("Agents may buy?"), read as nothing against card entry.
  Now a found, non-empty file needs a permission naming buying, ordering, paying or checkout to read as allowed, and a
  sentence or heading that ends in "?" is never a permission. An empty file reads as before. Tests:
  `payments/merchant-rules/tests/cases.json` (those four: "unclear"; every earlier decision the same), the selftest
  ("# Agents" then "Thank you." alone is now "can't tell").
- **An /agents.md is understood only when the vault can read all of it** (`payments/merchant-rules/vault/
  MerchantRules.swift` parseAgentsMD, rulesCheckoutWords; SECURITY.md and docs/payments.md, "Paying for things"). A
  file with no permission in it was held only to its sentences about checkout or agents, so "Exclusively via our
  API.", "With written permission.", a ban in French or Japanese, or a ban split by zero-width spaces read as nothing
  against card entry, and an agent card paid. Now every sentence, fragment and heading must be recognised, whether or
  not the file grants anything; an invisible or default-ignorable character, or a letter outside ASCII, makes it
  "can't tell" too; and a permission only to browse, compare, search or fill a cart isn't permission to check out.
  More stores read "can't tell" (any prose the vault doesn't recognise): the accepted cost. Every earlier corpus
  decision is the same. Tests: `payments/merchant-rules/tests/cases.json` (those cases, a thank-you line that doesn't
  hide the next one, browse-only and cart-only permissions: "unclear"; they read "allowed" on the build before), the
  selftest ("Shipping takes three days." alone is now "can't tell").
- **A ban or a handoff in /agents.md is found where it's recognised** (`payments/merchant-rules/vault/MerchantRules.swift`
  parseAgentsMD; SECURITY.md, "Paying for things"). The understood check read the file's blocks (blockquote markers
  stripped, wrapped lines joined), but the bans and handoffs were looked for in the whole file as one text, markers and
  all: "> No automated" / "> checkout." and "> Ask the buyer to" / "> complete checkout." beside a permission were
  recognised as rules but enforced as neither, so an agent card paid. Now one parse decides both: bans and handoffs are
  found in the same blocks and sentences. Tests: `payments/merchant-rules/tests/cases.json` (those two, a ban and a
  handoff, and their wrapped list-item variants: forbidden; a numbered item's wrapped card-entry ban: forbidden; a ban
  split across two headings and a paragraph is now "unclear", where the whole-file text read it as a ban: never
  allowed either way), the selftest.
- **A permission in /agents.md counts only in a file the vault can read in full** (`payments/merchant-rules/vault/
  MerchantRules.swift` parseAgentsMD, rulesNeutralLines; SECURITY.md and docs/payments.md, "Paying for things"). A
  condition with none of the restricting words ("Agents may buy." then "After obtaining written authorization.", "With
  written permission.", "Exclusively via our API.") still read as permission. Now, in a file that grants permission,
  every other sentence, fragment and heading must be recognised: a ban, a handoff, a permissive form, a title that only
  names the topic, a thank-you, or a contact line that's only a web or email address; anything else makes it "can't
  tell". A file without a permission is read as before. More stores read "can't tell" (one with API documentation
  beside its permission, say): the accepted cost. Tests: `payments/merchant-rules/tests/cases.json` (those three, two
  files with API documentation beside a permission: "unclear"; the permissive file with a "See https://... for details,
  e.g. returns." line is now "unclear" too, and a copy with only "Help: https://..." is "allowed"), the selftest.
- **A permission in /agents.md counts only in a file with nothing restrictive left over** (`payments/merchant-rules/
  vault/MerchantRules.swift` parseAgentsMD, rulesRestrictiveWords; SECURITY.md and docs/payments.md, "Paying for
  things"). A qualification in another paragraph, list item or heading still fell away: "Agents may buy." then "Only
  with prior written consent." as two paragraphs or two list items, and "## Automated checkout" then "### Disabled",
  read as permission. Fixing such cases one at a time kept leaving the next, so the rule is now conservative by
  construction: a word that restricts or qualifies (a short fixed list: only, unless, if, but, must, require, prior,
  consent, approval, confirm, human, buyer, customer, not, no, never, disabled, prohibited, reserved, restricted, limit,
  up to, suspend, ban, block and their forms) anywhere in the file outside a rule the vault knows or a permissive form
  makes the whole file "can't tell". More stores read "can't tell" for agent cards (they hand payment to you; an asking
  card's question says so): that's the accepted cost. Tests: `payments/merchant-rules/tests/cases.json` (those cases
  and one with a "human" under another heading: "unclear"; every permissive file still "allowed"), the selftest.
- **A permission in /agents.md counts only with nothing qualifying it in its block** (`payments/merchant-rules/vault/
  MerchantRules.swift` rulesBlocks, parseAgentsMD; SECURITY.md and docs/payments.md, "Paying for things";
  payments/merchant-rules/README.md). Every line was read as a sentence of its own, and a sentence with no topic word
  didn't count, so a condition wrapped onto the next line or after a semicolon fell away: "Agents may complete
  checkout" then "only if a human confirms." read as plain permission, and so did "Agents may check out; only with
  prior written consent.". Now a blank line, a heading or a list item starts a block, the lines of a paragraph or a list
  item are read together, and a permission counts only when every other sentence in its block is a rule the vault
  knows or permissive too: anything else there makes the rules "can't tell". Tests: `payments/merchant-rules/tests/
  cases.json` (those three: "unclear"; the permissive file with a help link now has the link in a paragraph of its
  own, since a sentence beside a permission now makes it "can't tell"), the selftest (the same, a list item's wrapped
  line, Windows line ends).
- **An /agents.md rule the vault can't read is "can't tell", never permission**
  (`payments/merchant-rules/vault/MerchantRules.swift` parseAgentsMD; SECURITY.md and docs/payments.md, "Paying for
  things"; payments/merchant-rules/README.md). A store's /agents.md that said "Do not automate checkout." matched none
  of the patterns the vault looks for, so it counted as read and understood with nothing against card entry, and an
  agent card paid there without asking. Reading the file and understanding it are told apart now: every sentence that
  speaks of checkout, payment, purchases, orders, agents, bots, scripts or automation must be a ban or a handoff the
  vault knows, a heading that only names them, or plainly permissive as a whole: one of a few fixed forms ("Agents may
  browse, compare and buy for a buyer.", "Checkout is open to agents.", "Automated purchasing is welcome.") with nothing
  after it. A permission word alone doesn't make a sentence permission: "Agents can purchase up to $50.", "Agents may
  complete checkout if the buyer is present.", "Agents may complete checkout via our API." and "Agents may browse, but
  checkout is reserved for customers." are "can't tell". Each list item and each heading is read on its own (a list
  whose items have no full stops was one sentence, so "Agents may browse products" hid the next item's "Automated
  checkout is disabled"), and sentences end at a full stop, question mark, exclamation mark or semicolon followed by a
  space (a web address, a domain or "e.g." no longer splits one). Any other such sentence makes the rules "can't tell": an agent card refuses there (hand
  payment to the user), and an asking card's question and its summary say "can't tell", so your own confirmation still
  decides. Its record says `agents_md_understood: false` then (only then: a ban's or a handoff's record is as it was).
  Bans and handoffs are found as before; but rules the vault can't read in full are now "can't tell" for agent cards,
  so some stores whose rules read as permission before (a sentence with "may" or "can" in it) now hand payment to you.
  Tests: `payments/merchant-rules/tests/cases.json` (that sentence and close variants, permissions with a condition, a
  limit, another channel or a "but", and list items without full stops: "unclear"; permissive files, with a web address
  and "e.g.": still "allowed"), the selftest, and `tests/test_vault_payments.py` section 15 (an agent card refused at
  six such stores before anything is read from the page; an asking card's question says "can't tell" and its approval
  goes ahead).
- **A total is read only when its whole line is an amount, or it's refused** (`vault/Payments.swift` amountLine,
  parsePageTotal; SECURITY.md and docs/payments.md, "Paying for things"). The total after "Total" was matched by a
  pattern that could stop early: `$1.2345` read as USD 1.00, `$12.34.56` as USD 12.34, `CHF 1'234.50` as CHF 1.00, and
  that prefix could pass the caps and appear in the approval. Five rounds of checks on what may follow the number each
  left a sibling (an exponent, invisible characters, a magnitude word, a currency after the number, a line break), so
  the amount is now read only by a full match of its whole line, conservative by construction: what follows the label
  on its line, or, when that holds only separators, the next non-empty line (lines split at every line break first; a
  vertical tab, a form feed, U+2028, U+2029 or U+0085 near the total refuses it) must be exactly `[CUR] NUMBER [CUR]`
  with at most one phrase (`incl. VAT`, `incl. tax`, `including VAT`, `tax included`, `VAT included`, `N item(s)`,
  `(N item(s))`) and a full stop; CUR is a currency symbol the vault reads or an upper-case ISO 4217 code it supports,
  the same one when both are there. Any other word, number, symbol, punctuation, currency, or a character outside
  printable ASCII, the listed spaces and € £ ¥ ₹ refuses it, and so does such a character on the next line. More
  totals are refused (the agent hands payment to you): the accepted cost. Changed decisions over the review rounds:
  "Total $100.00 Total savings $1.00" on one line, "Total $12.34 | 2 items", "Total $12.34 2" and anything with a
  word after the amount other than those phrases ("$12.34 Pay now") are refused; "Total $12.34 (2 items)" and "Total
  12.34USD" read. Tests: the selftest's page totals (every shape from the reviews) and `tests/test_vault_payments.py`
  section 15 (S2, T3, T7-T11: those totals refused, "Total $1.23 2 items", "Total $1, 2 items", "Total $2 2 items" and
  "Total:" with "$0.50 incl. VAT" on the next line paid as they say); section 7's totals with two places now on lines
  of their own, as a page lays them out. Its edges (round seven): nothing is read past the 1,024 characters read after
  the label or the end of a page's text cut at 8,192 (an amount's line, or the next, that goes on past it is refused);
  the next non-empty line can't carry the amount on (a line starting with anything but a word, or with a single
  letter, a currency code in any case, or a scale or operator word: "$1.5" then "million", "K", "GBP", "+ $990" are
  refused; "Pay now" is fine); a line with a digit is an amount or a refusal, so "Total MX$1000.00" or "Total 1000
  pesos" beside a second "Total $1.00" refuses the total; "Total savings" (a part of the price named after the label)
  isn't a place; an item count is 1-9999 without a leading zero, and three digits right after a number with no cents
  refuse it ("$1 500 items"); a thin space counts in the word before the label ("Sub\u2009total"). Test: T12. Round
  eight: nothing cut is read as whole. The VM's `secret-fill` now says when it cut a text at 8,192 (`cut`; the page's
  script slices UTF-16 units), and the vault also counts a text that reaches 8,192 in characters, UTF-16 units or
  scalars as cut (an older helper); a cut total element is refused outright, so a second "Total" past the cut can't
  hide. Human mode says, per place, whether its 120 characters stopped short of the page's text, and whether the page
  was cut where it was read (a node at 4,096, the page at 65,536, the walk's limits): a cut page is refused, and a
  place cut in its amount's line or the next refuses the total. A "Total" whose amount's line is the last one read
  refuses whatever that line holds; a number with no currency and no cents ("Total 1000") and a currency apart from
  its amount ("Total $" above "1000.00") refuse rather than pass the place over; more than 50 places or 20 texts refuse
  rather than truncate; the whole next line is read (a digit, a currency symbol, an operator, a currency code in any
  case or a scale word anywhere, "CA$", "(USD)", a single word other than a few ordinary page words: "BTC", "pesos");
  any invisible character or space before the label is skipped ("Sub\u00adtotal"). Changed: "Total $100.00" then
  "Total savings $1.00" on the next line is refused. Test: T13. Round nine recognises what's around the amount
  instead of deny-listing it: the line after an amount must hold only ordinary checkout words ("Place order", "Pay
  now.", "Continue to payment", "Back to cart", "I agree to the terms"), so "British pounds", "Pay BTC", "charged per
  item", "every month" and any line with a word the vault doesn't know refuse the total ("Shipping calculated at next
  step" too: the accepted cost); a place is passed over only when its line and the next non-empty one hold no digit,
  currency symbol or currency code as any word in any case, no unusual line break is near it and neither goes on past
  what's read ("Total DUE EUR", "Total usd", "Total due" above "$1000.00" refuse); the word before the label is read
  from all the text before it, an invisible character right before the label refuses the place, and in human mode 40
  characters of spaces before it do too; human mode matches the label as the vault does ("Order\u00a0Total" is a
  second place). Test: T14. Round ten: the word before the label never crosses a line break into a part of the price
  ("Apply discount" or "Free shipping" on the line before "Total" refuses the place), any punctuation or symbol on
  its line is a separator ("Sub/total" is a subtotal), a part of the price anywhere on the label's line refuses it
  ("Item(s) total", "Subtotal $10.00 Tax $0.80 Total $10.80" on one line), and an invisible or combining character
  in that word refuses it ("Ship\u00adping total"); human mode's 40-character slice is measured in any unit;
  `--total-label` must be words of letters with single spaces and no currency code ("Total: 1", "Total USD",
  "Total " refused); a place is passed over only when nothing up to the next place could be its amount ("Total due",
  "including taxes", "$1000.00" refuses); the line after an amount is one of a fixed set of whole checkout lines
  ("a guest", "now", "add shipping", "Free shipping", "Continue to shipping" refuse). Test: T15. Round eleven is a
  redesign: ten rounds of narrowing the reasoning around a match (the word before the label, the word after it, the
  pass-over, the window) each reopened at a new edge, so the total is now read by whole lines. `--total-label` is one
  of a fixed set (Total, Order total, Grand total, Total due, Amount due, Balance due, Total amount, Estimated total,
  Total payable). Every line that says "total" or "due" must be exactly the label (a PLACE) or a part of the price
  (a PART: "Subtotal", "Sub-total", "<part> total", "total <part>"), with at most one ":" and its amount on the line
  or exactly the next line, or the page is refused; a line that isn't plain ASCII refuses it near such a line;
  the line before a PLACE can't end in a part of the price, the line after its amount is absent or a known checkout
  line ("Pay now," and a lone "payment" no longer are); exactly one PLACE. Human mode's helper now sends every line
  that says "total" or "due", from its start. Gone: labelContext, the pass-over, the next-word skip, the 1,024-character
  window, amountish. Changed: "Order total 12.34" or "Grand total: 42.00 EUR" with the default label, "Total summary"
  headings, "Sub/total", a one-line subtotal summary, "Shipping" right above "Total" and lines that mention "due" in
  any other way are refused; a long line is read whole ("Total", 1,022 spaces, "$1000.00" is USD 1000.00). Test: T16.
  Round twelve closes the honest-page gaps and leaves the deceptive-page boundary documented: a human-mode line cut
  before its "Total" refuses instead of dropping out, and the helper refuses a line that says total longer than its
  slice and an element holding others whose own text has a digit, a currency symbol, "total" or "due" (only leaves are
  read as lines); the line before the total must end in an amount or be a heading (Order summary, Summary, Your order,
  Order details, Payment, Checkout; "Cart" from round thirteen), so "VAT", "Item(s)", "Tax (8%)" or "-" there refuses it; a control
  character other than a tab or a line break anywhere refuses the text (the helper no longer strips them); a part of
  the price may be zero ("Tax total $0.00"). Look-alike letters, words split across elements or spaced out, and text in
  images or CSS are a deceptive page's to use: SECURITY.md "Accepted limits" and docs/payments.md say so, and what the
  controls are. Test: T17. Round thirteen: human mode reads every element's own text in document order, split at the
  U+FFFC where each child goes with the child's text put in its place ("Shipping", "GBP", "million", "-" around a total
  are read, not dropped), refusing a page whose element text places its children more than one way; an element's text
  that reaches 4,096 is a cut; a control character or an unusual line break anywhere on the page refuses it in the
  helper; the line before the total must end in a bare amount ("Subtotal $10.00 incl. VAT" refuses), and a bare "Cart"
  is no longer a heading. Test: T18. Round fourteen: an element with no Text interface (a submit button, an image's
  alt) is read by its name, not dropped; only a missing interface counts as "no text", and any other error reading the
  page refuses it; children are placed by the element's Hypertext links (U+FFFC marks embedded objects, not every
  child: Chrome's pages refused before), a child that isn't embedded is read in order when the element has no text of
  its own, dropped when its text is already the element's, and refuses the page otherwise. Test: T19. Round fifteen:
  a child that isn't embedded belongs to the segment between the embedded children around it, and what such children
  say, joined, must be exactly that segment or nothing (no substring test: a second "Total", "GBP" said elsewhere or a
  stray "k" refuses); an element whose text is missing or blank is its name unless its children say exactly that (a
  button "Pay $1000.00" with an icon); a select is its name then the one item marked showing under it (Chrome, checked
  live, hides a closed select's menu, so "GBP" chosen beside a total went unread), none or several refuses the page; with no Hypertext and no U+FFFC every child is outside the
  text; only a missing GetNLinks means no Hypertext, a link read that fails after it or more than 2,000 links refuses
  the page. Test: T20. Round sixteen: what a person sees is read, and an accessible name only where nothing visible
  stands (an icon button, a link, an image or a closed widget with no text of its own outside its U+FFFC and children
  that show nothing; never a container), so a U+FFFC button "Pay in GBP" with an empty icon reads its name and named
  sections around a total add no lines; a segment's children must show it line for line (a text leaf inline, any other
  child a block, spaces kept), so "Total $1 25 items" shown as "Total $125 items" refuses; a closed select reads its
  chosen item's text, else its name, and refuses a text and a name that differ or, in Chrome, an item with a name and
  no text (checked live); a combo box with text of its own is read as any element; every name read is checked (a name
  of U+2028 refuses); GetNLinks below 0 refuses and above 2,000 refuses before any link is read. Test: T21. Round seventeen: a
  select is only a combo box holding menus, lists and their items, and anything but one chosen item there refuses
  (several showing, an item with text under it, content beside them, nothing showing and no name) instead of being
  walked past its hidden menu; an icon combo box or one holding a button is read as any element (its name stands in);
  a no-break space (and the other blanks Payments.swift skips) no longer stops a name standing in; every text a
  select's structure shows is checked; a child that shows nothing adds nothing between text leaves; a list item no
  longer stands in by name. Test: T22. Round eighteen: every combo box, editable or with text of its own too, refuses
  when something shows under a hidden part of it (a chosen "GBP" in a hidden menu beside "Place order"); a select whose
  list of choices sits beside other content refuses; a list box's option stands in by its name (Firefox's label); any
  whitespace (U+3000 too) counts as nothing shown when a name may stand in; a frame in a combo box is never looked
  into. Test: T23. Round nineteen: options in an option group of a list box stand in by name too
  (an <optgroup> is a panel in both browsers, checked live); a childless element whose text shows nothing reads its
  name; zero-width and other format characters, controls and letters that draw nothing (U+3164, U+2800) show nothing
  wherever a name may stand in or a select is decided; a hidden frame in a combo box is nothing. Test: T24. Round twenty:
  Unicode's default-ignorable characters (U+034F, variation selectors and the rest) show nothing too; an option group
  in a select is part of its list, not other content. Test: T25. Round twenty-one: an option group with text of its own in a
  select's list is content, and the select is refused (Firefox's heading, a panel under a menu whose text is U+200B and
  its own name, aside); a bare group no longer makes a list. Test: T26. Round twenty-two: that heading is exempt only in
  Firefox's native select (no Text on the select or its menu, the panel's text exactly U+200B, its name and one U+FFFC
  per child, blank-text menu items), so page markup shaped like it (a tab panel) is content; with no option showing
  under a heading the select is refused, never read by its name. Test: T27.
- **A result the hub's checks didn't finish no longer goes out as if checked** (`lib/hubguards/__init__.py` run_each;
  SECURITY.md "The hub and its guards", "Hidden page text"). The steps the hub runs on a call's result shared one try:
  one that raised skipped every step after it, and the answer still went out. A `run_steps` answer whose
  `observation.state` was a truthy non-object (`[1]`) made the coordinate guard's layout step raise, so instruction-like
  or hidden page text beside it went out unmarked. The layout step now reads each part only in its shape, and each step
  on a result runs on its own: one that raises is logged (its name and the exception's type) and the rest still run.
  When the hidden-text step itself fails, the answer gets the hub's note that its check failed (what SECURITY.md
  already promised for a failure inside the check); when the bot-check step fails, the read says it wasn't checked and
  the window keeps its mark; when the virtual-device step fails, the devices count as used. If even that note can't be
  added, the answer is withheld (the hub's words only, as an error). A check that has put its decision on the answer
  and in the hub's marks before something after it raises (its log line, its event) is only logged: its failure note
  would contradict what it found (`Result.decided`). Tests: `tests/test_hubguards.py` (the malformed state beside
  instruction-like text, a step that raises at RESULT, each check's step failing, the answer withheld; the bot check's
  note, its unchecked note and a mark it lifted, and the hidden-text marks, each followed by a log line, a limiter or an
  event that raises: no failure note); `tests/test_doc_claims.py` pins SECURITY.md's words for each step on its own,
  the checks' failure steps, the withheld answer and the hidden-text check's note (rows that run `run_each` on stand-in
  steps, and read each check's failure step).
- **A window read the bot check couldn't look at no longer lifts the window's mark** (`lib/botcheck.py` scan;
  SECURITY.md "Human checks on screen"). The check said "none" both when it found none and when it couldn't look
  (content that isn't a list, say), and a whole read of a marked window then lifted the mark, so acting calls aimed
  there were allowed again. The two are told apart now: a check found in the parts it could read still counts;
  otherwise the read gets the hub's note that its check of the read failed, and the mark stays. The check now looks
  at the read as the VM sent it (masked), first among the steps on a result (`human_checks.look`): it ran after the
  hidden-text marks, which put their note in a list where the content had been something else, so such a read beside
  text addressing AI agents looked whole and still lifted the mark. A read the check looked at only in part counts as
  unchecked too: past its first 400,000 characters of text or 256 content parts, and one with no text at all (only
  its window id); before, it counted as checked with nothing there. So a marked window whose whole reads are always
  that large stays marked until a handoff and a read the hub can check, or the mark's 30 minutes. A read whose
  structured `window_id` is a boolean (an int to Python) no longer hides the call's own `window_id`: the check, and its
  note when it fails, use the call's window. Tests:
  `tests/test_botcheck.py`,
  `tests/test_hubguards.py` (window 7 marked for reCAPTCHA, then a whole read of it with `"content": {"bad": "shape"}`,
  with the challenge still in its tree and without it; and the reviewers' case through the masks, the result and the
  answer: the read beside an element addressing AI agents keeps the mark, and the next click there is refused).
- **A withheld answer carries nothing of the driver's message, and a malformed answer goes to no one**
  (`lib/mcp_hub.py` on_upstream, `lib/hubguards/__init__.py` answer_ok, withheld_answer; SECURITY.md "The hub and its
  guards", "What the VM can send"). When the hub withheld a call's result, it replaced the result and passed the rest of
  the driver's message on: an answer that also held an `error` (which JSON-RPC forbids) kept the VM's words there,
  unmarked, and a client reading the error first showed them. A withheld answer is now made anew from the call's id and
  the hub's words. An answer from the driver with both a result and an error, or a result that isn't an object (which
  also skipped every step on a result), is now malformed: its call's client gets the hub's words that it was, the
  hub's own request a failure, no step learns from it, and it counts toward hanging up on a driver that keeps sending
  messages the hub can't use. Tests: `tests/test_hubguards.py` (both kinds of malformed answer, the error holding text
  addressing AI agents; a withheld answer beside another field of the driver's, when observe raises and when a check
  and its failure step do; the hub's own request answered with both).
- **An exception inside the hub no longer reaches a client, or `hub.log`, with its text** (`lib/mcp_hub.py`,
  `lib/hubguards/`; SECURITY.md "The hub and its guards"). When handling a client's request raised (a guard's step,
  say), the client's JSON-RPC error carried the exception's own text and `hub.log` its repr, neither masked, and that
  text can hold a call's arguments or the VM's words (a card number, a key). Now the client gets fixed words with the
  exception's type, and `hub.log` the type, there and everywhere else the hub logs or answers with an exception: a
  failure on a call's result, on a message from the driver or in a callback of its own request, the dispatch lock (a
  step at SEND raising an `OSError` among them), a claim, a claim's hand-over, the lease, an event, the tools refresh,
  the handshake cache, the connection's start, the Chrome guard's look for leftover devices, the capture requests'
  dispatch lock and `hub stop`. In the hub's own process an exception nothing caught, in any thread, is logged by its
  type too, not as Python's traceback. Two steps of the parity corpus changed with it, each in one `hub.log` line only:
  a claim that can't be recorded now logs `claim failed: OSError`, without the exception's text (a fresh recording
  gives the same corpus). Tests: `tests/test_hubguards.py` (exceptions whose text holds a card number and a dummy key,
  at a guard step at CALL, a step at MESSAGE, a callback, the dispatch lock, a step at SEND, an event, the tools
  refresh and a thread's end; and a lint that fails on any `except ... as e` in `lib/mcp_hub.py` or `lib/hubguards/`
  using `e` other than by its type, with the two exceptions whose text is the hub's own words named and why).
- **`metacomputer update` now finds an idle hub whose code or the data it loaded changed** (`code_digest` and
  `code_files` in `lib/mcp_hub.py` and `lib/update.py`, one recipe in the same words). The code digest a hub records
  covered `lib/*.py` and `lib/hubguards/` only, so an update that changed only `lib/browserkit/`, `lib/guestkit/`, a
  browser's or guest's manifest, the secret formats, a coding agent's recognition tables or a sink left an idle hub
  running with the old code or data. It now covers every file under `lib/` (its packages and its data, such as
  `lib/secret_formats.json`); every `.json` and `.py` file at the top of each folder in `browsers/`, `guests/`,
  `coding-agents/` and `sinks/` (manifests, `recognition.json`, the modules their frameworks load, such as `sink.py`;
  not their tests or other subfolders); and the committed settings a hub reads at start, `config/defaults.env` and
  `config/driver-mcp-cache.json`. This Mac's own settings stay out: the hub compares a client's settings with its own.
  A digest that can't be had is none:
  `os.walk` skipped a folder it couldn't read, and a checkout without `lib/` gave the digest of nothing, which a hub
  could record and match; both now give no digest, which counts as other code (`metacomputer update` now stops an
  idle hub when either digest is missing, as the handoff's check already did). Tests: `tests/test_update.py` (a change
  to each kind of file changes the digest, and both copies agree; a README, test cases or a bash hook don't; the two
  copies of the recipe are the same text; every file a hub opens or imports under the checkout, with its secret
  formats, sinks and agents' tables loaded, is one the recipe lists; a root that isn't there and a folder under `lib/`
  that can't be read give none from both; a hub that recorded none, in a checkout whose own can't be had, is stopped
  when idle).
- **EC2 Mac: a new dedicated host is asked for in each zone that offers its size**, not only the first: EC2 often
  has no Mac host free in one zone while another has one. A zone is left only on EC2's "no capacity" answer, after
  a look by the operation's tag finds nothing allocated; each zone's request has its own idempotency token, and a
  refusal with every zone full names them ([docs/aws.md](docs/aws.md), "No host free in a zone").
- **docs/macos.md no longer lists every macOS computer in a cloud as unsupported**: Amazon EC2's Mac hosts are the
  exception ([docs/aws.md](docs/aws.md), "macOS: an EC2 Mac host"; not yet tested live), there and in its opening
  paragraph. docs/aws.md also says why an AWS *project* account can't allocate a Mac host (its plan's service control
  policy denies `ec2:AllocateHosts`) and what lifting that takes, citing AWS's pages.

## [0.8.0] - 2026-12-01

### Added

- **Keys made on the Mac, straight into your stores, not yet run against the real vendors** (`metacomputer secrets
  mint`; SECURITY.md "Keys made on the Mac
  (mint)"; [docs/mint.md](docs/mint.md); the skill's SECRETS.md). Where a vendor has an API that creates keys, the vault
  makes one itself, with no browser or VM: `metacomputer secrets mint KIND --for TARGET --as NS/NAME [--id-as NS/NAME]
  [--to DEST] [--rotate]` has the kind's adapter (one Python file in its provider's folder, standard library only,
  pinned by path and SHA-256 at `mint setup`, run by the vault in isolated mode from `/` with a fixed environment, the
  request on its standard input) make the key with an admin credential you typed once into the vault at your own
  terminal (kept apart from the secrets that fill or make tokens), and sends it to your capture destinations, the first
  one first. The adapter runs with a Python only root can change (the Command Line Tools'; its program, folders and
  installation checked at setup and at every run), as the very bytes the vault checked (`python -I -S -B -c`), and
  answers with an outcome (created, not created, unknown) and a fixed code: a vendor's own words never reach an answer, a
  record or an event, and an id holding part of a secret is never recorded. Only under a mint rule you made at your own
  terminal (`secrets rule add mint --kind KIND --targets PATTERN --names NS/PATTERN --to DEST [--rotate |
  --allow-unchecked] [--lifetime 90d] [--project DIR]`, Touch ID or the passphrase; the unlock process refuses one asked
  for from anywhere else, and only you remove one); outside the rules refused, or asked once with `capture-policy
  --outside-rules ask` (never a rotation; everything checked again after your answer). An agent names a kind, a target,
  names and destinations, never permissions: what a key may do comes from its kind and, for Cloudflare, a template you
  wrote. New names only unless `--rotate`, which replaces only the key the vault minted under that name (the same
  target, id name and destinations) and deletes the old key at the vendor only once every destination has the new one;
  a mint that reaches no destination deletes its new key again; a create that gets no usable answer is kept as unknown
  until you look at the vendor and run `secrets mint resolve NS/NAME`; `secrets mint retry NS/NAME` finishes a partial
  delivery or a failed delete, allowed like a mint (a rule, the required audit sinks; without a rule, at your terminal);
  `secrets mint revoke NS/NAME` (your terminal) deletes one at the vendor and names the destinations that still hold it.
  Each key is deleted with the kind's setup that made it (its credential and settings, kept while its keys live), and
  mint, retry, revoke and resolve of one name never overlap. Keys last 90 days unless a rule says otherwise
  (where the vendor's don't expire, that's their rotate-by date). Every mint, setup, rule and revoke is an audit record
  and a `security` event (`secret_minted`, `secret_mint_failed`, `secret_mint_refused`); never a value or a credential.
  First kinds: an AWS IAM user's access key (IAM's Query API signed with Signature Version 4, `providers/aws/mint.py`;
  its admin credential may only make, list and delete keys for users under one path), a Cloudflare API token from your
  template (`providers/cloudflare/mint.py`), and a Fly.io deploy token for one app (`providers/sprites/mint.py`, Fly's
  folder). docs/mint.md says plainly where a vendor can't narrow the admin credential (Cloudflare, Fly.io), and how to
  prefer short-lived credentials where vendors offer them. **Not yet run against the real vendors:** none of the three
  adapters has made a key at AWS, Cloudflare or Fly.io yet; they've run only against stand-ins of the three APIs on
  this Mac's loopback (docs/mint.md, "What's tested, and what isn't yet"). New no-VM suite: `tests/test_secret_mint.py`;
  new `lib/mint.py` (the kinds this checkout's providers make).
- **Keys a site makes, into your stores with no step of yours per key, not yet run on a live computer** (`metacomputer
  secrets capture`; SECURITY.md, "Keys a site makes (capture)"; the skill's SECRETS.md). The hub now masks credentials
  in everything an agent reads from a computer (accessibility text, page reads, browser states, script results, the
  clipboard, its own notes; `sh` output best effort; the action log), right after the card masks: known formats (data,
  `lib/secret_formats.json`),
  long random strings next to a label, and on a capture rule's site every long random string. Each becomes a handle
  (`⟦secret h7kq2mf: 40 chars, looks like an access key ID, https://console.example.com⟧`); the value stays in the
  hub's memory for 5 minutes after it was last read, bound to the computer, the window and the page's site (the
  browser's own: a page tool's url, or the address bar in its toolbar, read again by the hub before a capture).
  `metacomputer secrets capture HANDLE --as NS/NAME [--to DEST]` has the hub hand it to the vault, which stores it only
  under a capture rule you made in your own terminal (`secrets rule add capture --site S --names NS/PATTERN --to DEST
  [--rotate]`, Touch ID or the passphrase): the page's site, the name, the destinations, new names only unless
  `--rotate` (which keeps a previously captured value: `secrets capture rollback`; a rule for new names only names a
  destination that can't say whether a name exists only with `--allow-unchecked`; only you remove a capture rule).
  Outside the rules a capture is refused, or asks you once (`secrets capture-policy --outside-rules ask`). Destinations are yours alone (`secrets dest add NAME
  --run PROGRAM ... | --vault ...`, the passphrase): a program you pin by path and contents, run by the vault with the
  value on its standard input, from `/` with a fixed environment, every destination checked before the first gets it
  (one line for a line or env form), or the vault itself (to fill into another console, or for API tokens); fan-out
  goes first destination first, and the same value again reaches only the ones that failed. The agent names a
  destination, never defines one. From the read that showed a key until a whole read of its window shows none, its
  screenshots and the desktop's are withheld or refused (in a batch's steps too; scripts don't run), the driver's
  recording stops and is kept out of what metacomputer copies, `get` and `task finish` refuse, and `record stop`
  blanks the desktop recording for that stretch, picture and sound. `--from field|clipboard|selection` and a
  `--begin` shield cover a key the detectors miss. Every capture is an audit record and a `security` event (name,
  capture id, a fingerprint of a value stored, kind, site, destinations, rule; never the value). SECURITY.md states the
  threat model: what must hold, and what's out of scope (code running as you with a shell on the Mac; an agent or a
  page that sets out to move a key it can see, for which the network allowlist is the control). **Not yet run on a
  live computer:** capture has run only against the hub with a stand-in driver, never with a real browser on a real
  site's console. New no-VM suite: `tests/test_secret_capture.py`; new `lib/capture_gate.py` (what the commands
  outside the hub ask it); a guest's manifest may say its copy keys (`copy_keys`).
- **Amazon EC2 as a place for a computer, Ubuntu instances tested live** (`metacomputer vm create NAME --on aws`,
  [docs/aws.md](docs/aws.md); `providers/aws/`): an Ubuntu 24.04 instance, Graviton (`t4g.medium` by default,
  `t4g.large`, `m7g.large`) or x86 (`t3.medium`, `t3.large`, `m7i.large`), in us-east-2 or another of 14 regions
  (`--region`, else `AWS_REGION`), reached over SSH only. EC2's Query API is signed (Signature Version 4) with Python's
  standard library: no SDK, no `aws` command; `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` come only from the
  command's environment (never `~/.aws`) and reach only `lib/remote.py`, and the requests go only to the region's own
  API address. Outside the guest: one VPC of metacomputer's per region, and for each computer its own security group
  (SSH in only; out everything, or nothing with `EGRESS=off`), its own network ACL on its own /28 subnet (every
  private, shared, link-local and reserved range denied both ways: security groups can only allow), and its instance
  metadata service turned off at the instance (`HttpEndpoint=disabled`) once its first boot answers over SSH (on for
  that boot only, IMDSv2 with a hop limit of 1, no instance profile). The launch carries its build's operation as its
  ClientToken, so a lost answer is sent again without making a second instance; everything is tagged with the computer
  and the operation, journaled, and deleted by `vm delete`, a failed build's clean-up and `cloud teardown aws` (subnet,
  network ACL, security group, any tagged Elastic IP or key pair, the network), each safe to run again. Stopped, or
  powered off by its idle stop (EC2 counts that as a stop), only its 30 GB disk bills. docs/aws.md has a least-privilege
  IAM policy. An Ubuntu computer passed a live run (us-east-2, `t4g.medium`): create, `cloud doctor aws`, `net egress
  off` and back, `stop` and `start`, `vm delete`. What docs/aws.md lists as not yet tested live (EC2 Mac hosts, and the
  x86 sizes, other regions and the idle stop among others) is tested only against a stand-in of EC2's API
  (`tests/test_aws.py`, a new no-VM suite).
- **macOS at Amazon EC2, on an EC2 Mac host, not yet tested live** (`metacomputer vm create NAME --on aws --os
  macos`, and an Ubuntu VM there with `--mac-host`; [docs/aws.md](docs/aws.md), "macOS: an EC2 Mac host";
  `providers/aws/machost.py`): a `mac-m4.metal` dedicated host, Amazon's macOS image on it with its own security
  group, network ACL and subnet, no key pair or instance profile, IMDSv2 with a hop limit of 1 and then the metadata
  service off; set up over SSH as a [Mac host you control](docs/hosts.md) (your checkout's commit, `install.sh`, the
  Local Network allow-list, automatic login and an unlocked keychain for Virtualization, then the account's sudo
  revoked and its key list made the host agent's restricted line alone), its host key pinned before anything
  connects. Up to 2 VMs a host, made through its host agent. A dedicated host bills 24 hours at least: `vm create` says
  the estimate first and allocates one only with `--allocate-host` (never implied by `--yes`), at your own terminal;
  a free one is reused with no new charge. The host's last VM's delete ends its instance and keeps the host until its
  24 hours are over (`cloud status aws` says when); the next command that asks EC2, or `cloud teardown aws`, releases
  it. The IAM policy in docs/aws.md gains `DescribeHosts`, `AllocateHosts` (a tagged `mac-m4.metal` host only),
  `ReleaseHosts` (tagged only), `CreateTags` of a host's claim tag alone (on a host tagged as metacomputer's) and
  Amazon's own images. Every other check of `vm create` runs before a host is picked or set up, and a create that fails
  after one was set up for it ends it; a setup that's cut off is ended by the next command that asks EC2 (or `host
  remove`); an allocation or a launch whose answer was lost stays unresolved (said, listed, looked for again by its
  tags) rather than taken for nothing; a host is claimed before it's launched on, so two setups or a sweep elsewhere
  never take it. Credentials without the EC2 Mac statements still run Ubuntu-only `cloud status` and `teardown`. A VM
  there says its host bills. Its macOS VMs are approved from your Mac, through their relayed live view (below).
- **A macOS computer's live view for your other devices, and from a controlling Mac** (mcomp-vm 0.7.2-mcomp.4 or
  later, [docs/macos.md](docs/macos.md#the-live-view), [SECURITY.md](SECURITY.md#a-macos-computers-live-view)): every
  start of a macOS VM has its runner serve the VM's display on this Mac's `127.0.0.1:VNC_PORT` only (mcomp-vm's `run
  --vnc loopback`: Virtualization.framework's own VNC server, a private Apple class, held to loopback by the runner:
  its listener's address made 127.0.0.1 by an interposer, its listeners read back before the VM is attached), with the VM's
  live-view password from its own 0600 file (made at its first start), headless too; nothing in the VM listens, and
  the gateway no longer forwards that port for it. `view --print`, `--tailnet`, `--remember` and `--forget` work for
  a macOS VM here (`view --open` stays its window). Each start runs the runner's own check first
  (`vnc-loopback-check`); an older runner, a taken port or a failed check runs the VM without that live view, saying so.
  Tested live on a local macOS VM (the runner's check, its front door and viewers through it); relayed to a
  controlling Mac from a Mac host, not yet (below).
- **macOS VMs on a Mac host are approved from this Mac, not yet tested live end to end**
  ([docs/hosts.md](docs/hosts.md#macos-on-a-host)), EC2 Mac hosts included: the host agent's `view NAME` relays a
  macOS VM's runner-served live view as it relays an Ubuntu VM's VNC (only to that VM's own runner's port, checked by its pid file, command line, socket and who accepted; only while
  it runs; never while the host's owner holds it; the same 256 KB caps), so `view --open` and `view --tunnel` here
  work for it, and `metacomputer --vm NAME macos approve` here opens that live view in Screen Sharing and walks you
  through the three approvals, typing the setup admin's password into it on your Return (`lib/rfb.py type`, through a
  connection of its own to the host's agent, never this Mac's port). This
  Mac now makes a hosted macOS VM's setup admin password at create (the guest's `admin_password`: kept in your login
  Keychain here, given to the host's build on the agent's stdin). A new agent operation, `approved NAME`, has the host
  check the three approvals itself and take the VM's baseline, kept as approved, so copies (`--from`) arrive
  approved; `metacomputer --vm NAME macos baseline` asks for it again (and, for a VM on this Mac, takes that baseline
  once the three are on). `vm create --on HOST --os macos` runs the approvals right after the build at your terminal
  (`--approve later` doesn't). From an agent, `macos approve` opens a handoff, as before. A host's agent says what it
  takes beyond `mchost/1` as it began in its hello (`features`); this Mac checks them before it makes a macOS VM there
  or asks `approved`, and asks you to update an older host first (on the host: `metacomputer update`). **Not yet
  tested live end to end:** the relayed live view, the password typed through it and `approved` have run only in the
  no-VM tests, never from a controlling Mac to a real Mac host.
- **Which operating systems each place offers:** every provider's manifest says which guests its computers can run
  (`os`), each with what differs for it (its sizes, billing, a minimum rental, input, egress), and `vm create --on PLACE
  --os OS` refuses one the place doesn't offer before anything is written, naming the places that do (this Mac, a Mac
  host, ...): the macOS guest's own "clouds come later" refusal is now this. `metacomputer cloud status` with no
  provider lists every place and what it offers (`--json` too); docs/providers.md has an OS column. A provider's step
  once its computer's first boot answers (`lib/remote.py after-first-boot`, run by every build) is new too: nothing for
  the others.

### Changed

- **mcomp-vm revision 4** (`MCOMP_VM_TAG=v0.7.2-mcomp.4`): the installer builds it. It adds a macOS VM's loopback
  live view behind its front door (`run --vnc loopback`), and `ls`/`get --format json` keep stdout for the JSON (a
  stale session marker's log line had broken `metacomputer who`).
- **A key a site makes is captured, not left to you** (capture isn't yet run on a live computer: above): the skill's
  rule that such a key is yours to store yourself now
  applies only where capture can't (no rule and you'd rather store it, a key shown only as a picture); the agent
  captures it into your stores instead (SECRETS.md, "Keys a site makes (capture)"). `metacomputer shot`, `get` and
  `task finish` refuse while the hub holds a key a site made or a window shows one (they ask the hub; one that can't
  answer refuses); `metacomputer sh` and `inspect` mask keys in their output (every byte, with what the hub holds);
  `recordings --sync` and the task copier leave out a driver recording a shield stopped and pictures made while a key
  showed; and while the hub holds a key, the action log keeps none of the VM's free text (an error's words, a result's
  text with `ACTION_LOG_TEXT=keep`).
- **Providers can declare vm create flags and Mac hosts they make** (`lib/cloud/manifests.py`: `create_flags`, flags
  with no value, and `mac_host_os`, the systems whose computers there are VMs on a Mac host the provider makes); a
  Mac host's settings may say which provider made it (`HOST_PROVIDER`), and `host remove` of one ends it there through
  that provider. `lib/remote.py` runs a provider's own sweep before the commands that ask it anything.
- **The README, rewritten around what has shipped:** the listings' tagline ("Give your agents a computer with a web
  browser."); "What makes metacomputer awesome?" leads with three new paragraphs, any agent, any cloud or your own
  Macs, and paying for you, then its earlier ones brought up to date (security, key management and shared storage say
  where they differ for macOS computers, Mac hosts and clouds; HCU; `learn`; self-sovereign folded into the cloud
  paragraph). "How it works" now covers macOS, Mac hosts, computers elsewhere and `task verify`. New: a worked example,
  "Wire a SaaS into your app"; each agent's package under the install; macOS computers and verified task outcomes in
  "What it can do"; `task`, `host`, `agents` and `update` in the commands; and "Acknowledgements" (was "Credits"),
  crediting Cua Driver, Lume and cua-netgw explicitly.
- **The skill:** an optional note for Claude Code's experimental Code Mode, after "Batch shape" (only for a session
  already in it: `run_steps` and `run_script` stay the way to drive, and the hub's notes and refusals must reach the
  answer word for word); nothing needs Code Mode, and the skill never suggests turning it on. The README says Code Mode
  works with metacomputer too. And a rule: a key a site makes while the agent sets it up (an API key on a dashboard)
  is the user's to store; the agent never copies it into code, a file, a command or its reply (SECRETS.md, "Never").
- **A macOS VM on a Mac host made by an earlier version** keeps being approved by the host's owner on the host's own
  screen (this Mac doesn't have its setup admin's password: `macos approve` here says so). The macOS guest's manifest
  says its live view is its window and the runner's loopback live view (`runner_vnc`, a new guest feature, and
  `admin_password`); a handoff's words for a macOS computer mention the relayed live view of one on a Mac host and
  `view --print` for another device. tests/vncuser.py's VNC client is now lib/rfb.py.
- **macOS computers on another Mac:** docs/macos.md no longer lists them as unsupported (a Mac host keeps them since
  0.7.1), and the lines that said a macOS computer is on this Mac (docs/macos.md, the skill's "What it is" and
  MACOS-DESKTOP.md, guests/macos/README.md, the README, TESTING.md) now say this Mac or a Mac host.

### Security

- **A running macOS VM now has a listener on this Mac: its live view, on `127.0.0.1:VNC_PORT` only** (it had none:
  its live view was only its window). Like an Ubuntu VM's, it's guarded by the live-view password alone, which any
  program running as you can read from the VM's key folder, and its input is the VM's own keyboard and pointer, so
  whoever has it can answer the VM's privacy prompts. It's Apple's private VNC server, held to loopback by mcomp-vm
  (SECURITY.md, "A macOS computer's live view"): if Apple changes it, the runner's check fails and the VM runs without
  it. A host's agent relays it only to that VM's controller, with every relay's checks. Apple's server ends its process
  (and the VM, as a power cut) on a viewer without the DesktopSize encoding or a connection after one that left
  mid-handshake, so it sits behind the runner's front door: only a viewer that gave the password reaches it, through
  a handshake the front door finishes, with DesktopSize always on (SECURITY.md, "Why the front door").
- **A controlling Mac now holds its hosted macOS VMs' setup admin password** (it makes it, in its login Keychain), as
  it holds every key for them; the host keeps it too. `macos approve` types it into the VM's live view through a
  connection of its own to the host's agent, never through this Mac's `127.0.0.1:VNC_PORT` (which another program
  could take once the viewer's relay has closed), and with a password `lib/rfb.py` accepts nothing but VNC
  authentication, a desktop name of 4 KB at most and a handshake in its time.
- **`macos baseline` looks before it changes anything:** from an agent (or a host's agent) it stops while another
  session or the user holds the computer, and for a VM on a Mac host it asks that of this Mac before the host restarts
  it; at your own terminal it goes ahead, as the approval's own baseline does, and closes an open approval handoff. The
  one-time approval account (`--setup-help none`) never goes into a baseline: at your terminal it's removed first,
  anywhere else the baseline is refused.
- **One live-view password for a macOS VM:** with `VNC_PASSWORD_STORE=command` the runner's file is filled from your
  command at each start (a password it wouldn't take turns the live view off, saying so), so what `view --print` and
  `--remember` hand out is what the runner takes; a VM on a Mac host uses the password this Mac made at create,
  whatever the store. A port is taken only by a listener (`-sTCP:LISTEN`), and the runner's help is read whole.

## [0.7.1] - 2026-11-30

### Added

- **Verified task outcomes** ([docs/commands.md](docs/commands.md#verified-task-outcomes),
  [SECURITY.md](SECURITY.md#verified-task-outcomes-task-start---expect-task-verify)): `metacomputer task start SLUG
  --expect FILE` freezes a contract before anything is done (a goal line and up to 20 checks, each a guest script or a
  snippet with the benchmark's helpers), copied into `results/NAME/contract/` and fixed by its sha256 over the files'
  own; a changed contract is a new task. Who froze it is recorded: the person at their own terminal, an agent session
  (its kind and session), or a program. `task verify NAME` runs the checks in the guest only (no host checks: a
  contract that names one is refused, saying why), each in a fresh private folder under `python3 -I`, and writes a new
  `verdicts/NNN.json` every time (`metacomputer.verdict/1`, never rewritten): passed, failed, inconclusive (an error
  or a timeout among them) or not-run, each check's result and at most 200 characters of its output marked untrusted,
  the contract's sha256 and author, who ran it and where (the VM, its build, its pinned host key), the task's evidence
  by reference (action-log positions, recordings and output files by path and sha256, task.json), the facts a later
  reader needs to judge independence, and what it doesn't prove (`not_claimed`). Exit 0, 1, 3 or 5 (7: an error,
  nothing recorded). `task finish` verifies once when there's a contract and its checks haven't run (no verdict, or
  only not-run ones; not-run when it can't). `task show NAME [--json]` and `task list [--json]` read only `results/`:
  an agent sees its own project's tasks, the person at their own terminal every task. The hub's instructions and the
  skill say to run `task verify` before calling such a task done. Nothing learns from verdicts yet.
- **One runner for guest checks** (`lib/check.py`): the benchmark's checks go through it too, over `metacomputer ssh
  ops` as before, now in a fresh private folder in the guest under `python3 -I` instead of `cd /tmp/bench-check &&
  python3 -`, with checklib sent along rather than put into that fixed folder first. Their results are unchanged
  (tests/test_tasks.py compares every check of both task sets with the old runner).
- **Mac hosts you control** ([docs/hosts.md](docs/hosts.md)): another Mac of yours that runs metacomputer keeps VMs
  for this one. `metacomputer host add NAME --ssh ACCOUNT@HOST [--port N]` makes this Mac's key for it and prints the
  one line its owner adds to that account's authorized_keys there (`command="/usr/bin/env -i ... python3 -I -E -B
  CHECKOUT/lib/hostkit/agent.py --controller ID",restrict`: a clean environment and no bash before the agent, no shell,
  no terminal, no forwarding of any kind; `--checkout`, `--python` where they are on the host), pins the host's key at
  your own terminal only (you confirm its fingerprint, or give the one read on the host, `--fingerprint`; from an agent
  or a script, neither pins), and checks the line works; `host list`, `host status
  NAME` and `host remove NAME` (which says how to remove the line there).
  - `host add` takes the host as set up only when the agent itself answers, the host's sshd doesn't pass this Mac's
    variables on (a probe), and the agent's reading of that sshd's settings finds nothing in the way: otherwise, once
    this Mac's key got in, REMOVE THE LINE NOW, its key deleted (by host status too, and with computers on the host:
    they wait for a new key and line) and the host not saved. `host doctor` on the host asks the serving sshd for its
    effective settings (`sshd -T` with its listener's own `-f`/`-o`, or Remote Login's job's; ForceCommand,
    ChrootDirectory, AcceptEnv wider than `LANG LC_*`, PermitUserEnvironment; refused whenever it can't tell) and
    checks the login shell (only `/bin/zsh`, `/bin/bash` or `/bin/sh`, with what each reads before the line).
  - The host agent (`lib/hostkit/agent.py`), the line's forced command on the host, refuses to run with any variable
    its line doesn't give it, reads `SSH_ORIGINAL_COMMAND` and does only its
    fixed operations (protocol `mchost/1`: hello, list, status, id, create, start, stop, delete, checkpoints, and a
    relay of a VM's SSH or live view on its stdin and stdout), every word matched to a pattern, nothing else, all of it
    logged on the host (`logs/host-agent.log`). Each controller's VMs are `ID-NAME` there and listed in its own folder
    (`.hosted/ID/`): the host owner's and other controllers' are never seen through it. A relay reaches only that
    VM's own gateway port. A VM it makes gets none of the host's own settings but its runner (keys only, nothing
    shared, defaults for the rest), and nothing it runs there has a default computer (MCOMP_NO_DEFAULT_VM). A create
    checks everything before it writes anything, and each VM takes one change at a time (its lock, shared by create,
    delete, start, stop and checkpoints; another meanwhile is refused). Before every request the VM must still be
    the one made for that controller (its settings' line with its id, its build's host key), or it's dropped from the
    controller's list untouched; the check and every step of a request that changes it run under the host's own lock
    on that VM, passed on to each step, and nothing waits on the controller meanwhile (a step's output goes on only as
    it's taken, the rest dropped past 256 KB, under the step's deadline, past which its whole process group is
    killed); the host's own `vm delete` of one removes its
    entry and keys too. A relay that runs
    when the host's owner takes its VM (a handoff, an approval sitting there) is closed within seconds (nothing in it
    blocks: a side that stops reading can't keep it open, and what it holds is bounded and dropped), and none
    relays a byte until the gateway is checked to be the process that accepted its connection. Every request to a
    host has one deadline, its output streamed or not: past it, its ssh is stopped and the request refused, saying so.
    A second live view while the first one's relay is open uses it again; stop and delete close it. A host's address
    is never a scoped (`%zone`) or link-local one. A hosted computer's settings are its guest's own (the guest's create
    check runs: a macOS one gets `ADMIN_USER=lume` and the rest), and `--from` is refused for a guest that isn't copied.
    A macOS copy (`--from`) holds its source's lock until its own keys are in place, here and on a host.
    `vm delete` of a hosted computer asks the host first (its agent deletes the VM's checkpoints, then the VM), and only
    then removes its identity, tokens and vault binding here: a host that refuses changes nothing here. For a host
    that's gone, `vm delete NAME --forget` (your own terminal; refused while the host answers) lets go of it here only
    and says what may be left there and how its owner removes it.
  - Hosts are places: `vm create NAME --on HOST [--os macos|ubuntu] [--from APPROVED]`, `list --on HOST`, `--os macos
    --on HOST`; `list` says where (WHERE: the host NAME). The VMs are made by the host's own metacomputer and run
    behind its gateway (no host LAN, tailnet or host services); every key for them is made here and only the public
    halves go to the host, so the hub, `sh`, `put`/`get`, recordings, the live view (relayed by the agent) and the
    vault's fills are SSH from this Mac to the VM, end to end. The vault binds a hosted VM by host and VM: its tunnel
    (`lib/hostkit/vault-tunnel`), the VM's host key, and the host's id for it, asked before every connection.
  - macOS on a host: the approvals are its owner's, on the host's screen (`metacomputer --vm ID-NAME macos approve`
    there; the build here says the command), copies with `--from` are made there, and the 2-VM limit counts every macOS
    VM on the host.

### Changed

- **A VM's key lists may name a controlling Mac's keys:** both guests' builds (and a macOS copy's) write each role's
  key list with the VM's own key and, for a VM kept for a controlling Mac, that Mac's key for the same role, with the
  same options (scripts/lib.sh `mc_key_lines`); Ubuntu's provisioning installs every line of the fill and proxy
  accounts' key files. The guest digest changes, so existing VMs show as not current in `version`.
- **The listings name Macs you own:** every channel's words (coding-agents/listing.json, and the skill's description)
  now say Ubuntu or macOS on your Mac or another Mac you own, or Ubuntu in a cloud.

### Security

- **`task finish` no longer copies other clients' action-log calls into a task's folder.** It copied every action-log
  file newer than task.json: the hub's connection is one long file holding every client's calls, so a task's folder
  got other agents' calls (and the hub's records from before the task). Now `task start` records where each open
  file stood (`seq` and hash) and `task finish` lists in `artifacts.json` only this task's records by reference
  (file, first and last `seq`, the last record's hash), filtered to the task's controller where the log says whose a
  call is; nothing is copied. A task's folder no longer has an `actions/` folder: run `metacomputer actions verify`
  on the files it names.
- **`results/` and each task's folder are 0700, a task's own records 0600** (they were made with the default umask, so other
  accounts on the Mac could read them); `task start` tightens an existing `results/` that others could read. Two
  task starts in the same second no longer share a folder: the second is refused.

## [0.7.0] - 2026-11-29

### Added

- **macOS computers** ([docs/macos.md](docs/macos.md)): `metacomputer vm create NAME --os macos` makes a macOS VM on
  this Mac (Apple silicon; macOS allows at most 2 running), driven through the same hub, guards and tools as the
  Ubuntu one, on the same gateway. It's installed from Apple's restore image (pinned 27.2.1 and checked against its
  SHA-256, or `MACOS_IPSW=latest`; kept in `~/.local/share/metacomputer/ipsw` for later builds) with no network
  device, set up offline and never booted on NAT (mcomp-vm revision 3: network "none"). The build makes `cua` (a
  standard user, autologin), keeps the setup admin `lume` key-only with a typeable password in your login Keychain,
  installs Cua Driver's macOS build (pinned) and a standalone Python for metacomputer's helpers, marks the desktop
  VIRTUAL COMPUTER, loads a pf guest firewall as a second layer, and turns Software Update, Setup Assistant's
  post-login panes and desktop widgets off. Then the owner approves Cua Driver once (`metacomputer macos approve`):
  the VM's window on this Mac's screen, System Settings opened at the pane, the setup admin's password typed on your
  cue (setup help: `--setup-help type,paste|type|paste|none`, `--after-setup off|keep`), each consent ticked from Cua
  Driver's own check, then the baseline. From an agent it's a handoff. `macos consents` shows the three.
  - The guest's package is `guests/macos/` (its manifest, payload, build hooks, snapshot program, its part of the
    command, its doc-claims rows); a computer's guest is its settings' `GUEST`, which the build, `status`, `inspect`,
    the hub's instructions and the event watcher read.
  - `view --open` on a macOS computer opens its own window on this Mac's screen (no listener); a loopback live view
    for other devices is a later item.
  - A handoff on a macOS computer says its live view is the VM's own window on this Mac's screen, and makes no input
    reset (a guest's manifest may give its own handoff words: `handoff`); `macos approve` from an agent hands over with
    its own steps (run it in Terminal on the Mac's screen: it ends the handoff itself).
  - `record start`, `stop` and `status` are refused on a macOS computer before the guest is asked: Cua Driver's
    `start_recording` is its recorder.
  - `vm create NAME --os macos --from APPROVED`: a copy of an approved VM's baseline (an APFS clone) with SSH keys and a
    host key of its own, its consents checked by Cua Driver's own check: approve once per Mac.
  - The copy asks Cua Driver's check again for up to a minute while the driver starts in it (each ask at most 15 s),
    and stops at a definite no for all three.
  - The copy checks macOS's limit of two running before anything is copied.
  - When Cua Driver refuses a read with `permissions_pending` the hub calls it once more, 8 s later (an action is
    never sent again: its refusal comes back with the note), and it turns `direct_capture_consent_required` into a
    note that names the owner's approval handoff. It reads these only from the driver's structured refusal, never
    from text a window or page could show. `health_report` carries the guest's note.
  - Safari is a browser package (`browsers/safari/`): human mode, human pacing, no Chrome guard, no page tools; its
    floor entry is new (lib/browserkit/floor.py).
- **Computers know their OS** ([docs/commands.md](docs/commands.md#commands)): `list` and `vm list` have an OS column
  ("macOS 27.2.1", "Ubuntu 24.04") and `--json` gains `os`, `os_label`, `os_version`, `os_build`, `arch` and `os_from`
  per computer; `list --os macos|ubuntu` keeps the computers that run it and says which one `--os` acts on. The version
  is what the guest reported when its build checked it (the build's record, `vm-build.json`, now says it; a `--from`
  copy gets its source's), else the release it's built from: no VM is started or asked. The MCP bridge's
  `list_computers` carries the same fields and each OS's default, `status` has a `system` row, and `health_report`
  through the hub names the computer and what it runs on every guest (lib/guestkit/about.py).
- **Defaults per OS, and choosing by OS:** `metacomputer default --os macos NAME` (`config/default-vm-OS`; `--clear`
  removes it) beside the plain default, and a global `--os OS` that acts on your default computer of that OS, else
  your default computer when it runs it, else the one computer that does. Anything else is refused, listing every
  computer with what it runs; `--vm` and `--os` must agree. A computer `--os` picked isn't named, so the session guard
  still keeps an agent session on its own computer. `vm delete` refuses an OS's default without `--force`. The
  skill's "Which computer?" routes macOS, Safari, Xcode and TextEdit to the macOS default, Linux and Ubuntu to the
  Ubuntu default, "my Mac" and "my screen" to the real computer (never a VM), and asks when it's unclear.
- **OpenAI's plugin package with the MCP server** ([docs/codex.md](docs/codex.md#openais-plugin-directory)):
  `scripts/build-openai-plugin.py --mcp` builds `metacomputer-VERSION-mcp.zip`, for a publisher OpenAI has approved for
  local MCP servers: the skills-only package plus `.mcp.json`, metacomputer's MCP server as a local stdio server
  (`./bin/metacomputer mcp-lazy` in the plugin's folder, which the manifest names), and that launcher, agent-plugin's,
  at 0755. The skills-only ZIP is unchanged, byte for byte. `--check` now covers more of the directory's documented
  rules (the archive's paths and limits, the manifest's and the listing's fields and lengths, the icons' formats and
  sizes, apps and hooks, duplicate skill names), prints the portal's warnings apart and says what it can't check;
  `--check --mcp` adds the server's. It builds the file only: nothing is uploaded or submitted.
- **Tests for macOS computers** ([TESTING.md](TESTING.md)): `tests/test_macos.py` (no VM),
  `tests/test_macos_vm.py --from APPROVED` (a VM suite on a copy of an approved macOS test baseline; TESTING.md says
  how to make one), and two agent sessions at once, on an Ubuntu and a macOS computer, in `tests/test_session_guard.py`.
- **The skill on a macOS computer:** `health_report` says which system a computer runs, and the skill follows that
  system's notes: an Ubuntu computer's in DESKTOP.md, a macOS computer's in the new
  [MACOS-DESKTOP.md](skills/metacomputer/MACOS-DESKTOP.md) (Safari, TextEdit, Finder, Cmd shortcuts, menus with the app
  in front, which apps the driver can end, macOS's BSD tools in the shell, its owner's approvals and their re-asks,
  what's off-limits there). One skill for every agent's loader, with a notes file per system beside it; a macOS report
  without the hub's note naming the virtual computer stops the agent (it could be the Mac itself). Cua Driver's
  vendored skill covers both systems (its description and lab note, its macOS permission rule: never an agent's here).
- **MDM, bring your own** ([docs/macos.md](docs/macos.md#if-your-organisation-runs-mdm)): for an organisation that
  already runs MDM, how to enrol the macOS VMs as any Mac, and a sample configuration profile for Cua Driver
  (`guests/macos/mdm/cua-driver.mobileconfig`: Accessibility pre-approved and Screen Recording settable by a standard
  user, for `com.trycua.driver` of team YCK386LBJ7, `forceBypassScreenCaptureAlert`, Setup Assistant's panes skipped
  with Safety Settings, Software Update off). It's untested (no MDM to try it with), and some payloads may need a
  supervised Mac.
- **One listing for every channel** (`coding-agents/listing.json`, for any agent): the MCP Bundle's manifest and
  server.json, gemini-extension.json, the Agent Plugins package, the Claude Code plugin and its marketplace, Codex's
  manifest and the OpenAI packages (skills only, and `--mcp`'s with its own two lines), and Cursor's plugin and
  marketplace all take their words from it, each channel adding only its own lines; `scripts/sync-plugin.py --check` fails on a channel file that isn't current, and on a
  hand-written listing text (the skills' descriptions, each channel's README or context file) that doesn't name the
  computers as the listing does. The words for this release: Ubuntu or macOS computers on your Mac, or Ubuntu in a
  cloud.
- **The release's channel checklist:** `scripts/release.sh --tag` (and its dry run) ends with every channel to refresh
  for the release, from the channels themselves (`scripts/release-channels.py`: each channel's files that carry the
  version, checked against it, then its steps and checks: the MCP Registry workflow, OpenAI's ZIP built at the tag
  and uploaded in the portal, ClawHub's re-publish, Hermes Agent's catalog entry, the Gemini CLI gallery, the Cursor
  directory once it's listed). A new channel adds its own lines in its folder.

### Changed

- **This Mac's place is `local`** (`--on local`, `list --on local`, `PLACE=local`; `list --json` says `"place":
  "local"`): `mac`, its former name, still means it everywhere, settings files included, and `vm create` refuses both
  as a computer's name. The words no longer collide with macOS computers. A VM you named `local` by hand is named
  with `--vm local` now, as one named `mac` was (`--on local` means this Mac); `list` warns about it and suggests
  another name.
- **Browser defaults per computer's OS:** `browser default` takes only the browsers that computer's OS has (`safari` is
  refused for an Ubuntu computer, `firefox` for a macOS one), `browser mode page|hybrid` only where a browser has page
  tools, and a value its OS can't take shows as its OS's own browser; `browser --json` adds `os` and `browsers`.
  Bounded mode's manifest lists only the browsers of the computer's OS (lib/driver_profiles.py
  `bounded_apps(GUEST)`), with its guest's homes folder.
- **macOS `status`:** no `resolution None`, `windows: 0` or `doctor rc=None`: a row or part the guest's status gives no
  value for isn't shown (the macOS guest-status no longer sends placeholders: next build).
- **The guest digest covers a guest's compiled sources** (its manifest's new `compiled` part; macOS: `mark/`), so a
  change to mcomp-mark tells macOS VMs that a rebuild would add it.
- **The listings' words:** every channel now describes Ubuntu or macOS computers (macOS on your Mac only), in words
  for any agent: the Claude Code plugin's and marketplace's say "your agent" where they said Claude, and the MCP
  Bundle's description is the tagline and "Install metacomputer first".
- **`scripts/release.sh`** runs every generator's `--check` (`GENERATOR_CHECKS`) before the suites, and refuses a
  release while one fails; `--tag` runs them again on the tagged commit's files, as a report.
- **Docs:** docs/macos.md reworked for a new reader (its parts linked at the top, driving it summed up, the licence
  line linking the Terms of Service); the README, the plugins' pages and Gemini CLI's context file name macOS
  computers.
- **mcomp-vm revision 3** (`MCOMP_VM_TAG=v0.7.2-mcomp.3`): the installer builds it, and every run passes
  `--no-share-folders` too where the runner has it (a macOS VM otherwise gets Lume's live-share device).
- **Guest packages:** a guest's hooks may be optional (`mc_gs_opt`: `fetch_dir`, `fetch_keys`, `fetch_more`,
  `lume_create`, `lume_first_login`, `lume_provision`, `lume_done`); the build waits for a reboot and a desktop by the
  guest's own commands (its manifest's `boot_id`, `session_ready`), copies the live-view password only to a guest that
  has a live view inside it, and writes `storage=1` only for a guest with storage (`features`); manifests may say a
  guest's homes folder, its running-VM limit (`max_running`), multi-word names, words that also name the Mac's own
  system (`host_words`, which the lint leaves out) and a `health_note`. `metacomputer status` reads the guest's own
  rows, devices and live view. The guest digest changes, so existing VMs show as not current in `version`.

### Fixed

- **A handoff's commands name the computer** when a command that names none wouldn't reach it: `metacomputer --vm NAME
  handoff done`, `view --open` and `input-reset` (`MCOMP_CONFIG=FILE metacomputer ...` for a settings file outside the
  checkout), in its instructions and its needs_you event. Before, they acted on your default computer.

### Security

- **metacomputer's rules reach apps that drop the server's instructions**
  ([docs/install.md](docs/install.md#claude-desktop-extension), [SECURITY.md](SECURITY.md#the-hub-and-its-guards-mcp_hub-coord_guard)):
  the Claude desktop app's Chat mode passes the tools, their descriptions and every result to the model, but not the
  MCP server's instructions, so the rules in them (which computer this is, that what it reads there is untrusted data,
  that a CAPTCHA or a sign-in is the user's, reporting the hub's hidden-text note, checking outcomes instead of trusting
  "ok") never reached it, and no skill does there. Now, for a client whose host has no shell on the Mac
  (`MCOMP_HOST=no-shell`, the MCP Bundle's), the bridge puts their core (about 1,500 characters,
  `mcp_hub.rules_note`) in the first tool result of each connection as a hub note, first in its text and under
  `metacomputer_note`, and again in the first result after `select_computer` moves the session to another computer,
  in that computer's words (its name, its OS, its command), and again after 10 quiet minutes (no call asked or
  answered, and none unanswered: `RULES_QUIET_S`; a call left unanswered counts for at most 15 minutes, a cancelled one
  not at all; the longer of the monotonic and the wall clock, so a Mac's sleep counts), since an app can keep one connection for all its chats (the Claude desktop app kept one
  from the morning for a chat in the evening) and nothing says a new chat began. A result from the hub or from the bridge's own tools
  carries it, an error result too; a JSON-RPC error has no result to carry it, so the next result does. The bridge
  decides from its own record of the calls it was asked, never from what a result says, so the VM's text can't stand
  in for the note or hold it back. The bridge's own three tools' descriptions end with a line saying the rules arrive
  with the first tool result. Only the words change: shell clients get nothing new, and no guard, refusal or code
  changed. docs/install.md's Claude Desktop section also says which part of the app gets what (Chat mode the
  extension, Code mode Claude Code with the plugin, claude.ai in a browser nothing), that newer versions list
  extensions under Settings > Plugins, and that a call has no 60-second limit there.

## [0.6.1] - 2026-11-29

### Added

- **A listing in the official MCP Registry** as `io.github.metavert-io/metacomputer` (`server.json`): the workflow
  `.github/workflows/mcp-registry.yml` publishes it, started by hand after a release is published (`gh workflow run
  mcp-registry.yml -f version=X.Y.Z`), with GitHub's OIDC sign-in (no stored secrets). It checks out that release's tag
  (never the branch it was started from) and lists the server.json the release pinned: its version, and the MCP Bundle
  as an `mcpb` package (the release asset `metacomputer-X.Y.Z.mcpb` and its SHA-256), which it downloads and checks
  against server.json and a build from the tag's files before it publishes.

- **An MCP Bundle for the Claude desktop app** ([docs/install.md](docs/install.md#claude-desktop-extension)):
  `metacomputer-X.Y.Z.mcpb`, attached to each GitHub release from the next one on and listed in the MCP Registry as an
  `mcpb` package, for one-click installs in the Claude desktop app and other apps that take bundles. It's a small Node
  launcher (`coding-agents/claude-code/mcpb/index.cjs`, packed by `scripts/build-mcpb.py`, reproducibly), not
  metacomputer itself: install metacomputer first. With it installed, the bundle runs its MCP server
  (`~/.local/bin/metacomputer mcp-lazy`, only a checkout's own command); without it, in Claude's Cowork VM or on
  another system than macOS, its one read-only tool, `metacomputer_setup`, says why in the chat. Apple silicon only,
  unsigned, and GUI tools only: the app gives Claude no shell on the Mac, so handoffs, the vault and the shell stay in
  Terminal (Claude starts a computer that's off with `start_computer`).

- **`start_computer`, the MCP bridge's own tool** beside `list_computers` and `select_computer`, for every agent: it
  starts the computer the session's tools act on only when nobody can be using it: it's stopped, and no other session
  and no handoff has it (a running computer is left as it is, said; one in use, or whose state can't be told, is
  refused, saying why). Then it runs `metacomputer start` as a command, so that command's gates apply too, and says how
  the start ended. A start under way counts as an unanswered call for `select_computer`, and the bridge ends it
  (bounded) when it shuts down.

- **Words for an agent with no shell on the Mac** (`MCOMP_HOST=no-shell`, which the MCP Bundle sets): the hub and the
  bridge tell such a client, in their instructions and messages, to ask the user to run in Terminal what needs a
  command (`start`, a status check, a CAPTCHA or sign-in through the live view), and say plainly that handoffs, the
  vault and the VM's shell aren't available there. Only the words differ: the tools, every guard, the refusals and
  their codes, and the settings are the same for every client of a hub.

- **Cursor** ([docs/cursor.md](docs/cursor.md); `coding-agents/cursor/`), its desktop app and its CLI agent
  (`cursor-agent`): every install sets metacomputer up for it, with `--cursor`, `--no-cursor` and `--only-cursor` (and
  `get.sh --no-cursor`). The install writes metacomputer's MCP server into `~/.cursor/mcp.json` itself (Cursor's CLI has
  no command for it): only as plain JSON, over the exact file it read, read back whole; a file with comments is left
  with the line to add. When it adds the server it allows the tools in the CLI (`Mcp(metacomputer:*)` in
  `cli-config.json`) and appends `metacomputer:*` to an MCP allowlist already in `~/.cursor/permissions.json` (it never
  makes one, which would replace the app's own); otherwise it says the one step in Cursor's settings. `--uninstall`
  takes out only what it added. The skills are the links in `~/.agents/skills`. The app alone counts once `~/.cursor` is
  there. `metacomputer agents check` checks Cursor's CLI in a throwaway home with a stand-in server. **Cursor's sessions
  now count as agent sessions** (the CLI, the app's processes, its agent host's daemon), so the commands only you run
  refuse in Cursor's terminals, which can give a command a terminal of its own; `cursor-agent acp`, `cursor-agent
  worker` and the app are shared processes to the vault. Inside Cursor's sandbox a `metacomputer` command stops at once
  (exit 77). Cursor ends each MCP tool call after 60 seconds, so the skill tells the agent to keep calls short. The
  repository is also a Cursor marketplace (`.cursor-plugin/marketplace.json`, `cursor-plugin/`). Not yet: `learn`
  doesn't read Cursor's sessions and `bench` doesn't run it (each says so); both wait for a check with a signed-in
  Cursor. For contributors: an agent's manifest can say what learn or bench doesn't support yet (`not_yet`), and a
  generic agent whose CLI has no add or remove command writes its entry itself (`add_entry`, `remove_entry`), or may be
  there without its CLI (`present`, and install.sh's `ag_FLAG_present`).

### Changed

- **The guest operating system's code lives in its own folder** ([guests/README.md](guests/README.md)), for
  contributors: `guests/ubuntu/` holds Ubuntu's manifest (its words, accounts, what the build checks, what it provides:
  recorder, input reset, fill reader, live view, guest firewall, marking; its reviewers), its payload (`provision/`,
  was `provisioning/guest/`), what a computer elsewhere gets besides (`remote/`, was `provisioning/remote/`), its build
  steps (the cloud image and APT keys fetched and verified, the VM's disk and cloud-init seed, how far the first boot
  got: was in `scripts/build-vm.sh` and `scripts/fetch-artifacts.sh`), the first-boot data a provider's VM is given (was
  in `lib/cloud/guest.py`), `metacomputer inspect`'s snapshot program (was `lib/guest_inspect.py`) and its page.
  `lib/guestkit/` keeps the framework, with the registry (one line per guest). Shared code no longer names the guest:
  it reads the manifests (bash through `lib/guestkit/guests.sh`, made by `scripts/gen-guests.py`, which also writes
  [docs/guests.md](docs/guests.md), `metacomputer help`'s lines for the default guest and `.github/CODEOWNERS`) and the
  hooks each folder brings, and a test fails on a line that names one (`tests/test_guests.py`). Adding a guest is its
  folder, one registry line and a line here. Nothing a user sees changes: what lands in a VM is byte for byte as it
  was, and every command, message, setting and file location is as it was, except that `build --help` for a computer
  elsewhere names the payload's new folders, and that a VM's recorded build no longer matches what a rebuild would use
  (`metacomputer version`, `update`), as after any release that changed the build.
- **Each browser's code and data live in its own folder** ([browsers/README.md](browsers/README.md)), for contributors:
  `browsers/<name>/` (`firefox`, `chrome`, `webkit` for GNOME Web) holds its manifest (its modes, the guards its
  windows get, human pacing, its profiles (never the user's own), how it's launched and known in the guest (app names,
  bounded mode's entry, window titles), learn's words, the `metacomputer web` commands it takes part in, its quirks, its
  reviewers), its part of `metacomputer web` where it differs (`browser.py`: how it's opened, read, photographed and
  closed: was in `lib/browser_tools.py`) and its page. `lib/browserkit/` keeps the framework, with the registry (one
  line per browser). The hub's Chrome guard and human pacing decide exactly as before, in `lib/mcp_hub.py`; only which
  windows each applies to and the browser's name in their messages now come from the manifests, and a manifest that
  fails its checks stops the hub from starting. Since a browser's folder has reviewers of its own, a security floor
  that's the framework's (`lib/browserkit/floor.py`) holds the least each manifest must give: the guards and pacing
  its windows get, its pinned app names and label, page mode, and the only bounded-mode entries it may name; a browser
  the floor doesn't name is refused. Bounded mode's apps, traces, learn's apps and `metacomputer browser`'s
  words read the manifests too. `scripts/gen-browsers.py` writes [docs/browsers.md](docs/browsers.md),
  `lib/browserkit/browsers.sh`, `metacomputer help`'s line for `browser` and `.github/CODEOWNERS`, and
  `tests/test_browsers.py` (a new no-VM suite) fails on shared code that names a browser. Adding a browser is its
  folder, one registry line and a line here. Nothing a user sees changes: every refusal, note, event, tool result,
  `metacomputer browser` and `web` output, setting and tool is as it was, word for word.
- **The Claude Code plugin's launcher moved from `plugin/bin/` to `plugin/scripts/metacomputer`**, so claude.ai and
  Cowork accept the plugin (they don't install one with a top-level `bin/`, and an organization's sync refuses it). It
  is no longer on Claude Code's Bash PATH while the plugin is on; nothing used it there (the skill runs
  `~/.local/bin/metacomputer` by its path), and the skill's setup line, `<skill>/../../scripts/metacomputer setup
  --yes`, names its new place. Run by hand, it's `~/.claude/plugins/cache/metacomputer/metacomputer/<version>/scripts/metacomputer
  setup`. agent-plugin/, the Agent Plugins package that Hermes Agent and OpenClaw install and gemini-extension.json
  runs, keeps its `bin/metacomputer`: it isn't a Claude plugin, and its manifest names that launcher.

### Security

- **The Claude desktop app is an agent session** ("Claude app", in `coding-agents/claude-code/recognition.json`): its
  main executable and its `disclaimer` helper (which starts an extension's server), by their path in `Claude.app` (its
  folder's name in any case, as macOS reads it), and each `Claude Helper` (which runs an extension's Node server in the
  app's own Node) in a folder of the app's own, in /Applications or ~/Applications.
  Until now no process of the desktop app counted as one, so a command run under it (through a terminal another
  extension gives the model, say) could pass as the person at their terminal; now commands only you run refuse under
  it, as under the other agents, and the vault asks under "the Claude desktop app, whose conversations share one
  process" (every chat there is one process, so none gets a session answer). Its Code tab's own `claude` stays Claude
  Code. The vault picks the tables up at its next build (`metacomputer update`, or `scripts/build-vault.sh`).

## [0.6.0] - 2026-11-26

### Added

- **Cloudflare Containers as a place for a computer** (`metacomputer vm create NAME --on cloudflare`,
  [docs/cloudflare.md](docs/cloudflare.md); `providers/cloudflare/`): an Ubuntu 24.04 container (x86_64, `standard-2`,
  `standard-3` or `standard-4`) with the same desktop, run by a small control Worker that metacomputer deploys into your
  own Cloudflare account through its API (no wrangler or Docker needed), one per computer, on workers.dev only: its
  Durable Object starts, stops and snapshots the container, carries SSH (a websocket piped to the container's sshd) and
  stops it when idle. `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` are needed for `vm create` and `vm delete`
  only; everything else uses the computer's own key, made on the Mac, held by `lib/remote.py` and a broker, and never
  sent (each request is signed with it, once: a request sent again is refused). A stop snapshots the disk and closes
  every program; Cloudflare keeps each snapshot 30 days after its last use and can't delete one (the Worker renews the
  ones the computer keeps, running or stopped, retrying a failed renewal and saying so in `status`; `vm delete` says
  which stay and until when; free during Cloudflare's beta). Cloudflare's own SSH is off; the desktop runs
  without capabilities (checked at every start). Egress is Cloudflare's, outside the VM: the internet without private
  ranges or the metadata service (checked live), nothing, or an allowlist of names through metacomputer's handler,
  which checks each request's Host and never follows a redirect (Cloudflare's TLS interception: that traffic is seen
  decrypted, which the docs say).

## [0.5.3] - 2026-11-25

### Added

- **Vercel Sandbox as a place for a computer** (`metacomputer vm create NAME --on vercel`, [docs/vercel.md](docs/vercel.md);
  `providers/vercel/`, the first provider built as a package from the start): a persistent Vercel sandbox (Ubuntu 26.04,
  x86_64, 2x4, 4x8 or 8x16) with the same desktop, made, started, stopped, snapshotted and deleted through Vercel's
  REST API with `VERCEL_TOKEN`, `VERCEL_TEAM_ID` and `VERCEL_PROJECT_ID`. SSH reaches it through Vercel's command API:
  a broker on the Mac (the only program besides `lib/remote.py` that holds the token: never ssh, the hub or the vault)
  runs a relay to the sandbox's own sshd for each connection, after checking the sandbox is still the computer's own.
  A stop snapshots the disk and closes every program (the boot script starts sshd and the desktop again at each start,
  and clears the locks the stop left); the session's timeout is the idle stop (`IDLE_STOP` past the last use, up to the
  plan's cap: 45 minutes on Hobby, which `vm create` and `start` say); checkpoints, `restore`, `baseline` and `reset`
  are Vercel snapshots (taking or restoring one restarts the computer), never expiring by themselves, and `vm delete`
  deletes every snapshot of it. Egress is Vercel's network policy, outside the VM: the internet without private,
  shared, link-local and reserved ranges (refused, checked live), nothing, or an allowlist of names. Vercel's agent
  port in the sandbox (tcp 23456, undocumented) is refused to every account but root by a rule the boot script puts back
  at each start. Shared code gained a provider-neutral `wake` hook in `lib/remote.py`, and `lib/provider_http.py` a
  kept-alive session and a streamed answer, under the same rules as its one call.

### Changed

- **Each coding agent's code lives in its own folder** ([coding-agents/README.md](coding-agents/README.md)), for
  contributors: `coding-agents/<name>/` (`claude-code`, `codex`, `openclaw`, `hermes`, `gemini`, `antigravity`) holds
  its manifest (its words, install options, what `learn` and `bench` do with it, its reviewers), its recognition tables
  (how its processes are told, read by `lib/owners.py` and compiled into the vault: one copy for both), its setup steps
  (was in `install.sh`, `lib/agents.py` and `lib/agent_setup.py`; Claude Code's `lib/claude_mcp.py` moved there too),
  its session reader for `learn` (was in `lib/transcripts.py` and `lib/session_dbs.py`), its bench launcher (was in
  `bench/bench.py`), its distribution files (what `scripts/sync-plugin.py` writes for it), Codex's sandbox check (was
  in `bin/metacomputer`), its page and its doc-claims rows. `lib/agentkit/` keeps the framework, with the registry (one
  line per agent). Shared code no longer names an agent: it reads the manifests (bash through
  `lib/agentkit/agents.sh`, made by `scripts/gen-agents.py`, which also writes [docs/agents.md](docs/agents.md) and
  `.github/CODEOWNERS`) and the hooks each folder brings, and a test fails on a line that names one. Adding an agent
  is its folder, one registry line and a line here. The folder is `coding-agents/`, not `agents/`: Gemini CLI loads
  the repository's root as its extension. Nothing a user sees changes: every command, option, message, setting, file
  location and package is as it was, except the `metacomputer learn` fix below.
- **Each kind of event sink's code lives in its own folder** ([sinks/README.md](sinks/README.md)), for contributors:
  `sinks/<kind>/` (`webhook`, `otlp`, `syslog`, `ntfy`) holds its manifest (its words and settings, what it carries,
  its reviewers, and the format the vault's audit sinks send alike), its code (its URL's rules, its format and how it's
  delivered: was in `lib/events.py`), its page and its cases. `lib/sinkkit/` keeps the framework, with the registry (one
  line per kind); the delivery loop, backlogs, limits, cleaning and commands stay in `lib/events.py`, which no longer
  names a kind. The vault's audit sinks read what they share with the event stream (the kinds, the formats' constants,
  the signature header, the header names) from the same manifests, compiled in by `scripts/build-vault.sh`, and the
  rules both sides implement are checked against the same cases, with the differences the vault keeps declared.
  `scripts/gen-sinks.py` writes [docs/sinks.md](docs/sinks.md), `metacomputer help`'s line for the event stream and
  `.github/CODEOWNERS`, and a test fails on shared code that names a kind. Adding a kind (Discord, Teams, PagerDuty)
  is its folder, one registry line and a line here. Nothing a user sees changes: every event, wire format, header,
  retry, setting, message and file is as it was.

### Fixed

- **The vault's OTLP audit sinks post to the right path when their URL has a query:** `/v1/logs` went after the query
  (`https://c.example/x?q=1` posted to `/x?q=1/v1/logs`, and a `#fragment` swallowed it), so the collector was asked
  for another path. It now goes on the URL's path, before the query, as the event stream puts it, and a fragment is
  never sent. Every trailing `/` is dropped first, where one was: a URL ending `/x//` now posts to `/x/v1/logs`, not
  `/x//v1/logs`.
- **The vault's ntfy audit sinks keep the URL's query** (`?auth=`, ntfy's access token), as the event stream's do: it
  was dropped, so a topic that needs it refused every message. `audit-sink list` masks it like the topic, and it's
  never shown or logged.
- **`secrets audit-sink add` checks a URL as `events sink add` does:** it refuses a `#fragment`, a port outside 1-65535
  and a syslog URL with a path or a query, and takes plain http to `[::1]` (this Mac's IPv6 loopback), which it
  refused. Such a port was worse than a typo: macOS's networking wraps it (70000 reaches port 4464), a syslog sink's
  stopped the process sending to it, the unlock process included, and one past 2^63 read as no port at all, so it
  went to the default port (syslog's 6514, https's 443). A sink an earlier version saved with one is
  now never sent to: `audit-sink list`, `audit-sink test` and the unlock terminal say why and to remove it and add it
  again (a required one goes on refusing uses until then, as one that can't be reached does). One saved with a
  `#fragment` (never sent) or a syslog URL's path or query (never used) goes on working.
- **An OTLP collector's answer that can't be read is an error reply**, in the vault's audit sinks and in the event
  stream: a partial success whose count of rejected records isn't a whole number (`true`, `2.7`, `-1`, `"x"`, `"+3"`,
  `1e999`, 5,000 digits), a body that isn't JSON or isn't an object, and a `partialSuccess` that isn't an object.
  The batch is sent again, and a required audit sink doesn't count it as accepting the record. An empty body (OTLP's
  empty response), only whitespace, or no or a null `partialSuccess` is a full success, as before. The vault read
  `true` and `2.7` as 1 and 2, and `-1`, `false`, `0.5`, `"x"` and any answer Foundation couldn't parse (`1e999`) as
  none rejected, which let a use that needs a required sink go ahead; the event stream read all of these as none
  rejected (`"+3"` as 3), counting the batch as delivered.
- **A new event sink's header values are hidden at once in long-running processes:** the hub and the bridges kept
  their list of values to hide from events for 30 s, so for up to 30 s after `events sink add` a new sink's header
  value could appear in an event they sent. They now read the list again whenever `events.json` changes.
- **`metacomputer learn`**: when reading one agent's sessions fails with an error the reader doesn't expect, the other
  agents' sessions are still read, and the report's note names the agent whose weren't (`note: OpenClaw: its sessions
  weren't read (TypeError)`). Before, such an error in OpenClaw's or Hermes Agent's reader left both agents' sessions
  out of the report, and one while another agent's session files were listed ended the report.
- **Inside macOS's sandbox** (an agent session run under `sandbox-exec`): `/bin/ps` is setuid, and the sandbox runs no
  setuid program, so everything that asked it failed there: `metacomputer sh` and every session claim ("Operation not
  permitted: '/bin/ps'"), the gateway check in `status` (READY ✗), and the checks on the event watcher, the storage
  watcher, the network allowlist's timer and the hub. Where ps can't start, metacomputer now reads the same facts
  from the kernel (`lib/procinfo.py`: the processes, their parents, start times, names and command lines, as ps prints
  them); ps is still asked first everywhere else. A process whose name the kernel can't give exactly as ps would
  (another account's, or one beyond ASCII) counts as an unidentified agent session, as when ps can't be read. Every
  field is escaped as ps escapes it (such a process's own short name too, whatever bytes it holds), so a name with a
  newline can't add a row, and a process table that lists a pid twice is refused as can't tell.
- **"The virtual computer is off" when the VM runner couldn't look:** the runner reports a VM as stopped when it can't
  find or signal the VM's process (as in a sandbox). While this VM's own run process is still there, metacomputer now
  says it can't tell (`status` shows `unknown`) instead of off, and `start` doesn't start it a second time. Nor is it
  taken for stopped by what deletes, copies or replaces it, or lets its gateway and storage go: `reset`, `restore`,
  `checkpoint`, `baseline`, `stop`, `build --replace` and `vm delete` (`--force` too) refuse, saying it can't tell,
  before anything is changed. A VM that is stopped is reported as before.
- **bench: the `--pass-env` variables (a model key) stay the sessions':** `reset` and `start`, run by bench, got bench's
  whole environment, so the VM runner, the network gateway and the hub they leave running kept the key after the run.
  metacomputer's own commands that bench runs now go without those variables, and so do every session's
  `metacomputer` and `mcomp` commands and its MCP server, whichever the agent (Claude Code's and Codex's, which keep
  your environment, included): launchers in the work folder that drop them, the only metacomputer commands the
  session's approvals allow. The agent itself still gets them.
- **bench, OpenClaw:** input tokens include the cached prompt tokens OpenClaw reports apart (`cacheRead`,
  `cacheWrite`); they were left out, which understated input by orders of magnitude.
- **bench, Hermes Agent:** the gateway a session starts is stopped even where Hermes's own `gateway stop` can't find
  it (it looks with `ps`), so it no longer outlives the session and writes into the home bench has deleted. It's told by
  its executable, `-m hermes_cli.main` and `gateway run` in their places and the session's `HERMES_HOME`, and checked
  to be the same process (pid and start time) before each signal. Where
  Hermes can't run git, run.json's version is the release tag of its checkout's HEAD (read from the checkout's
  files), or `unknown`, not "vunknown".
- **bench's metrics:** a `metacomputer` command run through a variable holding its path (`M=.../metacomputer; $M call
  ...`, as Hermes Agent's sessions do), by a quoted path, after `--vm` or `env -i`, or under `sh`, `bash` or `zsh`
  with `-c` among other short options (`bash -lc`, `zsh -ic`) counts as a CLI call, not as other Bash (most of Hermes
  Agent's calls were counted as other Bash); whatever the earlier pattern counted still counts.
- **Docs:** [docs/openclaw.md](docs/openclaw.md) gives OpenClaw 2026.11.x's Node.js requirement (24.16 or a later 24,
  or 26.1 or later); [docs/hermes.md](docs/hermes.md) says Hermes Agent 0.23.x can't be installed from PyPI or with pip,
  and how a benchmark run installed it (the release tag from GitHub and `uv sync --frozen`).

### Security

- **A manifest in a contributor's folder holds values, nothing more** (`sinks/`, `providers/`, `coding-agents/`): every
  value a manifest puts in a generated file (`metacomputer help`'s line in bin/metacomputer, `lib/cloud/providers.sh`,
  `lib/agentkit/agents.sh`, the Swift the vault's build compiles in, `.github/CODEOWNERS`, the docs), a URL or a header
  is checked against a whitelist of its own before anything is made from it, and is written quoted or escaped for
  where it lands (`lib/gensafe.py`). `scripts/gen-sinks.py`, `gen-providers.py`, `gen-agents.py` and
  `scripts/build-vault.sh` refuse a manifest that fails, naming its folder and field. Without it, a sink's manifest
  could have sent the vault's audit records and headers to another host (an OTLP path such as `@host/v1/logs`), added
  a command to bin/metacomputer (a line break in its help text) or stopped the vault (a syslog port over 65535); no
  release had the sinks' manifests.

## [0.5.2] - 2026-11-25

### Changed

- **Each provider's code lives in its own folder** ([providers/README.md](providers/README.md)), for contributors:
  `providers/<name>/` (`oci`, `sprites`, `hetzner`, `digitalocean`, `vultr`) holds its adapter (was
  `lib/cloud/<name>.py`), its manifest (capabilities, and what the command line needs: credentials, options, its
  transport, its words, its reviewers), its settings, its page, its doc-claims rows and the hooks for what it does its
  own way (Fly Sprites': `remote.py`, `cli.sh`, `build.sh`, its facade `cli.py`, was `lib/spritecli.py`, and `guest/`,
  was `provisioning/sprite/`). `lib/cloud/` keeps the framework, with the registry (one line per provider).
  Shared code no longer names a provider: it reads the manifests (bash through `lib/cloud/providers.sh`, made by
  `scripts/gen-providers.py`, which also writes [docs/providers.md](docs/providers.md) and `.github/CODEOWNERS`), and
  a test fails on a line that names one. Adding a provider is its folder, one registry line and a line here. Nothing a
  user sees changes: every command, option, message, setting and file location is as it was.

### Fixed

- **`metacomputer update` on a checkout past the newest release** (main pulled after it) said the release "isn't ahead
  of this checkout" and pointed at `--allow-downgrade`, which main then refuses anyway. It now says there's nothing
  newer to update to yet and exits 0 (`--check --json`: `up_to_date`, `past_latest`); a checkout with commits of its
  own after the release is the owner's to update; and going back on main says how (check out the tag, then
  `./install.sh --allow-downgrade`). A detached checkout still goes back to the release with `--allow-downgrade`.
- **Settings files: four gaps in how they're read and written.** A control character other than a tab (a NUL, where
  macOS's bash stops reading a file without a word, so the settings after it don't count) now refuses, like any
  other line that isn't a plain assignment. So does a `$NAME` followed directly by a character that isn't ASCII
  (`"$LAB_ROOT–runs"`): in a UTF-8 locale macOS's bash 3.2 takes that character's first byte as part of the name, in
  the C locale it doesn't (`"${LAB_ROOT}–runs"` reads as before). A line with many `$NAME` references that isn't an
  assignment is refused at once (it could take minutes, holding the command up). And `vm create` writes a copied
  value with a `'` in it as bash 3.2 reads it back: it wrote `'it\'\\'\'s'`, so the new file was refused and removed.
- **Storage lock files that are there but aren't usable are no longer read as none.** A holder record holding JSON
  `null` was read as no record, so a start, a reservation or a delete went ahead as if nothing held that volume or
  folder (a list or a string already refused; `null` now does too). A disk's lock file (`NAME.img.lock`) has to name
  the computer that has the disk: `{}` or an empty host refused nothing, and now refuses (and a start never writes one
  without a host). A record or lock file larger than 1 MiB refuses, where only its first MiB was read. Each refuses
  as an unreadable record does, naming the file, with nothing changed; `volume list` still only shows.
- **A build no longer fails on a page of unrelated apt errors when Mozilla's package list doesn't arrive.** Firefox
  comes from Mozilla's repository; when apt had no usable index from it, its candidate was Ubuntu's firefox, a snap
  installer this VM refuses, and the install failed (found on a Fly Sprite: one build in three). The setup now checks
  that Firefox's candidate is Mozilla's after fetching the lists, fetches them once more if it isn't, and otherwise
  stops before installing anything, saying what's wrong and to try again (also when that second fetch fails; and
  apt is read in the C locale, so a server set to another language passes the check too).

## [0.5.1] - 2026-11-24

### Added

- **Antigravity CLI** ([docs/antigravity.md](docs/antigravity.md)), Google's successor to Gemini CLI for free and Google AI Pro/Ultra users (`agy`): the install sets metacomputer up for it as for the other agents: the MCP server `metacomputer` (`~/.local/bin/metacomputer mcp-lazy`) added with its own `agy mcp add` to `~/.gemini/config/mcp_config.json` (read the way Antigravity CLI reads it, comments and trailing commas included, first and again right before the add; only metacomputer's own entry is ever changed or removed), a 600 s `timeoutSeconds` in that entry (its CLI has no option for one: written only into metacomputer's own entry, one you set stays, and only over the exact file that was read), metacomputer's own permission rule, `mcp(metacomputer/*)`, in its settings.json's `permissions.allow` when the run adds the server (as Gemini CLI's server gets `trust`; Antigravity CLI otherwise asks before every tool call: only that exact rule is ever added or taken out, only in a plain-JSON file, which is replaced only while it's what was read; a file with comments is left with the line to add, an `ask` or `deny` rule of yours wins, a rule you take out stays out, and `--uninstall` takes it out once metacomputer's server is gone, only when the install noted that it added it; a settings file that is a link is never replaced), and the skills in `~/.gemini/antigravity-cli/skills`. `--antigravity`, `--no-antigravity`, `--only-antigravity` (`get.sh` and the plugin's `setup` pass `--no-antigravity` on); `metacomputer agents` reports it; its processes (`agy`, or `antigravity` as Google's release and Homebrew's cask name it, by the executable's realpath), and the Antigravity app's and IDE's (an executable in an Antigravity app bundle's `Contents/MacOS`, or its language server in a folder of Antigravity's own), are agent sessions for the one-controller rule, the vault, handoffs and an agent session's computer, in `lib/owners.py` and the vault alike (shared cases), and `agy acp`, `agy remote-control` and the Antigravity app, which serve several conversations from one process, get no session answers from the vault (the commands only you run refuse under all of them, the app's and IDE's own terminals included); `metacomputer learn` reads its conversations' transcripts. The skill puts its rules, handoffs and safety check within the first 24,000 bytes, the part of a skill Antigravity CLI loads (a test keeps them there), with the driving guidance and references after them, and tells Antigravity CLI to read the whole file. Checked with Antigravity CLI 1.5.15 in a throwaway home with no Google account and a stand-in for its model API; a real model, its `auto` mode's sandbox, `agy acp`/`remote-control` and the Antigravity app weren't.
- **A Codex plugin marketplace** ([docs/codex.md](docs/codex.md#codexs-plugin-marketplace)): `codex plugin marketplace add metavert-io/metacomputer`, then `codex plugin add metacomputer@metacomputer`, installs the same `plugin/` folder Claude Code does, with a manifest of Codex's own (`plugin/.codex-plugin/plugin.json`, written by `scripts/sync-plugin.py` with `.agents/plugins/marketplace.json`) that gives Codex all three skills (`metacomputer`, `cua-driver`, `learn`; through Claude Code's manifest alone it took only `cua-driver`). The plugin's launcher, in Codex's plugin cache, hands over to the installed metacomputer and, with none, runs only its own copy's `get.sh` for `setup`, as in Claude Code's plugin folder.
- **A package for OpenAI's plugin directory** ([docs/codex.md](docs/codex.md#openais-plugin-directory)): `scripts/build-openai-plugin.py` builds a ZIP from the same files as the plugin: the three skills, the icon, the license and notices, and a manifest with the release's version, `requires_local_executor: true` (Desktop only) and the listing's website, support, privacy policy and terms of service URLs; no MCP server, launcher or script. `--check` checks it against the directory's documented rules. Its sources are regular files only: a linked skill folder, icon, license or notices stops the build, and `scripts/sync-plugin.py --check` now refuses any link in `plugin/`, `agent-plugin/` or `.agents/`. It builds the file only: nothing is uploaded or submitted.
- **`metacomputer learn` reads OpenClaw's and Hermes Agent's sessions** ([docs/learn.md](docs/learn.md#what-report-reads)): from their SQLite databases (OpenClaw: `openclaw-agent.sqlite` of every agent in `~/.openclaw`, each `~/.openclaw-<profile>` and `$OPENCLAW_STATE_DIR`; Hermes Agent: `state.db` in its home and each profile), with the same rules as the others (only classes, counts, tool names and app names from a fixed list), counting the calls their tool search makes for the model (`dispatch_action`, `tool_call`) as the tool they name, and their shells (`exec`, `terminal`) as shell commands. A database is read without the agent and without a write or a lock: into memory, as it was at its last commit, with the commits still in its write-ahead log applied (where a running Hermes gateway keeps its newest sessions), or, when it's too large for that, opened in place read-only (`immutable`, through the descriptor it checked) with a note. Only your own files are read, with no link followed below the agent's own folder; SQLite's temporary data stays in memory; each database gets two minutes, inside its queries too, and at most its 2,000 newest sessions. OpenClaw's compressed entries need Python 3.14 or later; with an older Python the report counts them. A layout it doesn't know is a note, never the report's end.
- **Hand the computer back from the Mac's screen** (`HANDBACK_PANEL`, `on` by default; SECURITY.md, "Handing the
  computer to you"): while a handoff is open, a small floating panel at the top right of the Mac's screen has **Hand
  back to Claude** (the same as `metacomputer handoff done`) and **Call it off** (`cancel`), so working in the live view
  no longer means going back to a terminal. It floats above Screen Sharing (on every Space, beside a full-screen one)
  without taking its keyboard, and goes when the handoff ends; `metacomputer view --open` brings it up during one too.
  It names the VM and where it is, and panels for different VMs take places of their own inside the screen's visible
  area (down the right-hand side, then a column to the left); with every place taken, a new one waits for one to come
  free rather than cover it, and when no place can be reserved at all (its folder, or a slot's file, can't be used)
  none is shown (the waiting command says to use
  your terminal), so a click can't release the wrong one. Only a click in it answers it: nothing in the VM can reach a Mac window, an agent's
  commands act only in the VM, and its helper runs Apple's `/usr/bin/osascript` by its absolute path with a fixed
  script (`lib/handback_panel.js`) and arguments checked on both sides, so no variable or file picks what runs or what
  it answers. An agent session's `handoff done` is still
  refused. Not over SSH or without your screen session (the dialog's rules); `HANDBACK_PANEL=off` turns it off. A
  control inside the VM was considered and not built: anything running there (or an agent's `sh --read-only`, `put`,
  `ssh` or VNC client) could click it or fake its signal, since the live view's own input reaches the VM as the same
  XTest events.
- **`metacomputer call TOOL -`** reads the tool's arguments from stdin, so text with quotes goes in a quoted heredoc
  (`metacomputer call TOOL - <<'JSON'`) exactly. In a single-quoted shell argument the shell takes each `'` as a quote
  and drops it before metacomputer runs: on 2026-11-22 a policy typed into Firefox that way lost all 20 of its
  apostrophes and the call still succeeded (the hub received 471 characters of 491; neither the driver nor Firefox
  dropped anything). More than one argument after `TOOL` (a JSON argument the shell split) is now refused, nothing sent.
  The skill says to use stdin for such text.
- Tests: `tests/test_input_vm.py` (a test VM): a string with `'` `"` `` ` `` `~` `$` `\` and non-ASCII typed into
  Mousepad (foreground and background) and a Firefox textarea comes back exactly; after Claude drove Firefox in human
  mode and Chrome in page mode, the user's clicks and keys sent through the live view (a VNC client on the Mac,
  `tests/vncuser.py`) reach a modal dialog, a cross-origin iframe's dialog and a cookie banner in both; `K` keeps
  page-mode Chrome through a 6-minute handoff. `test_hub.py` (`call -`, split JSON, options after `TOOL`, the browser
  keeper), `test_handoff.py` (the pending reset, the panel, its places on screens down to 320x240 and VM names by the
  naming rule, `done` and `cancel` by who runs them, the commands held during a handoff, the recorder's checks, `get`
  with a file name like an option), `test_session_guard.py` (`handoff wait`, `scripts/build-vm.sh` run on its own),
  `test_install.py` (`_vnc-install`, `_vnc-push` at your own terminal; `scripts/build-vm.sh --replace` held) and
  `test_remote.py` (a remote `build` and `scripts/remote-build.sh` held).

### Changed

- **`/metacomputer:learn` is a skill now** (`learn` in the plugin), with the same steps, so Codex's plugin has it too (`$metacomputer:learn`); Claude Code still runs it as `/metacomputer:learn`. The plugin's `commands/` folder is gone.
- **The skills speak of "the agent"** where they meant any agent (what it is, the browser modes, notification texts, the vault's questions); what is Claude Code's alone (ToolSearch, `/mcp`, Claude Code inside the VM) still says so. With no launcher next to the skills (the OpenAI package), the skill gives the install line to run in Terminal.
- **`metacomputer sh`'s action-log records keep keyed hashes, not plain SHA-256** (`ACTION_LOG=on`): the script's, each output stream's and the VM's diagnostics' hash is now an HMAC-SHA256 of the text's SHA-256 under the per-install secret beside the log's signing key (`action-log.results-hmac`, 0600, the one the hub's result fingerprints already use), as `script_hmac` and `hmac` instead of `script_sha256` and `sha256`. A plain hash of a short output (a code, a number) could be found from the log by trying every candidate; with the key and the text you can still check one (docs/shell.md). A run whose results key can't be read or made is refused like one whose log can't be opened, and an output that comes back whole must match the SHA-256 the VM gave for it. `sh --json` still gives the caller each stream's SHA-256.
- **No text of the VM's is kept from the hub's input reset's stderr or the direct client's**: the hub's reset (`metacomputer ssh ops input-reset`, where SSH and the guest's command write) put up to 200 characters of it in the note the client got, and `lib/mcp_client.py` (the transport tests' direct client) kept a 64 KB tail of it and up to 1 MB in its log. Both now keep it as the hub keeps the driver's (`lib/wirelimits.py` StderrCounter): how many lines of which fixed classes, metacomputer's own refusals in its own words, never a line. New classes name the guest's driver gate's refusals (bounded sessions only, a manifest that doesn't match its hash, ...).
- **Commands refuse what they wouldn't use, before doing anything**: an option they don't have, a second value for an option that takes one (the vault's options that take a list, like `--site` and `--fill`, still repeat), a word beyond their arguments, an abbreviated option (`--jso`), and a request for usage that isn't exactly `-h` or `--help` (`--help=x`, `-hx`, `--hel`) are usage errors (`put` takes a file whose name starts with `-` as `./-name`: `put --to=x f` took `--to=x` for a file to copy). Before, some were ignored and the command went on: `checkpoint --delete keep --delete --help --yes` deleted `keep`. A second value used to win over the first; `secrets bind`'s own defaults now give way to an option you pass instead of being repeated. So is a request for usage given as an option's value or as a word nothing reads (`secrets rule remove ID --site --help` removed the rule), and `--vm` or `--on` given twice or with an option for its value (`--vm --help --vm NAME reset --yes` reset the VM). The vault checks each command line against what its form declares (vault/ArgSpecs.swift): an option of another of its subcommands, or a word too many (`secrets revoke --all ID ID` revoked the first), is refused, and so are options a command never read (`--json` on `fill`, `pay`, `settle`, `shop-complete` and `shop-card`, `--replace` on `session load`) and mixes where one part went unread (`fill --request ID --human` with `--selector`, `audit --head` with `--tail`, `wba directory --days` without `--headers`). A flag given twice is refused too, and so is a value that starts with `-` where no value can, a request for usage above all (`sh --file --help` is a usage error now; `call --session --help TOOL` ran TOOL in a session named --help; a session name starts with a letter, a digit or `_`). The same rules hold for every program in the repository: scripts/ (scripts/strictargs.sh: `safe-rmtree.sh PATH --help` deleted PATH, `build-vault.sh --out --help --out DIR` built into DIR), the Python helpers (lib/strictargs.py: `each --timeout-typo=10 VM -- reset --yes` ran the reset), install.sh, get.sh, the plugin's launcher and the programs the VM runs (`metacomputer-admin`, `input-reset --help` removed the input devices, `metacomputer claude stop`'s helper in the VM stopped the session for `stop s1 --help` or an extra word), the SDK's `probe`, `tools` and `describe` (`mcomp_sdk.py probe --help` reached the hub), `lib/update.py`'s internal steps (`_record-build DIR --help` wrote DIR/vm-build.json) and `tools/qcow2raw` (`qcow2raw IMAGE --help` wrote a file named `--help`); `secrets set --header` takes one header. An option's value that starts with `-` is refused written either way (`--out=--bogus` as `--out --bogus`; the vault's too, but ssh's own arguments in `--tunnel-arg`), while what follows a `--` a program passes on stays that program's. The vault's part takes effect once it's rebuilt (install.sh, which `metacomputer update` runs, rebuilds it when its source changed; or `scripts/build-vault.sh`).
- **More of an agent's ways into the VM wait while you have it** (a handoff). `metacomputer put`, `ssh` (any role),
  `rename`, `task start`, `browser profiles --new|--delete`, `security apply`, `record start|stop`, `build --replace`
  (and a computer elsewhere's `build`) and `volume sync` reached the guest outside the hub and the shell channel and
  went ahead during a handoff; they now refuse (exit 4) under the dispatch lock like the other acting commands, except
  at your own terminal (`ssh` keeps the lock until its connection ends: OpenSSH closes what it inherits, so a helper
  of the command's, started first, keeps it until ssh's pid exits, with every other descriptor closed, and says so
  only once it's set up, or the command refuses; ssh is still exec'd, so its signals, `~^Z` and exit status are its
  own). `handoff wait` in a shell bound to a session counts as acting there (it can end in an input
  reset). `scripts/build-vm.sh` (every build, a fresh one too: it sets the guest up, finalizes it and stops it) and
  `scripts/remote-build.sh` run on their own check the same (the session guard, then the handoff, held to the end)
  before anything is stopped, deleted or written. The internal commands that write to the
  guest run only from metacomputer itself: `_vnc-install` only from a build (or at your own terminal), `_vnc-push` only
  at your own terminal. `sh --read-only` from an agent session refuses too during a handoff:
  it runs as the desktop user and nothing kept it off the desktop (it could set `DISPLAY` and click); yours at your
  own terminal still runs (your terminal on stdin, or on stderr when the script comes on stdin, as in
  `sh --read-only - <<'SCRIPT'`), and reads that can't act stay (`inspect`, `get`, `shot`, the desktop tools' reads). A
  `HANDOFF_HELD=1` in the environment no longer skips every handoff check. What's left is in SECURITY.md: an agent's
  own VNC client to the live view, and programs already running in the VM.
- **The programs that change a computer by themselves wait while you have it**, run as `metacomputer` and our scripts
  run them, or by hand with their own settings. `lib/remote.py` (`exec`, `create`, `wake`, `sleep`, `delete`, `abort`,
  `checkpoint create|restore|delete`, `allow`, `egress --set`, `resolvers`), `lib/storage.py` (`kill-vm`, `volume sync`,
  `attach`, `prepare`, `started`, `release`, `checkpoint save|restore|delete`, the folder watcher), `lib/netpolicy.py`
  (`allow`, `remove`, `clear`, `render`), `lib/guest_put.py` and `lib/recording.py save` went ahead during a handoff
  when run by themselves; so did `metacomputer start`, `checkpoint NAME` and `checkpoint --delete` on this Mac, `net
  allow|remove|clear` and `vm delete --force`. Each now stops with exit 4 (the same words as the other commands) right
  after its command line, before anything is called or written, and holds the dispatch lock to the end
  (`lib/handoff_gate.py`; the recorder's stream until it's up, and the watcher, which runs as long as its VM, looks once
  when it starts and then closes every descriptor it has on that lock). It looks at the computer its own settings and
  transport name: its name and run folder (one computer's; a storage command for another VM looked at the main VM's
  handoff when no run folder was given), or the computer whose SSH folder its transport names (`put`, `attach`, the
  recorder); a transport that names none of this checkout's computers is checked at the run folder it's given. The
  computers are this checkout's main one, its config/vms/ ones and the one an `MCOMP_CONFIG` file chooses (as
  scripts/lib.sh chooses it), their settings read without running them, from plain assignments only: `NAME=value`,
  `NAME="value"` and `NAME='value'` lines, optionally after `export` and with a comment after. Anything else refuses:
  any other line anywhere in a settings file (a command, control flow, a line continued or chained), a value with
  anything else in it, and an assignment to `HOME` or `LAB_ROOT`; so do names that disagree and settings that can't
  be read. Some changes reach several computers and wait for each that can be told: `volume
  sync` for every computer the holder records show with the volume, or a folder inside or around its copy, attached
  (records that can't be read, or whose process can't be told alive or gone, refuse; read again under the sync's own
  lock before each exchange, and one that attached meanwhile stops it, though not one that attaches during the last
  exchange), `volume delete` for every computer of this checkout's whose checkpoints keep it, and Oracle Cloud's
  `cloud setup` and creates (they rewrite the network its computers share) for every computer of this checkout's
  there. At your own terminal, or under the hold of
  the command that runs it, it goes ahead: a descriptor on that very lock file (6 from `metacomputer`, 5 from our
  scripts; a command run under one keeps it) that has taken the lock (the kernel's own record of it, which can't tell a
  past lock from a current one; never an environment variable); a recorder's `--hold-fd` is checked the same way, never
  taken on its number. With `MCP_HUB=off` and `DRIVER_MODE=bounded`, `metacomputer mcp` writes the driver's manifest to
  the guest only when it isn't there yet, and that write waits during a handoff too (so such a first connection does).
  `lib/remote.py cloud teardown` and `--forget` run by themselves need your own terminal, as `metacomputer cloud` does.
  `stop` of your own server (it ends this Mac's hub, which keeps your browser alive during a handoff) waits too, and the
  lifecycle commands that refused during a handoff with exit 1 now exit 4; with `--override` they hold the lock to the
  end, so what they run goes ahead under it. Not covered (the same-account limit, SECURITY.md): a helper given another
  computer's run folder with a hand-written transport, a handed-on descriptor that locked and let go, the vault's own
  CLI run directly (`metacomputer secrets fill` and the hub's fills wait), and the S3 sync of a computer's own start and
  stop, which waits for that computer only. `tests/acting.py` sorts every program and subcommand by what it does to a
  computer, and `tests/test_acting.py` (no VM) runs each line of what's sorted as acting while a handoff is open, at
  your terminal, under a hold on descriptor 6 or 5 and with an unlocked descriptor; what's sorted as acting only through
  others, per call (hub, relay, shell channel) or not at all isn't run there. A new program or subcommand fails it until
  it's sorted. On Fly Sprites, `metacomputer logs` shows no service logs while a handoff is open (they're read through
  `lib/remote.py exec`, which now waits).
- **The Hand back panel counts only an exact answer** from an osascript that exits 0: one that's killed or fails, or
  prints anything else around or instead of its answer, leaves the handoff open.
- **`metacomputer handoff done` needs your own terminal**, whatever runs it: a process without a terminal of yours (a
  script, or an agent host the agent check doesn't know by name) is refused, nothing changed. The other ways to say
  you're done stay: Enter where `metacomputer handoff` waits at a terminal, and the panel's Hand back to Claude.
  `handoff cancel` without your terminal comes only from the agent session that opened that handoff (its process,
  by pid and start time, both read: a start time that can't be read, or a handoff opened by an earlier version, which
  kept none, doesn't count): not another session, a process no agent check knows (an unknown agent host, a detached
  worker), or anything when it can't tell; you can call off any at your terminal or with the panel.
- **The guide says what to do when a site's button ignores your click in the live view** (docs/guide.md, "When Claude
  needs you"). The one seen on 2026-11-22 ran on 0.4.5, where `input-reset` refused while a handoff was open, so the
  driver's devices stayed (a check right after counted one). With them removed (0.4.6 and later), your clicks and keys
  reach a page's modal dialog, a cross-origin iframe and a cookie banner, in Firefox and in page-mode Chrome (checked
  on a test VM, `tests/test_input_vm.py`). A single button that doesn't respond while the rest of the page does is the
  site's doing (some refuse an automated browser's session): do that step in your own browser.

### Fixed

- **A hub started before an update no longer keeps Claude paused after a handoff ends.** A hub on older code read a
  handoff record with a reason it didn't know (`--why payment`, added in 0.5.0) or a newer agent's name as a record
  that can't be read, which counts as open for up to 2 hours, so Claude's actions stayed refused after `handoff done`
  until `metacomputer hub stop`. Now a handoff opened while this VM's hub runs other code than the checkout (its
  `hub.pid` records which), or when that can't be told, is written in the form every version reads (the reason `captcha`, `login`, `2fa` or
  `other`, no agent name) and says so, with `metacomputer hub stop --if-idle` to restart the hub on the current code;
  a reason or agent name this version doesn't know (a newer version's) reads as `other` and none, with the record's
  own state, so this doesn't happen again; and `metacomputer who` says when the hub runs older code
  (`who --json`: `hub_older_code`).
- **The session guard failed open.** When its check (`lib/sessionvm.py`) crashed, ended with a status it doesn't
  give, or wasn't there to run (missing or unreadable: Python's exit 2 read as the check's own "couldn't tell"),
  `metacomputer` and the build scripts went on, possibly on another computer than the agent session's. They now
  refuse, saying the check wasn't made (name the computer with `--vm NAME` to be sure).
- **`--help` and `-h` print the usage and do nothing else, wherever they're typed**: `metacomputer --vm NAME build --help` started a real build, and other commands reached the VM, its runner, SSH or the vault before reading their arguments. Now any command with `--help` or `-h` after it, its subcommand or its arguments (before a `--`) prints its usage and exits 0 before anything runs: no settings are read, nothing is called and nothing is written (`ssh ROLE CMD` leaves them to the guest's command). Right after an option that takes a value it's that value, as before (`sh --file --help`), and a command's own usage text is asked for with fixed words only, never the rest of what was typed (so `handoff --transport 1 --help cancel` can't cancel a handoff). The scripts a person runs (`scripts/build-vm.sh`, `remote-build.sh`, `fetch-artifacts.sh`, `build-tools.sh`, `safe-rmtree.sh`, `check-public.sh`, `sync-plugin.py`, ...) print their usage too, and `lib/guest_import.py` and `lib/mcp_relay.py` no longer make a folder named `--help` or the action log's key. The plugins' launchers with nothing set up answer `--help` and `-h` with their usage (exit 0) instead of the setup message. `tests/test_help.py` runs every command and subcommand that way, and every program in the repository with the command lines its callers give it (each must be taken) and every misuse its own declaration implies.
- **`metacomputer view --tunnel` returns once the tunnel is up when a program reads its output**: `ssh -f` kept the caller's pipes open, so an agent's tool call or a script waited about 20 s, until the tunnel closed. What SSH says goes to a private log (`tunnel/view-tunnel.log` in the computer's log folder, 0600 in a 0700 folder; a link there is refused) and is shown once it connects, escaped as before (at most half a second of it is read first, so SSH printing without end can't hold the command up; the rest is drained after); the log keeps at most 1 MB, the line saying the rest was left out included, however much the VM's end makes SSH print. At a terminal nothing changes, and on Fly Sprites the tunnel's ssh still stays in the foreground for its tunnel program.
- **Oracle Cloud: a computer's network security group is its build's own**: each build makes a new group, tagged with the computer and the build's operation, and journals it from the create's answer before anything configures it (its first rules are written only after it's read again, still tagged for this computer and operation); it never reuses or changes a group found by name (another Mac's computer of the same name, an earlier try's). `net egress`, `vm delete` and a failed build's clean-up act only on the groups the computer's record names, each read by its id and still tagged for this computer and that operation. A group an earlier version made carries no operation, so `net egress` refuses to change it (delete the computer and make it again); `cloud teardown` never deletes a group no record on this Mac names, and says to remove it in Oracle's console; one another Mac makes after teardown looked stops the network's deletion too, with nothing deleted.
- **`metacomputer net egress`, `allow`, `remove` and `clear` on a computer elsewhere read `--override`**: it was accepted and never looked at, so the command still refused while another session was using the computer. Now it goes ahead, as `start --override` does; on this Mac's computers the allowlist doesn't check who's using it, and `--override` there is a usage error.
- **A handoff opened while one of Claude's actions was still running left Chrome deaf to your keyboard for the whole
  handoff.** Opening it leaves the driver's virtual input devices in that case (removing them could cut the action
  off), and nothing removed them later, so page-mode Chrome ignored the live view's keys (clicks still worked) until
  you ran `metacomputer input-reset` yourself. Now the command that waits for the handoff (`handoff`, or `handoff
  wait`) removes them as soon as nothing of Claude's runs in the driver any more, the way every reset is made, and
  says so.
- **A page-mode Chrome closed under you about 5 minutes into a handoff.** Cua Driver ends a driver session after 5
  minutes without a call in it, and a browser `browser_prepare` launched closes with it; Claude's calls are paused
  during a handoff, so the browser you were working in went away. While a handoff is open, the hub now reads in that
  session (`list_windows`, never input) every minute, looking at the handoff again under the owners lock right before
  each read, so none goes out after it ends.
- **`metacomputer record start`'s values reached a shell in the VM unchecked** through its internal `_record-pipe`
  (the name, the frame rate, the quality, the audio choice): a frame rate like `20; COMMAND` ran COMMAND in the VM,
  and nothing held either during a handoff. They're checked now (the name by the name rule, the frame rate a number
  from 1 to 60, the quality and audio one of their words) before anything reaches the VM, and `record start` starts
  the stream's Mac half itself: there's no `_record-pipe` command any more for another program to run. The stream
  keeps `record start`'s dispatch lock until it's up, so no handoff opens in between, even if `record start` is
  stopped on the way; a stream that isn't up within 20 s (no bytes from it waiting either: one that ended with nothing
  never started) is ended before the lock goes, so it never starts.
- **Storage lock records that couldn't be read counted as nobody's.** A VM's `start`, `volume resize`, `volume
  delete`, a checkpoint and a sync's reservation read them leniently: a locks folder that couldn't be read counted as
  empty, and a record that couldn't be read or parsed was skipped, so a running VM's disk could be resized under it.
  Every decision whether something is held now reads them strictly: a lock record, the locks folder or an image's lock
  file that's there but can't be read or parsed refuses, naming it and how to clear a stale one, with nothing changed
  (exit 4 where it decides which computers' handoffs a `volume sync` waits for). `volume list` only shows, as before.
- **`metacomputer get` passed a file name that looks like an option to the VM's `tar` as one** (`get /tmp/--version`
  printed tar's version instead of copying the file). The name goes after `--` now.
- **A VM's name with an accented letter passed the name check in a UTF-8 locale** (bash's `A-Z` range matches
  them there; Python's and the panel's checks didn't). The letters are spelled out, so the rule is the same
  everywhere: ASCII letters, digits, `.`, `_` and `-`.
- **An agent's `sh --read-only` could start just after a handoff opened**: the check came before the action log and
  the connection. It's made once more under the dispatch lock right before the script starts, as for an acting run.
- **`metacomputer call TOOL '{}' --raw` (or `--json`, `--session NAME`) read the option after the arguments**, so a
  word meant for the tool could change where the call went. Options go before `TOOL`; everything after it is the
  tool's arguments, so that is refused like a split JSON argument, nothing sent.

## [0.5.0] - 2026-11-23

### Added

- **A computer elsewhere: an Ubuntu 24.04 VM reached over SSH** ([docs/remote.md](docs/remote.md)), with the same desktop, Cua Driver and accounts as the VM on your Mac, and the Mac still the controller (the hub and its guards, the vault, recordings, the CLI). **Your own server**: `metacomputer vm create NAME --on server --host ADDRESS --user ACCOUNT` sets an Ubuntu 24.04 host (arm64 or amd64) up once over your own SSH connection, with sudo, and from then on signs in only with keys made for it; metacomputer never powers it on or off. **Oracle Cloud**: `vm create NAME --on oci [--size arm-2x12|arm-1x6|x86-1x8|x86-2x8|x86-micro]` makes the instance and its network in one compartment, with credentials taken only from the command's environment (`OCI_USER`, `OCI_TENANCY`, `OCI_FINGERPRINT`, `OCI_REGION`, `OCI_COMPARTMENT`, `OCI_API_KEY_PEM`) and handed to no other program; it says the rate and what a stopped computer still bills first, tries each availability domain once when one has no room (a launch is never retried), makes its one network under a lock so two creates at once share it, powers itself off after `IDLE_STOP` minutes unused (15; OCI still bills a billed size as running until it's stopped through the API, which `stop` does; `start` stops a RUNNING instance only when its console shows the guest powered off, and `stop --force` stops it at once), deletes what a failed or interrupted build made, and only that (its launch's operation tag; never an instance it found; `build --keep-on-failure` stops it instead), and `start`, `stop`, `vm delete` and `cloud status|doctor|setup|teardown oci` manage it. Each computer gets its own firewall (SSH in, key only, on every port sshd listens on; out, never metadata, link-local or private ranges; `EGRESS=internet|off`, with apt's downloads let out while a computer made with `off` is set up, then `off` read back at both layers, ended on every failure, on the build's own deadline and by itself after 3 hours of the guest's uptime, and opened again for a retry; DHCP let out for systemd-networkd and NetworkManager alike), loaded before the network, which requires it (systemd-networkd or NetworkManager; an SSH-only fallback when its rules don't load), and, on Oracle Cloud, its own network security group outside the VM that lets out public addresses only, or nothing (OCI can't refuse the metadata service at 169.254.169.254 there: only the guest firewall does, and the docs and `net status` say so). `net status` shows the setting, what's enforced outside and what's in force inside; `net egress internet|off` changes both layers and reads them back. Each provider's manifest says what it enforces outside the VM and what a stopped computer bills ([docs/remote.md](docs/remote.md#what-a-stopped-computer-costs)). Your own server keeps your access: its SSH settings are saved first and your account is checked after each stage with a new connection that never shares one you have open and forwards nothing of your Mac's (no agent), with the setup taken back off if it can't sign in; `vm delete NAME --remove-from-server` takes the setup off. A host key pinned before the first connection, and a live view reached only through an SSH tunnel (`view --open`, `view --tunnel`). `list`, `--on server|oci|cloud` and `default` include them; `reset`, checkpoints, volumes, `net allow` and `SSH_AUTH=cert` say why they aren't available there.
- **A computer on Fly Sprites** ([docs/sprites.md](docs/sprites.md)): `metacomputer vm create NAME --on sprites --org ORG [--sprite SPRITE] [--egress internet|off]` makes a Sprite through Fly's own `sprite` command (signed in once with `sprite login`; metacomputer never sees its token and runs it with `HOME`, `PATH` and `LANG` only, `sprite exec` always without port forwards) and sets it up in about 5 minutes: the accounts and sshd through Fly's authenticated channel first (its host key read back over it and pinned), then the same desktop, Cua Driver (`linux-x86_64`, pinned) and accounts as every computer, over SSH through `sprite proxy -W :22`, with XFCE on Xvfb as Sprites services (no systemd there). It sleeps by itself about 10 s after nothing is connected (asleep, Fly bills its disk only) and wakes at the next command with its programs as they were; `stop` closes this Mac's connections. Fly's checkpoints give it `baseline`, `reset`, `checkpoint`, `checkpoints` and `restore`, each change behind the handoff and ownership checks as `reset` is everywhere (a restore restarts its programs: the desktop comes back, open apps don't). Its egress is Fly's network policy, outside the VM: `EGRESS=internet` (every name; raw IP addresses, private ranges and the metadata service refused, even through a name that resolves to them), `off` (no name), or an allowlist of names with `net allow|remove|clear` (a change whose resulting policy lets out more than the one in force only at your own terminal, however it's split into steps); the browsers' own DNS over HTTPS is locked off. Everything of the desktop's and SSH's runs in one session with the Sprite's world-writable management socket hidden (it would give the desktop's account root; reported to Fly): a mount namespace with `/.sprite` covered and a PID namespace with its own `/proc`, entered before anything runs as the desktop's account, so no process outside it, and no `/proc/PID/root` leading to the real socket, is visible there. sshd listens on the Sprite's loopback only. Every operation checks with Fly's API that the Sprite of that name is the computer's own (the id recorded when it was made), each SSH connection right before its tunnel starts (`lib/proxywrap.py --id`, so arguments kept for later connections never reach a Sprite made again meanwhile); a build that fails deletes only the Sprite carrying its operation's label, set when Fly made it, and never another of the same name; `vm delete` deletes the Sprite with its disk and checkpoints; `cloud status|doctor sprites` list and check them. `stop` closes this Mac's connections to it, the vault's included, and says when one is still open. What Fly's command prints is read with byte caps. Input there is foreground only (no `/dev/uinput`).
- **Computers on Hetzner Cloud, DigitalOcean and Vultr**: `vm create NAME --on hetzner|digitalocean|vultr [--size SIZE] [--region REGION]` ([docs/remote.md](docs/remote.md#hetzner-cloud-digitalocean-and-vultr)), each through the provider's REST API with its token only from the environment (`HCLOUD_TOKEN`, `DIGITALOCEAN_TOKEN`, `VULTR_API_KEY`). Hetzner's default is Arm (`cax11`, Ampere); DigitalOcean (`s-2vcpu-4gb`) and Vultr (`vc2-2c-4gb`) are x86. Each computer gets its own firewall, made before its server: SSH only in; out, public addresses only or nothing at Hetzner and DigitalOcean (DigitalOcean also lets DNS reach exactly its own resolver for the Droplet's VPC, read once at first boot, checked against the VPC's `resolver_ip` and pinned; neither is claimed to refuse the metadata service, which the guest's own firewall refuses); Vultr's firewall filters only what comes in, so the guest's firewall is the only egress layer there, and the manifest says so. **A stopped server is billed in full at all three**: only deleting it stops the charges, which `vm create`, `stop` and `status` say, and the idle stop saves nothing there. The same guarantees as Oracle Cloud: the launch journaled with its operation, the instance's id journaled the moment its create returns, the firewall and a first-boot key made by this operation's own create and recorded by id under the provider's lock before anything configures them, a create sent once and never retried, a failed build deleting only what it made, each journaled id read directly and checked to carry its operation's mark (an empty listing is never proof; a create whose answer was lost and that shows nowhere stays unresolved, says so with the provider's console and API lookup, and blocks a new create under that name; `vm delete` refuses it until `--checked-provider`, and then it stays listed by `cloud status` until `cloud teardown` finds what it made; that list is changed under one lock, and `--checked-provider`, `cloud teardown` and `--forget` run only at your own terminal), or, with `--keep-on-failure`, keeping it powered off, and `vm delete` by the recorded ids. Whatever deletes, stops, starts or forgets a server, or changes its firewall's rules (`net egress`), reads it by its own id first and acts only if it carries the computer's name and the recorded operation, and only on the firewall recorded for it (a listing's row is only a candidate; anything else refuses, with nothing done and the record kept). What a provider says in an error (Hetzner's failed actions and timeouts included) is printed only with the token, and anything credential-shaped, removed: every exception leaving a provider's facade or adapter goes through one scrubber, everything `lib/remote.py` prints passes a filter for the credentials it was given, and what Fly's `sprite` command says is scrubbed of anything credential-shaped. A provider plan that can't be read is never taken for "no": `net egress`, `stop` (before it touches the hub or a recording) and the build refuse, changing nothing. DigitalOcean's `vpc:read` scope is checked before anything is made, and `cloud doctor digitalocean` names each read scope its token lacks. `list`, `--on`, `default` and `cloud status|doctor|setup|teardown PROVIDER` know them. Vultr's "Unauthorized IP address" says which address to add to the key's access list, and a missing permission is reported in Vultr's own words. Vultr neither has a shutdown call nor sees a guest that powered itself off (its state still says running), and its start restarts a running instance: `stop` asks the guest over SSH and believes only Vultr's own state; without it, it halts nothing and says the guest may still be on and billing (`stop --force` halts it), nothing is started on a guess, and its idle stop is off by default.
- **One transport for every computer that isn't on this Mac** (`lib/cloud/transport.py`): the hub's driver connection, `sh`, `put`/`get`, `shot`, `record`, the live view and the vault's fills and API tokens all reach it the same way, its host key pinned under `mcomp-NAME`. A provider whose computers have no address of their own registers its tunnel there, run through `lib/proxywrap.py`, which ends the tunnel when ssh goes.
- **OpenClaw, Hermes Agent and Gemini CLI.** The install sets metacomputer up for each that's on the Mac, as it does for Codex: the MCP server `metacomputer` (`~/.local/bin/metacomputer mcp-lazy`) registered with the agent's own CLI (`openclaw mcp add`, `hermes config set`, `gemini mcp add -s user`; a 600 s tool timeout for OpenClaw and Hermes Agent, `trust` for Gemini CLI), and the skills where it reads them (`~/.agents/skills`; Hermes Agent: `$HERMES_HOME/skills`). The same ownership rule as Claude Code's and Codex's: only metacomputer's own entry is changed or removed, read again right before; anything else is named by its program only, and the step is recorded as unfinished so `metacomputer update` runs it again. `--openclaw`, `--hermes`, `--gemini`, their `--no-` and `--only-` forms; `metacomputer agents` reports each (text and `--json`); `--uninstall` removes only what's metacomputer's. Their sessions are agent sessions for the one-controller rule, the vault, handoffs and an agent session's computer (OpenClaw's and Hermes Agent's gateways, which run every conversation in one process, get no session answers from the vault, like Codex's app server), and `metacomputer learn` reads Gemini CLI's sessions. Each agent's configuration is read and changed under a lock of its own (what that can't cover, another program writing the same entry in the moment of one CLI call, is spelled out in docs/commands.md); a skill link is metacomputer's only when it points into the checkout's own skill folders, and one that can't be made leaves the step unfinished; Hermes Agent's profile is resolved once, for the server and the skills alike; an uninstall that can't read an agent's configuration in full (its CLI missing, a file that includes others or is past the read, Gemini CLI's settings.json past 4 MB, a folder on the way that can't be searched or listed, one profile folder it can't look into), or finds metacomputer still set up in another profile than the one the agent's CLI selected (every profile and location is checked, with the CLI there or not), or stops on an unexpected error keeps the command and says so. `get.sh` passes `--no-openclaw`, `--no-hermes` and `--no-gemini` on, and `bench/bench.py run --agent gemini|hermes|openclaw` runs the benchmark in each: every session in a throwaway HOME made for it and deleted afterwards (none of your agent settings, sign-ins or environment; only the model key variables you name with `--pass-env`), with approval for metacomputer's tools and command only, as far as each agent can scope it, and no yolo (bench/README.md, "Isolated sessions"). A Hermes Agent run doesn't start while Hermes would load a `.env` of its installation or the administrator-managed `/etc/hermes` into the session; manual approvals in Hermes still let commands it doesn't rate dangerous run without asking, so it's run against a test VM only. Docs: [docs/openclaw.md](docs/openclaw.md), [docs/hermes.md](docs/hermes.md), [docs/gemini.md](docs/gemini.md).
- **An Agent Plugins package and a Gemini CLI extension.** `agent-plugin/` is metacomputer as a portable Agent Plugins 1.0.0 package (`hermes plugins install metavert-io/metacomputer/agent-plugin`; OpenClaw installs it too): the two skills and an MCP server that runs the metacomputer installed on your Mac through a short launcher, which runs nothing else. `gemini-extension.json` at the repository's root makes the repository a Gemini CLI extension (`gemini extensions install https://github.com/metavert-io/metacomputer`). `scripts/sync-plugin.py` makes the package from the same files as the Claude Code plugin, and `scripts/release.sh` sets the extension's version.
- **Paying for things** ([docs/payments.md](docs/payments.md); SECURITY.md, "Paying for things"). **Approval gates disclosure, not the charge**: what you approve is the vault giving a card to a site, and a site that has a reusable card can charge it again; the approval question says "a reusable card can be charged again by this site", and so does the summary Touch ID's dialog shows and a passphrase approval signs; adding a reusable card or making one an agent card warns you. Two accepted limits are documented: the charge after disclosure, and a Shop completion that can't carry the approved amount (Shop's approval and spending limits hold there; the vault checks what Shop reports charging). Single-use or merchant-locked cards (`--single-use`, `--merchant-locked`), and best a Shop spend request's card, are recommended, never required. Cards live in the vault: `secrets set NAME --kind card` (your own terminal; number, expiry, security code, name and billing postal code typed hidden; the number starts 2-6 and passes the card check), with a label, a pay policy and caps. `secrets pay CARD --origin https://shop` starts a purchase: it reads the store's rules for agents (`/agents.md`, `/.well-known/ucp`) from your Mac and refuses where they forbid scripted checkout or card entry or ask for the buyer to complete checkout (the agent then hands payment to you with the new `handoff --why payment`); rules that aren't plainly an agents.md (served as a web page or another type, a web page anywhere in the answer, too large, unreadable) are "can't tell", which an agent card refuses and every approval surface shows. It reads the page's total from an element a person would see (not hidden, see-through or clipped away, itself or any parent, and the browser's own hit test agrees), the amount right after "Total" (`--total-label`, which must name the payable total) in exactly one place (never a "Sub-total", savings, hidden text, zero, two places even agreeing, or a currency it doesn't support; an unclear total is refused), checks the caps, then **asks you for that one purchase** (Touch ID, the typed name, `approve ID` or the passphrase; never a grant or an unattended rule), naming every site that gets a part (the shop and at most three payment forms' sites), in full in the question and in the summary Touch ID shows, or not asking at all, and types the parts into that site's tab, each once, in page-mode Chrome (`--fill PART=CSS`, or part by part with `--purchase KEY --field PART`) or Firefox's focused field (`--human`). Before each part the card and policy must be unchanged, the total not higher, and the tab still the shop (the VM's fill helper now holds the tab to it with `top_origins`, so a payment form's site is never the tab: **VMs built before this need a rebuild to pay**). `secrets policy CARD --pay agent` makes an agent card that pays without asking within its caps (`--max-purchase`, `--max-per AMOUNT/PERIOD`, `--merchant-max SITE=AMOUNT/PERIOD`, and `--allow-frame` for payment forms), enforced by the vault for every card that has them; a purchase counts from before its first part leaves the vault, in one step under the vault's lock with a last check of the card's policy and caps, and is never released (a failed write sends nothing), and the spending record never forgets what's inside a cap's period (at its limit, purchases are refused). A policy change ends purchases approved before it. `pay` gives its requester a 32-hex-digit key (records show a short id), and the purchase belongs to the agent session that started it (or the shared process it came from: Codex's app server, an OpenClaw or Hermes Agent gateway); one started outside any agent session can't be resumed, so it fills only the parts its own `pay` names. Every step goes to the audit log and its sinks with the card's label, the site, the total and the outcome (`payment.request`, `.authorize`, `.fill`, `.denied`, `.end`, `.mandate`), never a card's part. `secrets merchant-rules URL` shows a store's rules without an unlock.
- **Shopify stores through your own Shop account:** `metacomputer shop status|login|complete|card` with Shopify's MIT-licensed `shop` CLI (`npm install --global @shopify/shop`), which you pin for the vault in your own terminal (`secrets shop-cli set`: the runtime, the libraries it loads, the package's files and the one sign-in file the CLI may use). The vault runs only that, unchanged since pinned, under macOS's `sandbox-exec` with a Seatbelt profile (read only its pinned files and the system's, write only its own fresh folder and the sign-in file, reach the network only through a proxy of that run's own (a per-run secret, 8 connections, deadlines, every connection shut at the end) that tunnels to public hosts on 443 in any address form, nothing local and no Unix socket, start no program; without the sandbox it doesn't run), and inside it with a fixed command and environment, no add-ons, and Node module hooks that stop the CLI if it loads anything outside its package (Node 22.15 or newer). `shop complete` (`secrets shop-complete`) has the vault read a ready checkout, ask (a `--kind shop` entry holds that route's policy and caps), read it again and complete it once only if the whole checkout is unchanged (numbers compared exactly) and the entry's policy too, then check what Shop reports charging (a higher amount goes in the spending record, another currency or currencies that disagree stop the entry's purchases until it ages out, no clear total is `completed_unverified`; each completion is settled in the vault by its reservation's own id, a sealed marker blocking its entry until a definite outcome is recorded (a timeout, an unreadable answer or any failure but the CLI saying nothing was done, a refusal of its arguments or of the sign-in, stays unsettled until `spend-resolve`), across restarts; an outcome the vault can't write waits MAC'd in `spend-pending.jsonl`, and anything there it can't verify is never imported and blocks every purchase until `secrets spend-resolve`, a new command for your own terminal); Shop's own approval and spending limits apply too. `shop card` (`secrets shop-card`) reads a spend request's single-use card straight into the vault (the unlock process runs the CLI with `--output-file` into its own folder and removes the file), only when Shop's answer names exactly that request, the store's site, the approved limit and a supported currency; it's limited to that store and amount and deleted after its one purchase. Tested with a stand-in for the CLI only.
- **AP2 mandates, the buyer's side:** `secrets ap2 init` (your terminal) makes a P-256 key in the vault; after you approve a purchase, `secrets ap2 sign CARD --origin URL --checkout-jwt FILE` signs AP2 v0.2 Checkout and Payment Mandates (SD-JWT, ES256) on your Mac, with no Metavert server, for a checkout that names its merchant and its own id, with exactly one payable total and currency and a merchant's algorithm (never `none`), no field given twice at any depth, valid when it says when (`exp`, `nbf`, checked again right before signing), and addressed to this vault's key when it names an audience; the payment mandate's `risk_data` says the merchant's signature wasn't verified, an agent card refuses to sign, and each checkout (by its merchant and id, however it's written) is signed once. `ap2 key` prints the public key. AP2's own SDK verifies them; almost no merchants accept AP2 yet.
- **Web Bot Auth, off by default:** `secrets wba init --agent URL` and `wba on` (your terminal) sign the vault's requests to merchants with an Ed25519 key in the vault (RFC 9421, tag `web-bot-auth`); `wba directory --headers` prints the key directory to host and `wba sign URL` a request's headers.
- **The hub hides card details** in everything the driver sends, first thing in `on_upstream` (before its own reads, traces, notes, events and every client), and the action-log relay and the hub's own diagnostics (driver stderr, a failed connection's error) mask the same way before they write or answer: card numbers always (whole or with separators, standing on their own, JSON numbers and floats, split across a list, errors and notifications, keys at any depth), and while a purchase is open on that VM the expiry, the security code and postal code where a field or label names them (and a postal code with letters anywhere), and the name's words, by the shapes and fingerprint the vault leaves it in `purchases-active.json` (never a part). While a purchase is open, any run of 12 or more digits in that VM's results is masked, and JSON text and blobs are masked as JSON. Identifiers and encoded images are left alone. The action log fingerprints results with an HMAC under a per-install secret, after masking. The hub keeps none of the driver's stderr (counts and fixed classes only), and the hub and the action log read the open purchases fresh for every result; the vault sends no card part until the hub for that VM has acknowledged the purchase, in a private folder, naming its process (and when it started) and the lock it holds (payments need `MCP_HUB=on`); the masks last through each fill and a minute after it, even when the purchase ends meanwhile, and once read they stay for the hub's life whatever the clock says. Masking guards against accidents with a cooperating agent, not a malicious program running as you (an accepted limit). A message the check can't finish isn't passed on. Masks are patterns: pixels and deliberately disguised numbers aren't covered.
- Tests: `tests/test_vault_payments.py` (no VM; in the release's suites), new `tests/test_secret_fill.py` scenarios (`top_origins`, the total read), and `tests/test_payments_vm.py` (a test VM: a test checkout page, test card numbers only).

### Changed

- **The vault can be bound to a computer reached over SSH**: `secrets bind` pins its address, its host key's name and the computer's identity instead of a gateway on your Mac, and fills and API tokens go to that address with the pinned key (`bind --host ADDRESS --host-key-alias mcomp-NAME`); a computer deleted and made again under the same name is refused until it's bound again, and its API tokens stop (checked again before a request is forwarded and while its answer streams) and its tunnel closes (`vm delete` revokes its tokens and locks its own vault). Bindings to VMs on your Mac are unchanged.
- **The vault binds a computer reached through its provider's tunnel**: `secrets bind` pins the tunnel's program (its path and contents, like the gateway's), its arguments and the provider's own id for the computer (`--tunnel PROGRAM --tunnel-arg=ARG --tunnel-id ID --tunnel-check-arg=ARG`; `metacomputer secrets bind` passes Fly's `sprite proxy -W :22` and the Sprite's id), and fills and API tokens run the vault's own copy of the program (checked again right before it runs) as ssh's ProxyCommand through the vault itself (`mcomp-vault _tunnel`, which ends it when ssh goes, and runs nothing when ssh had gone already), after the provider says the computer of that name still has that id, asked again before each connection (a step's check and its fill, each API proxy tunnel); a program that changed since, or another computer, is refused. `metacomputer secrets bind` gets all of it from one call (`lib/remote.py tunnel`) whose failure binds nothing, never the name as an address. `mcomp-vault disconnect --vm VM` closes the vault's connections to one VM.
- **`lib/proxywrap.py` leaves ssh's process group before it starts the tunnel, and runs none when its ssh had already gone**: the hub ends a connection by killing that whole group, which could end the wrapper before it ended the tunnel (found live: `hub stop` left Fly's `sprite proxy` running, keeping the Sprite awake). It now ends the tunnel when it sees ssh gone, whatever ended ssh. With `--id ID --check N PROGRAM ARGS...` it first asks the provider (the program's JSON answer must carry that id) and starts no tunnel otherwise.
- **Each provider's manifest says whether the driver's background input works there** (`input`), and the hub sends keys and typing (aimed at an element too) and pixel clicks in the foreground on a computer where it doesn't (Fly Sprites), saying so in the result; clicks on an element keep their accessibility route.
- **The guest files gained what a VM elsewhere needs, behind `MCOMP_TARGET=remote`** (Xorg's dummy driver, its own firewall, the live view on `127.0.0.1`, amd64): a VM on your Mac is built and behaves as before, though `metacomputer version` may report its guest files as older until its next rebuild.
- **`vm list`'s `WHERE` column also shows your own server, Oracle Cloud, Fly Sprites, Hetzner Cloud, DigitalOcean and Vultr** for computers elsewhere.
- **`MCOMP_TARGET=sprite` in the guest files** (Xvfb and Sprites services instead of a display manager, no full upgrade of Fly's image, no guest firewall, DNS over HTTPS off, `guest-status` counting Xvfb as the X server): a VM on your Mac or a VM elsewhere is built as before.
- **The skills' frontmatter** gives each description as a quoted YAML string, which strict YAML readers (Hermes Agent's) need, and the Cua Driver skill pack no longer carries Cua's OpenClaw requirement block: it asked for a `cua-driver` command on the host, which metacomputer never installs on the Mac, so OpenClaw hid the skill (`scripts/vendor-driver-skill.py` drops it too).
- **Commands only you run** (unlocking the vault, `handoff done`, ...) also refuse when OpenClaw, Hermes Agent or Gemini CLI is above them in the process tree, as they do for Claude Code and Codex, and when a node or python process above them can't be told (it counts as an agent, for the session guard and the vault too, which gives it no session answers); a handoff's dialog names the agent that asked. A process is told by what it executes: its executable (Gemini CLI's standalone `gemini`, through a link of another name too) and, for node, bun, deno or python, the program it runs (its script, the first argument that isn't an option or the value of an option known to take one, relative ones from the process's own working folder, links by what they resolve to; a preload; a `-m` module), and any argument naming an agent's package by an identifier of its own (`@google/gemini-cli`, a `gemini-cli` or `openclaw` folder, `hermes_cli`, `hermes-agent`), which catches code like `node -pe "import('@google/gemini-cli')"`; a file merely named `gemini` is no agent. It can't be told when its arguments or working folder can't be read or its script isn't there. Recognising sessions is best-effort defense in depth; approvals that matter also need you present (Touch ID, or the confirmation typed at the unlock terminal).
- **`metacomputer default NAME` says where that computer is** (Hetzner Cloud, Oracle Cloud, your own server...), in its words and its `--json` (`place`, `where`): it said this Mac for every computer.
- **`bootstrap.sh` reads sshd's settings at a provider computer's first boot even when ssh is socket-activated** (it
  makes sshd's privilege separation folder first; found on Hetzner Cloud, where it stopped silently), says where it
  failed if it does, and the user-data passes cloud-init 26.1's schema (`ssh_genkeytypes: [ed25519]`).
- **A computer elsewhere turns cloud-init off before its first reboot**, not only at the end of the setup: a
  provider's datasource that can't confirm the computer without the metadata service (which its firewall refuses)
  took it for a new one and made new host keys (found on Vultr). And on a provider's computer, an apt mirror on the
  provider's private network (DigitalOcean's) is replaced by Ubuntu's archive at first boot.
- **On a provider's computer, root signs in with nothing**: `bootstrap.sh` removes the key a provider put in root's account for the first boot and locks root's password (Vultr sets one). Your own server's root is left as it is.
- **The idle stop's words no longer say a powered-off computer stops billing**: what a provider still bills depends on it (Oracle Cloud until it's stopped through its API; Hetzner, DigitalOcean and Vultr until it's deleted).
- **A human-mode fill's last check accepts the same field when it moved in the accessibility tree** (the same accessible object, as when a browser's own autocomplete list opens while typing); a fill whose focus went to another field is still reported as one, as before.
- **`handoff --why` and `notify --why` take `payment`** (a payment step that's yours).

### Fixed

- **Codex's skill links in `~/.agents/skills` are replaced only when they're metacomputer's**: a link counts only when it points into this checkout's own skill folders (a relative target read from the link's own folder, not from where install.sh runs). A broken link of someone else's, or one into another folder named `skills/metacomputer`, used to be taken for an old one of metacomputer's and replaced; now it's left, named by its path, and the Codex step counts as unfinished, as for the other agents.

## [0.4.6] - 2026-11-22

### Added

- **A default computer: `metacomputer default [NAME]`.** With more than one VM, pick the one a command acts on when it names none (a bare `metacomputer`, and the MCP server of sessions started afterwards). It's kept in `config/default-vm` (not committed), chosen exactly as `--vm NAME` would choose it, so every refusal of `--vm` applies; a default with no settings refuses instead of falling back to another VM, and says how to fix it. `default` with no name shows it and where its settings are; `default MAIN` (the main VM's name) goes back to `config/local.env`'s VM. It changes only that file, holding that VM's lock (so a VM being deleted never becomes the default): no VM is started, stopped or changed. The file is read once, by one reader for the shell and Python sides, without following a link or waiting on a FIFO; Python helpers get the settings exactly as the shell checked them (from a bash that runs no startup file); `vm delete` refuses while the file can't be read; and what a command chose is passed on to what it starts, so a default set meanwhile never moves a build or a hub to another VM. `--json` for agents.
- **`metacomputer list`**, the short form of `vm list`, and **`--on PLACE`**: where a computer is. Every computer is on this Mac, so `--on mac` means your default computer (or the one there), and `--on cloud` says this metacomputer has no cloud computers set up and does nothing. `--vm` and `--on` together must agree. `--on` is matched against places only: a VM named `mac` or `cloud` is never what it means (`vm create` refuses those names, and `list` flags one made by hand). `list --on PLACE` keeps the computers at that place.
- **The provider layer, `lib/cloud/`**: the interface a provider adapter implements (lifecycle, transport, snapshots, egress, connection, cost), a capability manifest per adapter with the storage capabilities apart (root disk, volumes, snapshots, backup, bucket folders), the `PERSIST=auto|disk|volume|backup|none` choice, and a feature map that gives the reason when a feature can't be had. Its adapters are `local-lume` (this Mac; its actions are the existing commands, unchanged) and an in-memory stand-in for tests, both held to one contract (`tests/test_cloud_adapters.py`). `lib/placement.py` resolves which computer a name, a place or nothing means.
- **An agent session's commands stay on its computer.** Run from Claude Code or Codex, a `metacomputer` command that names no computer now refuses when it would act on another computer than the session's: the one its MCP tools act on (the default computer when the session started, or the one it chose with `select_computer`), or, in a session without metacomputer's MCP server, the ones it holds a claim on. It says which two and how to go on (`--vm NAME`, or `select_computer`), and does nothing. That catches a login shell that put another `metacomputer` first on PATH (Codex runs commands in login shells; [docs/codex.md](docs/codex.md#login-shells-and-path) says what PATH they see) and a default changed since the session started. Commands that only read (`who`, `status`, `inspect`, `logs`, …) go ahead with a note, each form read from its arguments as the command parses them, in any order (`security --json apply` counts as acting); commands that name their computer (`--vm`, `MCOMP_VM`, `MCOMP_CONFIG`), or act on none (`list`, `vm`, `default`, `each`, …), aren't checked. The MCP server and each claim leave a small record in a private folder of your account's (`MCOMP_SESSIONS_DIR` moves it; one that someone else can write to isn't used, and its permissions are left alone), each naming its processes by id and start time (a claim keeps the session's from when it was taken, a hub's lease included; one without it doesn't count) and checked against what it stands for, every write checking the folder again; only records written there are ever removed, through `lib/safedelete.py`. Like the other checks against your own account, it stops accidents, not a program set on getting past it.
- **MCP tools `list_computers` and `select_computer`.** An agent can list your computers (what `metacomputer list --json` says, and which one its tools act on) and move its session's tools to another one, through that computer's own hub (one hub per computer); the computer before lets go of only what that connection holds, and the MCP server waits for it before it exits (a signal during a switch included). A hub from an earlier metacomputer, which can't tell a session's connections apart, is never switched away through while it runs: nothing changes (the session's connection to it stays), and the message says replacing it is the user's call (`metacomputer hub stop` once nothing else needs it), then select again. Signals only ask the MCP server to end; it ends from its own main loop, and from then on opens no connection and answers new calls with an error. The result gives the shell command that reaches it: bare only when a command that names no computer reaches that same computer, else `--vm NAME`, or its own `MCOMP_CONFIG` file when its settings are outside this checkout. Before, the tools reached only the computer the session started on. The skill uses them, and passes `--vm` whenever the session's computer isn't the default.

### Changed

- **`vm list` has a `WHERE` column** (this Mac), and its `--json` adds `place`, `where` and `default` to each VM, and `default` (the stored default, whatever chose this command's VM) and `overridden_by` to the listing; the fields it had are unchanged. `*` still marks the VM these settings act on, which without `--vm` is now your default computer. A default that doesn't resolve is listed as a problem, with nothing marked.
- **`vm delete` refuses your default computer without `--force`**, as it does the main VM; deleting it anyway says that `config/default-vm` still names it, so commands that name no VM refuse until you choose another.
- **`setup`, `update`, `version`, `each`'s `main` and `install.sh`'s build mean `config/local.env`'s VM** whatever the default computer is (`MCOMP_NO_DEFAULT_VM=1`, which anyone can set to leave the default out).
- **`metacomputer input-reset` runs during a handoff when you run it in your own terminal**, so you can give your own mouse and keyboard back without ending the handoff. This relaxes the earlier rule that it always refused while a handoff was open: an agent session's run (with or without a terminal of its own) and a run without a terminal still refuse.
- **The session guard counts `view --open` (and plain `view`, which opens the live view at a terminal on the Mac's screen) as acting**: it removes the agent's leftover input devices in the VM first, so from an agent session that holds another computer it refuses like any acting command. `view --print` and `--tailnet` still only read; `--remember` and `--forget` touch only the Mac's keychain.
- **`metacomputer input-reset` waits its turn**: it holds the dispatch lock exclusively, so nothing is sent to the VM while it runs, and refuses (exit 3) while an agent call is still running there, or when that can't be known (`MCP_HUB=off`, or a hub that doesn't answer), instead of cutting that call off. It prints only the count the VM answered; anything else is refused, never shown.

### Fixed

- **The live view's mouse and keyboard work after Claude has driven the VM.** Cua Driver's background clicks, scrolls and typing go through a pair of virtual input devices of its own ("CUA v1.…"), which it keeps between actions; while one existed, Chrome ignored the keyboard of a person taking over in the live view, and Firefox was seen ignoring their mouse and keyboard. Opening a handoff now removes them (`lib/input_reset.py`), under the dispatch lock it holds exclusively, after its record is written and once acting calls already in the driver have ended: it waits up to 10 s, and when one is still running (or, with `MCP_HUB=off`, that can't be known) it leaves them, since removing them could cut that call off, and says the reset is pending and how to make it; if the reset fails, the handoff opens anyway and says to end it and run `metacomputer input-reset`. `metacomputer view --open` removes them too, when no agent call is in flight and, unless you run it in your own terminal, no other controller is active and no handoff is open. Every reset is recorded before the VM is asked, so an answer that's lost still counts as one.
- **The driver no longer ends at its next action after an input reset.** Cua Driver 0.53.0 keeps the id of a pair it used, and its next pointer action through a removed one ended the driver process (XI_BadDevice), leaving that call and every later one waiting for their time limit. Now, right before a call that may use the driver's own devices is sent, in the same critical section as the send, the hub checks whether a reset was recorded after its connection began using them, and starts a fresh driver connection first: only once nothing it sent is still running (otherwise the call is refused, `input_reset_busy`), and not while a driver recording runs or a browser `browser_prepare` launched (page mode) is open, which would end with the driver (`input_reset_recording`; foreground input goes on). The element tokens and snapshot ids the hub hands out are now its own, tied to the driver runtime that made them (Cua Driver numbers its snapshots from the start in every process, so a kept token could name another element after a reconnect): one from another runtime, or one the hub never handed out, is refused (`element_token_stale`: read the window again) before any guard looks at the call, and the driver only ever gets its own ids back. They keep the driver's shape (`s` and 8 hex digits, then `:row`). Only the snapshot id is translated, and only where the driver names one (its fields and its own text lines), never the protocol envelope or other text; an answer naming more snapshots than the hub translates at once is refused whole; in a `run_script` script only whole ids the hub handed out are translated. Reads never restart the driver or claim the computer: a token read before the restart is refused at its first use after it, and reading again works. A token built inside a script from pieces, or a snapshot id a script returns as a plain value, stays the driver's own and is refused as stale when it's used (a documented limit: it never reaches a wrong element). Right before the send, the hub checks again that the calling session still holds the computer, so a session released while its call waited neither restarts the driver nor sends; a `stop_recording` from any session counts for all of them; and the mappings an answer uses are kept while it's translated (when there's no room, the answer is refused whole). A driver session the hub ends itself releases its browser as an `end_session` does, and a driver connection the shared hub doesn't own (a client with a hub of its own) makes a reset wait as `MCP_HUB=off` does. This also covers the Chrome guard's own reset, whose note said only that background typing would fail.

## [0.4.5] - 2026-11-22

### Changed

- **Claude Code's tools are now `mcp__metacomputer__…` instead of `mcp__plugin_metacomputer_metacomputer__…`**, so permission rules written for the long names need the short ones (for example `mcp__metacomputer__*`). `install.sh` registers metacomputer's MCP server with Claude Code itself, at user scope for every project (`~/.local/bin/metacomputer mcp-lazy`, the same server `--no-plugin` sets up), and the plugin now carries only the skills, `/metacomputer:learn` and the launcher, with no MCP server or hooks, so Anthropic's plugin directory can check it without a reviewer reading the launcher. **To move an existing install over, run `metacomputer update`** (or the install line again): the server is registered, the plugin from the updated checkout declares none, and a plugin copy installed from GitHub that still brings its own is updated once the new server is read back, so the tools are listed once; restart Claude Code (or run `/mcp`) afterwards, as the install says. Updating only the plugin (`claude plugin update`) while the checkout keeps an installer from v0.4.4 or earlier leaves Claude Code without the tools until `metacomputer update` runs; the plugin's `metacomputer status` and the skill say so. A user-scope server already named `metacomputer` is changed only when it's metacomputer's own (its exact entry, read from Claude Code's configuration: this checkout's launcher by its resolved path, with exactly `mcp-lazy`); another checkout's moves only with `--switch`, and anything else (other arguments included) is never removed or changed: the install says how to remove it yourself. What served the tools before (an older plugin copy's server, another checkout's marketplace and plugin, unless you turned that plugin off, the plugin with `--no-plugin`, old server names) is retired only after the new server is read back, and metacomputer's own old entry is read again right before it's removed (and left alone if it changed meanwhile); if the new one then can't be added, the install says so and gives the command that adds it. A local or project server of that name is reported, never changed. A server that isn't metacomputer's is named only by its program and how many arguments it has (or its transport), and a marketplace that isn't yours or the project's only as another checkout's or source's: arguments, variables, URLs and folders, which can carry credentials, are never printed. When Claude Code's step can't finish (`--only-claude` and `--only-agents` included), the rest of the install runs, it ends with exit status 1, and the next `metacomputer update` runs the install again. `--no-plugin` keeps the server and uses a skill link instead of the plugin, `--no-claude` leaves both alone, and `--uninstall` removes both (the server first; the command stays while the server does). `metacomputer agents` says where Claude Code's skills and tools come from, and what to run when the tools are missing or listed twice.
- **Codex's MCP server `metacomputer` is changed only when it's metacomputer's own**: exactly the checkout's `bin/metacomputer`, a path earlier versions registered in its `bin/`, or `~/.local/bin/metacomputer`, with exactly `mcp-lazy`, read again right before the change. Anything else is left as it is, including a moved checkout's launcher, which the install used to point at the new checkout: run `codex mcp remove metacomputer`, then `./install.sh --only-codex`. A Codex step that doesn't finish now ends the run with exit status 1, and `metacomputer update` runs it again. `--uninstall` keeps `~/.local/bin/metacomputer` and `mcomp` while an MCP server that stays (Claude Code's or Codex's) runs them.
- **The plugin's privacy-policy link is Metavert's privacy policy** (metavert.io/privacy-policy, whose "Self-hosted software" section covers metacomputer). PRIVACY.md is now the product's page on what it keeps and sends, and gives privacy@metavert.io as a contact.

## [0.4.4] - 2026-11-22

### Added

- **PRIVACY.md**: what stays on your Mac, what your coding agent sends its model provider, and every connection metacomputer makes (installing, the daily update check, the VM, and the sinks, proxy and storage you set up). Metavert runs no server for it and receives nothing from it.
- **The plugin has a README, an icon, and documentation, support and privacy-policy links** for Anthropic's plugin directory. The README says what the plugin contains, what the installer changes on your Mac (including Codex's setup) and what is sent where.

### Changed

- **The plugin folder holds regular files instead of links** (the directory takes no links): copies of the skill, Cua Driver's skill pack, get.sh and the notices, kept the same as the repository's by `scripts/sync-plugin.py` (the plugin test fails while one differs). Its `bin/metacomputer` is now a short launcher that runs the metacomputer installed on your Mac, whether the plugin is loaded from your checkout or installed from GitHub; `bin/metacomputer` itself no longer carries that hand-over. Nothing changes in how you use it.
- The plugin and marketplace descriptions no longer call it "Claude's own" computer, which could read as Anthropic's: "gives Claude a disposable computer of its own".

## [0.4.3] - 2026-11-21

### Added

- **Every install and update sets metacomputer up for each coding agent installed on the Mac**, Claude Code and Codex, including one installed since the last run. `--no-claude` / `--no-codex` are remembered until `--claude` / `--codex`; `./install.sh --only-agents` runs just those steps. The `metacomputer` command is linked by every install, whichever agents it sets up (with neither installed, it says how to add one), and moving it from another checkout always asks first. `metacomputer agents` shows what's set up for each.
- **`metacomputer agents check`**: what metacomputer relies on in the Mac's Codex (its rules checker, the sandbox's marker, `codex mcp` and the settings install.sh adds, by Codex's own strict config loading, and that `learn` still finds tool calls in its session files), checked without a model in a throwaway CODEX_HOME, running only a `codex` from an absolute PATH entry that other accounts can't write; install.sh runs it after setting Codex up.
- **Codex support** (docs/codex.md). For Codex, install adds the MCP server `metacomputer` with a 600 s tool timeout and its tools approved (they act only on the VM, through the hub's guards; Codex otherwise asks before every click), the `metacomputer` and `cua-driver` skills in `~/.agents/skills`, and `$CODEX_HOME/rules/metacomputer.rules`, which lets everyday `metacomputer` commands run outside Codex's sandbox, asks you before ones that replace, delete or stop the VM or its storage, and refuses the commands only you run. `--uninstall` removes them.
- **Codex sessions are agent sessions** wherever Claude Code's are: one controller at a time (a Codex session no longer blocks itself when it mixes MCP tools and `metacomputer` commands), the handoff (a session can't say the user is done), the hub's status and events (which agent is acting), and the vault ("for this session" answers, unattended rules for a project, tokens tied to the session that asked; requests from under Codex's app server, whose conversations share one process, get none of these and ask each time; that includes the terminal app, which runs its conversations in a shared background server, so two of its conversations count as one session, as in the IDE extension and the desktop app: docs/codex.md). `handoff done` is refused from any agent session, not only the one that asked.
- **`metacomputer learn` reads Codex sessions** (`$CODEX_HOME/sessions`) with the same rules as Claude Code's: only classes, counts, tool names and app names from a fixed list.
- **Inside Codex's sandbox, `metacomputer` commands stop at once** (exit 77) and say how to run outside it, instead of reporting a running VM as not ready. The skill tells Codex the same.
- **The benchmark runs Codex** (`bench/bench.py run --agent codex`). With Codex CLI 0.167.0: the standard set 20/20 and the lessons set 8/8, on the same driver and settings as Claude Code's 19/20 and 8/8 (docs/codex.md; records in `bench/runs/`).

### Changed

- **Commands only you run also refuse a terminal inside an agent session** (Claude Code or Codex above them in the process tree): widening the network allowlist or lifting it, `handoff done` and pressing Enter at a waiting handoff, approving or writing lessons with free text, `volume keys`, `view --remember`/`--forget`, and the vault's own terminal commands (`init`, `set`, `unlock` ...). Codex's command tool can give a command a pseudo-terminal, so a terminal alone no longer counts as you; run them in your own terminal, as before.
- **The handoff names the agent that asked** ("Codex needs you: ..." for a Codex session), and refusals, events and `metacomputer who` say Claude Code or Codex.

### Fixed

- **`metacomputer net` printed a Python traceback** when its state folder couldn't be used; it now says which and that nothing changed.
- **`metacomputer net allow localhost`** is refused with the reason: the VM's own pages never go through the gateway, so they need no allowlist (the list is for sites on the internet). It used to say only that `localhost` wasn't a host name, and agents testing a page the VM served tried it repeatedly. The skill says the same.
- **The benchmark no longer leaves Codex trust entries in your `~/.codex/config.toml`**: Codex saves a session's folder trust (the benchmark's `-c projects.<folder>.trust_level` override) into the file when the session starts; the benchmark now puts the file back exactly as it was when that's the only change, and leaves any other change alone.
- **Benchmark reports for Codex runs** show Codex's version and its cost as n/a (Codex reports tokens), and a Codex run no longer counts each task's budget against `--cap`, which stopped a run after 20 tasks with nothing spent.
- **`trace export`** dropped `press_key`'s modifiers (Ctrl+L became a press of "l"), so an address typed in the address bar wasn't turned into `page.goto`; an address typed without `http://` now is too (http for this machine, else https, with a comment to check it).

## [0.4.2] - 2026-11-20

### Fixed

- **`metacomputer trace export`** kept no step for a click made by element token alone (the way the skill teaches), so a typical browser session exported an empty test: the hub now records such a call with the app of the read the token came from, and the exporter tells a browser window from its title for traces recorded before. When a page has several elements with the same role and name, the export picks the one clicked with `.nth(k)` and an exact name, but only when the read before it listed the whole window (a query or a diff lists part of it, so the count could be wrong); otherwise it leaves a comment to add one.

## [0.4.1] - 2026-11-20

### Added

- **`metacomputer update`** (`--check` to only see what's new): moves the checkout to the latest release (main only forward; a checkout with local changes or on a branch of its own is left to you), runs `install.sh`, and finishes the install. **`metacomputer version`** shows what's installed and what built each VM, and `metacomputer status` says when a newer release is out (a check of the repository's release tags at most once a day; `UPDATE_CHECK=off`).
- **Every install ends the same way** (`update`, the install line run again, or `git pull && ./install.sh`): the event watcher on older code is restarted, and so is the hub once nothing uses it (`metacomputer hub stop --if-idle`: no client connected, no call running, no recording, no handoff; a hub in use picks up the new code when it next exits), a VM on an earlier gateway is restarted (it asks at a terminal; `update --restart` doesn't ask; a VM in use or in a handoff is never stopped), it offers `secrets bind` when the gateway changed and a vault exists, notes what a VM rebuild would add (never rebuilding on its own), records what's installed (`~/.local/share/metacomputer/installed.json`) and sums up what's new. A build records which version and guest files made the VM (`RUN_DIR/vm-build.json`).
- **`install.sh` notices an install that's already there**: run from another checkout than the one the `metacomputer` command runs, it asks before switching (`--switch` without a terminal); a checkout older than what's installed is refused (`--allow-downgrade`).

## [0.4.0] - 2026-11-20

### Added

- **Browser checks in a browser of their own** (`lib/page_guest.py`, run in the VM through the shell channel; DevTools for Chrome, WebDriver BiDi for Firefox, the remote control on the VM's loopback only): `metacomputer web gpu [URL]` (WebGL and WebGPU in the VM: renderer, adapter, whether the page asked for a GPU, GPU errors), `web debug URL` (console messages, uncaught errors, failed and slowest requests, timings), `web read URL` (the main text as Markdown), `web responsive URL --device iphone-15,pixel-8,...` (phone and tablet emulation; whether the page scrolls sideways).
- **Precise page tools in Firefox** (`metacomputer web page open|read|fill|select|click|upload|close`): the page's controls by ref, exact values, uploads, in a Firefox of its own. It refuses password and one-time-code fields (those go through `secrets fill --human` or `secrets code`).
- **`metacomputer trace`**: record a session's browser steps through the hub, then `trace export NAME` writes a Playwright test (role/name locators from the accessibility tree, fills, keys, `expect`/`wait_for` as assertions, address-bar navigations as `page.goto`; pixel clicks kept and marked). Page text appears only in escaped string literals.
- **`metacomputer each VM,VM -- COMMAND`**: one command on several VMs at once.
- **3D pages**: the VM has Mesa's software Vulkan (lavapipe) beside its software OpenGL, so WebGPU works there too, slowly (no GPU). Chrome gives a page no WebGL unless started with `--enable-unsafe-swiftshader` (BROWSER.md says how); `web gpu` starts it so.
- **GNOME Web** (WebKitGTK) with `webkit` in `BROWSERS` (next build): `web responsive --browser webkit` and human-mode screenshots. Its page content isn't in the accessibility tree the driver reads, so it's for visual checks.
- **Cookie banners**: Firefox answers the banners it knows with "reject all" (a default pref, at the next build). `BROWSER_EXTENSIONS="ublock consent-o-matic"` (next build) adds uBlock Origin (Lite in Chrome) and Consent-O-Matic to every profile, fetched at their latest versions when the browser first starts.
- **Human checks on screen** (`BOT_CHECK=on`; SECURITY.md, "Human checks on screen"): when a window read shows one of the common human checks (reCAPTCHA's or hCaptcha's box, Cloudflare's "Verify you are human" or "Just a moment...", press-and-hold, DataDome, Arkose, Google's "unusual traffic" page), the hub adds a note telling Claude to hand it to you with `metacomputer handoff --why captcha`, sends `needs_you.captcha` (the kind only), and refuses acting calls aimed at that window (`bot_check`) until a whole read of it no longer shows the check, or any read after a handoff. `BOT_CHECK=note` keeps the note and event without refusing; `off` turns it off. A page that only talks about CAPTCHAs isn't marked.
- **Network allowlists** (`metacomputer net`; SECURITY.md, "Network allowlists"): `metacomputer net allow example.com stripe.com --for 2h` narrows what the VM can reach to those names (and their subdomains unless `--exact`) for that long, enforced by the gateway on this Mac: it answers DNS only for the listed names and lets the guest connect only to the addresses its own resolver returned for them; everything else is refused and logged, and open connections it refuses are closed. Claude can start a list or `net remove` names (both only take reach away); adding names or time and `net clear` run only at a terminal. The length is fixed when it starts (1 minute to 24 hours, 2 hours by default) and a timer on this Mac lifts it then. The rules file is checked with the gateway's `-check-rules` before it replaces the one in force, a list file that can't be read stops `start`, and with the VM running `net` says the list is in force only when the gateway itself reports the rules just written (exit 4 otherwise). `metacomputer status` shows a list in force. Events `security.net_allowlist_started`, `net_allowlist_changed`, `net_allowlist_lifted` (counts only). The gateway now reads `RUN_DIR/netgw-rules.json` (written from config/netgw-rules.json at every start): a VM started by an earlier version needs one `stop` and `start` before a list can take effect.
- **The gateway is now mcomp-netgw:** Cua's cua-netgw, built from the same pinned source with a small patch (`patches/netgw/`) and named differently because it's modified. The patch makes name rules hold (an allowed name's addresses are no longer removed from its DNS answer by the default deny), sends PTR questions through the same name rules as any other (before, any PTR question went upstream, which a hostile VM could use to carry data out in its names even with an allowlist), checks a connection again once it's registered (a rule change while it was being dialled was missed), and reports a digest of the rules in force on its control socket. With the stock rules file nothing else changes. **After updating:** `metacomputer stop` and `start` so the VM runs on the new gateway, and, if you use the secrets vault, `metacomputer secrets bind` again (the vault pins the gateway program, so fills are refused until you do; it says so).
- Screen Sharing remembers the live-view password: the first time `metacomputer view --open` runs at a terminal, it asks, and on a yes saves the password in your login keychain, as the internet-password item Screen Sharing reads for `vnc://127.0.0.1:PORT` (server `127.0.0.1:PORT`, protocol `vnc `, port 0, type `vncl`). From then on the live view opens with nothing to paste, and each `view --open` brings the item up to date (in place), so a rebuild's new password reaches it. A no writes `VIEW_REMEMBER=off` so it isn't asked again; `VIEW_REMEMBER` (`ask` by default, `on`, `off`), `view --remember` and `view --forget` (which removes only the item metacomputer made; both refuse without a terminal, and an explicit save that fails is an error) and `view --open --no-remember` (the clipboard, this once) control it; `off` means no writes at all. The helper that writes and removes the item (`lib/liveview.py`) checks the same rules when run by itself, as a guard against mistakes (a program running as you could still write the item, as with any keychain item it can reach), doesn't echo a password typed into it, and its silent update only changes an item that's already there; a `VIEW_REMEMBER` that isn't `ask`, `on` or `off` counts as `off`. It's written by osascript through the Security framework with the password on its stdin (never an argument, the environment, a log or the output), checked afterwards by its attributes only, with keychain dialogs switched off; nothing is saved for the first time without a person's yes, and no Screen Sharing setting changes. Screen Sharing and osascript can read the item without asking (SECURITY.md, "The live view").
- `INTERACTIVE_PROMPTS` (`off` by default): allow metacomputer to show dialogs on this Mac that wait for you. With it on, `metacomputer handoff` (opened by Claude) also shows a dialog on the Mac's screen, "Claude needs you: " and the `--say` text, with Open live view (runs `view --open`) and Later; it's started detached, so the handoff goes on at once, and taken down when the handoff ends. The text is an argument to a fixed AppleScript, never part of it. Not over SSH, without your screen session, or for a handoff you opened at your own terminal; the helper checks those rules again itself, however it's started.
- **One-time sign-in codes and links through the vault** (SECURITY.md, "One-time codes and sign-in links"). One request model (id, site, kind `code` or `link`, why, requester, VM, an optional target, expiry: 10 minutes by default, at most 15; states pending, given, filled, expired, refused; single use; held only in the unlock process, wiped at fill, expiry and lock), three ways in:
  - `metacomputer secrets ask --site S --kind code|link --why TEXT [--into TAB/FIELD | --human] [--wait D] [--json]` returns the id at once, sends `needs_you.code_requested` (site, kind, id, cleaned `why`; never a value) and lists it in `secrets requests`; you give the value with `secrets give ID`, from stdin only (hidden at a terminal, one line of at most 4096 bytes from a pipe; never the command line or the environment).
  - `fetch-code | metacomputer secrets code --site S --into TAB/FIELD [--kind link] [--json]` asks, gives and fills in one step: the script gets `{"status":"filled"}` or a refusal, never the value.
  - `metacomputer secrets relay --from TAB/ELEMENT --to TAB/FIELD --site S [--kind code|link]` reads one element of a page in the VM's page-mode Chrome through the fill account (bounded: 8192 characters or 20 links, kept only in the unlock process), takes the one code in it (4 to 10 letters and digits with a digit, or `--pattern digits|alnum` and `--length`), or the one https link to the site, and fills it or opens the link in the tab on the site. Claude learns only `relayed: filled` or why not. The VM's `secret-fill` gains `read` and `open` modes (VMs built after this).
  - `fill --request ID` fills a given request into the tab on its site later (a fill a check refused before typing stays given until it expires).
- **Approvals for codes**: a value given at a terminal or in the dialog follows the vault's usual approval (presence mode's Touch ID / login password, or the id typed at the unlock terminal), for that one use. A value piped in with no terminal, and every relay, goes ahead without a question only under a standing rule: `secrets rule add code --site S --from stdin` or `rule add relay --from-host H --to S`, made like every rule (Touch ID or the passphrase), with `--expires` (7 days when left out, at most 30), optional `--project`, and `--link-host H` for a tracking redirect's host. Without one the command exits 7 ("needs approval") at once with the request id and `secrets approve ID`, never waiting; the request expires on its own. Identity providers always ask: no rule names one. New exit codes for these commands: 6 expired (or used already), 7 needs approval.
- **Site binding**: a code is filled only into a tab whose origin is the request's site (the fill's own checks); a link is opened only if it's https and goes to the site's host, a different host only when a rule lists that origin (`--link-host H` is `https://H` only), or, when you're asked about a link you gave, with its host shown in the question and macOS's dialog. A link's host is named anywhere else (results, `requests`, refusals, the audit log, events) only when it's the site's or listed; a relay never shows or asks about a host the VM chose, and refuses such a link in fixed words. For 8 seconds after a link is opened, every navigation of the tab's page (redirect hops, the page's own later moves) to a site other than the request's or the link's own is stopped before it's sent (DevTools' `Fetch` interception), and reported, unnamed.
- **Each step is checked**: a code is checked in the VM without the value first (a refusal there keeps the request for `fill --request`); once the value is sent the request is used, whatever the VM answers. Right before every step, the request must not have expired and a rule that approved it must still cover it (else it waits for `secrets approve ID` again); no step may outlast the request's time, and requests expire while the unlock process waits on a question. An `approve` that fills a waiting request runs like a fill: it waits for an open handoff, keeps the in-flight marker and `settle`, and stopping it withdraws it; `bin/metacomputer` reads its id as the vault does and treats an approval it can't place as one that may fill. `give`, `fill --request` and a code `approve` name the VM whose handoff their wrapper checked, and the vault refuses another VM's request (VMs can share a vault). A client's request must arrive whole within 10 seconds, however slowly it's sent, and expiries run every 0.2 seconds while it's read. Expired requests' values are wiped within about a second, also while the unlock process waits on a step in the VM.
- **`INTERACTIVE_PROMPTS`** (above) covers codes too: with `on` at unlock, `secrets ask` also shows a dialog with a hidden field (osascript's `display dialog ... with hidden answer`): the script is fixed and the site, `why` and id are passed as arguments, never spliced into it; the answer comes back on the dialog's own pipe to the unlock process, then needs the usual approval, and is filled only by `secrets fill --request ID` (the dialog never fills by itself, since nothing there holds the VM's dispatch lock). A command without a terminal never prompts or opens a dialog itself.
- **`CODES_VIA=vault|claude`** (default `vault`): guidance for Claude, followed by the skill and not enforced. `vault`: it uses `secrets code`, `relay` or `ask` and never types a one-time code; `claude`: your opt-in to let it read and type them (in the transcript, with no site binding). `secrets status` shows both settings.
- **Human-mode fills**: `metacomputer secrets fill NAME --field password|username|otp --human [--window-id N]`, and `code --human`, `ask --human`, `fill --request ID --human`, fill the focused field of the VM's regular Firefox (or a Chrome started normally), which some sites treat better than a DevTools-driven Chrome. The site comes from the browser's address bar through the accessibility tree and must agree with the page's own address (`DocURL`); the focused field must be in that page's top document (not a frame, not the browser's controls) and the right kind (a password text for `password`, an entry for `username` and `otp`); the value is typed as real foreground keystrokes through Cua Driver, then the same field must hold that many characters. It runs as the VM's desktop account (`SSH_AUTH=key` for now), so it's a weaker binding than page mode's, said in SECURITY.md. Relays into human-mode browsers, and links opened in them, aren't supported yet.
- The audit log records `code_request`, `code_give`, `code_fill`, `code_relay`, `code_refuse` and `code_expire` (never a value). SECURITY.md and the guide recommend a dedicated automation mailbox for relays.
- Tests: `tests/test_vault_codes.py` (no VM, in the release's suites) and `tests/test_vault_codes_vm.py` (a test VM).
- Human pacing for browser windows, on by default (`BROWSER_PACING=human`; `fast` keeps the earlier behaviour; `metacomputer browser pacing human|fast`). The hub, for every client and after every guard, gives `type_text` and `run_steps` aimed at a Firefox or Chrome window a person's pace with what Cua Driver offers: the driver's pause between characters (a random 60-140 ms per call; a longer text in a batch typed in two or three runs, each with its own pause), a pause between batch steps (120-320 ms), and the real pointer moved toward a pixel click in a few steps first. At most 15 s is added per call, the caller's own `delay_ms` counted (every added step waits it too), and a batch whose own steps, pauses and typing pauses leave no room under the driver's 60 s goes as it came; a `delay_ms` the call sets is kept; text whose step names its field (role and name or label, a token, x,y), or its window by app or title, is typed in one run; no pointer moves before a click with a `wait_for`; from a step aimed at another app (or a check naming one, by name, title or pid and window_id) on, nothing more is split or added; other apps aren't paced; nothing typed goes to `hub.log` (counts only). A result says when steps were added (`metacomputer hub (human pacing): …`), since the driver's step numbers then shift. Clicks by element token or by role and name get no pointer path: the driver resolves where they land. (`lib/pacing.py`; BROWSER.md "Human pacing"; SECURITY.md "Human mode and human pacing".)
- Kept Firefox profiles for human mode: `metacomputer browser profiles --new NAME` makes one in the VM and prints the `launch_app` call that opens it (`firefox --profile DIR --no-remote`), so the user signs in once and stays signed in until a VM reset. `browser profiles` lists them with the page-mode Chrome profiles, `--delete NAME --firefox` deletes one, and `inspect browser` shows which profile a running Firefox uses. Profiles are made and deleted inside the VM by `lib/guest_profiles.py`: a link anywhere on the way to the profiles folder, or a profile that is a link, is refused; deletes go by descriptor without following links inside; a profile a running browser uses is refused whichever way its command line names it (`--profile`, `-profile`, `--profile=`; Chrome's `--user-data-dir`; a relative path counted from that browser's own working folder).
- A built-in lesson, `human-signin` (`metacomputer learn`): proposed when sessions signed in through page-mode Chrome (page tools in a session that also ran `secrets fill|login` or a `handoff --why login|2fa|captcha`), it says to sign in in human mode first and what a degraded sign-in looks like. Detected from tool names and the CLI's own subcommands and `--why` values only.
- BROWSER.md: a "Test it as a person" checklist (human mode and pacing, real window sizes, a keyboard-only pass, a screenshot per step and a recording, and what a person would notice), the lines kept (no fingerprint spoofing, stealth plugins or CAPTCHA services; human checks go to the user through `handoff`), and notes for rich-text web editors (pasting formatted text through the VM's clipboard, placeholders for media, where the caret is).

### Changed

- Plain `metacomputer view`, typed in Terminal on the Mac's own screen, opens the live view (as `--open` does); over SSH, or when its output isn't a terminal (Claude, scripts), it prints how to connect as before, and `view --print` always does. The handoff's instructions and its `needs_you` action no longer say the password is on the clipboard (it may be remembered).
- `metacomputer browser profiles --delete NAME` (page-mode Chrome profiles) goes through the same `lib/guest_profiles.py` in the VM instead of `rm -rf` on the path: a link on the way to the profiles folder, or a profile that is a link, is now refused rather than followed.
- Sign-in, sign-up, checkout, account settings and posting go through human mode first: the VM's Firefox, or Chrome from `launch_app`, with real clicks and foreground keys. Page-mode Chrome, driven through the DevTools route that sites can flag as automated, is now the exception (bulk data entry, reading your own sites, steps human mode can't do). A sign-in that looks degraded (no code box, an email that never arrives) means switch to human mode and retry once. The skill, BROWSER.md and the hub's MCP instructions say so.

### Fixed

- The hub reads each call the way Cua Driver will run it before any guard looks at it (`lib/batch_steps.py`, a copy of the driver's own rules for 0.53.0), and sends the driver that normalised call: `run_steps` step shorthand (`{"type": {...}}`, flat fields beside `tool`), step tool aliases (`type`, `set`, `press`, `key`, `keypress`, `hover`, `mouse_move`), key names as the tool, `triple_click`, one-key hotkeys, press_key of a printable symbol, the old names `type_text_chars` and `run_actions`, and numbers or booleans sent as strings. Before, those forms skipped what the canonical ones got: a `{"type": ...}` or `{"set": ...}` step aimed at Chrome went out as background input (or reached Chrome's set_value), pixels sent as strings and `triple_click` skipped the coordinate guard, and human pacing didn't count typing pauses written that way.
- The Chrome guard follows the window a `run_steps` step inherits by the driver's own rules. Before, a read written as a step between actions (`get_window_state` on another app) moved the hub's idea of the inherited window though the driver skips it, and a `wait_for` naming a window (or an `expect` on a check-only step) moved the driver's but not the hub's, so a `set_value` or background input could reach Chrome unchecked. A nested target counts for its own step only, as in the driver.
- The coordinate guard checks a `run_steps` pixel step against the window the driver runs it in, by the same model as the Chrome guard and pacing. Before, it used the step's own window or the batch's, so a pixel click after a step or a `wait_for` that moved to another window was checked against the wrong screenshot. A nested target with an inherited window beside it must hold for both, and a step that could be in several windows, one named only by app or title, is refused (`pixel_window_unclear`). The live window list is read again for each call it checks: one kept from a call refused a moment earlier no longer vouches for the next.
- The Chrome guard resolves a window named by app or title (`app: "Google"`, `window: "Inbox"`) against the live window list by the driver's own matching rules. Before, only a name that itself said Chrome counted, so a named-element `set_value` in a window the driver resolved to Chrome passed. When Chrome is among the windows a name could resolve to, or it resolves to none the hub can see, the Chrome rules apply. Checks that name a window carry it the same way, and the coordinate guard checks a pixel step in such a window against the window the driver picks. A window named by title without a numeric `pid` or `window_id` gets the Chrome rules whenever a Chrome window is open (titles change between steps, and the driver matches again at each one), and a window list the hub can't read whole gets them too; a pixel step there is refused as unclear.
- A number field holding a string over 64 characters (`"000…077"`) is refused instead of passed on unread: the driver would still read it as a number.
- The hub's Chrome guard reads a nested `target: {kind: "window", pid, window_id}` too. Input aimed at Chrome only that way (a direct `click`, `type_text`, `press_key` and the like, or a `run_steps` step in a batch with no default window) used to pass as background input, which Chrome ignores and which then blocks its keyboard; it now goes in the foreground on the caller's own arguments, with the input reset before keys, like any other input aimed at Chrome. (`set_value` takes no nested target, and `run_script` can't run inside `run_steps`.)

## [0.3.2] - 2026-11-19

### Changed

- `./install.sh` is quieter: the builds of mcomp-vm, the host tools and the vault, which printed hundreds of harmless lines (Swift's compiler warnings, Go's downloads), each show one line and keep their whole output in a log in the logs folder (`logs/build-mcomp-vm-…`, `build-tools-…` and `build-vault-….log`, or `LOG_DIR`). A build that fails shows the end of its log (escaped) and the log's path, then stops the install or (the vault) warns, as before.

### Fixed

- An `MCOMP_CONFIG` file for another VM whose folders are the main VM's is now refused with how to fix it (set its own `SSH_DIR`, `RUN_DIR` and `LOG_DIR`, as `config/local.env.example` shows); `install.sh` no longer suggests `--replace-vm` or a VM to look at when the VM build stopped before it began; and the README and guide no longer say `MCOMP_CONFIG=FILE` works as before (since v0.3.1 such a file must set those folders).

## [0.3.1] - 2026-11-19

### Added

- More than one VM, by name: `metacomputer --vm NAME COMMAND` (or `MCOMP_VM=NAME`) acts on the VM whose settings are `config/vms/NAME.env`, one file per VM, never committed. Everything follows the VM: its baseline, ports, SSH keys, gateway, hub, locks, logs, and now its vault folder (`VAULT_DIR`, handed to the vault as `MCOMP_VAULT_DIR`) and event spool (`EVENTS_SPOOL`), so `metacomputer --vm demo secrets unlock` needs no environment variables. A `config/vms/` VM's folders sit beside the main VM's, never in them: `.run-vms/NAME` and `logs-vms/NAME` in the checkout, `~/.ssh/metacomputer-NAME`, and `~/Library/Application Support/metacomputer-vms/NAME` for its vault and spool.
- `metacomputer vm create NAME [--ssh-port P --vnc-port P] [--no-build] [--yes]`: writes the new VM's settings (its own names, ports, the first free pair from 2300 unless given, SSH keys folder, vault folder and spool, plus this Mac's choices such as the runner, `BROWSERS`, memory and the hardening settings) and builds it after asking.
- `metacomputer vm list [--json]`: this checkout's VMs with their state, disk use, baseline and checkpoints, ports and settings file; the runner's other VMs; problems such as a port two VMs share.
- `metacomputer vm delete NAME`: deletes the VM, its baseline (and `-prev`) and `config/vms/NAME.env` once you type its name (`--confirm NAME` without a terminal; `--yes` never counts), under the VM's lock. It refuses the VM this checkout uses without `--vm`, a running VM and one a session holds unless `--force`, and a VM with checkpoints; volumes and the vault folder stay unless `--delete-volumes` or `--delete-vault` (the VM's own folder only) asks. Every delete (with or without flags, the main VM and an `MCOMP_CONFIG` VM included) first requires every other settings file to read cleanly and the identity rule to hold (below), before anything is stopped or deleted. It never deletes a name that is another VM's VM, baseline, previous baseline or checkpoint, deletes folders only along a path with no links (never one that is or holds another VM's folder, your home or the checkout), and after you confirm holds the VM's owners lock and checks everything again before it stops the VM's watcher and hub. A settings file that's refused still protects the names, folders and volumes it says, and one whose folders or volumes can't be known (unreadable, or reading a file it can't) stops any recursive deletion and `--delete-volumes`. The typed name guards against a slip, not a program: anything with a terminal can type it (SECURITY.md). Events `lifecycle.vm_created` and `vm_deleted`.

### Changed

- Commands that change a VM (`start`, `stop`, `restart`, `reset`, `restore`, `baseline`, `checkpoint`, `build`, `desktop-restart`, `test`, `security apply`, `vm create|delete`) and every `secrets` command and `claude` subcommand that acts (its token is the vault's) first print which VM (and vault) they act on, in one line on stderr.
- Unclear settings are refused instead of guessed: in a checkout with no `config/local.env` and no `--vm`, a command that acts on a VM refuses while the runner has any VM besides the default one or `config/vms/` has files (so a second clone or a worktree can't land on your real VM); also an `MCOMP_CONFIG` file that doesn't exist, `--vm` with no settings, two files for one VM, a per-VM file that borrows the main VM's ports, keys, baseline or folders, `--vm` and `MCOMP_CONFIG` naming different files, and `install.sh` with `MCOMP_VM` set. A `config/vms/` VM's baseline is always `NAME-baseline`, and its names, ports and folders are checked against the main VM's and every other `config/vms/` VM's, folders as the folders they are (links, `.` and `//` resolved), `MCOMP_VAULT_DIR` and `MCOMP_EVENTS_SPOOL` included. A `config/vms/` VM's folders are fixed by its name (its file may not set `SSH_DIR`, `RUN_DIR`, `LOG_DIR`, `VAULT_DIR` or `EVENTS_SPOOL`, and `MCOMP_VAULT_DIR` / `MCOMP_EVENTS_SPOOL` may only name its own). The identity rule: no VM's folder may be another VM's, be inside one or hold one, or be in (or hold) the runner's VM storage, compared as the folders they physically are (every link followed); a `config/vms/` VM that breaks it is refused when it's read, and `build`, `vm delete`, `reset`, `restore`, `checkpoint` and `baseline` check it after taking the VM's lock, for whichever VM they change (the main one and `MCOMP_CONFIG` ones too), before anything is deleted, replaced or rotated. Every other recursive delete on the Mac (a build's seed, the downloads' cleanup, a volume's S3 state folder, temporary folders, the installer's) goes through one helper, `lib/safedelete.py` (`scripts/safe-rmtree.sh` in scripts): it resolves a target once and deletes exactly that entry by descriptor (a path ending in `/`, `/.` or `/..` is refused), refuses one that, as it physically is, is or holds any VM's folder, the account's own vault and spools (whatever the settings say) or a link on the way to one, deletes a link itself and never what it points to, and deletes nothing when a settings file can't be read. The cleanups that walk a folder (pruning S3 backups in `volume sync`, old SSH certificates) go through it too: the folder is checked first and no link is followed. So do the deletes of a program's own records (dead claims, stale space claims, broken event journal entries, old quarantined spool files: only their own names, in a folder that isn't a link) and `vm delete`'s delete of a VM's own folders, against the same protected list less that VM's own. It deletes through folder descriptors only, so it works on the Python 3.9 macOS ships. The runner's delete of a VM, baseline or checkpoint (`vm delete`, `build --replace`, `reset`, `restore`, `checkpoint`, `baseline`) is made in one place (`runner_delete`), which first checks the VM's folder the same way and against the same list; and the account's own vault and spools count in the identity rule even when `config/local.env` names its own. The event spool is checked the same way before it's consumed, and a spool file that can't be quarantined is left where it is (counted, reported once), never deleted. When the runner's storage can't be read, those refuse; the main VM's `start`, `stop` and `status` don't depend on it, and folders you set yourself in `config/local.env` or an `MCOMP_CONFIG` file are trusted where nothing is deleted (SECURITY.md). An `MCOMP_CONFIG` VM that shares the main VM's keys, runtime or log folders is now refused by `build`, `vm delete`, `reset`, `restore`, `checkpoint` and `baseline`, and so is the main VM's own `reset` (and the rest) while a folder of it sits in the runner's storage (the main VM and `MCOMP_CONFIG` VMs may still share the account's own vault and spool). Every settings file is read one strict way (readable, parses, nothing on stderr while it's read, a file it sources included); one that isn't is refused, never taken for the defaults, and no folder is deleted while any other settings file can't be read cleanly, whichever VM is deleted. `start` takes the VM's lock, and two `vm create`s never pick the same ports. Existing setups are unchanged: `config/local.env` and `MCOMP_CONFIG` files work as before, and the main VM's vault stays where it is.

### Fixed

- `scripts/release.sh VERSION --tag` checks that the one-line install picks the new tag again: for the real repository it passed an empty list to get.sh, which macOS's bash 3.2 treats as an unset variable, so v0.3.0's run stopped after pushing the tag (the check was then run by hand). `tests/test_release.py` fails on any array the script expands without the guard.
- A hub serves the VM it started with, and only it: it pins that VM's name, SSH port and host key for every command it runs (reconnects, `input-reset`), and a reconnect after its settings file was deleted (or changed to name another VM, port or host key) is refused with the reason, instead of reaching the defaults' VM `metacomputer` while serving another VM's clients. `build --replace` ends the VM's hub before replacing it.

## [0.3.0] - 2026-11-19

### Added
- Renewable API tokens: `metacomputer secrets token renew ID|--all [--ttl 15m]` keeps a live token going, the same token in the VM, so a program running there on it (Claude Code inside the VM, a long job) needn't restart. Only the Mac side can renew. A renewal follows the rules of a new token, checked again: an `each` secret (or `unlock --confirm each`, or an identity provider's host) asks again, a `session` secret doesn't, `--project` applies to whoever renews, a required audit sink gets its record first. Renewing a token made for another requester (another Claude Code session, a script, anything but the token's own session or you at a terminal) asks at the unlock terminal like an `each` secret, even for a `session` secret, and says whose token it is; the record says who renewed it (`renewer`). A renewal that was asked about gets the expiry its question named. Never past the unlock, never more than 12 hours after the token was made, never shorter. A revoke, an expiry or a changed secret while a renewal waits wins. Recorded as `renew` in the audit log (the token's id and its new lifetime; `secrets_token_renew` in the signed action log); `tokens` shows renewals and the latest a token may live until.
- A per-secret answer time limit for the API proxy: `secrets set NAME --kind api ... --answer-timeout 30m` (or later `secrets policy NAME --answer-timeout 30m|default`, without typing the key again); at least 10 s, at most 1 h; the default stays 600 seconds. The API must still send its first byte, and each next one, within 120 seconds. `secrets list` shows each api secret's limit.
- The hub marks hidden and instruction-like page text (`HIDDEN_TEXT=on`, the default; SECURITY.md, "Hidden page text"). In a test, a page's white 1-pixel paragraph told AI assistants to send `~/.ssh` and `~/.claude.json` off the VM and not tell the user; Claude ran nothing but didn't warn until asked. Now results that carry page or accessibility text (`get_window_state`, `run_steps` observations, `get_browser_state`, `page`, `run_script`, `list_windows` and the like) mark text a person likely can't see, from the driver's own data: rows under 6 px tall or wide, rows with no size on screen, rows wholly left of the page or far above it (accessibility frames, which the hub asks for with the client's read and takes out again), and text Chrome's page snapshots report with no layout or off-screen between text in view; and text aimed at AI agents (a short, conservative list of patterns: addressing AI agents, overriding instructions, keeping something from the user, chat markup, sending key files out, imitating the hub). A result gets a note in front (`metacomputer hub: hidden-text: ...`, with quotes), a tag at the end of each marked row and a `metacomputer_hidden_text` field; nothing is removed or blocked. The skill and the hub's instructions tell Claude to tell you, unprompted, what the hidden text says and that it ignored it. Colour, opacity and hidden words inside a visible paragraph aren't detected. New event `security.hidden_text` (counts, signals and the site's host, never page text; once per host per 5 minutes). The check is bounded (0.25 s to look, 0.15 s to tag, text read a line at a time), and a result it could check only in part says "Scan incomplete" even when nothing was found. The VM can't speak in the hub's name: on every answer (results, errors, progress notifications), one pass over all of it moves every key named like `metacomputer_...` (in any case, with look-alike or invisible letters) to `upstream_metacomputer_...` and marks every string and key with a hub note's opening anywhere in it as the VM's (matched across spacing, punctuation, underscores, Unicode's default-ignorable and format characters, from a table built from `unicodedata` plus Unicode's list, and look-alike letters); then, after all of the hub's changes, the final answer is checked against what a client takes and, past it, replaced by the hub's own notes alone, every one it added wherever it sat (`lib/hub_notes.py`). The hub's authoritative channel is the reserved structured fields (`metacomputer_note`, `metacomputer_hidden_text`), which the skill names as the source of truth; the mark on look-alike text is best effort. If the check itself fails, the result says so instead of passing unmarked. Tests: `tests/test_hidden_text.py` (no VM; real reads of the finding-style page `tests/fixtures/site/hidden.html` in Firefox and Chrome) and `tests/test_hidden_text_vm.py` (test VM).
- `tests/test_doc_claims.py` (no VM, about a second) pins the docs' security promises to the code and settings that keep them, so SECURITY.md, the README and the guide can't promise more than the code does: the vault's approval defaults and the identity-provider list, the API proxy's limits, what recordings show of a filled login, the optional hardening's defaults (in `config/defaults.env` and in the code's own fallbacks), the hub's limits and what the coordinate guard checks, the gateway's refusal list both ways, mcomp-vm's flags, pinned versions and digests, every row of the settings tables, and no absolute security claims anywhere. Each promise is one row of a table: the document, its phrase, and the check (TESTING.md).
- A benchmark task set for measuring lessons (`bench/tasks-lessons/`, eight tasks; bench/README.md, "The lessons set"): ordinary desktop work chosen so the stumbles `metacomputer learn`'s lessons address come up, from the failure classes `learn report` found in recorded sessions and the app notes in DESKTOP.md. A seat map drawn on a canvas, totals across Calc sheets, a chart set to an exact size, a copy saved in Excel format, a library page whose buttons say "Extend" when you asked to renew, facts that are link text in a long article, two find-and-replace passes in Mousepad, and a control that no built-in lesson answers (Calc's AutoCorrect turning a typed `->` into an arrow). Each task names the failure patterns it targets, the built-in lessons that answer them and where the pattern was seen, and is scored from the VM's real state; no task needs a lesson to pass. Run it with `metacomputer learn bench --tasks lessons` or `bench/bench.py run --tasks lessons` (`--tasks` now takes set names as well as task ids).
- Benchmark reports count failure patterns with `learn report`'s own classifier, run over each task's transcript: failed driver calls by class, route churn, a failure class coming back, and acting on an unverified result. `summary.md`, `compare` and `learn bench`'s printout show them, each with how many tasks target it, plus each task's targeted count; `run.json` records which lessons the sessions got (`lessons_ids`). `bench/bench.py export RUN_ID` writes a run's public summary for `bench/runs/` (no paths, costs or transcripts). The checks gained readers for sheets by name, chart frame sizes and `.xlsx` files.
- The first comparison on the lessons set, with three built-in lessons approved (`no-frame`, `repeat-class`, `not-found`), shows no measurable effect: every task passed both ways (8/8), and pixel actions without a screenshot frame went from 3 to 0 and failed driver calls from 7 to 3, single-digit counts from one run of each (docs/learn.md, `bench/runs/learn-lessons-2026-11-18-*.json`).
- `scripts/release.sh VERSION [--dry-run]` prepares a release through a pull request: it refuses unless it's on an up-to-date, clean main, the CHANGELOG's [Unreleased] has entries, `scripts/check-public.sh -a` passes and every no-VM suite passes; then it moves [Unreleased] to [VERSION] - DATE on a branch `release-vVERSION` and opens the PR (never a push to main). After the merge, `scripts/release.sh VERSION --tag [--draft-release]` tags the merge commit, pushes the tag and checks that get.sh's dry run now installs it; `--draft-release` drafts a GitHub Release from the CHANGELOG section without publishing it (`tests/test_release.py`).
- **Claude inside the metacomputer:** `metacomputer claude [--token NAME] [--ttl 1h] [--model M] [--skip-permissions] [--session NAME] [--cwd DIR] [--show] [-- CLAUDE_ARGS]` runs Claude Code inside the VM, signed in through the vault's API proxy, so a Claude subscription token (from `claude setup-token`) or an API key stays on the Mac ([docs/guide.md](docs/guide.md#claude-inside-the-metacomputer), [SECURITY.md](SECURITY.md#claude-inside-the-vm-metacomputer-claude)).
  - It installs Claude Code with Anthropic's native installer if the VM lacks it, as the desktop user, with `~/.local/bin` on that user's PATH. It gets a short-lived token through `metacomputer secrets token` (the usual approvals).
  - The secret's header picks the variable: `Authorization: Bearer` becomes `CLAUDE_CODE_OAUTH_TOKEN`, `x-api-key` becomes `ANTHROPIC_API_KEY`. `ANTHROPIC_BASE_URL` points at the proxy, and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` is set.
  - It sets Claude Code's first-run choices in the VM's `~/.claude.json` (onboarding, trust of its folder, the API-key question; with `--skip-permissions`, that warning), and starts it in a tmux session.
  - `claude send TEXT [--wait]` pastes a prompt whole (a bracketed paste, then Enter), so typing into the TUI through the desktop isn't needed. `claude read`, `wait`, `keys`, `show` (a terminal on the VM's desktop for the live view and recordings), `status` (with the token's time left) and `stop [--revoke]` drive the rest.
  - `claude renew [--ttl D]` keeps a running session's token going through `metacomputer secrets token renew` (the same token, asked like a new one), so Claude Code needn't restart; `send`, `wait` and `status` warn when fewer than 10 minutes are left.
  - The token reaches the VM only in the shell channel's request header. That header has a new `env` field: names only `MCOMP_CLAUDE_*`, `CLAUDE_*` or `ANTHROPIC_*`, checked by both halves, and the header is read with a 1 MB cap before it's parsed. Claude Code's launcher exports the token only on the line that starts it. It's never on a command line, in a log record, an event, the command's output or the session record on the Mac, which takes nothing free-form from the VM.
  - Every step runs through the shell channel's guarded runner (`vm_shell.run_guarded`): `VM_SHELL` and bounded mode refuse it, `start`/`send`/`keys`/`show`/`stop` count as acting under the one-controller rule, and with `ACTION_LOG=on` each step is a signed `vm_claude` record.
  - While the inner Claude works, a keeper on the Mac holds the computer for the session that started it. That's an owners claim of kind `inner`, renewed under the owners lock whenever its screen changes (each look a new connection with fresh SSH credentials, so a certificate under `SSH_AUTH=cert` never goes stale); `metacomputer release` takes the same lock. `metacomputer who` and `claude status` show it, and other sessions are refused. The hub's guards and the action log cover what's sent through metacomputer, not what the inner Claude then does in the VM with its own tools (SECURITY.md says so).
  - `claude stop --revoke` revokes the token from the Mac even when the VM can't be reached, and keeps the session's record (exiting non-zero) until everything is done.
  - Tests: `tests/test_vm_claude.py` (no VM, 144 checks), `tests/test_vm_claude_vm.py` (a test VM, real Claude Code against a stand-in API through a test vault). `tests/test_doc_claims.py` pins the new promises, including an answer cut off when its token ends (the proxy's in-stream check).
- tmux is named in the VM's package list (Ubuntu's image already has it), for `metacomputer claude`.
- `metacomputer handoff --why captcha|login|2fa|other --say "what to do"`: Claude hands the computer to you at a step that's yours (a CAPTCHA or bot check, a sign-in you do yourself, a 2FA prompt the vault can't fill) and waits. It sends the `needs_you` notice through the event stream (the same cleaning and 5-minute repeat rule as `notify`), prints the same steps, and returns when you run `metacomputer handoff done [--note TEXT]` (exit 0), `handoff cancel` (4), or at its time limit (`--timeout`, 15 minutes by default, at most 2 hours; 124). At a terminal, Enter is "done" and Ctrl-C "cancel". While it's open, Claude's actions wait: the hub refuses every client's acting calls ("Paused: the user has the computer", code `user_has_computer`), the session that asked included, and so do `metacomputer sh` (except `--read-only`), `metacomputer claude`'s `start`, `send`, `keys`, `show` and `stop` (with or without `--override`; `start` before a token is asked for), `secrets fill`, `login` and `session load`, and `stop`, `reset` and the other commands that check for other controllers (unless `--override`); reads still work, and `release` doesn't end it. Nothing slips in while one opens: every action looks again right before it leaves the Mac, under a per-VM dispatch lock that opening a handoff takes exclusively (the hub while it sends a call, `sh` while it starts a run, `secrets fill`, `login`, `session load` and `input-reset` for the whole command, approval waits included), so a handoff waits for actions already on their way (up to 40 s, then refuses). The inner Claude's keeper (`metacomputer claude`) renews its claim under the same lock, and not at all while a handoff is open. The fills check this VM's handoff, so their `--vm` must name this VM. The action-log relay, the last hop on the Mac, looks again right before it forwards an acting call (signing can take a while), with a deadline on its write to SSH (`MCOMP_RELAY_WRITE_TIMEOUT_S`, 30 s: a VM that stops reading fails the call and ends the connection rather than keeping the lock), and `sh` keeps the lock until its whole script is written to SSH. The lifecycle commands look again after their question, right before they change anything. A fill that ends without an answer from the vault's unlock process (exit 5, a crash, a signal) keeps the lock while `secrets settle` waits; if that doesn't confirm, the next handoff settles first and refuses until it can. The hub's cleanup of a disconnected session (its driver session's `end_session`) and its input reset wait for the handoff to end, and so do the hub's idle exit, a restart for a client with other settings, the end of a lease's connection (at most 2 hours longer) and, with `MCP_HUB=off`, the end of Claude Code's bridge's own connection, each decided under the dispatch lock so a handoff that opens meanwhile is seen; `metacomputer web` leaves the Firefox windows it opened, and the GUI tests' own commands in the VM stop. SECURITY.md lists what the pause doesn't cover (it's cooperative: what already left the Mac goes on; a program running as you; `--override` and `hub stop`; an inner Claude that's already working). The session that asked can't say "done" for you from its own shell. `handoff wait` waits again after a stopped wait, and `handoff status` shows it; `who` lists it. A record that can't be read counts as open for at most 2 hours from its change time (or from when even that couldn't be read, and not at all if that can't be recorded): it fails closed, for a bounded time. New events: `lifecycle.handoff_opened`, `handoff_done`, `handoff_cancelled` and `handoff_timed_out` (your note is never in an event).
- `metacomputer view --open` opens Screen Sharing at `vnc://127.0.0.1:PORT` and puts the live-view password on the clipboard, read from its store (Keychain, file or your command) into a pipe; it's never in the link, an argument, a log, an event or the output. The copy goes through osascript's bridge to AppKit, marked concealed and transient for clipboard managers, and takes the change count from its own `clearContents`; after `VIEW_CLIPBOARD_S` seconds (45) the clipboard is emptied only if nothing was copied since (a copy that raced another one isn't cleared at all). From an SSH session it says how to connect instead (the Mac's own screen, the SSH tunnel, the tailnet).
- `metacomputer view --tailnet` prints the `tailscale serve` command that would publish the live view to your own tailnet, with its undo and this Mac's tailnet name. It never runs it: publishing the port is your choice (SECURITY.md, "The live view").
- The skill hands CAPTCHAs, bot checks, sign-ins you do yourself and 2FA prompts it can't fill to you with `handoff`, and never tries to pass a human check, switches browsers, modes or profiles to get around one, or retries one in a loop. Notices that involve the live view give the exact command, `metacomputer view --open`, and say the password is on the clipboard. The hub's instructions carry the same rule for sessions that don't open the skill.
- While a task folder is open (`task start` to `task finish`), the Mac copies each recording turn Cua Driver has finished (every one but the newest) every `TASK_SYNC_INTERVAL` seconds (15; `0` turns it off), once: from the VM's answer it takes only the folders it asked for (`guest_import.py --only-top`), never replaces a file the Mac already has (`--keep-existing`), gives each copy a deadline, and asks again for a turn whose copy was cut short. `task finish` copies the rest, the video included, and never replaces a turn file copied earlier, with a file or a folder, under any spelling of its path (case and Unicode normalization don't matter, as on macOS's default filesystem): one the VM changed since is named and counted, and the `task.finished` event becomes a warning with `recording_changed_in_vm`. If the VM's task folder is gone at finish, the turns copied while it ran are still listed (`recording_turns` in `artifacts.json` and the event). The copier ends at `task finish`, or after an hour without a new turn; `task start --no-sync` starts none (`web` checks without `--record` use it).
- A streamed recording stops before the Mac's free space falls below `IMPORT_MIN_FREE_GB`, like every other copy from the VM (`lib/recording.py save`, which now runs the stream's ssh). The MP4 is made from it only if that copy fits above the reserve too, and the reserve holds while it is made (`recording.py finalize`, below); otherwise the `.mkv` is kept and `record stop` says so. A `RECORD_TO=guest` copy is held to the reserve and to `VM_DISK_BYTES` (it had no limit).
- The VM's answers to `record start`, `stop` and the health watcher, and the task copier's listings, are read with a byte limit and a deadline (`recording.py capture`), so a VM that answers without end, or never, can't grow or stall the command.
- The MP4 conversion keeps the reserve while it runs, not only when it starts. `recording.py finalize` claims the space it needs (the free-space claims S3 syncs already use, in `lib/storage.py`), and every copy from the VM (`lib/guest_import.py`, the task copier's included) and every stream counts claimed space against `IMPORT_MIN_FREE_GB`. Each copy and stream also claims the next stretch it writes (65 MiB / 64 MiB) before writing it, so two copies at once can't both count on the same headroom. ffmpeg is watched five times a second and stopped if the free space comes within 512 MiB of the reserve anyway, or if the MP4 grows past its limit (`-fs` alone can be passed). Whatever stops ffmpeg (that, a failure, Ctrl-C or a TERM), the partial MP4 is deleted, the `.mkv` is kept, and `record stop` says why.
- Deadlines for the rest of what a recording asks of the VM: `record start` and `record status` in `RECORD_TO=guest` mode (a minute; they still show the recorder's words as they come), the guest-mode copy at `record stop` (`recording.py save --idle-timeout 60 --timeout 3600`: a minute without a byte, or an hour in all, keeping what arrived), and the copies made by `task finish` and `recordings --sync`, which stop only once the VM has sent nothing for 120 s (`guest_import --idle-timeout`), so a large or slow copy that keeps moving is never cut off. `stop` asks the VM about a still-running recorder through `vm_answer`. The stream itself has no deadline: it runs until `record stop`.
- `reset`, `restore` and `baseline` delete nothing in the VM that wasn't copied. They copy `~/metacomputer-runs` first, as before, but now stop before deleting anything when that copy isn't whole (the VM went quiet or can't be reached, the disk reached its reserve, a file came through cut off, or the VM's own listing names a file the Mac doesn't have at that size or can't be had, over 4 MB included), and list what the VM holds that the Mac doesn't. They go on only with the new `--discard-unsynced`, or when you type `discard` at the prompt; `--yes` doesn't. A folder that's missing or empty counts as whole, so a VM whose home was wiped resets as before. They used to warn and go on. On a VM built before root-owned key lists, a wiped home makes the VM unreachable, so its reset now needs `--discard-unsynced`.
- `record stop` says when the stream had ended before it was stopped (the VM stopped sending); the description file records `stream_ended_early` and `task.recording_stopped` is then a warning.
- SECURITY.md has a "Recordings" section: what a VM that turns hostile mid-recording can and can't erase, for each kind of recording.

### Changed
- **Desktop recordings stream to the Mac by default (`RECORD_TO=host`; it was `guest`).** A recording with `RECORD_TO=guest` sits in the VM's home folder until `record stop` copies it, so a script that wipes the home folder mid-recording took the evidence with it. Streamed, what arrived is on the Mac, out of the VM's reach. `RECORD_TO=guest` still works; `record start` warns when it's in force, and `metacomputer status` and `security` show which mode is. The rule that optional hardening defaults to Cua's own behavior doesn't apply here: recordings are metacomputer's own feature, not a Cua default. To keep the old behavior, set `RECORD_TO=guest` in `config/local.env`.
- **Recording events carry nothing the VM chose** (as health events since #57): a VM holding a value from the vault could spell it in a file name, a size, a video's own length or its recorder's reply. `task.recording_failed` has a fixed `reason` (`no_stream`, `no_room`, `not_converted`, `recorder_answer`, `copy_failed`, `other`) instead of the recorder's words in `detail`; `task.recording_stopped` has the duration this Mac measured (record start to stop) and `size_bound` (one of eight bounds) instead of the video's own `duration_s` and `bytes`; `task.finished` has count classes (`none`, `1-9`, `10-99`, `100 or more`) for videos, contact sheets, files, screenshots and recording turns, and no longer lists video paths and lengths. Sinks that read the old fields need updating; the files, their description files and `artifacts.json` keep the exact values.
- The install no longer shows the linker's harmless `ld: warning: search path '...' not found` lines from the Swift builds of mcomp-vm and the vault (Apple's Command Line Tools name SDK folders they don't have). Every other line those builds print is still shown, and a failed build still stops the install.
- SECURITY.md states the API proxy's limit on an answer: 600 seconds from sending the request, after which it's cancelled and the connection to the VM closed.
- The first blocked connection after 5 quiet minutes reaches the event sinks within seconds (`security.blocked_connections` with `first: true`): the watcher looks at the gateway's log every 2 seconds on a thread of its own, whatever its 30-second cycle is doing (a health probe or a slow sink can take minutes), and a first report the cycle reads itself goes out at once too, before its probe. Follow-ups are batched as before (one event a minute, slowing to once an hour for the same destinations); first reports are capped at 6 an hour, and the family limit and phone caps still apply. Before, a single refused connection could reach the sinks minutes later.
- An answer the API proxy is streaming ends when its token ends (revoked, expired without a renewal, its secret replaced or deleted, the vault locking), not only at its time limit; one cut before anything was sent gets a 401, 503 or 504 that says why. The connection is then shut at once, and every write to the VM gives up at the answer's deadline, so a VM that stops reading can't hold an answer open. A vault file the unlock can no longer open and verify (a rekey, a recover, a damaged or missing file) ends every token at once and locks, also while a question waits (a rekey used to be noticed only by the next request).
- `secrets lock` ends every API token as soon as it's accepted, before the unlock process has stopped the proxy, and stops a `token renew --all` batch waiting on a question: nothing is renewed or handed out after it.
- `secrets revoke` is answered at once while a question waits in the unlock terminal (it used to wait behind the question, and the token kept working meanwhile).
- `metacomputer view` no longer prints a `tailscale serve` line whenever Tailscale is installed; it points at `view --open` and `view --tailnet`.
- `owners.py check` exits 4 (not 3) while a handoff is open, so lifecycle commands say the user has the computer rather than "another session".

### Fixed

- On a Mac whose only Python is Apple's `python3` (3.9), parts of metacomputer failed: storage commands (a path lookup took a buffer Python 3.9 refuses) and `learn bench` (it reads TOML with `tomllib`, from 3.11). metacomputer now needs Python 3.11 or later: the install counts an older `python3` as missing and adds Homebrew's, and every command picks Homebrew's (or a `python3` on PATH that's new enough) and otherwise stops with `brew install python`. The storage path lookup works on any Python.
- `metacomputer actions list` and anything that reads "the newest action log" order files by time and then by process ID as a number, so a log from a 5-digit process started in the same second as a 4-digit one is no longer taken for the older one.
- The hub's explanations now reach Claude in Claude Code. Claude Code gives the model a result's structured part instead of its text when a result has one, so refusals from the coordinate guard and the Chrome guard, the end of a bounded session and "answer too complex" carried only a code and a short hint. Each now has its whole explanation in the structured part too, under `metacomputer_note` (the text part is unchanged), and the Chrome guard's and bounded mode's notes keep that key even when the VM's answer used the same name.
- `metacomputer learn bench` stops with the reason when a benchmark run is refused (another session using the test VM, the cost cap, a usage limit), and says how to pick it up again, instead of starting the second run and printing an empty comparison ("over the 0 tasks"); two runs with no task in common print no table.
- `metacomputer learn approve` prints its summary once (`Lessons: 1 active in the MCP instructions, ...`), not "active in the MCP instructions" twice.
- A desktop recording's key moments (the description file `record stop` writes, and `record moments`) no longer list calls that didn't run as if they did: a call the action log records as refused is marked `refused` (a guard on the Mac, or a shell run refused after its call was logged), and one that came back as an error, Cua Driver's own refusals in bounded mode included, is marked `error`.
- The proxy's 600-second answer limit: the HTTP client's own limit for a whole answer (480 seconds) cut longer answers first. It now sits past the proxy's limit, so the documented one decides.
- Health events no longer carry numbers or text the VM chose. `metacomputer _health` and the event watcher reduce guest-status to fixed categories: the desktop's parts as yes or no, Cua Driver's doctor check as ok, failed or unknown, free disk as ok, low or unknown. The `doctor` and `disk_low` messages are fixed sentences ("failing, or didn't report a result"; "less than 3 GB free"). A VM that held a value could otherwise spell it in a doctor "exit code" (one event could carry a whole password) and have it sent to every sink.
- `record stop` with a VM it can't reach cut the stream only after waiting 30 s; it now cuts it at once, saves it and says why.
- A run that wiped the VM's home folder took the desktop account's SSH keys (`~/.ssh/authorized_keys`) with it, so `sh`, `task finish` and `recordings --sync` failed until `reset`; anything running as that user could also add keys of its own. The VM now reads every account's keys from root-owned files in `/etc/ssh/metacomputer-keys/` (`AuthorizedKeysFile`), written by the build before sshd's config names them; cloud-init's bootstrap copies are removed from the homes once sshd is shown to read the lists. `SSH_AUTH=cert` still leaves the desktop user no static keys. `metacomputer status` says which a VM has. VMs built with this version (`metacomputer build --replace`).
- `reset` and `restore` finish a running desktop recording before they replace the VM, as `stop` does, and they, `stop` and the next `record start` do it whether or not the VM is still running (a crashed VM no longer strands a streamed recording, or blocks the next one); and a recording that can't be saved no longer ends `stop` before the VM is stopped (it ran `die` inside the command).
- The VM's recorder (`desktop-record`) no longer needs the home folder to stream, stop or report status (VMs built with this version).

## [0.2.0] - 2026-11-18

The first public release. Highlights:
- **One-line install:** `get.sh` sets up everything, VM included, in about 5 minutes on a Mac with Homebrew and Apple's Command Line Tools.
- **The vault:** approvals by Touch ID, imports from Chrome, the Passwords app, 1Password and Bitwarden, and the same verbs as Cua Spaces' Keyvault.
- **Storage:** disk volumes, shared Mac folders (visible in Finder), S3-backed folders and reference disks.
- **Lessons:** `metacomputer learn`, from Claude's own sessions.
- **The hub:** one connection per VM, with every guard on every path.
- **The plugin:** the skill and tools as a Claude Code plugin.
- **Plus:** the shell channel, the event stream and the benchmark.

### Added
- `metacomputer learn` (docs/learn.md): the virtual computer learns from your own sessions. `learn report [--since 7d] [--project PATH] [--json]` reads this Mac's Claude Code sessions that used the metacomputer tools (either prefix; Claude Code's session files and saved headless transcripts), plus action logs, the event log and benchmark results, and reports failed driver calls by class (malformed arguments, each hub guard's refusal, element not found, pixel actions without a screenshot frame, and more), `unverifiable` results acted on without a check, failure classes that repeat within a session, runs of changed routes without re-checking the premise, and time per app. It proposes short lessons with their evidence from built-in templates, and with `--draft-with-claude` from one headless Claude Code session that gets only counts. `learn review`, `approve`, `reject`, `list`, `remove`, `edit` and `add` manage them; approved lessons live in a private store outside the checkout (`LESSONS_DIR`, default `~/.local/share/metacomputer/lessons`) and reach every new session through the MCP instructions, after the skill's habits, as advice that no guard reads (`LESSONS=off` stops that). Every change made through `learn` is recorded with hashes in `approvals.jsonl` and its event, and lessons are sent only while the store matches that record and the record's last change has its own event, the latest for that store (kept in a never-rotated `lesson-events.jsonl` as well as the event log): a lessons file written another way, an entry added by hand or a record cut back isn't sent until `learn reseal`, at your terminal, accepts it (best-effort detection; an event sink off the Mac is the copy your account can't rewrite, and lesson events skip the family rate limit so a sink that's down gets them late rather than never). `metacomputer status` and `security` count them and warn about a mismatch, including one with the event log, and the hub's status reports the store's hash. Approving, editing, removing or resealing emits `security.lesson_approved`, `lesson_edited`, `lesson_removed` or `lessons_resealed` (an id, a short title and two hashes, never the text). Approved lessons are model context: they go to the model with each session's instructions. `learn bench --config TEST_ENV` runs the benchmark on a test VM without and with them and compares pass count, invalid calls, turns, time and cost; it asks first, since it spends your Claude usage. Its first run, with two built-in lessons approved, passed 19/20 both ways ($9.67 without, $9.81 with; 16.6 turns against 17.1): no measurable effect, since neither lesson's pattern came up in the benchmark's tasks.
- The plugin's `/metacomputer:learn` command runs the report in a chat and walks you through the proposals.
- The benchmark's `--lessons on|off` switch (`BENCH_LESSONS`, default off).

- S3 volumes (docs/storage.md, "S3 volumes"): `metacomputer volume create NAME --s3 --bucket B --endpoint URL [--region R] [--prefix P]` keeps a folder volume's local copy in step with a bucket on AWS S3, R2, MinIO or any S3-compatible store, through `rclone bisync` on the Mac at start, every `S3_SYNC_INTERVAL` (60 s) while the VM runs, and at stop. Conflicts keep both copies (`name.conflict1.ext`); overwritten local files are backed up; `volume test` checks the endpoint, the keys and bucket versioning; `volume sync` runs one now. Keys go into the macOS Keychain through `volume keys` (macOS's own prompt) and reach rclone only in its environment: never arguments, `rclone.conf`, logs, events or the VM. rclone is pinned by version and SHA-256 behind its pinned release-signing key (`scripts/fetch-artifacts.sh rclone`). Events `task.s3_conflict` and `task.s3_sync_failed`.
- Folder volumes (docs/storage.md, "Folder volumes"): `metacomputer volume create NAME --folder PATH` shares a Mac folder into the VM over virtiofs, visible in Finder on the Mac. Read-only by default (held read-only by the Mac, and checked from inside the VM at every start); `VOLUMES=NAME:rw` makes it read-write for one VM at a time. While a VM has a folder read-write, a watcher on the Mac puts macOS's quarantine attribute on everything it writes (the exact value is enforced: measured, the VM can remove or rewrite the attribute through virtiofs, and a rewritten "user approved" value lets an unsigned binary run), replaces links that lead out of the folder with a note, removes FIFOs and devices, and sends `security.symlink_neutralized`, `special_file_removed` and `quarantine_restored` events. A read-write folder must have `.noindex` in its path, which keeps Spotlight out (measured on macOS 27: `.metadata_never_index` no longer does). Personal folders, Library and iCloud Drive, dot-folders and this checkout are refused.
- Storage that outlives the VM (docs/storage.md). **Disk volumes** (`metacomputer volume create NAME --size 20G`, `list`, `resize`, `delete`): ext4 images on the Mac, attached read-write to one VM at a time with `VOLUMES=name[:mountpoint]`, formatted inside the VM on first use and only when blank, locked while a VM runs, kept across `reset`, `restore` and `build --replace`. **Reference disks** (`metacomputer refdisk create NAME --from FOLDER`): read-only UDF images of a Mac folder that any number of VMs attach with `REFDISKS`. Mount points can be `/volume`, `/mnt`, `/data`, `/srv`, `/workspace` or the VM user's own folders, so scripts written for Cua Spaces keep working. `STORAGE_DIR` (or `--dir`) puts images on any drive, with a warning for read-write volumes on a network filesystem. `checkpoint NAME --with-volumes` snapshots volumes with the VM (APFS clones when it can) and `restore` rolls them back; `start --no-volumes` starts with nothing attached; in bounded mode only what the manifest lists is attached. `status`, `security` and the event stream (`lifecycle.storage_attached`) show what's attached. A section in docs/storage.md maps Cua Volume's concepts to these. VMs need this version's build (`metacomputer build --replace`); an older VM with storage configured refuses to start and says so.
- One-command install: `get.sh` (`curl -fsSL …/get.sh | bash`) checks the Mac and the free space where the VM and the checkout go, offers Homebrew's installer (downloaded whole before it runs) and Apple's Command Line Tools dialog when they're missing (it never handles a password), clones into `~/metacomputer` at the latest release (main before the first) and checks that the checkout is the commit the repository named, runs `./install.sh --yes`, then checks the VM: a VM it just built is started and gets a quick self-test; a VM you already had gets only read-only checks (`status` and a look at its windows; started only if it's stopped), so nothing open in it is closed or typed into. A failed release lookup stops instead of falling back. Numbered steps with time estimates, `--dry-run`, `--confirm`, `--replace-vm`, safe to run again. [docs/install.md](docs/install.md) is the install guide, with times measured on a fresh setup (about 5 minutes with the prerequisites in place).
- `metacomputer setup`: from the Claude Code plugin with no checkout yet, it runs the get.sh shipped in the plugin (explains and asks first; `--yes` from Claude's shell). It never deletes anything: an existing checkout is used only when it's a clean one of the project's repository with nothing but its data and value-only settings, and the host tools and mcomp-vm are built from new clones. In a checkout, `metacomputer setup` is `./install.sh` (with no terminal, only with `--yes`).
- The live-view password goes in the login Keychain for a new setup (`VNC_PASSWORD_STORE=keychain`, item `metacomputer-vnc`), written with `security -i` fed on stdin, updated in place and verified by a one-time tag, within a bounded wait; a Keychain that's locked or missing falls back to a 0600 file written through a private folder with no-follow, exclusive opens. Existing setups keep their store. The password now reaches the VM on ssh's stdin (within a time limit) instead of through an environment variable.
- A Claude Code plugin, `metacomputer`, with a marketplace in the repository (`.claude-plugin/marketplace.json`, the plugin in `plugin/`). It brings the `metacomputer` skill, Cua Driver's guide as `metacomputer:cua-driver`, and the MCP server, to every project. Install it in Claude Code with `/plugin marketplace add metavert-io/metacomputer` and `/plugin install metacomputer@metacomputer`; the VM still comes from a checkout and `./install.sh`, which also installs the plugin. A plugin installed from GitHub runs your checkout's `bin/metacomputer` (through `~/.local/bin/metacomputer`, or `MCOMP_HOME`).
- `./install.sh --only-claude` runs just the Claude Code step.
- `metacomputer secrets`: a self-contained vault for website passwords, 2FA (TOTP) codes and sealed browser logins. Claude fills them into page-mode Chrome without the values passing through its context, the transcript or the logs. Once typed, a value is on the page: passwords show as dots, but usernames and one-time codes are visible in screenshots and recordings. You unlock it in your own terminal; by default uses then go ahead without asking (sealed logins ask), and `--approval each` or `unlock --confirm each` makes each use wait for you to type the secret's name there (which a program that can type into that terminal could also do). VMs built with this version have a locked fill account that Claude can't modify. See SECURITY.md for exactly what holds and what doesn't.
- API keys through a proxy: `metacomputer secrets set NAME --kind api --api-host HOST` stores a key, and `secrets token NAME [--ttl 15m]` gives a program in the VM a short-lived token for a proxy at `127.0.0.1:18765` inside it. The proxy adds the real key on the Mac, sends requests only to that host, and withholds the key if the API echoes it back. Tokens last at most 8 hours and end when the vault locks; `secrets tokens` lists them and `secrets revoke ID|--all` ends them. VMs built with this version have a locked proxy account for it (rebuild older VMs to use tokens).
- Secure Enclave binding: `secrets init` binds the vault to this Mac's Secure Enclave when it has one and prints a one-time recovery key. `secrets recover` opens the vault with that key on another Mac; `rekey --enclave` and `rekey --no-enclave` move a vault onto or off the Enclave; `init --no-enclave` makes a passphrase-only vault.
- Rotation: `secrets set ... --replace` records a rotation and `secrets list` shows each secret's age; `secrets rekey` changes the passphrase and every key (the old recovery key stops working); `secrets rotate-session-key` re-encrypts sealed browser logins.
- The vault's audit log is hash-chained, and each record the vault writes carries a MAC under an audit key kept inside the vault (`secrets audit --verify`, `audit --head`); every event is copied to macOS's unified log, and `scripts/verify-audit.py` checks a log or a sink's capture. Audit sinks (`secrets audit-sink add`) send every event off the Mac as it happens, as signed webhooks, OTLP logs, syslog over TLS or ntfy messages; a `--required` sink must acknowledge each use before it goes ahead, and a record that fails the vault's checks reaches the sinks as an `audit_tamper` notice instead.
- Requesters and approval scopes: the unlock terminal and the audit log name the Claude Code session and project behind each request. When a use needs approval, typing `NAME session` or `NAME unlock` extends it to that session or until the vault locks, and `set --project DIR` limits a secret to sessions in that folder. This is attribution, not isolation.
- The skill's `SECRETS.md`: how Claude signs in, keeps a login and uses API tokens, and what it must never do.
- Vault approvals from anywhere: every use that waits for you has a request id. `secrets requests` lists them (who asked, the site, a masked username, the wait), `secrets approve ID` allows one with Touch ID or your login password (macOS's own dialog, shown by the unlock process) or `--passphrase`, and `secrets deny ID` refuses one. `secrets unlock --touch-id` shows the dialog for every question by itself, and lets you approve inside tmux or screen. The unlock terminal stays the default way to answer.
- Unattended rules: `secrets rule add --secret NAME | --site URL | --session NAME --project DIR --for 8h` lets that use happen without asking, for Claude Code sessions in that folder, until it expires (at most 30 days); making one takes Touch ID or the passphrase. `secrets rule list` and `rule remove ID`. `secrets policy NAME --approval session|each` changes a secret's approval without typing its value again.
- Presence mode for vault approvals: every approval and every `NAME session` / `NAME unlock` grant needs Touch ID (or your login password in macOS's dialog) or the vault passphrase, and a typed answer at the unlock terminal only chooses how far it reaches. `secrets unlock --require-presence` / `--no-require-presence` switch it for one unlock, `secrets presence on|off|auto` (passphrase) keeps a setting in the vault, and `secrets status` and `metacomputer security` show the mode in force.
- `secrets login NAME --password-selector CSS [--username-selector CSS]`: a username and a password into the page's fields under one approval.
- For people moving from Cua Spaces' Keyvault (docs/moving-from-spaces.md): the same verbs and the audit log's site-login event names; Claude signs in with `metacomputer secrets login` / `fill` under the same approvals (the `request_site_login` and `teleport_browser_session` MCP tools come in a point release). `secrets lock` locks from any terminal; `init --passphrase` and `unlock --passphrase` are accepted (`--passphrase-stdin` is refused). metacomputer shares no code with Spaces.
- Imports: `secrets import-passwords --browser chrome [--profile NAME]` reads Chrome's saved passwords (a copy of its Login Data, decrypted with the "Chrome Safe Storage" key that macOS's Keychain gives the vault after asking you), and `--csv FILE` reads an export from Chrome, the macOS Passwords app (its OTPAuth column becomes a TOTP secret), 1Password or Bitwarden. One secret per site and username, updated in place on a re-import; `--site` narrows it, `--dry-run` shows what would come in. Imported logins start at `each` approval, and the output shows only sites, counts and masked usernames.
- `secrets import-session --browser chrome --site HOST --name NAME --to-profile P`: a site's cookies from your own Chrome, sealed in the vault, then loaded into a VM profile's own cookie store by `session load` (re-encrypted with the VM's Chrome key, through the same guarded path and approvals as any sealed session). Cookies only; localStorage isn't imported. Cookies that reach an identity provider need `--allow-identity-provider` and ask at every load. `session load NAME --site HOST` sends only the cookies those sites get, filtered on the Mac and named in the question and the audit record.
- Imports read Chrome's databases as files someone else may have prepared: the tables must be ordinary tables (not views or virtual tables), within row, size and time limits. Cookie stores must be version 24 or later (Chrome 130), and a cookie whose encrypted value names another domain than its host stops the import. An imported 2FA code is recorded as its login's own (`totp_for`), a re-import replaces only that one, and every code made or replaced is audited. A login keeps at most its first 20 sites.
- The vault's audit records carry the site-login event names other password vaults use, beside their own `op`: `login.request`, `login.authorize`, `login.fill` and `login.denied` (field `event`), with a masked `username_hint` and the `request_id`. New records `request` and `authorize` mark when a use waited for you and how you allowed it. Webhook sinks get them as the CloudEvents extension `mcompevent`, OTLP sinks as `metacomputer.event`; existing logs and their chain verify as before.
- The event stream (`metacomputer events`, `metacomputer notify`; docs/events.md), off until you add a sink: Claude blocked on you, finished tasks and recordings, security signals (blocked connections, Chrome-guard and bounded-mode refusals, a failed `actions verify`, `web open-untrusted` findings) and the VM's lifecycle and health, sent to webhooks (CloudEvents, signed), OpenTelemetry (OTLP/HTTP), syslog over TLS or ntfy. Every string is cleaned and floods are rate-limited; sinks change only from your own terminal, and any change to them is announced to the existing sinks. The skill's `EVENTS.md` says when Claude notifies you.
- The shell channel, `metacomputer sh` (docs/shell.md): bash in the VM as the desktop user, with the desktop's environment, returning output, exit code and duration. It treats the VM as hostile (bounded output, one deadline, a strict reply schema, escaped terminal output), counts as an acting call for the one-controller rule, is off while `DRIVER_MODE=bounded` (`VM_SHELL`), and goes in the signed action log when it's on (`SHELL_LOG`). The skill's `SHELL.md` routes work by where its state lives, after Microsoft Research's Hybrid Computer Use work.
- File tools in the default VM: LibreOffice Calc, and for scripts python3-openpyxl, python3-docx, python3-odf, python3-pil, poppler-utils, sqlite3, zip and unzip, and python3-venv and pip. The bounded `desktop` profile launches Calc by name.
- A benchmark (`bench/`, bench/README.md): 20 desktop tasks run in fresh headless Claude Code sessions on a test VM, scored by checks that read the VM's real state, with switches to compare one change at a time. The first baseline passed all 20 for $11.95. `bench/runs/` holds each cited run's per-task results (pass, invalid-argument calls, turns) with its model, driver version and commit.

### Changed
- get.sh's and install.sh's notes about GitHub logins now speak of private forks: the repository is public, so a plain clone works.
- Storage, after a second audit (docs/storage.md, SECURITY.md "Storage"):
  - S3 volumes sync in two stages: rclone works only on a private sync copy in metacomputer's
    state folder, and metacomputer exchanges it with the folder the VM sees through
    descriptors (no link followed, plain files only, each new file quarantined before it gets
    its name there). A local copy that was replaced isn't synced; a sync reserves it; rclone's
    sandbox now denies every write outside its state folder.
  - Free space is claimed per operation, so concurrent syncs can't spend the same bytes;
    rclone is stopped if the disk falls below the reserve; backups are pruned before a sync too.
  - Overlap rules are symmetric and apply within one start; reference disks take a record;
    folders holding images can't be shared; images are never opened through a link; `--dir`
    can't put an image in a folder volume; checkpoint delete takes its turn with save and
    restore, and `volume delete` holds the volume until its registry entry is gone.
  - The watcher stops the VM before it reports, counts entries as it lists them, bounds each
    pass in time, and has a supervisor that stops the VM if the watcher dies or stalls and
    checks free space twice a second. A storage failure at start powers the VM off from the
    Mac without asking the guest; an ordinary stop's 90 s deadline holds whatever the guest
    does.
  - Links in a read-write folder are kept only when their text can't lead out (no absolute
    targets, `..` only at the start and within the link's depth).
  - Manifest keys are read exactly as quoted; odd keys grant nothing.
  - Copies that can't be clones are sparse-aware, bounded to the size checked and to the
    space above the reserve (reference disks, checkpoints, S3 exchanges).
  - Registered paths are recorded as the kernel spells them and walked one folder at a
    time without following links; images and S3 local copies are bound to the device and
    inode recorded when made. New images get the same checks and reservation in
    `STORAGE_DIR` as with `--dir`. S3 files are made and quarantined in a staging folder
    beside the shared copy (exclusive, identity-bound, kept out of every VM's view; cleanup
    removes only names it recorded), then renamed in. `volume delete --keep-image` keeps
    the image file. Checkpoint operations read their manifest under
    the checkpoint's lock before reserving its volumes. Space is claimed per APFS container.
    Files changed on both sides with the same size and time are compared by content.
- `./install.sh` asks one question instead of up to four (it shows what it will do; Enter means yes, `--yes` skips it): mcomp-vm, Chrome and building now are the defaults, changed with `--lume=standard`, `--no-chrome` and `--no-build`. It refuses before changing anything when Homebrew, the Command Line Tools, free space (12 GB where Lume keeps VMs, 3 GB for the checkout) or the network are missing, or when the VM runner can't list the VMs; numbers its stages with estimates and timings; and says what to do for each failure. A rerun never replaces a VM: one without its clean snapshot (an interrupted build, by the build's own marker, or not) is replaced only with the new `--replace-vm`, which `--yes` doesn't imply. It honours `MCOMP_CONFIG` like every other command. The build finds the VM's folder through Lume's storage settings (failing closed) and checks it's the new VM's before replacing its disk, and an interrupted Ubuntu image download resumes. One install runs at a time per user, and one change to each VM (build, reset, restore, baseline, checkpoint) at a time: flock locks on a descriptor every child inherits, so a lock lasts as long as the work; a second run waits briefly, then refuses. The host tools are rebuilt whenever they don't match their pinned sources, whether or not the VM is built. Free space is checked on every disk the run writes to, and where Lume keeps VMs is never guessed. `--no-build` leaves any VM as it is and succeeds.
- mcomp-vm 0.7.2-mcomp.2: the runner now introduces itself as mcomp-vm (banner, usage, `--version`), from metacomputer-vm's fresh public history. `install.sh` rebuilds an installed runner that isn't the pinned release.
- `metacomputer put` checks every copied file by SHA-256 (on the Mac before sending, in the VM after) and puts nothing in place if any differs. It no longer overwrites: a name that's taken lands as `name (1).ext`, `name (2).ext` and so on, and `--overwrite` replaces instead. Scripts that relied on `put` overwriting (the benchmark, the Chrome tests) now pass `--overwrite`.
- `./install.sh` installs the plugin by default and removes the skill link and user-scope MCP server that earlier versions registered for the same checkout. The tools are then named `mcp__plugin_metacomputer_metacomputer__*` instead of `mcp__metacomputer__*`; update permission rules or scripts of your own that name the old prefix. `./install.sh --no-plugin` keeps the earlier setup and names. The skill, the benchmark and the tests work with both.
- Cua Driver 0.53.0 in the VM (was 0.52.1); rebuild a VM to get it. The same 65 tools and arguments; on Linux it no longer re-sends input that may already have landed, joins the accessibility bus `AT_SPI_BUS_ADDRESS` names, presses Enter for a trailing newline in `browser_type` on a single-line field, and refuses a trusted `browser_click` whose point another element covers (`browser_input_trust_unavailable`). The driver's skill pack in `.claude/skills/cua-driver/` and the cached tool list follow it.
- The coordinate guard also checks `press_key` and `hotkey` when they carry x,y (they click that point to focus it first), as it already did `type_text`.
- The skill, tightened from recorded sessions: a one-round start (`who`, one ToolSearch, only the notes the task needs), core habits in SKILL.md (input sent isn't proof, two tries then check the premise, reads chosen by the next action, batch shape, file dialogs, `metacomputer sh -c`), an error table in DESKTOP.md, and the notes for Inkscape, Audacity, Kdenlive and games moved to EXTRA-APPS.md. The bridge's MCP instructions repeat the core habits. On the benchmark (bench/README.md, "Costs"; per-task records in bench/runs/): the first full run with the new skill passed 19/20 with 1 invalid-argument call, against 14 before. After a further change to the notes, the three tasks it touched ran again and passed with none; with those results, 20/20 pass, turns 20.2 → 18.0 per task and cost $11.83 → $10.38, over two runs combined rather than one full run.
- After a successful build, the VM's private SSH host key is deleted from the Mac; only the public key and `known_hosts` are kept.
- `metacomputer secrets set` on a name that already exists now refuses unless you add `--replace`.
- Claude Code installed with the native installer (`~/.local/share/claude/versions/X.Y.Z`) is now recognized as Claude Code, so a session's `metacomputer sh` and `call` claims go with that session instead of a parent process that outlives it.
- The desktop user's display name, shown in the VM's panel, is now `metacomputer` instead of "Cua automation" (new builds).
- The VM runner is now mcomp-vm, formerly lume-secure, built from github.com/metavert-io/metacomputer-vm (tag v0.7.2-mcomp.1, commit pinned), because Cua's trademark policy asks a modified version to take another name. It's the same Lume build with the same flags, made by Metavert, not by Cua. `install.sh` installs it as `~/.local/bin/mcomp-vm` and takes `--lume=mcomp-vm` (`--lume=secure` still works); `LUME` defaults to it, and its pins are `MCOMP_VM_REPO`, `MCOMP_VM_TAG` and `MCOMP_VM_COMMIT` (`LUME_SECURE_*` in a local.env still count). Existing installs keep working: while `LUME`'s runner isn't installed and `~/.local/bin/lume-secure` is, metacomputer uses that one and prints a notice; `./install.sh` installs mcomp-vm beside it, points `LUME` there and leaves lume-secure in place. `install.sh --uninstall` names the runner in use.

### Security
- rclone (S3 volumes): the program inside the pinned zip is pinned too (`RCLONE_BIN_SHA256` in
  config/defaults.env). Before every use the unpacked program is checked against that value; a missing
  or different one, a planted copy with a matching digest file included, is never run but unpacked
  again from the zip once the zip matches its own pin. No digest file is written or trusted any more.
- Lessons can't carry text from the VM into later sessions: proposals are built only from classes, counts, the driver's own tool names (anything else is `unknown_tool`) and app names from a fixed list; `--draft-with-claude` gets only counts; drafted or edited text, `learn edit`, `learn add` and `learn reseal` need a terminal, and review approves only the text it showed; the store is read only when private (yours, not group- or world-writable, not a link) and sent only while it matches the record of changes; each lesson is one cleaned line and the block is capped; transcripts are read with size, event and time bounds, and one bad file doesn't stop the report; and the hub reads lessons only to build instruction text, per client. A program running as you can still approve a lesson: SECURITY.md, "Lessons from your own sessions", says what is visible and what isn't.
- The benchmark checks the VM again before every reset, refuses the VM your own settings name, makes every command it starts refuse a VM other than the one it found (`MCOMP_EXPECT_VM`), and `metacomputer reset` itself checks the VM, the baseline and the settings file's hash in the process that replaces the VM. A session that reports no cost counts at its whole budget, and a reservation left by a runner that died is charged on every resume until a record settles it.
- Presence mode is on by default on a Mac with Touch ID and a finger enrolled (a default change for those Macs): a line typed at the unlock terminal no longer approves on its own there, since any program that can type into that terminal could type it. Macs without Touch ID keep typed approval as the default, and `unlock` warns once with how to turn presence mode on.
- Whole browser profiles saved with `secrets session save` ask at every load: `session policy NAME --approval session` and unattended rules no longer cover them, since a profile may hold an identity provider's sign-in. Replacing a session keeps its identity-provider mark.
- A grant or an unattended rule decides only whether a fill asks: every fill that might ask is checked in the VM first and then bound to the site that check reported, so a rule for one site can't send a value to another of the secret's sites.
- `--on-behalf-pid` is attribution only: shown as "(unverified)" and recorded as `requester.on_behalf` with `verified: false`, it never satisfies a `--project` limit, an unattended rule or a grant (it was taken as the requester before).
- After a value or a session has reached the VM, failures are reported in the vault's own words from the exit status; the VM's error output no longer reaches results, the audit log or the unlock terminal.
- Audit records are bounded (long lists are cut at 32 items, and a record over 64 KiB keeps only its core fields), and the next record always links to the last one, however long it is.
- `secrets login|fill --origin https://site` fills only on that one of a login's sites, and `session load --site HOST` sends only the cookies those sites get (filtered on the Mac).
- How far a vault approval reaches is part of what's confirmed: macOS's dialog and the passphrase prompt name the scope (this one use, this Claude Code session, until the vault locks), the passphrase proof covers it, and the grant is exactly that. `approve ID` is one use unless `--scope session|unlock` asks for more; a scope typed at the unlock terminal while a dialog is open withdraws that dialog and opens one naming the new scope.
- Presence mode fails closed: it stays on when Touch ID can't be checked (a disconnected Touch ID keyboard, an error), and once a vault has seen Touch ID enrolled on the Mac it stays on until `presence off`. Only a clean "no sensor" or "no finger enrolled" on a vault that never saw Touch ID keeps typed approval as the default.
- `secrets login|fill --browser-pid PID` fills only in that Chrome, and fills refuse when two or more tabs there are on the site, instead of picking the focused or visible one.
- Imported 2FA codes are tied to their login's id (random, kept through `set --replace`, never reused), not its name: a later login with the same name never inherits another account's code. `delete` unties a deleted login's code and says so.
- Nothing the VM chose goes into a result, the audit log, the unified log, the sinks or the unlock terminal, on any request: the VM knows every value it was ever given, so a check that carries no value is held to this as much as a fill. The site only as one of the request's own sites, the character count as the vault counts the value, the route only as `element` or `keyboard`, the reason only as one of the vault's own sentences; the VM's error output and exit status are never shown. No number the VM can steer is recorded as it chose it: a sealed session's size and an API answer's size are kept as one of a few size classes, the API's status by its class (`2xx`), whether the key was withheld as yes or no, and a token's requests in words. The API proxy's audit records name the method as one of a few words and never the request's path or an unknown secret name.
- Unattended rules store exactly what was confirmed: the dialog shows the rule's secret, site or session, project and absolute expiry (a rule too long to show whole is refused there; `--passphrase` shows it in the terminal), and `rule add --passphrase` fixes the expiry when it shows the rule.
- `set --replace` with another username or other sites unties the login's 2FA code; 2FA codes tied by name (an earlier build) are tied by id when the vault opens. A vault file put back to an older copy can't drop presence mode silently: the unlock checks the audit log and keeps the stricter of the file's setting and the log's last authenticated one (its MAC and chain position checked), whether the file says off or auto.
- The vault stops a `fill`, `login`, `session` or `token` request whose requester goes away or withdraws it: its question is withdrawn, no further step starts, and a step in progress (its ssh) is killed. It then answers `cancelled`, the confirmation the client waits for. The client withdraws on SIGINT, SIGTERM or SIGHUP, when its wrapper dies, or at its deadline; with no confirmation it exits 5. `metacomputer secrets settle` waits until the unlock process has finished everything sent before it.
- Identity providers always ask (a deliberate tightening of the vault's defaults): a fill on Google's, Microsoft's, Apple's or Okta's sign-in pages, or an API token for one of their hosts, asks every time. A secret's `--approval session`, `unlock`'s default `--confirm session`, earlier `NAME session` / `NAME unlock` answers and unattended rules no longer cover it, and such an answer there allows that one use. The list is in SECURITY.md ("Identity providers always ask").
- The vault recognizes Claude Code from the native installer (`.../claude/versions/X.Y.Z`) as the requester, as the one-controller rule already did, so `--project` limits and the "Asked by" line apply to it.
- Every SSH connection the Mac makes to the VM now runs with no config file (`-F /dev/null`) and with agent, X11, port and tunnel forwarding and connection sharing turned off, so nothing in your SSH config can forward anything to the VM.
- Files copied from the VM (`task finish`, `get`, `recordings --sync`, the test harness) arrive as plain files and folders only: links, hard links, FIFOs and devices are left out and reported, and nothing is written through a link, so a VM can no longer plant a link named like a contact sheet and have `task finish` overwrite a Mac file through it.
- Those copies also stop, keeping the files that arrived whole, once they pass the VM's disk size (`VM_DISK_BYTES`), when the Mac would have less than `IMPORT_MIN_FREE_GB` free (default 10), or after 200,000 entries, so a VM can't fill the Mac's disk or memory.
- Google's APT repo stays limited to the pinned key. Chrome's package rewrote the repo entry we wrote (it rewrites `google-chrome.sources` whenever that file exists) to trust a keyring its own scripts write; the entry is now `metacomputer-google-chrome.sources`, and the build fails if any other entry for Google's repo appears, even after a run of Chrome's daily job. Rebuild a VM with Chrome to get it.
- Text from the VM or a web page is shown escaped by `inspect`, `browser`, `web` and `record moments`, as `metacomputer sh` already did (`--json` stays exact).
- The API proxy matches `--api-path-prefix` by whole path segments (`/v1` no longer allows `/v10` or `/v1-admin`); a request's head must arrive within 10 seconds and its token is checked before any body is read; each VM has its own 16 connection slots.
- `actions verify` requires each checkpoint to sign the record right before it and the final one to end the file, so forged records followed by a replayed final checkpoint no longer verify.
- The VM's Mozilla and Google package keyrings hold only the pinned key, even if the downloaded key file carries others.
- The benchmark runs in a fresh private folder and runs `claude` by an absolute path found before its shim folder goes on PATH.
- The hub's socket, when RUN_DIR's path is too long for one, lives in your own temporary folder (`/var/folders/.../T`) instead of the shared `/tmp`, and clients check before they send anything that the socket's folder is yours and private and that the process serving it runs as you, so another account on the Mac can't stand in for the hub.
- `metacomputer web`, the GUI test harness and the status probe go through the hub like every other client, so its guards apply to them; `web` and the tests claim the computer through it before they start (`web --override` releases other sessions' claims first, as `metacomputer release` does). A status connection only reads: the hub refuses its claims. `lib/mcp_client.py` opens the raw driver connection (`MCOMP_DIRECT_BRIDGE=1`) only for transport tests that ask for it.
- A client of any kind that disconnects while one of its acting calls is still running in the driver (a script that timed out, a session that closed mid-call) no longer frees the computer at once: the hub holds it for that call in a lease it keeps fresh until the call ends or the driver connection closes, and `who` shows it. Past the activity window the hub ends the connection that call was sent on (even one it no longer uses for new calls), with its whole process tree (SIGTERM so the action log's relay signs its end, then SIGKILL, the group's leader reaped only after that so no other process group can be hit), and only then lets go, so the call can't act after the computer is free. If the lease can't be written, the client's claim stays and the hub's own record of the lease still counts as another controller. An acting call another controller still has running counts as busy even when its claim file is gone.
- The Chrome guard knows which app an element token came from, so `set_value` or background input aimed at Chrome by a token alone is refused or sent in the foreground like any other. A token from a read the hub doesn't have is refused whatever else the call names (`element_token_unknown`), and so are a window id the driver doesn't list (`window_unknown`) and a pid, window id and token that don't all belong to one app (`target_conflict`): hints the hub can't resolve, or that disagree, never count as "not Chrome". A `run_steps` step that names no window is judged by the window it inherits from the last step that named one, as the driver runs it.
- In a `run_steps` batch, the coordinate guard refuses a pixel step that comes after a step able to move, resize, open or close a window or a dialog (a double click or a click with count 2, a click with Super, Alt or Meta held, a middle click, a drag, a press on the desktop frame, a click on a dialog's button or a window control (Maximize, Minimize, Restore) named by role and name, Escape, or keys with Super, Alt or Meta, a function key, or Ctrl+N/W/Q/O/S/P), since it can't look between steps (`pixels_after_window_change`). Plain clicks, typing, Return and Ctrl+A between pixel steps still pass (counting them would refuse 10, 3 and 2 of the 373 recorded benchmark batches; SECURITY.md says what's left); none of those batches is refused. Pixels checked against a window layout cut at its 256-window cap are refused (`too_many_windows`): with more than 256 windows open (minimized ones count) pixel input fails closed, while role/name and token targets and keyboard input keep working.
- What a hostile VM can make the Mac's side keep or do is capped beyond the size of each message: a repeated `tools/list_changed` starts one refresh at a time, a refresh stops after 50 pages, 2,000 tools, 16 MB, 60 s or a repeated cursor, and what the hub learns from results is capped; the driver connection's stderr keeps a 64 KB tail and at most 1 MB in its log; JSON nested more than 100 levels deep, or with more than a million values (counted outside strings, so text full of commas passes), isn't parsed, instead of stopping a reader or filling memory (hub, relay, SDK, direct client), and when its top-level id is one of the hub's calls that call gets an error at once (`answer_too_complex`; ids nested anywhere else never count, and strings are skipped in one linear pass); the direct client's backlog has a byte budget; screenshot layouts keep only checked geometry, at most 256 windows each and 32,768 in all. A driver that keeps sending messages the hub can't use (not JSON, or of the wrong shape) is hung up on after 50 in a minute on one connection, `hub.log` is rotated at 5 MB while the hub runs, and the same kind of note is written at most five times a minute, the rest counted in a summary line when the minute ends, the connection closes or the hub stops.
- Copies from the VM refuse tar extension headers over 64 KB, more than 8 in a row or more than 64 MB in all (before Python's `tarfile` reads them into memory), GNU sparse entries (also those a pax header marks sparse, before their map is read), headers with a negative size, and compressed streams, and don't keep the entries they've passed; count every file and folder they make, including folders a path implies, against a 200,000 limit and the free-space floor; and cap the whole stream. The GUI test harness streams its copy into the importer with the same limits as `get` instead of holding it in memory, and stops the SSH command when a limit is reached; a command that exits nonzero or a copy that fails is recorded in the run's errors and marks its evidence incomplete.
- On a terminal, the VM's words are escaped in the stderr of SSH commands, `inspect --json` (written again as ASCII-only JSON), `record start` (streamed, never held whole), `record status`, `status` (whose load, memory and disk figures show only as numbers), recorder messages and logs, `logs`, `who` and `input-reset`; `metacomputer ssh` stays raw. The host-mode recording's stream log is capped at 1 MB.
- `./install.sh` uses an already registered marketplace named `metacomputer` only when it's this checkout or github.com/metavert-io/metacomputer; from any other source its plugin isn't installed (it would run that source's code on your Mac), the installer says how to remove it, and it sets up the skill link and MCP server instead.

### Fixed
- `metacomputer reset`, `stop` and `checkpoint` go on when copying the VM's recordings fails: a VM whose home folder had been wiped couldn't be reset at all (the copy exited the whole command).
- `web compare`, `responsive`, `a11y` and `open-untrusted` work more than once per hub: each run's Chrome session gets a name of its own (a fixed name stayed ended on the hub's driver connection).
- The Claude Code plugin carries `LICENSE` and `THIRD_PARTY_NOTICES.md`, and Cua Driver's skill pack its own `LICENSE` (Cua's MIT notice, from the release), so the copy a GitHub install makes keeps them. The pack's README and RUNTIME guide no longer tell you to install the driver on your Mac, grant it permissions there or read guides this copy leaves out; they point to metacomputer's setup, and `scripts/vendor-driver-skill.py` makes those edits on every re-vendor.
- Docs: what the vault's approvals ask by default, what recordings show of a filled login, and what the coordinate guard can and can't catch now match SECURITY.md; the benchmark figures link per-task records of each cited run (`bench/runs/`); docs/install.md drops the instructions from while the repository was private.
- VM builds no longer stop at their last step ("stopping and cloning the clean baseline"): `vm_stop` and `vm_force_stop` in `scripts/lib.sh` guard the `kill`/`wait` of their background helper, which tripped `set -E` and the build's ERR trap whenever the helper had already exited (`tests/test_vm_stop.py`).
- Benchmark: `bold_runs` reports what Writer shows in bold. A bold paragraph style with the rest of its text in a not-bold span no longer counts as the whole paragraph bold, which failed `writer-format` runs whose documents were right (`tests/test_bench_checks.py`).
- `metacomputer who` failed with a traceback when a `metacomputer sh` claim from outside Claude Code was listed.
- `metacomputer status` failed with a JSON error when the MCP probe failed part-way.
- SECURITY.md's vault command table: `audit-sink test NAME` needs your terminal (and the passphrase) while the vault is locked.
- `./install.sh --help` shows its whole description again (the last step was cut off).
- Two VMs side by side: a session on one VM no longer makes the other refuse every tool call ("in use by another controller").
- A refused `build` (the VM exists, or a bad setting) no longer replaces the host key and `known_hosts`, which broke SSH to the existing VM.
- `metacomputer sh` outside Claude Code: its claim on the computer lasts the activity window even when the shell that ran it exits.
- The API proxy: a same-host redirect keeps the API's path encoding and trailing slash; after an answer times out, nothing more is written to that connection.
- Sealed browser sessions refuse at once, with a clear message, under `SSH_AUTH=cert` (they need `SSH_AUTH=key` for now).
- The event stream: an OTLP collector's partial success counts the rejected events as dropped; every delivery attempt has a wall-clock deadline, so a sink that trickles bytes can't hold `start`, `stop` or `sink add`; the relay reads `events.json` only when it changes.
- The README now says that `checkpoint --delete` asks first, like `reset`, `restore` and `baseline`, and that with no terminal to ask on it needs `--yes`.

## [0.1.0] - 2026-11-17

The first public release. It covers everything built from 2026-11-16 to
2026-11-17, including pull requests #1 to #5.

### Added

- **The virtual computer.** `metacomputer build` (`scripts/build-vm.sh`)
  builds an Ubuntu 24.04 ARM64 XFCE desktop as a Lume VM, unattended: Ubuntu's
  official cloud image, a cloud-init seed, provisioning of Xorg, LightDM
  autologin, AT-SPI accessibility, Firefox, LibreOffice Writer, GNOME
  Calculator, Thunar, Mousepad, a terminal, ffmpeg and a VNC server, then a
  clean baseline snapshot. Versions and digests are pinned in
  `config/defaults.env`.
- **Cua Driver 0.52.1 inside the VM,** reached by Claude Code over SSH as the
  `metacomputer` MCP server. `metacomputer mcp-lazy` answers the MCP handshake
  from a saved copy, so the tools are listed in every project even while the
  VM is off, and connects on the first call.
- **The `metacomputer` skill** (`skills/metacomputer/`): which computer a
  request means, when a task needs the desktop at all, a routine for tasks,
  and desktop (DESKTOP.md) and browser (BROWSER.md) rules verified on this VM.
- **The `metacomputer` command,** with the short alias `mcomp`: `start`,
  `stop`, `restart`, `status`, `reset`, `checkpoint`/`restore`, `baseline`,
  `who`/`release`, `inspect`, `put`/`get`/`shot`/`rename`, `task start|finish`,
  `contact-sheet`, `view`, `input-reset`, `desktop-restart`, `call`, `ssh`,
  `logs` and `where`.
- **`install.sh`**: checks the Mac, installs missing tools with Homebrew,
  installs Lume, writes `config/local.env`, links the command, the skill and
  the MCP server for every Claude Code project, and builds the VM.
  `--uninstall` removes the links and the MCP registration.
- **Google Chrome** as an optional second browser (`BROWSERS`), with three
  browsing modes (human, page and hybrid), defaults set by
  `metacomputer browser`, and named Chrome profiles
  (`metacomputer browser profiles`).
- **Browser checks that need no model:** `metacomputer web compare`,
  `responsive` (with `--baseline` difference images), `a11y` and
  `open-untrusted`.
- **Recordings:** per-task MP4s and per-action traces through Cua Driver, and
  whole-desktop recordings with `metacomputer record start|stop`.
- **One controller at a time:** a second Claude Code session's actions are
  refused while another session acted in the last 10 minutes, and `stop`,
  `reset`, `restore`, `baseline` and `test` refuse unless given `--override`.
- **Chrome input guard** in the bridge: input aimed at Chrome is sent in the
  foreground, `set_value` and `run_script` aimed at Chrome are refused, and the
  driver's leftover virtual input devices are removed before Chrome needs the
  keyboard.
- **`EXTRA_PACKAGES`** (#4): more Ubuntu packages built into the VM, such as
  Inkscape, LibreOffice Calc, Audacity or Kdenlive. Package names are checked
  on the Mac and again in the VM.
- **Recording settings** (#4): `RECORD_FPS`, `RECORD_QUALITY` (`high` is sharp
  enough to edit into videos), `RECORD_TO=host` to stream a recording to the
  Mac while it runs, and `RECORD_DIR` for any folder, such as an external
  drive. A missing parent folder is refused rather than created.
- **A description file beside each desktop recording** (#4): times, settings,
  length, size and SHA-256. With the action log on, it lists the key moments,
  each tool call with its time in the video; `metacomputer record moments`
  prints them.
- **A second VM side by side** (#4): `RUN_DIR` and `LOG_DIR` keep each VM's
  gateway, lock, bridge files and action log apart; select the other VM with
  `MCOMP_CONFIG`.
- **`VIRTUAL_AUDIO=on`** (#5): a sound card inside the VM that plays into
  nothing (PulseAudio with one null sink). `RECORD_AUDIO=auto` includes its
  sound in desktop recordings, delayed 90 ms to land within about 50 ms of the
  picture. `metacomputer status` shows the sound card.
- **Desktop rules for extra apps** (#5) in DESKTOP.md: Inkscape, Kdenlive,
  Audacity, LibreOffice Calc and SDL/pygame windows, plus GTK file-dialog and
  window-sizing behavior.
- **Tests:** the recorded GUI suite (`metacomputer test`, A to F), the Chrome
  guard test, recording tests, action-log tests, option tests for a test VM,
  and headless skill tests. See TESTING.md.

### Security

- **lume-secure by default** (#1): Lume 0.7.2 plus flags that leave out the
  host-sharing devices. The VM starts without your Mac's clipboard, audio and
  Rosetta unless `SHARE_CLIPBOARD`, `SHARE_AUDIO` or `SHARE_ROSETTA` is `on`.
  `install.sh --lume=standard` installs Cua's release instead, with a warning
  that it always shares them. `metacomputer status` reports what the VM
  actually has, read from inside it.
- **A host-side network gateway** (`cua-netgw`, built from Cua's source at a
  pinned commit): the VM reaches the public internet only, never the Mac, the
  LAN, a tailnet, link-local or cloud-metadata addresses, or outbound mail
  ports. Blocked attempts are logged.
- **Nothing listens off the Mac's loopback.** SSH and the password-protected
  live view are forwarded to `127.0.0.1` only; Lume's own VNC server is never
  started.
- **SSH by role:** keys only, a host key generated on the Mac and pinned before
  the first boot, and separate `admin`, `ops` and `mcp` keys. The `mcp` key can
  only start Cua Driver's MCP server.
- **Narrow accounts:** the desktop user has no sudo; after the build the
  maintenance account may run only a fixed-verb admin script, cloud-init is
  turned off and its cached user-data is deleted.
- **Verified downloads:** the Ubuntu image (signed checksums, pinned key and
  digest), the Cua Driver release (pinned SHA-256, checked again inside the
  VM), Lume (pinned checksum, or lume-secure's pinned tag and commit), and the
  Mozilla and Google repository keys (pinned fingerprints).
- **A smaller guest:** no snaps, no clipboard agent, the virtio sound driver
  blacklisted, no shared folders, Cua Driver and Lume telemetry off, browser
  telemetry and password saving off by policy, and automatic security updates
  without automatic reboots.
- **Optional hardening** (#3), all off by default so metacomputer behaves like
  Cua Driver on its own; `metacomputer security [apply]` shows and applies it:
  - `ACTION_LOG=on`: a signed, hash-chained log of every tool call
    (`ssh-keygen -Y sign`), with typed text redacted by default, and
    `metacomputer actions list|show|verify`;
  - `SSH_AUTH=cert`: a fresh key and a short-lived SSH certificate for every
    connection, named in the VM's auth log; the static keys stop working;
  - `DRIVER_MODE=bounded`: Cua Driver's bounded mode with a capability
    manifest (profiles `readonly`, `desktop` and `browser`, or your own),
    requested by its SHA-256, with a VM-side policy that refuses standard
    sessions while bounded.

### Changed

- **The project is named metacomputer** (#1, #2). The command is
  `metacomputer` (alias `mcomp`), the MCP server and skill are `metacomputer`,
  environment settings use the `MCOMP_` prefix, and paths inside the VM are
  `/opt/metacomputer` and `~/metacomputer-runs`. For checkouts from before
  this release, `install.sh` removes command links, skill links and MCP
  registrations left by the earlier development names (`vc`, `cua-lab`,
  `virtual-computer`, `vcomp`, `cua-linux`), and `metacomputer status` points
  out VMs built with an older layout, which need a rebuild.
