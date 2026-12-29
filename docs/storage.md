# Storage

The virtual computer is disposable: `reset` puts back the clean baseline, and nothing
in the VM is shared with your Mac. Storage is how files outlive a reset, travel
between VMs, or come from your Mac, while the VM stays untrusted. Every kind is off
until you attach it, and lives outside the VM, so `reset`, `restore` and
`build --replace` keep it.

| Kind | What it is | In the VM | Shared with |
| --- | --- | --- | --- |
| **Disk volume** | An ext4 disk image on the Mac (`volume create NAME --size 20G`) | Read-write, at `~/data/NAME` by default | One VM at a time (locked while it runs) |
| **Folder volume** | A folder on your Mac, shared live (`volume create NAME --folder PATH`); it's what makes the VM's files visible in Finder | Read-only by default; read-write only with `:rw` | Read-only: any number of VMs and the Mac. Read-write: one VM at a time |
| **S3 volume** | A folder volume whose folder is a local copy of a bucket, kept in step with `rclone bisync` (`volume create NAME --s3 ...`) | Like a folder volume | Like a folder volume, and through the bucket with other computers |
| **Reference disk** | A read-only image packed from a Mac folder (`refdisk create NAME --from FOLDER`) | Read-only, at `~/ref/NAME` by default | Any number of VMs |

To copy a single file in without keeping it anywhere, use `metacomputer put`
([below](#copying-files-in-put)).

[SECURITY.md](../SECURITY.md#storage) has what each kind lets a hostile VM do, and what
protects the Mac.

## Quick start

With a VM built by this version (an older one needs `metacomputer build --replace` once;
[below](#vms-built-before-storage-support)):

```bash
metacomputer volume create work --size 20G      # a sparse image: it takes space only as it fills
echo 'VOLUMES=work' >> config/local.env         # or edit the file
metacomputer restart                            # attached at start; formatted inside the VM on first use
metacomputer sh -c 'echo hello > ~/data/work/hello.txt'
metacomputer reset --yes                        # the VM goes back to its baseline ...
metacomputer sh -c 'cat ~/data/work/hello.txt'  # ... and the volume's files are still there
```

## Disk volumes

```bash
metacomputer volume create NAME --size 20G [--dir PATH]
metacomputer volume list [--json]
metacomputer volume resize NAME --size 40G      # grow only; the filesystem grows at the next start
metacomputer volume delete NAME [--yes] [--keep-image]   # asks first; its checkpoint snapshots go too
```

- **The image.** A raw disk image (`NAME.img`), sparse, created on the Mac. It's
  attached to the VM as a read-write virtio disk (`lume run --disk`).
- **Formatting happens inside the VM, only on a blank disk.** On first use the VM's
  helper checks that the disk has no filesystem or partition signature and that its
  first and last MiB read as zeros, then formats it ext4 with the volume's own UUID
  (chosen on the Mac when it was created). A disk with any other filesystem, or ext4
  with another UUID, is refused: never formatted, never mounted.
- **Mounted** `nodev,nosuid,noatime`, owned by the desktop user. Before each mount
  the VM runs `e2fsck -p`; a filesystem it can't repair is refused. Checking or enlarging
  a large volume on a slow drive can take hours. Nothing in the VM cuts that off, and the
  Mac waits 15 minutes and, on top, as long as reading the volumes once at 64 MB/s takes.
  `start` says when it's still at it: let it finish, because stopped half way it can leave
  the volume damaged.
- **One VM at a time.** A lock, held by the VM's own process while it runs, keeps
  another VM (from this checkout or any other on this Mac) from attaching the same
  image; that VM's `start` refuses and names the holder. A lock counts until its process
  is certainly gone (the VM crashed): one whose process can't be told alive or gone still counts. A small `NAME.img.lock` file beside the image
  names this computer, so another Mac reading the same drive refuses too, but see
  the warning about network filesystems below.
- **Its folder stays out of every VM.** The folder holding an image (and its checkpoint
  snapshots, which sit beside it) can't be shared into a VM, nor can any parent of it.
  Where a new image goes gets the same checks whether it's `--dir` or `STORAGE_DIR`: not
  inside a folder volume, and not inside a folder any VM has read-write (the new image is
  reserved before anything is made, so a VM can't attach such a folder meanwhile either). A
  VM that could write there could replace the image, or a folder above it, with a link to
  any file on the Mac just before a start or a checkpoint read it.
- **Bound to the file that was made.** An image's path is recorded exactly as the kernel
  spells it (firmlinks mapped back, its case and Unicode form), so every comparison with
  another item's path sees one spelling, together with its inode number and the drive it's on
  (the UUID the drive itself holds; for a network drive without one, its type and what it's
  mounted from). Those stay the same when a drive is connected again or the Mac restarts, as
  the device number macOS gives a drive each time doesn't. When one of them is another one now,
  the image itself says whose it is: a disk volume by the UUID of the filesystem on it, a
  reference disk by its label. Where files keep their inode numbers for good (APFS, HFS+), one
  with another number is another file, whatever is in it. Every
  later use (start, checkpoint, restore, resize, delete) walks that path from `/` one folder
  at a time, each opened without following a link, and checks the file at the end is still
  that image and still has that spelling: a folder in the path replaced by a link, the image
  replaced by another file, or a record in any other spelling (such as
  `/System/Volumes/Data/Users/...`) is refused, never followed. There's no re-binding an
  item in place: one without a recorded identity (made by an earlier build of this
  feature) is refused with the way out, delete it and create it again.
- **Made by an earlier version,** an item is recorded by that device number, not by its drive.
  It goes on working, and its next start adds the drive. When the number is another one by
  then, what's in the image decides, as above. An image nothing was ever saved on can't be told
  that way: it's refused, with what to do (move the file away, delete the volume, create it
  again).
- **Deleting.** `volume delete NAME` deletes the image, its checkpoint snapshots and the
  files on it (copy out what you need first). All of them, the lock file beside the image
  and the records of them are looked at before anything goes: where one is locked, or the
  image can't be told to be the volume's, nothing is deleted. Nor is anything while their
  drive isn't connected: a file that isn't there counts as gone only when its drive is there
  (its folder, for an item that doesn't name its drive yet). With `--keep-image` the image
  file stays where it is, no longer a volume and no longer protected; it can't be attached
  again (create a new volume instead). That's also the way to give up a volume whose drive is
  gone for good.
- **Survives** `reset`, `restore`, `baseline` and `build --replace`.
- **Checkpoints.** `metacomputer checkpoint NAME --with-volumes` also snapshots every
  disk volume in `VOLUMES` (an APFS clone when the image is on APFS, which is instant
  and takes no space until either copy changes; a copy otherwise). When one of them can't be
  found, or its record can't be read, nothing is saved. Saved again (`--replace`), the new
  snapshots are made before the old ones go: when one can't be, the checkpoint there is stays
  as it was. Where they're copies, there has to be room for both.
  `metacomputer restore NAME` then rolls those volumes back with the VM, and says so
  before it asks. Without `--with-volumes`, checkpoints leave volumes alone.
  `checkpoints` lists which volumes each one holds; `checkpoint --delete` removes
  their snapshots first, then the VM's copy, also while the computer runs. When one of them
  can't go (its drive isn't connected, say), the checkpoint stays. A checkpoint saved without volumes removes the snapshots
  that are still there under its name. The snapshots change before the VM's copy does, so a delete, or a save over a
  checkpoint that's there, leaves one that isn't whole when it's stopped in between or the old copy can't be deleted:
  `checkpoints` says so, and `restore` refuses it until it's saved again or deleted. (To go back to its VM alone, first save
  the computer as it is under another name, since that copy may be only part of one; then move the checkpoint's list,
  `~/.local/share/metacomputer/storage/checkpoints/VM/NAME.json`, away and restore it.)
  What a save that was killed leaves with no VM, a list of volumes and the snapshots it had made, is in `checkpoints` too,
  and goes with `checkpoint --delete NAME` or the next save by that name.
  Saving, restoring and deleting a checkpoint each take the
  checkpoint's lock first, then read its manifest (which nothing else can change now).
  Saving and restoring then hold exactly the volumes they copy or roll back until every
  change is made (registry entries included), so they take turns, and no VM can attach a
  volume meanwhile; a restore checks
  that each volume is still the one in the checkpoint before it changes anything, and copies
  every snapshot before one replaces an image: while one can't be copied, no volume is
  rolled back. A restore that's stopped or killed part way leaves every volume usable, with the
  files it had or with the checkpoint's: run it again. A
  `volume delete` takes the locks of the checkpoints that hold the volume too. A manifest
  that's there and can't be read stops each of them, `restore` before it asks, and every
  `volume delete` (it may name that volume too): it's never taken for a checkpoint without
  volumes. Snapshots are copied from the
  image's own descriptor (a link in its place is refused), sparse where they aren't clones,
  never past the size that was checked, and only with the free-space reserve left.

## Folder volumes

```bash
metacomputer volume create NAME --folder PATH     # PATH is made if only its last part is missing
VOLUMES="NAME"                                    # read-only, at ~/data/NAME
VOLUMES="NAME:/mnt/shared:rw"                     # read-write: an explicit opt-in
```

A folder volume is a folder on your Mac, shared into the VM over virtiofs
(`lume run --shared-dir PATH:ro|rw`). Both sides see the same files at once, and the
folder stays an ordinary folder in Finder. `volume delete` only forgets it: the folder
and its files stay.

**Read-only** (the default): the VM can read the folder and nothing else. The Mac
holds it read-only; the VM's own read-only mount is a second layer. At every start the
VM's helper, as root and through the raw virtiofs mount (which the VM could remount
however it liked), tries to create a file in each read-only folder, and refuses to
mount the folder if the Mac lets it, or if that fails for a reason that doesn't tell (a
full disk, an error), naming it. (A VM built before this takes any failure for a yes, until
`metacomputer build --replace`.)

**Read-write** (`:rw`) is for handing work back and forth. It's an explicit opt-in, and:
- **One VM at a time.** A lock, like a disk volume's. Between what VMs and running
  operations (a checkpoint, a sync) hold, the rules are symmetric, so they don't depend on
  which came first, and they hold between the items of one start too: a read-write folder
  can't overlap another read-write folder, can't hold a folder anyone else has (even
  read-only: it could replace that folder with a link to anywhere just as the other VM
  attaches it), and can't hold a disk image or reference disk anything is using. Other
  VMs may still have the same folder read-only. A folder holding images can't be shared
  at all ([disk volumes](#disk-volumes)).
- **Spotlight stays out.** The folder's name, or a parent's, must end in `.noindex`
  (for example `~/vm-share.noindex`; Finder shows the name like that). Spotlight
  doesn't index such folders, so its importers never parse files the VM wrote. Measured
  on macOS 27: a `.noindex` folder (or any folder inside one) wasn't indexed, while a
  `.metadata_never_index` file in a folder no longer kept that folder out, and neither
  did `.metadata_never_index_unless_rootfs`. `mdutil` works only on whole volumes.
  Without `.noindex`, a read-write attach is refused, with the rename to make.
- **A watcher on the Mac** (`lib/storage.py watch`) starts together with the VM's process,
  before the VM is asked anything, and `start` stops the VM if it doesn't. It goes over
  the folder every 2 seconds (longer for big folders: five times as long as a pass takes)
  and compares it with what was there when the VM booted. It works through descriptors:
  the folder is opened once and checked to be the folder that was checked, every
  subfolder is opened without following links and checked to be the entry it listed, and
  every change is made relative to those descriptors, so a folder the VM swaps for a link
  in the middle of a pass leads nowhere:
  - every new or changed file and folder gets macOS's quarantine attribute
    (`com.apple.quarantine`, `0081;<time>;metacomputer;`), so Gatekeeper checks it like
    a download, and it's checked again through the file's own descriptor on every pass
    (not only when the file looks changed), so an attribute the VM strips right after it
    was set comes back on the next pass;
  - a symbolic link is kept only when its target, read as text, can't lead out of the
    folder: a relative target whose `..` steps all come first, no more of them than the
    link is deep, then names going down (`../lib/x`, `sub/file`, `.`). Any other link is
    replaced by a short note, `NAME.link-removed.txt`, saying where it pointed: an
    absolute target (the Mac's paths aren't the VM's, and `FOLDER/../..` names a way
    out), or a `..` after a name (with `a -> .`, the link `a/../outside` climbs out,
    however each link looks on its own). The rule holds for chains of links because the
    kernel resolves `..` from the real folder it has reached;
  - a FIFO, socket or device is removed, and set-user-ID and set-group-ID bits come off;
  - each of these sends a `security` event (`symlink_neutralized`,
    `special_file_removed`, `quarantine_restored`); `status`, `security` and `stop`
    report the counts.
  What was in the folder before the VM booted is left alone, so your own files and
  links stay as they were. Files you change in the folder while the VM runs are
  treated as the VM's (the watcher can't tell who wrote them) and get the attribute too.
- **When it can't protect the folder, the VM stops.** More than 500,000 files and folders
  (counted as each folder is listed, so one with millions of entries fails at the limit
  instead of being read whole), folders nested more than 128 deep, a pass that takes more
  than 5 minutes, an attribute that won't stick, an error the watcher didn't expect, or
  the Mac's disk with less free space than `IMPORT_MIN_FREE_GB` (10 GB by default: a
  read-write folder could otherwise fill it) end the VM's process at once, from the Mac,
  and only then is it reported (`security.storage_protection_failed`), so a report that
  fails, on a full disk say, can't keep the VM running. A folder or file the VM made
  unreadable or unwritable gets its owner's permission bits back so it can be checked. A
  folder already over the limit isn't attached read-write at all. What a program in the VM
  removes or replaces while a pass is under way is no error: the next pass takes what's
  there then. The watcher finishes only once the VM's process has certainly ended; while
  the Mac can't say, it goes on. Told to end before that (`kill`, `pkill`), it goes on too.
  `stop` waits for its last pass, which takes minutes for a very large folder. When it
  ended without one (it was killed, ran out of time, the Mac restarted), `stop` checks that
  folder late, or the next `start` that attaches it read-write. By then nothing tells what
  the VM made there from what you did, so what's new or changed since the VM booted gets
  the quarantine attribute, yours too, and nothing is deleted, moved or rewritten: links
  that lead out, sockets, FIFOs and what's locked are named, for you to look at. If what
  was there before isn't known any more, all of it counts as new. `stop` leaves a folder
  alone that the watcher got stuck in or that another VM has by now; that's said, and
  the check waits, through starts without the folder too, for one that attaches it
  read-write. `start` refuses that while the check can't be made. If another folder is in
  its place by then, that's named. The check is kept for this computer and this folder:
  another computer that shares it, or a share of a folder above or below it, doesn't make
  it.
  After a crash, `start` waits for its last pass before it looks at what's in the folder,
  and the new run gets a watcher of its own.
- **A supervisor watches the watcher.** A separate process, started with it, stops the VM
  if the watcher ends without finishing (even `kill -9`), shows no progress for a minute
  (stuck), or if a read-write folder's disk drops below the reserve: it checks free space
  twice a second, whatever the scans are doing. Once the VM has ended, none of that is
  reported as a failure of its protection.

What the VM can do through virtiofs, measured on macOS 27 with Apple's virtiofs
(Lume 0.7.2): read and write files (they're owned by your Mac account), create links
pointing anywhere, FIFOs and hard links (inside the folder only), and list, remove
or rewrite any extended attribute, `com.apple.quarantine` included. It couldn't set
the set-user-ID bit (the Mac dropped it). That's why the watcher
enforces the exact quarantine value rather than only adding a missing one: a value
rewritten with the "user approved" flag (`00c1;…`) let an unsigned binary run on the
Mac, where ours had Gatekeeper kill it (in later runs Gatekeeper held such a binary
instead, which can come with a dialog on the Mac's screen).

**Where it ends:**
- The watcher works after the fact: there's a gap of up to a few seconds between the
  VM writing something and the watcher seeing it. A program on the Mac that follows
  a new link or opens a new file inside that gap isn't protected. And macOS remembers
  a binary it let run: if one ran while the VM had marked it "approved", putting the
  attribute back doesn't stop that same binary later.
- Quarantine makes Gatekeeper check apps and programs opened from Finder or run
  directly. It doesn't stop a script being fed to an interpreter (`sh file`,
  `python3 file`), and documents get only whatever checks the app that opens them
  makes.
- The VM can set other extended attributes (Finder tags, custom icons and the like) on
  files in a read-write folder; only quarantine is enforced.
- Only the watcher and its supervisor stand between the VM and the folder's files while
  it runs. Either stops the VM when the other dies; kill both at once and nothing does
  (`status` says so in red).
- The free-space check is a poll, twice a second: to get past it, the VM would have to
  write more than the reserve (10 GB by default) within half a second, far more than
  virtiofs carries. It isn't a quota, though: for a hard limit, put the folder on an APFS
  volume with a quota (`diskutil apfs addVolume ... -quota`) or on a disk image of its
  own size.

## S3 volumes

```bash
metacomputer volume create NAME --s3 --bucket B --endpoint URL [--region R] [--prefix P] [--dir PATH]
metacomputer volume keys NAME      # in your own terminal: macOS asks for the access key ID and secret
metacomputer volume test NAME      # the endpoint, the keys (list and write), bucket versioning
metacomputer volume sync NAME      # a sync now (also: at start, every S3_SYNC_INTERVAL, at stop)
metacomputer volume sync NAME --resync   # only when you choose: it picks one side wherever both changed
VOLUMES="NAME:/mnt/shared:rw"      # attached like a folder volume
```

An S3 volume is a folder volume whose folder is a local copy, on the Mac, of a bucket
(or of a prefix in it): AWS S3, Cloudflare R2, MinIO or any S3-compatible store. The
local copy (the *shared copy*) is a `.noindex` folder in `STORAGE_DIR/volumes/` (or
`--dir`), visible in Finder. The VM sees only that folder; it never sees the bucket, the
endpoint or the keys. Read-only and read-write work as for any folder volume, with the
same watcher when it's read-write. For one attached read-only the watcher only syncs. When
it can't go on, the computer runs on, `task.s3_sync_failed` says so, and nothing syncs the
volume until `stop`, or until you run `metacomputer start` again.

The local copy may go inside a folder volume (it's meant to be shared), but not inside a
folder a VM has read-write at the moment (it's reserved before it's made), nor where a VM
has a folder, even read-only, that would hold its staging folder. Every sync checks it's
still the folder that was created, by its drive and its inode number like an image. One an
earlier version recorded by a device number that's another one by now is known by any file
in it that's just as the last sync left it. When there is none, or for one made by an
earlier build, without any such record, it's refused: `volume delete NAME` removes its keys and
sync state (the bucket and the local copy stay); move the local copy aside, create the volume
again, and its first sync brings the bucket's files back.

- **Two copies; rclone never sees the VM's.** rclone works only on a second, private
  copy, the *sync copy* (`~/.local/share/metacomputer/storage/s3/NAME/sync`, inside
  metacomputer's state folder, which can never be shared into a VM). A sync is three
  steps: the shared copy's changes go to the sync copy; `rclone bisync` runs between the
  sync copy and the bucket; the sync copy's changes come back to the shared copy.
  metacomputer exchanges the two copies itself, through descriptors:
  - the shared copy is opened once, after checking that it may still be shared and that
    its path still leads to the folder that was created (same canonical path, drive and
    inode number): a copy the VM replaced, or one reached through a parent it replaced, isn't
    synced (the sync fails and says so), never followed;
  - while the sync runs the copy is reserved, so no VM can attach a read-write folder
    around it until it's done;
  - every folder below is opened without following links, and only plain files go
    across: links, FIFOs and devices never do, so a link the VM made to a private file is
    never read;
  - each file is copied from the descriptor that was checked (an APFS clone when both
    copies are on one disk); one going into the shared copy is made in a staging folder
    beside it that no VM sees (`.NAME.mcstage.noindex`, on the same disk; made with the
    volume, exclusively, and bound to its inode number on the copy's drive; it can't be shared, and a sync is
    refused while any VM has a folder, even read-only, that holds it or is inside it),
    given the quarantine attribute through the descriptor metacomputer holds, and
    only then renamed into the shared copy in one step (folders it makes there too): a file
    from the bucket is never visible there without the attribute, not even under a
    temporary name, whether the VM has the volume read-only or read-write, and however the
    sync ended;
  - a change on one side goes to the other; a file changed on both since the last
    exchange keeps both (the newer under its name, the other as `NAME.conflictN.EXT`),
    unless the two have the same contents (compared by SHA-256: the same size and time
    isn't taken as proof); a deletion goes across unless the other side changed the file,
    and only once the file has been looked for again: one that a program was just swapping
    for another (or a folder with it) when the sync read the copy stays, and the next sync
    takes what's there then. Empty folders aren't
    carried, as with rclone's bisync (buckets have no folders);
  - names that differ only in capitals (or in how an accent is encoded) are one name to a
    Mac's disk, unless it's a case-sensitive one: a file or folder renamed that way, in the
    VM or in the bucket, is renamed on the other side in the same sync. With both copies on
    disks that keep two such names apart, each is a file of its own. What can't go across (a
    file that's being written just then or can't be read, one whose name something else has on
    the other side, or a file or folder that can't be changed, renamed or deleted there
    because it's locked, or the folder it's in is) is left as it is, a folder with all that's
    in it, and the rest is synced. A new locked file goes across like any other; its copy
    isn't locked. A sync says how many files that is, `volume sync` names them (up to twenty), and the next sync tries again.
- **When.** Once before the VM boots (the first time with `--resync`: a file on only one
  side is copied to the other, and a file on both sides that differs keeps the newer copy,
  an older one on the Mac going to the backup folder below), every `S3_SYNC_INTERVAL`
  seconds (default 60) while it runs, and once more at `stop`, after the VM is off, so its
  last writes go up. One VM keeps a volume in sync at a time (a second VM attaching the
  same volume read-only uses the copy without syncing it). `volume list` shows the last
  sync; `volume sync NAME` runs one now.
- **rclone is confined anyway.** Each run goes through `sandbox-exec` with a profile that
  lets it write only in the volume's state folder (which holds the sync copy), nowhere
  else, even where your account could; and read nothing in the home folders, other drives
  or the shared temporary folders but that state folder, its config and itself. Since
  rclone never sees a folder the VM can reach, this guards against rclone itself rather
  than the VM. Without `/usr/bin/sandbox-exec`, rclone isn't run.
- **Space.** Before a sync writes anything, it claims part of the free space of each
  pool it writes to (an APFS container, whose volumes share its free space whatever their
  device numbers; another filesystem on its own): what's free above `IMPORT_MIN_FREE_GB`
  (10 GB by default), less what other syncs running at the same time have claimed, halved
  so another sync still finds some.
  rclone's transfers are capped to that claim (`--max-transfer`), and rclone is stopped if
  the disk falls below the reserve anyway (checked twice a second while it runs, which
  also covers a bucket of millions of empty files); every copy between the two copies is
  checked against the claim and against the disk's real free space, before it starts and
  every 64 MiB as it goes. The sync copy and the
  backups live on this Mac's internal disk (the state folder): with the shared copy there
  too, the copies are APFS clones (no extra space until one changes); with it on another
  drive, the internal disk holds a second full copy. Older versions rclone replaced are
  kept up to `S3_BACKUP_MAX_GB` (5 GB), newest first, pruned before and after each sync. A
  copy past the watcher's entry limit, on either side, fails the sync without bringing
  anything in (and a read-write one isn't attached).
- **Conflicts keep both copies.** A file changed on both sides since the last sync is
  kept twice: the newer one under its name, the other as `name.conflict1.ext` (then
  `conflict2`, ...), on both sides; `volume sync` lists them, and a `task.s3_conflict`
  event names them. A file overwritten or deleted on the Mac's side by a sync is kept
  in `~/.local/share/metacomputer/storage/s3/NAME/backup/` (rclone's `--backup-dir1`);
  on the bucket's side, turn on versioning (`volume test` says whether it's on).
  rclone stops a run in which every file changed, in case something went wrong; for a
  folder of fewer than 50 files (where that's normal) metacomputer runs it again with
  `--force`, and for a larger one the sync fails with an error event and
  `volume sync NAME --force` after you've checked. A failed sync never drops a write: the
  files stay where they are until the next sync succeeds (`task.s3_sync_failed` says so).
- **Two names that are one on a Mac.** A bucket can hold `README.txt` beside `readme.txt`,
  or a folder `Docs` beside `docs`; a Mac's disk takes the two for one name, and rclone
  would write one file over the other, here and then in the bucket. So a sync lists the
  bucket's names first and, when two of them are one here, stops before rclone changes
  anything and says which two: rename or move one of them in the bucket, then sync again.
- **Resyncs only when you ask.** A resync (rclone's `--resync`) doesn't rename conflicts:
  wherever both sides have a different file it keeps the newer one. So it's never run on
  its own: when rclone says one is needed, the sync fails with an event and the command to
  run (`volume sync NAME --resync`), and the first sync of a local copy that already holds
  files waits for the same command, unless the bucket is empty (with files on one side only,
  a first sync just copies them). A sync that finds no file on either side leaves nothing to
  go by, so the one after it is a first sync again.
  A resync keeps the Mac's older copies in the backup folder and, when the volume has a
  prefix, the bucket's older copies in `PREFIX.metacomputer-backup` beside it. Without a
  prefix, an older copy in the bucket is lost, unless versioning is on there (`volume test`
  says whether it is): the message that asks for a resync says which of the two it is.
- **Keys** go into the macOS login Keychain (service `metacomputer-s3:NAME`, accounts
  `access_key_id` and `secret_access_key`) through `volume keys`, which runs macOS's own
  `security add-generic-password ... -w` prompt in your terminal: a key is never a
  command-line argument, an echo or a config value, and `volume keys` refuses without a
  terminal. For each rclone run they're read from the Keychain into rclone's environment
  only, as an rclone remote defined by environment variables (`RCLONE_CONFIG_MCS3_*`),
  with nothing else of yours in that environment and an empty `rclone.conf`. They never
  go in arguments, rclone.conf, logs, events or the VM, and rclone's output is scrubbed of
  them before it's logged (`storage/s3/NAME/rclone.log`): until then it's only in a file
  without a name, one for each run, that's gone when the run ends. `volume delete` removes them
  from the Keychain (the bucket and the local copy stay).
- **Deleting.** `volume delete NAME` takes the keys out of the Keychain and deletes the
  volume's private folder (`storage/s3/NAME`: the sync copy, what its syncs go by, the
  backups). The bucket and the local copy stay. It asks first, and says how many older
  versions of files are in the backups: they may be nowhere else. When that folder can't be deleted, or only in
  part, the volume stays too and the command says so: run it again. What the syncs go by goes
  first, so one that comes in between takes no missing file for a deleted one. A new S3 volume
  isn't made while the private folder of an earlier one by that name is still there.
- **rclone** is pinned by version and SHA-256 in `config/defaults.env` and downloaded on
  first use by `scripts/fetch-artifacts.sh rclone`, like the build's other artifacts:
  rclone's `SHA256SUMS` must be signed by rclone's release key (fingerprint pinned; only
  that key is kept from the key file), and the pinned digest must match the signed list and
  the zip. The program inside the zip is pinned as well (`RCLONE_BIN_SHA256`): before every
  use the unpacked program is checked against that pinned value, never against a file on
  disk, and one that's missing or different (a planted copy, say) is never run but unpacked
  again from the zip, once the zip matches its own pin (downloaded and verified again if
  needed). It runs only on the Mac.
- **Endpoints:** `https://...`, or `http://` (a warning unless it's this Mac's
  loopback: the keys sign each request but the files travel unencrypted). Use a key
  limited to that bucket.

## Reference disks

```bash
metacomputer refdisk create NAME --from FOLDER [--dir PATH]
metacomputer refdisk list [--json]
metacomputer refdisk delete NAME [--yes] [--keep-image]
```

`create` packs a copy of the folder into a hybrid UDF and ISO 9660 image. Every file
and folder is reached through descriptors from the checked folder down, each opened without
following links and checked to be the entry that was listed, so a file replaced by a link
while it's packed is left out rather than followed. The image
is made with `hdiutil makehybrid`, and the file is read-only. In the VM it mounts as UDF:
long names (tested with 150 characters), non-ASCII names and the permission bits,
including the executable bit, come through. Links and special files are left out (it
says how many): macOS writes UDF links that Linux can't read, and a link could point
outside the folder. The folder is checked against the same list of private folders as
anything else that goes into the VM ([below](#what-may-not-go-into-the-vm)).

It's read-only at the hypervisor: the first reference disk is attached with
`lume run --mount`, the others as USB storage, both read-only, and the VM mounts them
read-only, `nodev,nosuid`. So any number of VMs can attach the same one at once, and
none can change it. To update one, delete it and create it again. While the drive its image
is on isn't connected, `refdisk delete` refuses; with `--keep-image` it removes the reference
disk and leaves the image file.

## Attaching: VOLUMES and REFDISKS

In `config/local.env` (or the file `MCOMP_CONFIG` names), as plain assignments only; anything else refuses (a
settings file with any other line makes the commands that change a computer refuse: SECURITY.md):

```bash
VOLUMES="work"                          # ~/data/work in the VM
VOLUMES="work:/volume,cache:/mnt/cache" # your own mount points, separated by commas
REFDISKS="docs, models:/data/models"    # ~/ref/docs, /data/models
```

Each entry is `name[:mountpoint][:rw]`; `:rw` applies to folder volumes (disk volumes
are always read-write, reference disks always read-only). They're attached at the next
`start` (or `restart`); a VM that's already running keeps what it started with.

**Mount points** in the VM: `/volume`, `/mnt`, `/data`, `/srv`, `/workspace`, any
folder in them, or any folder in the desktop user's home (`~/...`, not a dot-folder
and not the home folder itself). So scripts written for Cua Spaces' `/volume` or
`/mnt/shared` keep working. System folders are refused, and so are mount points that
overlap. In the VM, every part of the path is opened without following links, and
missing folders are made (as the desktop user's under its home), so a link planted in
the VM can't redirect the mount.

**Nothing half-attached.** Before the VM boots, `start` checks everything: each item
exists (an image on a drive that isn't connected refuses the start, saying which and
where), it isn't locked by another VM, the mount points are allowed, and the VM was
built with storage support. Then the VM boots with the disks attached and mounts all
of them or none; if anything fails, `start` stops the VM again and says why.

On a computer that's running already, `start` only looks. With all of its storage still
attached as it started, nothing changes; with none of it mounted (its system was
restarted from inside), it's mounted again; anything else, and whatever keeps `start`
from looking (a computer that doesn't answer, storage locks on the Mac that can't be
read), is refused, saying so, and the computer is left running: save your work in it,
then `metacomputer restart` checks and attaches its storage again. One thing still stops
it: a read-write folder whose watcher can't run.

A computer that runs without its network gateway is stopped by `start` and started anew.
Its storage stays locked to it, and its folders watched, until it has stopped: when it
doesn't, or the VM runner can't say, `start` refuses.

- `metacomputer start --no-volumes` starts with nothing attached: a clean run.
- In bounded mode (`DRIVER_MODE=bounded`), an item is attached only when the driver's
  manifest lists its mount point under `resources.files` (read-only items under
  `read` or `write`, read-write ones under `write`); the rest are left out, and
  `start` says which. The default profiles list none of them.
- A folder path can't contain `:` (the VM runner splits on it), and a folder on a
  network filesystem gets the same warning about locks.

## Where it's kept

- `STORAGE_DIR` (default `~/.local/share/metacomputer`) is where new volumes
  (`volumes/`) and reference disks (`refdisks/`) go. `--dir PATH` on `create` puts one
  item elsewhere. Any folder you can reach works: the internal disk, an external
  drive, an SMB or NFS mount. Nothing assumes a particular machine's drives.
- Each item remembers its own path. The list of items and the locks stay on this
  Mac's internal disk (`~/.local/share/metacomputer/storage/`), so `volume list`
  still works, and says "missing", while a drive is disconnected.
- **Network filesystems.** A disk volume on SMB, NFS, AFP or WebDAV (detected with
  statfs) gets a warning when it's created and at every start: if the connection
  drops while the VM writes, the volume can be damaged, and locks don't hold across
  computers. Prefer a local or directly attached drive for read-write volumes.

## Where VMs live

The VMs themselves (each VM, its baseline, the baseline's `-prev` and its checkpoints) are the runner's, kept in one of
its storage locations: `~/.lume` unless you set another default. A VM can live in a location of its own, an external
drive say, when the internal disk is short of space:

```bash
mcomp-vm config storage add external /Volumes/External/vms   # once, the drive connected: a location of the runner's
metacomputer vm move work --storage external --dry-run       # what it copies, from and to where, sizes, free space
metacomputer vm move work --storage external                 # copy, check, write VM_STORAGE, delete the originals
metacomputer vm create other --storage external              # or make a new VM there from the start
```

- **The setting.** `VM_STORAGE` in the VM's settings file (`config/vms/NAME.env`, or `config/local.env` for the main VM)
  names the location; empty is the runner's default, as before. With it set, every runner call about that VM's own names
  (create, copy, run, stop, delete, look up) names the location: the runner would otherwise take a bare name to the
  first location, in its settings' order, that has it. Its baseline and checkpoints stay with it: `reset`, `restore`,
  `checkpoint` and `baseline` copy within that location.
- **Checked where it's used.** Before anything is built, copied, started or deleted: the location must be in the
  runner's own list (`mcomp-vm config get`); its folder must be there now (a drive that isn't connected refuses, saying
  so, rather than look like a missing VM); it can't be a VM's folder of metacomputer's (keys, runtime, logs, vault),
  inside one or holding one, nor this checkout, inside it or holding it; nor may it be the folder of another of the
  runner's locations, inside one or holding one (a link, or a folder added twice under two names: the refusal names the
  other location), since a copy and its original there would be one folder; and none of that VM's copies may be in another
  location (the refusal says the `vm move` that fixes it). `checkpoints` checks it too, so a drive that isn't connected
  isn't taken for "no checkpoints". A path in place of a location's name is refused when the settings are read.
- **`vm move NAME --storage LOC`** is refused while the VM runs (each of its copies is asked in the location the runner
  has it in, and in `LOC` too where a copy is there already, and the VM's own run process wherever it is: a state that
  can't be told refuses as well), while a session holds it or during a handoff (as `vm delete` is), for a VM this Mac
  keeps for a controlling Mac ([hosts.md](hosts.md)), and while the location it's kept in now isn't there (its drive not
  connected; with `VM_STORAGE` empty, the runner's default location is checked the same way, so a default location on a
  drive that isn't connected refuses rather than look like nothing to move), and asks for the VM's name
  (`--confirm NAME` without a terminal; `--yes` doesn't count). It copies the VM, its baseline (and `-prev`) and its
  checkpoints into the location under their own names, and checks each copy: the runner lists it there, with the
  original's disk size, and its MAC address is the original's (a copy gets a new one, which it sets back: metacomputer
  finds the VM's address by it; a macOS VM's machine identifier too). Then it writes `VM_STORAGE=LOC`, and only then
  deletes the originals, through the same checked delete as every other, each only when its folder and its copy's are
  apart (compared as the folders they physically are: links followed, then device and inode; never one folder under two
  names, nor one inside the other). A failure before that last step deletes the copies made so far (each, too, only
  when it and its original are apart) and leaves the originals and the settings as they were (it deletes only a copy
  it made and pinned: what a copy that failed, or was never verified, may have left is named, where the move made it
  and where the runner says it is, never deleted), and
  names, with its path, every copy it couldn't delete or can't tell is gone ("may be left at PATH" when the drive went away); an
  original that can't be deleted afterwards is listed, and running the move again deletes it. Every delete a move
  makes (an original, a copy it made, an earlier move's copy) goes one way: the folder the runner's delete would take,
  and the other one's, are found again from the runner's own settings just before it (never a path kept from
  earlier), and must be apart; both must still be the very folders meant (each delete names the device and inode
  it expects for the folder it removes and for the one that must stay, recorded before, never looked up at the
  delete: a copy, as pinned right after this move made it, or when its plan checked an earlier move's copy; an
  original, as its plan saw it), so a location repointed meanwhile, or a folder replaced in place (another drive
  mounted at the same path, say), leads to nothing deleted; one that can't be told isn't deleted, and is named. The
  plan made again after the prompt compares the destination's folder and every earlier copy by identity too, so a
  change while you confirm refuses the move; and before each copy, and before the setting is written, the
  destination's folder must still be the one the move began with (its path, device and inode): another drive mounted
  there stops the move, and a copy left on the drive that went away is named. Everything a move writes, sets or
  deletes (a copy, its pin, the runner's `set` of its MAC address, the setting, every delete) goes through one guard
  first: the destination still that folder, the folder acted on of the identity recorded or pinned for it, and the one
  that must stay of its recorded identity (for a copy, its source: a source replaced in place is never copied). A copy is pinned only after its copy succeeded, and only the folder the
  runner says it made, directly in the destination and holding the runner's VM there. `--dry-run` says what it would copy,
  from and to where, the sizes and the free space there, and refuses (exit 1) when there isn't room for everything with a margin
  (`IMPORT_MIN_FREE_GB`, plus a tenth). A copy to another volume is written whole: the runner's copy doesn't keep a disk
  image sparse there, so a 50 GB disk that holds 5 GB takes 50 GB on the drive. Copies within that drive afterwards (a
  reset, a checkpoint) are clones, as before, on an APFS drive.
- **An interrupted move.** Ctrl-C, a `TERM` or a closed terminal (`HUP`) before the setting is written deletes the
  copies made so far, as a failure does, and exits with the signal's code (128 plus its number); after it, the move
  stands (the VM is kept in `LOC`) and running it again deletes the originals left. While the setting is being written,
  the signal waits until it's known which of the two it is. A move whose process was killed
  outright leaves copies in `LOC` with the setting not written: the next `vm move` to `LOC` finds them, checks each
  against its original (the same MAC address, the same machine identifier and the same disk size: a copy that differs
  in any of them refuses the move, as a name in two locations always has) and asks which, changing nothing until told:
  `--finish --confirm NAME` keeps those copies, checks them again, copies the rest, writes the setting and deletes the
  originals; `--undo --confirm NAME` deletes those copies (each only when it and its original are apart), the originals
  and the setting as they were.
- **The drive must be connected whenever the VM is used.** macOS may ask once whether the program that runs the VM may
  use files on a removable volume, at its first start from that drive (System Settings → Privacy & Security → Files and
  Folders, or Full Disk Access, for the terminal or app that runs `metacomputer`). On a Mac without a screen of its own,
  answer it once through the live view of the Mac itself (Screen Sharing or a remote desktop), or grant the access in
  System Settings ahead of time. A drive formatted APFS keeps copies within it cheap (clones); on another format,
  every copy there is written whole.
- `metacomputer list` and `vm list` show each VM's location in a STORAGE column when one isn't in the runner's default
  (`-` is the default), and `--json` gives `storage`, `storage_setting`, `storage_default` and `storage_problem` for
  each; a VM whose settings name another location than the one the runner has it in is listed as a problem, and one
  whose location's folder isn't there is listed as "drive not connected" (or "storage location not found", when the
  runner has no location of that name), not as not built, in `--json` too (its `state` and `storage_problem`).
- **Folder volumes never reach the runner's storage.** Every storage location the runner lists (`VM_STORAGE`'s among
  them) is a protected folder: a folder volume or reference disk at one, inside one or holding one is refused, and
  when the runner's list can't be read, every folder volume is refused ([below](#what-may-not-go-into-the-vm)). Each
  location is read as the identity rule reads a folder: one that isn't absolute, has `..` in it or can't be read
  refuses every folder volume too, and one not made yet is judged where it would be, its parents' links followed.

## What may not go into the VM

A folder volume, or a folder packed into a reference disk, is refused when it is,
holds, or is inside one of these. The folder is opened first (so a link to one is refused
too) and judged by the spelling the kernel gives the opened folder and by its identity
(device and inode), compared the way APFS compares names: so `~/library`, `/USERS/you/.SSH`
or `/System/Volumes/Data/Users/you/Documents` are the folders they name:
- your home folder itself, and Documents, Desktop, Downloads, Pictures, Movies, Music
  and Public themselves (a folder inside Documents is allowed), or any parent of them;
- anything in `~/Library` (iCloud Drive is `~/Library/Mobile Documents`, other cloud
  drives `~/Library/CloudStorage`), in a dot-folder of your home (`.ssh`, `.aws`,
  `.config`, ...);
- the folders each computer of this checkout keeps its SSH keys, its vault, its event
  spool, its logs and its running state in (`SSH_DIR`, `VAULT_DIR`, `EVENTS_SPOOL`,
  `LOG_DIR`, `RUN_DIR`), wherever its settings put them. When a settings file in `config/`
  can't be read, no folder is shared until it's fixed. A computer whose settings file is
  somewhere else counts only while `MCOMP_CONFIG` names it, so keep its folders out of what
  you share yourself;
- this metacomputer checkout, Lume's VMs (`~/.lume` and every storage location the runner
  lists, the one any VM's `VM_STORAGE` names among them: a VM's disks, baseline and
  checkpoints are there; when they can't be read, or one isn't absolute, has `..` in it
  or can't be read, no folder is shared), `STORAGE_DIR`
  itself and the storage registry;
- the folder holding any disk volume's or reference disk's image (a VM writing there
  could swap an image or a checkpoint snapshot for a link), and so any parent of it. When a
  volume's or reference disk's record can't be read, no folder is shared and no disk
  volume or reference disk is made until it's fixed or moved away; the message names the file;
- an S3 volume's staging folder (`.NAME.mcstage.noindex`, beside its local copy), and so
  the folder holding both. Cleanup there removes only what metacomputer made: temporary names
  carry the sync's own session prefix, recorded before any is used, and only those, after an
  interrupted sync, are removed; nothing else in the staging folder or the local copy is ever
  deleted, whatever its name. A staging folder that isn't the one made is refused, untouched;
- `/`, `/Volumes` itself, `/Users`, `/tmp` itself and the gateway's socket folders
  there, `/System`, `/Library`, `/Applications`, `/usr`, `/bin`, `/sbin`, `/etc`, `/var`,
  `/dev` and Homebrew.

## Copying files in: put

`metacomputer put HOST_PATH... [--to GUEST_DIR] [--overwrite]` copies files and
folders into the VM (default `~/Inbox`) over the same tar-over-SSH transport as
before (no Mac metadata or extended attributes; files owned by the desktop user):
- each item lands under the name it has in its own folder. `put .`, `put ..` and a path
  that ends in `/` copy the folder they reach, under that folder's own name;
- it lands first in a hidden folder inside `GUEST_DIR`;
- every regular file is hashed (SHA-256) on the Mac before it's sent and again in the
  VM; any difference, missing file or extra file, and nothing is put in place;
- a name that's already taken is never overwritten: the copy lands as `name (1).ext`,
  `name (2).ext` and so on (folders as `name (1)`). `--overwrite` replaces the
  existing file or folder instead: what was there is deleted only once the new one is in
  its place, so a copy that fails leaves it as it was. If part of it can't be deleted then,
  `put` says where that is.

It prints each item's final path in the VM, and how many files were verified.

## VMs built before storage support

Storage needs the VM's side (a helper and a `metacomputer-admin storage` verb), which
only a build installs. With `VOLUMES` or `REFDISKS` set, a VM built before it refuses
to start, before it boots, and says to rebuild it (`metacomputer build --replace`:
volumes and reference disks are outside the VM and are kept) or to start it with
`--no-volumes`. `metacomputer status` says so too. The Mac knows from
`SSH_DIR/guest-features`, which a build writes once the VM is finished, and the VM's
helper is asked again before anything is mounted.

## Seeing what's attached

- `metacomputer status` lists every attachment: kind, name, mount point, `rw` or `ro`,
  the Mac path, and whether the VM has it mounted.
- `metacomputer security` lists what each attachment lets the VM do.
- `metacomputer volume list` and `refdisk list` show every item, where it is, and
  which VM holds each volume.
- With an event sink, `start` sends `lifecycle.storage_attached` with the list.

## Coming from Cua Volume

[Cua Volume](https://cua.ai/docs/spaces/guides/cua-volume) is Cua Spaces' storage: one
versioned drive per account that every Space and agent shares, with access rules,
grants, an audit log and an optional S3 backend. metacomputer has no daemon serving a
drive; it attaches plain disks to one VM on your Mac. The closest equivalents:

| Cua Volume | metacomputer |
| --- | --- |
| Named volume: `cua volume named create shared` | `metacomputer volume create shared --size 20G` (a disk image of a fixed size; `volume resize` grows it) |
| Mount it: `cua spaces create --volume shared:/mnt/shared` | `VOLUMES=shared:/mnt/shared` in the config, then `start` |
| Read-only mount: `--volume shared:/mnt/shared:ro`, any number of Spaces | A reference disk (`refdisk create NAME --from FOLDER`, `REFDISKS=NAME:/mnt/shared`): read-only, any number of VMs |
| A Space's `/volume` | `VOLUMES=NAME:/volume` |
| Accepted mount points: `/mnt`, `/data`, `/srv`, `/workspace`, folders the user owns | The same, plus `/volume` |
| `cua volume named ls` / `rm` (refused while mounted) | `volume list` / `volume delete` (refused while a VM holds it) |
| Files outlive the Space | Volumes outlive `reset`, `restore` and `build --replace` |
| Restore a file from its history | `checkpoint NAME --with-volumes` / `restore NAME`: the whole volume, at the moments you chose |
| `send_file`: SHA-256 verified, `name (1).ext` on a collision, `conflict: "overwrite"` | `metacomputer put`: the same rules; `--overwrite` |
| Show it in Finder (`cua volume mount`, an NFS mount at `~/Cua Volume`) | A folder volume: a Mac folder you pick, shared into the VM (`volume create NAME --folder PATH`) |
| Read-write volume mounts (the default before Secure Spaces) | Folder volumes are read-only unless `:rw`; read-write ones are quarantined and watched |
| `.DS_Store` and `._*` stay on the Mac | `put` sends no Mac metadata; in a folder volume, both sides see the same files; S3 volumes don't sync `.DS_Store` or `._*` |
| Storage backend `s3`: your own bucket, `cua volume config set --backend s3 --endpoint ... --bucket ...` | An S3 volume: `volume create NAME --s3 --bucket B --endpoint URL [--region R] [--prefix P]` |
| `cua volume config set-keys` (keys from stdin to the credential store) | `volume keys NAME` (macOS's own prompt into the login Keychain) |
| Settings > Storage > Test connection: endpoint, keys, versioning | `volume test NAME` |
| Sync across computers through the bucket; a conflict keeps both, the other as `name (conflict from ...).ext` | The same through `rclone bisync` at start, on an interval and at stop; the other copy as `name.conflict1.ext` |
| Storage on this computer (`~/.cua/volume/data`) | `STORAGE_DIR` (default `~/.local/share/metacomputer`), or `--dir` per item, on any drive |

What isn't offered:
- **Per-write versioning** and restoring one file: checkpoints snapshot whole volumes,
  when you take them.
- **Per-agent and per-Space grants, requests and approvals:** a volume is attached to
  one VM, and everything in that VM can use all of it.
- **A secret scanner** on writes: don't put credentials on a volume; keep them in the
  vault (`metacomputer secrets`).
- **One drive mounted by many VMs read-write:** a disk volume belongs to one VM at a
  time; reference disks are read-only.
- **An audit log of reads and writes** in the volume: the event stream records what
  was attached, not what the VM did with it.
- **Cross-computer sync without S3:** two Macs share files only through a bucket (an
  S3 volume) or a network drive you mount yourself; there's no sync service of our own.
- **Seconds-fast sync and streaming:** an S3 volume syncs on an interval (60 s by
  default) and keeps a full local copy; it doesn't stream large files on demand or
  notice another computer's change within seconds.

## How it works

- `lib/storage.py` keeps the registry and the locks, checks the plan for a start, and
  writes the extra `lume run` arguments (`--disk` for each volume, in order; `--mount`
  for the first reference disk, `--usb-storage` for the rest).
- In the VM, `/opt/metacomputer/bin/storage-helper` (root-owned, run only through
  `sudo metacomputer-admin storage attach`) reads the plan on stdin. It finds each
  volume among the extra read-write virtio disks by its place in that order and checks
  its size against the image's; each reference disk by its volume label. Folders arrive
  as one virtiofs device (tag `com.apple.virtio-fs.automount`) holding one subfolder
  per shared folder, named after its last path component (`name (2)` for a repeat);
  the helper mounts it at `/run/metacomputer/vfs` (root only), checks that each
  read-only one really is read-only, and bind-mounts each at its mount point,
  `nosuid,nodev`, read-only unless it's `rw`. Each mount is made in a folder only root
  gets into, its flags set there, and goes finished onto the folder opened for it (no
  link followed), so moving the folders above it meanwhile changes neither what's
  mounted nor how. If one item fails, or isn't where the plan has it in the end, the
  rest are taken off again by the mounts themselves, not by their paths. What it mounted
  is recorded in `/run/metacomputer/storage.json`, which `guest-status` reports.
- For a read-write folder, `start` records what's in it before the VM boots
  (`RUN_DIR/storage-snap-NAME.json`, through descriptors), and the watcher starts from
  that, with the VM's process. Every folder attachment takes a record (read-write ones
  exclusive, read-only ones shared), so later starts can refuse the overlaps above.
- `checkpoint --with-volumes`, `restore`, `volume resize` and
  `volume delete` hold each disk volume they work on (and a checkpoint its own lock, all that
  `checkpoint --delete` needs) through
  the same locks, from before they check it until every change is made, registry entries
  included, so no VM can attach it in between (and they're refused while a VM holds it). An
  S3 sync holds its shared copy the same way. The rules between records are symmetric and
  apply within one start too, and reference disks take a shared record as well.
- What the VM's helper answers is read with a size cap (64 KiB) and a deadline, and so is
  everything `put` reads back; a VM that floods or stalls is cut off.
- After `lume run` starts, every attached path must still lead to the file or folder that
  was checked (same device and inode), or `start` stops the VM again. On a VM that was
  running already it refuses instead, and asks the VM's helper only what's mounted (its
  `status`): nothing is mounted over what's there.
- In bounded mode the manifest is parsed as YAML (the subset manifests use; anything else,
  such as anchors, tags or duplicate keys, grants nothing), and permissions come only from
  `resources.files.read` and `.write`.
- The lock files are in `~/.local/share/metacomputer/storage/locks/`; each names the VM,
  its checkout and its process (with when the kernel says it started, the same in every
  language and time zone, so a reused pid doesn't
  count; one whose start time can't be read isn't written: that `start` refuses), keyed by the item's canonical spelling, so two spellings of one image are one lock.
  `start` takes them before the VM boots, and `stop` (also `reset`, `restore`
  and `baseline`) lets go of them after it's off. They're read strictly wherever something is decided from them (a
  start, a reservation, a delete): a record, the folder or an image's `NAME.img.lock` that's there but can't be read
  or parsed refuses, naming it; delete a stale record only when no VM is running with storage and no volume or
  checkpoint command is working. `volume list` only shows what it can read.
