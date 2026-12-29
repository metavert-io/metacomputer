"""Copy files from the VM to the Mac without trusting what the VM sends.

    ... | python3 lib/guest_import.py DEST [--quiet] [--keep-existing PREFIX] [--only-top FILE]
    python3 lib/guest_import.py DEST [options] [--timeout S] [--idle-timeout S] -- CMD...   (CMD writes the stream)
    (options: [--quiet] [--keep-existing PREFIX] [--only-top FILE] [--sweep-media])

reads a tar stream (made in the VM: `metacomputer get`, `task finish`,
`recordings --sync`, the test harness) on stdin and puts its plain files and
folders under DEST. The VM is untrusted, so:

- the stream is unpacked into a fresh private folder (0700) inside DEST, by this
  program rather than tar, and only regular files and folders are created there:
  symbolic and hard links, FIFOs, devices and sockets are left out, and so are
  names that are absolute, hold `..`, or hold control or bidi characters;
- anything in that folder that isn't a regular file or a folder (there should be
  none) is deleted before it's moved;
- each file and folder is then moved into DEST with rename(2), which replaces a
  link already there instead of writing through it, and no folder in DEST is
  entered through a link; a folder on the Mac is never replaced by a file;
- what was left out is reported on stderr (escaped), so later writers (the
  contact sheet, a re-sync) never meet a link the VM made;
- two files the VM keeps apart never become one here without a word: macOS's default filesystem
  takes `Makefile` and `makefile` for one name, and two ways to write an accent too. The file that
  has the name stays, whether it came in the same stream or was on the Mac before; the other is left
  out, named and not counted, and the copy isn't whole (exit 1). The same path again is the same
  file: the later copy is the one kept. A file whose path the Mac spells another way (its folder came
  in another case, say) and which holds the same bytes there is that file, copied before: it counts,
  and the Mac's copy stays. What asks later whether the Mac has it all (lib/recording.py unsynced)
  finds files the same way (Names);
- with `--keep-existing PREFIX`, a file under PREFIX (a path relative to DEST)
  that the Mac already has as a regular file is kept, not replaced, and not by a
  folder of the same name either: evidence copied earlier (`task finish` and the
  task copier keep the recording turns copied while the task ran) can't be swapped
  by the VM later, and copies that now differ in the VM are counted and named.
  Paths are compared without regard to case or Unicode normalization, as macOS's
  default filesystem resolves them, so `Recording/...` can't stand in for
  `recording/...`;
- with `--only-top FILE`, only entries under the top-level names listed in FILE
  (one per line) are taken: the VM can't slip anything else into a copy it was
  asked for (the task copier asks for a few turn folders at a time);
- with `-- CMD`, CMD's output is the stream, and CMD is stopped after `--timeout`
  seconds (default 600; none when only `--idle-timeout` is given), when nothing has
  arrived for `--idle-timeout` seconds, or at any limit. A copy that keeps moving is
  never cut off by `--idle-timeout`. CMD's stderr (the VM's words) is shown escaped,
  its last few KB, unless `--quiet`;
- the copy stops, keeping the files that arrived whole, when the files pass
  MCOMP_IMPORT_MAX_BYTES (bin/metacomputer passes VM_DISK_BYTES: a VM can't hold
  more real files than its disk), when the Mac's free space at DEST would fall
  below MCOMP_IMPORT_MIN_FREE_GB (IMPORT_MIN_FREE_GB, default 10) plus the
  space other operations have claimed (lib/storage.py's claims: other copies, a
  recording being converted to MP4, an S3 sync). Before each 64 MiB it writes,
  the copy claims that much itself (ChunkClaim), so two copies never count on
  the same headroom. It stops after
  MAX_MEMBERS entries, or after MAX_OBJECTS files and folders made (folders a
  path implies count too), so a VM can't fill the Mac's disk or memory;
- the stream is read as plain tar only (the VM's `tar -cf -`; nothing is
  decompressed), at most max_bytes plus room for headers in all, and tar's
  extension headers (long names, pax records) are refused past MAX_EXT_HEADER
  bytes each or MAX_EXT_CHAIN in a row, before Python's tarfile reads them into
  memory; GNU sparse entries (never made by `tar -cf`) are refused;
- with `--sweep-media` (keys a site made: SECURITY.md "Keys a site makes (capture)"), the pictures and videos in the
  staging folder made while a window showed a secret are left out before anything lands in DEST, each named with why
  (lib/capture_gate.py media_in_spans, deleted through lib/safedelete.py); when that can't be told (the hub runs and
  doesn't answer, the shields' record can't be read), nothing lands and the copy fails.

Exit 0 when the stream was read (even with links and special files left out), 1 when nothing
could be read (no stream, not a tar stream), the copy failed, or a file was left out for its name.
"""
import json
import os
import unicodedata
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from termsafe import CONTROLS  # noqa: E402
import safedelete  # noqa: E402  (every recursive delete: never a folder a VM uses)

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
MAX_DEPTH = 64
MAX_NAME = 1024
MAX_MEMBERS = 200_000            # tar entries, including ones left out
MAX_OBJECTS = 200_000            # files and folders made on the Mac, including folders a path implies
MAX_DROPPED_KEPT = 1000          # left-out names kept for the report (the count is exact)
MAX_EXT_HEADER = 64 << 10        # one GNU long name / pax header (a name is used only up to MAX_NAME)
MAX_EXT_CHAIN = 8                # extension headers in a row before an entry
MAX_EXT_TOTAL = 64 << 20         # every extension header in a stream together (the metadata budget)
WRITE_CHUNK = 1 << 20           # what unpack writes at a time
OBJECT_COST = 4096               # what a file or folder costs the disk before any data, for the free-space check
FREE_CHECK_EVERY = 64 << 20      # bytes written (objects at OBJECT_COST) between free-space checks
STREAM_SLACK = 64 << 20          # with max_bytes: what headers and padding may add to the stream
GIB = 1 << 30


class ImportLimit(Exception):
    """The copy passed one of the limits; what arrived whole is kept."""


class MediaWithheld(Exception):
    """--sweep-media couldn't tell which pictures and videos were made while a window showed a secret: nothing is kept."""


def sweep_media(stage, report):
    """The pictures and videos in the staging folder made while a window showed a secret a site made, deleted there
    (through lib/safedelete.py) before anything is merged; MediaWithheld when it can't be told or they won't go."""
    import capture_gate  # noqa: E402  (only with --sweep-media)
    try:
        why = {}
        hits = capture_gate.media_in_spans(stage, why=why)
        if hits:
            rels = {os.path.relpath(h, stage) for h in hits}
            safedelete.prune_files(stage, lambda files: [rel for _m, _s, rel in files if rel in rels])
            if any(os.path.lexists(h) for h in hits):
                raise MediaWithheld("they couldn't be left out")
            report.media_left_out += [(os.path.relpath(h, stage), why[h]) for h in hits]
    except MediaWithheld:
        raise
    except Exception as e:      # noqa: BLE001  (capture_gate.Unknown, safedelete.Refused, an OSError: fail closed)
        raise MediaWithheld(str(e)[:300] or type(e).__name__)


EXT_TYPES = (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
             tarfile.SOLARIS_XHDTYPE)


class _TarInfo(tarfile.TarInfo):
    """tarfile reads a long-name or pax header's whole payload into memory, and follows a chain of them by
    recursion, before it yields the entry they belong to; GNU sparse headers (old style, or pax's GNU.sparse.*
    records, whose map is read from the stream into a list) can grow without end. So sizes are checked here
    first, sparse maps are refused before their parsers run, and every extension header counts against one
    budget for the stream (ImportLimit)."""

    def _proc_member(self, tf):
        if not isinstance(self.size, int) or self.size < 0:
            # base-256 sizes can be negative, and some tarfile versions (3.9) read such a payload as empty
            # without moving on, while it would subtract from the budgets below: refused on every version
            raise ImportLimit(f"a tar header with a negative size ({self.size})")
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise ImportLimit("a GNU sparse entry (`tar -cf` makes none)")
        if self.type not in EXT_TYPES:
            tf._mcomp_chain = 0
            return super()._proc_member(tf)
        if self.size > MAX_EXT_HEADER:
            raise ImportLimit(f"a tar extension header of {self.size:,} bytes (at most {MAX_EXT_HEADER:,})")
        chain = getattr(tf, "_mcomp_chain", 0) + 1
        if chain > MAX_EXT_CHAIN:
            raise ImportLimit(f"more than {MAX_EXT_CHAIN} tar extension headers in a row")
        tf._mcomp_ext = getattr(tf, "_mcomp_ext", 0) + self.size
        if tf._mcomp_ext > MAX_EXT_TOTAL:
            raise ImportLimit(f"more than {MAX_EXT_TOTAL >> 20} MB of tar extension headers (the metadata budget)")
        if self.type == tarfile.XGLTYPE:    # a global pax header stays for the rest of the stream: capped in all
            tf._mcomp_global = getattr(tf, "_mcomp_global", 0) + self.size
            if tf._mcomp_global > MAX_EXT_HEADER:
                raise ImportLimit(f"more than {MAX_EXT_HEADER:,} bytes of global pax headers")
        tf._mcomp_chain = chain
        return super()._proc_member(tf)

    # pax's GNU sparse formats (0.0, 0.1, 1.0): tarfile calls these after reading the next header; 1.0 then
    # reads a map of any length from the stream. Refused before any of them runs.
    def _proc_gnusparse_00(self, *_a, **_k):
        raise ImportLimit("a pax GNU sparse entry (`tar -cf` makes none)")

    _proc_gnusparse_01 = _proc_gnusparse_00
    _proc_gnusparse_10 = _proc_gnusparse_00


def _open_stream(stream):
    """The tar stream, read as plain tar, with no TarInfo kept per member (`stream=True` where tarfile has it;
    unpack() also empties the member list as it goes)."""
    try:
        return tarfile.open(fileobj=stream, mode="r|", tarinfo=_TarInfo, stream=True)
    except TypeError:                     # an older tarfile without the stream argument
        return tarfile.open(fileobj=stream, mode="r|", tarinfo=_TarInfo)


class _Capped:
    """The stream from the VM, read with a total limit (None = none)."""

    def __init__(self, stream, limit):
        self.stream, self.limit, self.read_bytes = stream, limit, 0

    def read(self, n=-1):
        b = self.stream.read(n)
        self.read_bytes += len(b)
        if self.limit is not None and self.read_bytes > self.limit:
            raise ImportLimit(f"the stream passed {self.limit / GIB:.1f} GiB")
        return b


def limits_from_env(env=None):
    """(max_bytes or None, min_free_bytes) from MCOMP_IMPORT_MAX_BYTES and MCOMP_IMPORT_MIN_FREE_GB."""
    env = os.environ if env is None else env
    def num(name, default):
        v = (env.get(name) or "").strip()
        if not v:
            return default
        try:
            n = float(v)
        except ValueError:
            return default
        return n if n >= 0 else default
    mx = num("MCOMP_IMPORT_MAX_BYTES", 0)
    return (int(mx) if mx > 0 else None), int(num("MCOMP_IMPORT_MIN_FREE_GB", 10) * GIB)
KINDS = {tarfile.SYMTYPE: "symbolic link", tarfile.LNKTYPE: "hard link", tarfile.FIFOTYPE: "FIFO",
         tarfile.CHRTYPE: "character device", tarfile.BLKTYPE: "block device"}


class Report:
    def __init__(self):
        self.files = 0
        self.dirs = 0
        self.dropped = []      # (name, why), the first MAX_DROPPED_KEPT
        self.dropped_count = 0
        self.bytes = 0         # file bytes written
        self.objects = 0       # files and folders made, including folders a path implied
        self.failure = None    # the error that cut the stream short, if any
        self.kept = 0          # files under --keep-existing that the Mac already had: kept
        self.kept_changed = [] # ...of those, the first MAX_DROPPED_KEPT whose copy in the VM differs now
        self.kept_changed_count = 0
        self.media_left_out = [] # --sweep-media: (name, why) of the pictures and videos left out (a window showed a secret)
        self.clashed = []      # (name, what has that name on the Mac), the first MAX_DROPPED_KEPT left out for it
        self.clashed_count = 0
        self.vm_paths = {}     # {fold(path in the staging folder): path in the VM}, of what's in a folder that came in two spellings

    def drop(self, name, why):
        self.dropped_count += 1
        if len(self.dropped) < MAX_DROPPED_KEPT:
            self.dropped.append((name, why))

    def clash(self, name, there):
        self.clashed_count += 1
        if len(self.clashed) < MAX_DROPPED_KEPT:
            self.clashed.append((name, there))


def parts_of(name):
    """The path components of a member name, or None if the name can't be used."""
    if not name or len(name) > MAX_NAME or name.startswith("/") or "\n" in name or "\t" in name or CONTROLS.search(name):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts) or len(parts) > MAX_DEPTH:
        return None
    return parts


def open_dir(parent_fd, parts, create, made=None, folders=None, vm_paths=None):
    """A descriptor for parent/parts..., never through a link; folders made (0755 less the
    umask) when create is true, each one counted by made() (which may raise ImportLimit) and
    added to folders ({inode: its path under parent, ending in /}), and to vm_paths (Report's)
    while the VM has no folder of that very path.
    Raises OSError when a component isn't a real folder."""
    fd = os.dup(parent_fd)
    try:
        for i, p in enumerate(parts, 1):
            new = False
            if create:
                try:
                    os.mkdir(p, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    new = True
                    if made is not None:
                        try:
                            made()
                        except BaseException:      # past a limit: the folder just made goes again
                            try:
                                os.rmdir(p, dir_fd=fd)
                            except OSError:
                                pass
                            raise
            nfd = os.open(p, DIR_FLAGS, dir_fd=fd)
            if folders is not None:
                ino, path = os.fstat(nfd).st_ino, "/".join(parts[:i])
                if new:
                    folders[ino] = folders.get(os.fstat(fd).st_ino, "") + p + "/"
                here = folders.get(ino, "")[:-1]
                if vm_paths is not None and new and here != path:
                    vm_paths[fold(here)] = path
                elif vm_paths and here == path:
                    vm_paths.pop(fold(here), None)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def free_bytes(fd):
    st = os.fstatvfs(fd)
    return st.f_bavail * st.f_frsize


def claimed_space(path):
    """Bytes live operations hold on the disk holding path (lib/storage.py's free-space claims: copies from the VM,
    a recording being converted to MP4, an S3 sync). 0 when the claims can't be read."""
    try:
        import storage
        return storage.claims_on(storage.space_pool(path))
    except Exception:  # noqa: BLE001 - the reserve itself still holds
        return 0


class ChunkClaim:
    """A copy's claim on the next stretch it writes, in lib/storage.py's free-space claims, which every copy, the MP4
    conversion and S3 syncs count against the reserve. take() runs under the claims' lock: the stretch is claimed
    only when it fits above the reserve beside everything the others hold, and it replaces this copy's previous
    claim (by then that stretch is written and shows in the free space). So two copies can't both count on the same
    headroom. When the claims can't be used (no state folder), the plain check against the reserve stands."""

    def __init__(self, path, what="copy"):
        self.path, self.what = path, what
        self.file, self.held, self.pool, self.mark = None, 0, None, {}

    def take(self, nbytes, reserve, free):
        """free() -> bytes free now. Returns (fits, bytes others hold); when it fits, nbytes are this copy's."""
        try:
            import storage
            if self.pool is None:
                self.pool = storage.space_pool(self.path)
            with storage.GlobalLock():
                mine = self.held if self.file and os.path.exists(self.file) else 0
                others = max(0, storage.claims_on(self.pool) - mine)
                if free() - nbytes - others < reserve:
                    self.release()
                    return False, others
                if self.file is None:
                    import uuid
                    self.file = os.path.join(storage.space_dir(),
                                             f"{self.what}-{os.getpid()}-{uuid.uuid4().hex[:8]}.json")
                    self.mark = storage.own_mark()
                storage.atomic_json(self.file, {"pool": self.pool, "bytes": int(nbytes), **self.mark,
                                                "what": self.what, "since": storage.now()})
                self.held = nbytes
                return True, others
        except Exception:  # noqa: BLE001 - without the claims, the reserve alone
            return free() - nbytes >= reserve, 0

    def release(self):
        if self.file:
            try:
                os.unlink(self.file)
            except OSError:
                pass
        self.held = 0


def unpack(stream, stage_fd, report, max_bytes=None, min_free=0, only=None, claim=None):
    """Unpack the tar stream into the staging folder: regular files and folders only, and with only (a set of
    names) only entries under those top-level names. Raises ImportLimit when the stream passes max_bytes,
    MAX_MEMBERS or MAX_OBJECTS, or when the next stretch wouldn't fit above min_free (with a ChunkClaim, beside
    what other operations hold; the claim then covers that stretch)."""
    members = 0
    came_as = {}          # inode of each file made here: its path as the stream spelled it
    folders = {}          # ...and of each folder: its path here, as the entries that made it spelled it
    budget = {"since_check": FREE_CHECK_EVERY}       # check before the first byte or folder

    def spend(n):
        """n more bytes of the Mac's disk (written, or OBJECT_COST for a new file or folder)."""
        budget["since_check"] += n
        if budget["since_check"] >= FREE_CHECK_EVERY:
            budget["since_check"] = 0
            # Until the next check: what's left of this stretch and one more write (the one that ends it).
            need = FREE_CHECK_EVERY + WRITE_CHUNK
            if claim is not None:
                fits, held = claim.take(need, min_free, lambda: free_bytes(stage_fd))
            else:
                fits, held = free_bytes(stage_fd) - need >= min_free, 0
            if not fits:
                raise ImportLimit(f"the Mac would have less than {min_free / GIB:.0f} GiB free (IMPORT_MIN_FREE_GB)"
                                  + (" beside the space other operations have claimed" if held else ""))

    def made():
        report.objects += 1
        if report.objects > MAX_OBJECTS:
            raise ImportLimit(f"more than {MAX_OBJECTS:,} files and folders")
        spend(OBJECT_COST)

    def file_in_way(parts):
        """The path, as it came, of the file that is where the folder parts (or one it's in) would be, or None."""
        for i in range(1, len(parts) + 1):
            try:
                st = os.stat("/".join(parts[:i]), dir_fd=stage_fd, follow_symlinks=False)
            except OSError:
                return None
            if stat.S_ISREG(st.st_mode):
                return came_as.get(st.st_ino, "/".join(parts[:i]))
        return None

    with _open_stream(stream) as tf:
        for m in tf:
            del tf.members[:]            # nothing per member stays in memory (a stream reads each once)
            members += 1
            if members > MAX_MEMBERS:
                raise ImportLimit(f"more than {MAX_MEMBERS:,} entries")
            parts = parts_of(m.name)
            if parts is None:
                report.drop(m.name, "a name that isn't a plain relative path")
                continue
            if not parts:            # "." itself
                continue
            if only is not None and parts[0] not in only:
                report.drop(m.name, "not one of the folders asked for")
                continue
            if m.isdir():
                try:
                    os.close(open_dir(stage_fd, parts, True, made, folders, report.vm_paths))
                    report.dirs += 1
                except OSError as e:
                    report.drop(m.name, f"folder not made ({e.strerror})")
                continue
            if not m.isreg():
                report.drop(m.name, KINDS.get(m.type, "not a regular file"))
                continue
            try:
                dfd = open_dir(stage_fd, parts[:-1], True, made, folders, report.vm_paths)
            except OSError as e:
                there = file_in_way(parts[:-1])
                if there is not None:
                    report.clash(m.name, there)
                else:
                    report.drop(m.name, f"its folder couldn't be made ({e.strerror})")
                continue
            mode = 0o755 if m.mode & 0o111 else 0o644
            path, ffd = "/".join(parts), None
            try:
                made()                   # before the file exists: a limit leaves no empty file behind
                try:
                    ffd = os.open(parts[-1], WRITE_FLAGS, mode, dir_fd=dfd)
                except FileExistsError:
                    st = os.stat(parts[-1], dir_fd=dfd, follow_symlinks=False)
                    if stat.S_ISDIR(st.st_mode):
                        report.clash(m.name, path + "/")
                        continue
                    there = came_as.get(st.st_ino)
                    if there != path:          # another file of the VM's, whose name the disk takes for this one's
                        report.clash(m.name, there or path)
                        continue
                    os.unlink(parts[-1], dir_fd=dfd)      # named twice in the stream: the later copy wins, as with tar
                    report.files -= 1
                    ffd = os.open(parts[-1], WRITE_FLAGS, mode, dir_fd=dfd)
                done = False
                try:
                    src = tf.extractfile(m)
                    with os.fdopen(ffd, "wb", closefd=False) as out:
                        while True:
                            b = src.read(WRITE_CHUNK)
                            if not b:
                                break
                            if max_bytes is not None and report.bytes + len(b) > max_bytes:
                                raise ImportLimit(f"more than {max_bytes / GIB:.1f} GiB, the most a VM's disk holds")
                            spend(len(b))
                            out.write(b)
                            report.bytes += len(b)
                    try:
                        os.utime(ffd, (m.mtime, m.mtime))
                    except (OSError, OverflowError, ValueError, TypeError):
                        pass
                    done = True
                    report.files += 1
                    came_as[os.fstat(ffd).st_ino] = path      # (once it's written: FAT numbers a file by where its data is)
                    here = folders.get(os.fstat(dfd).st_ino, "") + parts[-1]
                    if here != path:
                        report.vm_paths[fold(here)] = path
                finally:
                    if not done:       # cut off part-way: no half file is kept
                        try:
                            os.unlink(parts[-1], dir_fd=dfd)
                        except OSError:
                            pass
            finally:
                if ffd is not None:
                    os.close(ffd)
                os.close(dfd)


def sweep(fd, rel, report):
    """Delete anything under fd that isn't a regular file (with one link) or a folder."""
    for name in os.listdir(fd):
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            sub = os.open(name, DIR_FLAGS, dir_fd=fd)
            try:
                sweep(sub, rel + name + "/", report)
            finally:
                os.close(sub)
        elif not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            os.unlink(name, dir_fd=fd)
            report.drop(rel + name, "not a regular file")


def same_content(src_fd, dst_fd, name):
    """Do the staged file and the Mac's file of this name hold the same bytes? (Neither through a link.)"""
    a = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=src_fd)
    try:
        b = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dst_fd)
    except OSError:
        os.close(a)
        return False
    try:
        if os.fstat(a).st_size != os.fstat(b).st_size:
            return False
        while True:
            x, y = os.read(a, 1 << 20), os.read(b, 1 << 20)
            if x != y:
                return False
            if not x:
                return True
    finally:
        os.close(a)
        os.close(b)


def fold(path):
    """A path as macOS's default filesystem compares it: case- and normalization-insensitive."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", path).casefold())


class Names:
    """The names in a folder on the Mac, as its disk spells them. macOS's default filesystem finds a file by another
    spelling of its name too: in another case, or with an accent written another way."""

    def __init__(self, folder):              # an open folder, or its path
        with os.scandir(folder) as entries:
            self.inodes = {e.name: e.inode() for e in entries}
        self.by_inode = {inode: n for n, inode in self.inodes.items()}
        self.by_fold = {fold(n): n for n in self.inodes}

    def spelled(self, name, st):
        """How the disk spells the entry it found as name (st: its lstat), or None when that can't be told."""
        if name in self.inodes:
            return name
        n = self.by_fold.get(fold(name))
        if n is None or self.inodes[n] != st.st_ino:       # (FAT lists an empty file under a number of its own)
            n = self.by_inode.get(st.st_ino, n)
        return n


def protected(rel_path, keep):
    return bool(keep) and fold(rel_path).startswith(fold(keep))


def keep_existing(src_fd, dst_fd, name, rel_path, report):
    """The Mac keeps its file at rel_path; count it, and name it if the VM's copy differs (or isn't a file)."""
    report.kept += 1
    try:
        same = stat.S_ISREG(os.stat(name, dir_fd=src_fd, follow_symlinks=False).st_mode) \
            and same_content(src_fd, dst_fd, name)
    except OSError:
        same = False
    if not same:
        report.kept_changed_count += 1
        if len(report.kept_changed) < MAX_DROPPED_KEPT:
            report.kept_changed.append(rel_path)


def files_in(fd, name, rel):
    """The files in the staged entry name of the open folder fd (itself, if it's a file), as paths under rel."""
    if not stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
        return [rel + name]
    sub = os.open(name, DIR_FLAGS, dir_fd=fd)
    try:
        return [p for n in sorted(os.listdir(sub)) for p in files_in(sub, n, rel + name + "/")]
    finally:
        os.close(sub)


def merge(src_fd, dst_fd, rel, report, skip=None, keep=None, mac_rel=""):
    """Move everything under src_fd into dst_fd with rename(2): a link or a file in the way
    is replaced, never followed or written through; a folder is entered only if it's a
    real folder; a folder on the Mac isn't replaced by a file. A regular file on the Mac whose
    path starts with keep (relative to DEST, compared as the filesystem does) stays as it is,
    whatever the VM sends in its place: a file or a folder. So does one whose path the Mac spells
    another way than the VM (mac_rel: this folder's there): with the same contents it's this file,
    copied before; with others it's another file, not an earlier copy of this one."""
    on_mac = Names(dst_fd)
    for name in sorted(os.listdir(src_fd)):
        if name == skip:
            continue
        st = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
        try:
            dt = os.stat(name, dir_fd=dst_fd, follow_symlinks=False)
        except FileNotFoundError:
            dt = None
        path = report.vm_paths.get(fold(rel + name), rel + name)       # in the VM
        there = dt and mac_rel + (on_mac.spelled(name, dt) or f"another spelling of {name}")
        other = there if there != path else None           # what's there, when the Mac spells its path another way
        if stat.S_ISDIR(st.st_mode):
            if dt is not None and stat.S_ISDIR(dt.st_mode):
                s2 = os.open(name, DIR_FLAGS, dir_fd=src_fd)
                try:
                    d2 = os.open(name, DIR_FLAGS, dir_fd=dst_fd)
                    try:
                        merge(s2, d2, rel + name + "/", report, keep=keep, mac_rel=there + "/")
                    finally:
                        os.close(d2)
                finally:
                    os.close(s2)
                continue
            if dt is not None and stat.S_ISREG(dt.st_mode) and protected(rel + name, keep):
                keep_existing(src_fd, dst_fd, name, rel + name, report)     # a folder doesn't replace a kept file
                continue
            if other and stat.S_ISREG(dt.st_mode):
                left = files_in(src_fd, name, rel)
                for f in left:
                    report.clash(report.vm_paths.get(fold(f), f), other)
                report.files -= len(left)
                if not left:
                    report.drop(path, "a file of that name is already on the Mac")
                continue
            if dt is not None:
                os.unlink(name, dir_fd=dst_fd)     # a file or link where the VM has a folder: the entry goes, never its target
            os.rename(name, name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
        else:
            if dt is not None and stat.S_ISDIR(dt.st_mode):
                report.clash(path, there + "/")
                report.files -= 1
                continue
            if dt is not None and stat.S_ISREG(dt.st_mode) and protected(rel + name, keep):
                keep_existing(src_fd, dst_fd, name, rel + name, report)
                continue                 # the staged copy goes with the staging folder
            if other and stat.S_ISREG(dt.st_mode):
                if not same_content(src_fd, dst_fd, name):
                    report.clash(path, other)
                    report.files -= 1
                continue                 # with the same contents, the Mac's copy is this file's
            os.rename(name, name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)


def import_tar(stream, dest, max_bytes=None, min_free=0, keep=None, only=None, media=False):
    """Unpack a tar stream from the VM into dest (made if missing). Returns a Report;
    raises tarfile.TarError or OSError when the stream can't be read or written.
    A limit (ImportLimit) ends the copy like a broken stream: report.failure.
    keep: a path prefix (relative to dest) whose files already on the Mac are kept (merge).
    only: the top-level names the stream may hold (unpack); None takes any.
    media: --sweep-media (sweep_media): checked before anything is merged; MediaWithheld as report.failure merges
    nothing."""
    os.makedirs(dest, exist_ok=True)
    report = Report()
    dest_fd = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    stage = tempfile.mkdtemp(prefix=".mcomp-import-", dir=dest)     # private: 0700, a new name
    name = os.path.basename(stage)
    # Everything read counts, including entries left out (tar skips over their data by reading it).
    capped = _Capped(stream, max_bytes + MAX_MEMBERS * 2560 + STREAM_SLACK if max_bytes is not None else None)
    claim = ChunkClaim(dest)
    try:
        stage_fd = os.open(name, DIR_FLAGS, dir_fd=dest_fd)
        try:
            failure = None
            try:
                unpack(capped, stage_fd, report, max_bytes, min_free, only, claim=claim)
            except (tarfile.TarError, OSError, EOFError, ImportLimit, ValueError, RecursionError) as e:
                failure = e         # what arrived whole before the stream broke is still kept
            sweep(stage_fd, "", report)
            withheld = None
            if media:
                try:
                    sweep_media(stage, report)
                except MediaWithheld as e:
                    withheld = e        # nothing unchecked lands: the staging folder goes, as it is
            if withheld is None:
                merge(stage_fd, dest_fd, "", report, skip=name, keep=keep)
            if withheld is not None:
                report.failure = withheld
            elif failure is not None:
                report.failure = failure
        finally:
            os.close(stage_fd)
    finally:
        claim.release()
        safedelete.rmtree(stage, quiet=True)
        os.close(dest_fd)
    return report


def limits_from_config(config=None):
    """The same limits bin/metacomputer passes to `get`, from the settings files (VM_DISK_BYTES,
    IMPORT_MIN_FREE_GB), for Python callers (the GUI test harness); MCOMP_IMPORT_* still win."""
    if config is None:
        import labconfig
        config = labconfig.load()
    env = {"MCOMP_IMPORT_MAX_BYTES": os.environ.get("MCOMP_IMPORT_MAX_BYTES") or config.get("VM_DISK_BYTES") or "",
           "MCOMP_IMPORT_MIN_FREE_GB": os.environ.get("MCOMP_IMPORT_MIN_FREE_GB") or config.get("IMPORT_MIN_FREE_GB") or ""}
    return limits_from_env(env)


class _Watched:
    """A command's stdout that notes since when a read of it has waited (read1: whatever has arrived, at once); None
    while none does, so what this Mac takes to write a copy, or to check and place it, isn't the VM's silence."""

    def __init__(self, f, since):
        self.f, self.since = f, since

    def read(self, n=-1):
        self.since[0] = time.monotonic()
        try:
            return self.f.read1(n if n and n > 0 else 1 << 16)
        finally:
            self.since[0] = None


def import_from_command(cmd, dest, max_bytes=None, min_free=0, timeout=600, env=None, keep=None, only=None,
                        idle=None, media=False):
    """Run cmd (an SSH command that writes a tar stream from the VM) and unpack its output into dest as it
    arrives, never holding the stream in memory. Its stderr is kept to a short tail (wirelimits.StderrTail).
    The command is stopped and reaped when a limit is reached, the stream ends or breaks, after timeout seconds
    (None: no total limit), or once nothing has arrived for idle seconds (None: no such limit); a copy that keeps
    moving is never cut off by idle. Returns (Report, returncode, stderr tail); raises OSError when the command
    can't start."""
    import wirelimits
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    tail = wirelimits.StderrTail(proc.stderr)
    timer = None
    if timeout is not None:
        timer = threading.Timer(timeout, proc.kill)
        timer.daemon = True
        timer.start()
    since, quiet, done = [None], [], threading.Event()
    stream = proc.stdout
    if idle is not None:
        stream = _Watched(proc.stdout, since)

        def watch():
            while not done.wait(0.5):
                t = since[0]
                if t is not None and time.monotonic() - t > idle:
                    quiet.append(True)
                    proc.kill()
                    return
        threading.Thread(target=watch, daemon=True, name="import-idle").start()
    report = None
    try:
        report = import_tar(stream, dest, max_bytes, min_free, keep, only, media=media)
        if quiet and not isinstance(report.failure, MediaWithheld):
            report.failure = ImportLimit(f"the VM sent nothing for {idle:g} s")
    finally:
        done.set()
        if timer is not None:
            timer.cancel()
        whole = report is not None and report.failure is None
        try:
            rc = proc.wait(timeout=5 if whole else 0.05)
        except subprocess.TimeoutExpired:
            proc.kill()                  # a limit or a broken stream: the VM doesn't get to send the rest
            rc = proc.wait()
        try:
            proc.stdout.close()
        except OSError:
            pass
    return report, rc, tail.text(wait=2.0)


def main(argv):
    if any(a in ("-h", "--help") for a in (argv[:argv.index("--")] if "--" in argv else argv)):
        print(__doc__)          # usage only: no DEST is made from it, and nothing is read
        return 0
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import strictargs           # its command line, by metacomputer's rules, before anything is read or made
    opts = ("[--quiet] [--keep-existing PREFIX] [--only-top FILE] [--sweep-media] [--timeout SECONDS] "
            "[--idle-timeout SECONDS]")
    strictargs.expect(argv, [f"DEST {opts}", f"DEST {opts} -- ~COMMAND..."], prog="guest_import.py", usage=__doc__)
    cmd = None
    if "--" in argv:
        i = argv.index("--")
        argv, cmd = argv[:i], argv[i + 1:]
        if not cmd:
            print("guest_import.py: no command after --", file=sys.stderr)
            return 2
    quiet = "--quiet" in argv
    media = "--sweep-media" in argv
    args = [a for a in argv if a not in ("--quiet", "--sweep-media")]
    idle = None
    if "--idle-timeout" in args:
        i = args.index("--idle-timeout")
        try:
            idle = float(args[i + 1])
        except (IndexError, ValueError):
            idle = -1
        del args[i:i + 2]
        if not 0 < idle <= 86400:
            print("guest_import.py: --idle-timeout takes seconds", file=sys.stderr)
            return 2
    timeout = 600.0 if idle is None or "--timeout" in args else None
    if "--timeout" in args:
        i = args.index("--timeout")
        try:
            timeout = float(args[i + 1])
        except (IndexError, ValueError):
            timeout = -1
        del args[i:i + 2]
        if not 0 < timeout <= 86400:
            print("guest_import.py: --timeout takes seconds", file=sys.stderr)
            return 2
    only = None
    if "--only-top" in args:
        i = args.index("--only-top")
        path = args[i + 1] if i + 1 < len(args) else ""
        del args[i:i + 2]
        try:
            with open(path, encoding="utf-8") as f:
                names = [n for n in f.read(1 << 22).splitlines() if n]
        except (OSError, UnicodeDecodeError):
            names = None
        if not names or any(parts_of(n) is None or len(parts_of(n)) != 1 for n in names):
            print("guest_import.py: --only-top takes a file of plain top-level names", file=sys.stderr)
            return 2
        only = set(names)
    keep = None
    if "--keep-existing" in args:
        i = args.index("--keep-existing")
        keep = args[i + 1] if i + 1 < len(args) else ""
        del args[i:i + 2]
        if not keep or keep.startswith("/") or parts_of(keep.rstrip("/") or ".") is None:
            print("guest_import.py: --keep-existing takes a relative path prefix", file=sys.stderr)
            return 2
    if len(args) != 1:
        print("usage: ... | guest_import.py DEST [--quiet] [--keep-existing PREFIX] [--only-top FILE] [--sweep-media] "
              "[--timeout S] [--idle-timeout S] [-- CMD...]", file=sys.stderr)
        return 2
    max_bytes, min_free = limits_from_env()
    cmd_rc = 0
    from capture_gate import quoted      # the VM's words and names, as a message may show them
    try:
        if cmd is None:
            report = import_tar(sys.stdin.buffer, args[0], max_bytes, min_free, keep, only, media=media)
        else:
            report, cmd_rc, said = import_from_command(cmd, args[0], max_bytes, min_free, timeout, keep=keep, only=only,
                                                       idle=idle, media=media)
            said = said.strip()
            if said and not quiet:       # the VM's own words (a note such as "nothing to copy")
                print(f"metacomputer: the VM said: {quoted([said], 2000)[0]}", file=sys.stderr)
    except OSError as e:
        print(f"metacomputer: copying from the VM failed: {quoted([e])[0]}", file=sys.stderr)
        return 1
    rc = 1 if cmd_rc else 0          # a command that failed, or was stopped at its deadline, isn't a whole copy
    if report.failure is not None:
        rc = 1
        if isinstance(report.failure, MediaWithheld):
            print("metacomputer: nothing from the VM was kept: whether its pictures and videos were made while a window "
                  "showed a secret a site made can't be told now (they stay in the computer; copy them once it can, or "
                  f"at your own terminal): {quoted([report.failure])[0]}", file=sys.stderr)
        elif isinstance(report.failure, ImportLimit):
            print(f"metacomputer: stopped copying from the VM: {report.failure}; "
                  f"{report.files} file(s) arrived whole and were kept", file=sys.stderr)
        elif isinstance(report.failure, tarfile.ReadError) and not (report.files or report.dirs):
            if not quiet:
                print("metacomputer: nothing came from the VM (no files, or not a tar stream)", file=sys.stderr)
        else:
            print(f"metacomputer: the copy from the VM stopped part-way ({quoted([report.failure])[0]}); "
                  f"{report.files} file(s) arrived whole and were kept", file=sys.stderr)
    if report.media_left_out:
        import capture_gate
        print(f"metacomputer: left out {len(report.media_left_out)} picture(s) or video(s) made, or maybe made, while a "
              "window showed a secret a site made (they stay in the computer, quarantined):\n"
              + capture_gate.left_out(report.media_left_out), file=sys.stderr)
    if report.dropped_count:
        print(f"metacomputer: left out {report.dropped_count} item(s) from the VM that aren't plain files or folders:",
              file=sys.stderr)
        for n, (_n, why) in zip(quoted(n for n, _why in report.dropped[:20]), report.dropped):
            print(f"  {n} ({why})", file=sys.stderr)
        if report.dropped_count > 20:
            print(f"  ... and {report.dropped_count - 20} more", file=sys.stderr)
    if report.clashed_count:
        rc = 1                       # the Mac hasn't got what the VM has
        print(f"metacomputer: left out {report.clashed_count} file(s), since another file already has their name on this Mac "
              "(its disk doesn't usually tell upper and lower case apart, nor two ways to write an accent). To have one too, "
              "copy it on its own into another folder:", file=sys.stderr)
        both = quoted(n for pair in report.clashed[:20] for n in pair)
        for n, there in zip(both[::2], both[1::2]):
            print(f"  {n} ({there} has the name)", file=sys.stderr)
        if report.clashed_count > 20:
            print(f"  ... and {report.clashed_count - 20} more", file=sys.stderr)
    if report.kept_changed_count:
        # Copied earlier, kept as they were then; the VM's copies have changed since.
        print(f"metacomputer: kept {report.kept} file(s) the Mac already had; {report.kept_changed_count} of them "
              f"differ in the VM now (changed after they were copied; the Mac keeps the earlier copies):",
              file=sys.stderr)
        for n in quoted(report.kept_changed[:20]):
            print(f"  {n}", file=sys.stderr)
        if report.kept_changed_count > 20:
            print(f"  ... and {report.kept_changed_count - 20} more", file=sys.stderr)
    out = os.environ.get("MCOMP_IMPORT_KEEP_REPORT")
    if keep is not None and out:
        # For the caller's event (task finish): counts, and only folder names of a fixed shape, never the VM's text.
        depth, stem = keep.count("/"), keep.rsplit("/", 1)[-1]
        folders = set()
        for n in report.kept_changed:     # the folder under the prefix, by position (the VM may spell it in any case)
            comps = n.split("/")
            if len(comps) > depth and fold(comps[depth]).startswith(fold(stem)):
                digits = comps[depth][len(stem):]
                if digits.isascii() and digits.isdigit():
                    folders.add(stem + digits)
        folders = sorted(folders)[:20]
        try:
            with open(out, "w") as f:
                json.dump({"kept": report.kept, "changed": report.kept_changed_count, "changed_in": folders}, f)
        except OSError:
            pass
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
