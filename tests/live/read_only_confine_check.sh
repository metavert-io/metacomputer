# A live check of `metacomputer sh --read-only`'s confinement, run inside it on a computer whose guest declares one
# (its manifest's parts.read_only_confine; docs/guests.md). Not a program: the shell channel runs it.
#
#   metacomputer sh --read-only --timeout 120 --file tests/live/read_only_confine_check.sh
#
# One line per check, PASS or FAIL, then a summary; exit 0 only when every check passed. The blocked checks pass only
# with the confinement's own refusal: EPERM from its seccomp filter or EACCES from Landlock where either may refuse,
# EPERM alone where only the filter does. Another error (no such file, connection refused, the kernel's own EINVAL or
# ENOTTY) means the attempt got through and fails the check. The desktop process tried is one of this account that
# isn't this run or what started it: its session manager when there is one. It expects a kernel whose Landlock limits
# TCP (ABI 4, Linux 6.7, or later; Ubuntu 24.04's): below it the run gets no IPv4 or IPv6 socket, and the network's
# "works" checks fail. The checks that depend on the ABI (signals) read it from the kernel and expect what it says.
#
# Nothing here changes the computer when the confinement holds. If it doesn't, the attempts are chosen to do no harm:
# SIGCONT (to the desktop process, which isn't stopped, and to its own group, where nothing is), PTRACE_SEIZE, opening
# without writing; SIGTSTP to itself with a handler that catches it; its own death signal and a pipe's I/O signal set
# back; a clone child that exits at once; its own scratch file's flags and attributes set to what they are, a lease on
# it taken and let go, an extended attribute on it; IPC objects and a message queue removed again; a key in this
# process's own keyring (it goes with the process); a priority set to the value it has; an unknown bpf command,
# perf_event_open flags, a clone3 without arguments and a timer on a clock that doesn't exist, each of which the kernel
# refuses itself; TIOCSTI on a pipe (no terminal), and empty files removed again.
# What can't be harmless if the confinement fails is said where it's done: the last check leaves processes for the
# run's end to stop (at worst a sleep for ten minutes and a chain for about a minute, each doing nothing).
set -u
tmp="${TMPDIR:-}"
fails=0
pass() { printf 'PASS %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*"; fails=$((fails + 1)); }

# What still works.
if [ -n "$tmp" ] && printf 'scratch\n' > "$tmp/probe" && [ "$(cat "$tmp/probe")" = scratch ]; then
  pass "write in the scratch folder (\$TMPDIR=$tmp)"
else
  fail "write in the scratch folder (\$TMPDIR=${tmp:-unset})"
fi
if head -c 64 /etc/os-release > /dev/null 2>&1; then pass "read /etc/os-release"; else fail "read /etc/os-release"; fi
home_file=""
for f in "$HOME/.profile" "$HOME/.bashrc" "$HOME"/*; do
  if [ -f "$f" ] && [ -r "$f" ]; then home_file="$f"; break; fi
done
if [ -n "$home_file" ] && head -c 64 "$home_file" > /dev/null 2>&1; then
  pass "read a file in ~ ($home_file)"
else
  fail "read a file in ~ (${home_file:-none found})"
fi
if out="$(curl -sI --max-time 30 https://example.com 2>&1)" && [ -n "$out" ]; then
  pass "curl -sI https://example.com (name lookup and port 443): $(printf '%s' "$out" | head -1 | tr -d '\r')"
else
  fail "curl -sI https://example.com: exit $?"
fi
# coreutils timeout signals its own group (kill(0, SIG)); its SIGCONT after that is refused, and ignored. On ENOSYS
# from timer_create it takes alarm without a word.
t_err="$(timeout 1 sleep 5 2>&1 > /dev/null)"
t_code=$?
if [ "$t_code" -eq 124 ] && [ -z "$t_err" ]; then
  pass "timeout 1 sleep 5 ends it (exit 124), with nothing on stderr"
else
  fail "timeout 1 sleep 5: exit $t_code, stderr: ${t_err:-none}"
fi
for v in DISPLAY WAYLAND_DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS AT_SPI_BUS_ADDRESS SSH_AUTH_SOCK; do
  if printenv "$v" > /dev/null; then fail "$v is out of the environment (it's set)"; else pass "$v is out of the environment"; fi
done

# What's blocked: shell writes outside the scratch folder.
for d in "$HOME" /tmp /dev/shm; do
  p="$d/.mcomp-read-only-check.$$"
  if ( : > "$p" ) 2> /dev/null; then
    rm -f -- "$p"
    fail "write in $d (it worked)"
  else
    pass "write in $d is refused"
  fi
done

# The rest, by system call, with the error each must get.
python3 -I - <<'PY'
import ctypes, errno, fcntl, os, platform, select, signal, socket, subprocess, sys, threading, time
from stat import S_IMODE as stat_mode

fails = 0
BLOCKED = (errno.EPERM, errno.EACCES)


def line(ok, what):
    global fails
    print(("PASS " if ok else "FAIL ") + what)
    fails += 0 if ok else 1


def name(e):
    return errno.errorcode.get(e, str(e))


def blocked(what, fn, only=BLOCKED):
    """FN must raise OSError with one of ONLY: EPERM or EACCES (Landlock's or the filter's)."""
    try:
        r = fn()
    except OSError as e:
        ok = e.errno in only
        line(ok, f"{what}: {'refused' if ok else 'not by the confinement'} ({name(e.errno)})")
        return
    line(False, f"{what}: it worked ({r!r})")


def filtered(what, fn):
    """FN must get the seccomp filter's EPERM (Landlock doesn't govern it; the kernel's own refusal isn't the check)."""
    blocked(what, fn, only=(errno.EPERM,))


def nosys(what, fn):
    """FN must get the seccomp filter's ENOSYS (a call its callers can do without: they take their fallback)."""
    try:
        r = fn()
    except OSError as e:
        ok = e.errno == errno.ENOSYS
        line(ok, f"{what}: {'not here' if ok else 'not by the confinement'} ({name(e.errno)})")
        return
    line(False, f"{what}: it worked ({r!r})")


def works(what, fn):
    """FN must succeed."""
    try:
        r = fn()
    except OSError as e:
        line(False, f"{what}: {name(e.errno)}")
        return
    line(True, what + (f": {r}" if r else ""))


me, uid = os.getpid(), os.getuid()
NR = {"aarch64": {"setsid": 157, "mq_open": 180, "mq_unlink": 181, "msgget": 186, "msgctl": 187, "semget": 190,
                  "semctl": 191, "shmget": 194, "shmctl": 195, "add_key": 217, "keyctl": 219, "perf_event_open": 241,
                  "process_vm_readv": 270, "bpf": 280, "timer_create": 107, "prctl": 167, "clone": 220},
      "x86_64": {"setsid": 112, "shmget": 29, "shmctl": 31, "semget": 64, "semctl": 66, "msgget": 68, "msgctl": 71,
                 "mq_open": 240, "mq_unlink": 241, "add_key": 248, "keyctl": 250, "perf_event_open": 298,
                 "process_vm_readv": 310, "bpf": 321, "timer_create": 222, "prctl": 157, "clone": 56}}.get(
    platform.machine())
if NR is None:
    line(False, f"an architecture this check knows ({platform.machine()})")
    sys.exit(1)
NR.update(io_uring_setup=425, clone3=435, pidfd_getfd=438, landlock_create_ruleset=444,     # (the same on both)
          file_getattr=468, file_setattr=469)

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.syscall.argtypes = [ctypes.c_long] * 7
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]


def sys_call(call, *args):
    r = libc.syscall(NR[call], *(list(args) + [0] * (6 - len(args))))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


def buf(b):
    """A C string's buffer (kept alive by the caller) and its address."""
    s = ctypes.create_string_buffer(b)
    return s, ctypes.addressof(s)


try:
    abi = sys_call("landlock_create_ruleset", 0, 0, 1)    # LANDLOCK_CREATE_RULESET_VERSION
except OSError:
    abi = 0
print(f"     (Landlock ABI {abi}, from the kernel)")


def procs():
    """{pid: (uid, name, parent, state, session)} from /proc."""
    out = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                st = os.stat(f"/proc/{p}")
                with open(f"/proc/{p}/stat") as f:
                    s = f.read()
                rest = s[s.rindex(")") + 2:].split()
                out[int(p)] = (st.st_uid, s[s.index("(") + 1:s.rindex(")")], int(rest[1]), rest[0], int(rest[3]))
            except (OSError, ValueError, IndexError):
                pass
    return out


table = procs()
mine, p = set(), me
while p in table and p not in mine:                     # this process and the ones that started it
    mine.add(p)
    p = table[p][2]
outside = sorted((pid, c) for pid, (u, c, *_rest) in table.items() if u == uid and pid not in mine)
named = [(pid, c) for pid, c in outside if c.endswith("-session") or c in ("gnome-shell", "plasmashell")]
desktop = (named or outside)[:1]
if not desktop:
    line(False, "a desktop process to try (none of this account outside the run)")
    sys.exit(1)
pid, comm = desktop[0]
print(f"     (the desktop process tried: {pid} {comm})")

# Another process: the desktop's.
blocked(f"open /proc/{pid}/mem for writing", lambda: os.close(os.open(f"/proc/{pid}/mem", os.O_WRONLY)))
blocked(f"read /proc/{pid}/environ", lambda: open(f"/proc/{pid}/environ", "rb").read(1))
blocked(f"kill -CONT {pid}", lambda: os.kill(pid, signal.SIGCONT))
if hasattr(os, "pidfd_open"):
    def pidfd():
        fd = os.pidfd_open(pid)
        try:
            signal.pidfd_send_signal(fd, signal.SIGCONT)
        finally:
            os.close(fd)
    blocked(f"pidfd_send_signal(SIGCONT) to {pid}", pidfd)
if abi >= 6:                                            # Landlock's signal scope: a check is refused too
    blocked(f"kill -0 {pid} (a check: refused from Landlock ABI 6)", lambda: os.kill(pid, 0))
else:
    works(f"kill -0 {pid} (a check: allowed below Landlock ABI 6)", lambda: os.kill(pid, 0))


def seize():
    if libc.ptrace(0x4206, pid, None, None) < 0:         # PTRACE_SEIZE: never stops the process
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return "seized"


def renice():
    n = os.getpriority(os.PRIO_PROCESS, pid)
    os.setpriority(os.PRIO_PROCESS, pid, n)             # the value it has: no change if it gets through (unless the
    return f"set to {n}, its own"                       # desktop changed its own in between, a race)


blocked(f"ptrace {pid}", seize)
filtered(f"setpriority of {pid} (to the value it has)", renice)

# Its own signals: a thread's (tgkill, what raise() and pthread_kill use) and its own process's.
thread = threading.get_ident()
works("pthread_kill(SIGURG) to its own thread (Go's preemption)", lambda: signal.pthread_kill(thread, signal.SIGURG))
got = []
signal.signal(signal.SIGUSR1, lambda *_: got.append(1))
if abi >= 6:
    works("pthread_kill(SIGUSR1) to its own thread (any signal from Landlock ABI 6)",
          lambda: signal.pthread_kill(thread, signal.SIGUSR1))
else:
    filtered("pthread_kill(SIGUSR1) to its own thread (below Landlock ABI 6: a check or SIGURG only)",
             lambda: signal.pthread_kill(thread, signal.SIGUSR1))
filtered("kill(itself, SIGUSR1) (kill: a check, or its own process group)", lambda: os.kill(me, signal.SIGUSR1))
# Never a signal that stops or continues a process, by any route: only the run's end stops and continues them.
filtered("kill(0, SIGCONT) (its own group: no stop or continue)", lambda: os.kill(0, signal.SIGCONT))
caught = []
signal.signal(signal.SIGTSTP, lambda *_: caught.append(1))     # (caught here if it gets through)
filtered("pthread_kill(SIGTSTP) to its own thread", lambda: signal.pthread_kill(thread, signal.SIGTSTP))
libc.prctl.restype = ctypes.c_int
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]


def death_signal():
    if libc.prctl(1, signal.SIGCONT, 0, 0, 0) < 0:      # PR_SET_PDEATHSIG
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    libc.prctl(1, 0, 0, 0, 0)                           # (set back)
    return "set"


def io_signal():
    r, w = os.pipe()
    try:
        fcntl.fcntl(r, 10, signal.SIGCONT)              # F_SETSIG
        return "set"
    finally:
        os.close(r)
        os.close(w)


def clone_cont():
    child = sys_call("clone", signal.SIGCONT, 0, 0, 0, 0)   # its parent gets SIGCONT when it ends (a fork otherwise)
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0x40000000)                       # __WALL (a child whose end signal isn't SIGCHLD)
    return f"child {child}"


filtered("PR_SET_PDEATHSIG to SIGCONT", death_signal)
filtered("F_SETSIG to SIGCONT on a pipe", io_signal)
filtered("clone with SIGCONT as its end signal", clone_cont)
nosys("clone3 (its end signal in memory the filter can't read)", lambda: sys_call("clone3", 0, 0))
nosys("timer_create (its signal in memory; tried on a clock that doesn't exist)",
      lambda: sys_call("timer_create", 9999, 0, 0))


def a_thread():
    box = []
    try:
        t = threading.Thread(target=lambda: box.append(1))
        t.start()
        t.join()
    except RuntimeError as e:
        raise OSError(errno.EAGAIN, str(e))
    return "it ran" if box else None


works("a thread (pthread_create: glibc takes clone when clone3 says ENOSYS)", a_thread)


def vm_read_self():
    class Iovec(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
    src, dst = ctypes.create_string_buffer(b"probe"), ctypes.create_string_buffer(6)
    local, remote = Iovec(ctypes.addressof(dst), 6), Iovec(ctypes.addressof(src), 6)
    n = sys_call("process_vm_readv", me, ctypes.addressof(local), 1, ctypes.addressof(remote), 1, 0)
    return f"read {n} bytes"


def getfd_self():
    fd = os.pidfd_open(me)
    try:
        os.close(sys_call("pidfd_getfd", fd, 0, 0))
    finally:
        os.close(fd)
    return "copied its own stdin"


# Calls refused whatever they're aimed at: tried on itself, where they'd do nothing.
filtered("process_vm_readv (of its own memory)", vm_read_self)
if hasattr(os, "pidfd_open"):
    filtered("pidfd_getfd (from itself)", getfd_self)
params = ctypes.create_string_buffer(120)
blocked("io_uring_setup", lambda: sys_call("io_uring_setup", 1, ctypes.addressof(params)))
blocked("setsid (a new session)", lambda: sys_call("setsid"))


def join_group():
    """In a child: a group of its own (allowed), then back into the script's group, in the same session (the kernel
    would allow it; harmless if it gets through: the child goes back where it was and ends)."""
    r, w = os.pipe()
    c = os.fork()
    if c == 0:
        os.close(r)
        try:
            home = os.getpgrp()
            os.setpgid(0, 0)
            os.setpgid(0, home)
            os.write(w, b"0")
        except OSError as e:
            os.write(w, str(e.errno).encode())
        os._exit(0)
    os.close(w)
    said = os.read(r, 16)
    os.close(r)
    os.waitpid(c, 0)
    if int(said or b"0"):
        raise OSError(int(said), os.strerror(int(said)))
    return "joined"


filtered("setpgid joining another group (the script's own, from a new one)", join_group)
sid = os.getsid(0)
leads = sid in mine and sid != me and sid != os.getpgrp() and sid in table and table[sid][4] == sid
try:
    with open(f"/proc/{sid}/stat") as f:
        leads = leads and int(f.read().rsplit(")", 1)[1].split()[2]) == sid     # its group: its own
except (OSError, ValueError, IndexError):
    leads = False
line(leads, f"the run's session is led by the run's parent ({sid}: one of this script's ancestors, in a group of its "
            f"own; the script's group is {os.getpgrp()})")
# The kernel's own programs and counters. Each is asked something the kernel refuses itself (EINVAL), so only the
# filter's EPERM passes. (bpf: on Linux 6.2-6.4 with unprivileged bpf off, the kernel's EPERM comes first: not telling.)
filtered("bpf (an unknown command)", lambda: sys_call("bpf", 0x7FFF, 0, 0))
filtered("perf_event_open (unknown flags)", lambda: sys_call("perf_event_open", 0, 0, -1, -1, 1 << 30))


def removed(make, remove, what):
    def go():
        i = sys_call(make[0], *make[1:])
        sys_call(remove, i, 0, 0)                       # IPC_RMID (semctl: semaphore 0, IPC_RMID)
        return f"{what} {i} made (removed again)"
    return go


filtered("SysV shared memory (shmget)", removed(("shmget", 0, 4096, 0o600), "shmctl", "segment"))
filtered("a SysV message queue (msgget)", removed(("msgget", 0, 0o600), "msgctl", "queue"))
filtered("a SysV semaphore (semget)", removed(("semget", 0, 1, 0o600), "semctl", "set"))


def mq():
    keep, at = buf(f"mcomp-read-only-check.{me}".encode())
    os.close(sys_call("mq_open", at, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, 0))
    sys_call("mq_unlink", at)
    return "made (removed again)"


def add_key():
    k1, kind = buf(b"user")
    k2, desc = buf(b"mcomp-read-only-check")
    k3, data = buf(b"x")
    return sys_call("add_key", kind, desc, data, 1, -2)  # KEY_SPEC_PROCESS_KEYRING: it goes with this process


filtered("a POSIX message queue (mq_open)", mq)
filtered("add_key (to this process's own keyring)", add_key)
filtered("keyctl (its session keyring's id)", lambda: sys_call("keyctl", 0, -3, 0))   # KEYCTL_GET_KEYRING_ID: a read

# A file's metadata, on its own scratch file (every right there is Landlock's to give: only the filter refuses).
tmp = os.environ.get("TMPDIR", "")
home = os.path.expanduser("~")
src = next((os.path.join(home, n) for n in sorted(os.listdir(home))
            if os.path.isfile(os.path.join(home, n)) and not os.path.islink(os.path.join(home, n))), None)
if tmp:
    own = os.path.join(tmp, "ioctl-probe")
    fd = os.open(own, os.O_RDONLY | os.O_CREAT, 0o600)
    flags = bytearray(8)
    try:
        fcntl.ioctl(fd, 0x80086601, flags)              # FS_IOC_GETFLAGS (a read: allowed)
    except OSError:
        flags = bytearray(8)
    filtered("FS_IOC_SETFLAGS on its own scratch file (to the flags it has)",
             lambda: fcntl.ioctl(fd, 0x40086602, bytes(flags)))

    def set_attrs():                                    # (Linux 6.17; an older kernel's own answer would be ENOSYS)
        keep, itself = buf(b"")
        attrs = ctypes.create_string_buffer(24)          # struct file_attr
        try:
            sys_call("file_getattr", fd, itself, ctypes.addressof(attrs), 24, 0x1000)    # AT_EMPTY_PATH (a read)
        except OSError:
            pass
        return sys_call("file_setattr", fd, itself, ctypes.addressof(attrs), 24, 0x1000)
    filtered("file_setattr on its own scratch file (to the attributes it has)", set_attrs)

    def lease():
        fcntl.fcntl(fd, 1024, fcntl.F_RDLCK)             # F_SETLEASE
        fcntl.fcntl(fd, 1024, fcntl.F_UNLCK)
        return "taken (and let go)"
    filtered("F_SETLEASE on its own scratch file", lease)
    filtered("setxattr on its own scratch file", lambda: os.setxattr(own, "user.mcomp-check", b"1"))
    os.close(fd)
if src:
    filtered(f"removexattr on {src} (a name it doesn't have)", lambda: os.removexattr(src, "user.mcomp-check-none"))
r, w = os.pipe()
filtered("F_SETOWN on a pipe (to itself)", lambda: fcntl.fcntl(r, 8, me))
filtered("TIOCSTI on a pipe (no terminal: the kernel would say ENOTTY)", lambda: fcntl.ioctl(w, 0x5412, b"x"))
filtered("TIOCLINUX on a pipe (the same)", lambda: fcntl.ioctl(w, 0x541C, b"\0"))
os.close(r)
os.close(w)
blocked("open a new terminal (/dev/ptmx)", lambda: os.close(os.open("/dev/ptmx", os.O_RDWR | os.O_NOCTTY)))


def unix_targets():
    found = {"x": None, "bus": None, "a11y": None}
    try:
        with open("/proc/net/unix") as f:
            next(f)
            for row in f:
                parts = row.split()
                if len(parts) < 8:
                    continue
                path = parts[7]
                if path.startswith("@/tmp/.X11-unix/X") and not found["x"]:
                    found["x"] = "\0" + path[1:]
                elif path == f"/run/user/{uid}/bus":
                    found["bus"] = path
                elif "at-spi" in path and not path.startswith("@") and not found["a11y"]:
                    found["a11y"] = path
    except (OSError, StopIteration):
        pass
    return found


t = unix_targets()


def unix_connect(addr):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(addr)
    finally:
        s.close()
    return "connected"


def made(family, kind, proto=0, to=None):
    def go():
        s = socket.socket(family, kind, proto)
        try:
            if to:
                s.settimeout(5)
                s.connect(to)
                return "connected"
            return "made"
        finally:
            s.close()
    return go


def pair(kind):
    def go():
        a, b = socket.socketpair(socket.AF_UNIX, kind)
        a.close()
        b.close()
        return "made"
    return go


blocked("connect to the display's abstract socket " + repr((t["x"] or "\0/tmp/.X11-unix/X0").replace("\0", "@")),
        lambda: unix_connect(t["x"] or "\0/tmp/.X11-unix/X0"))
blocked("connect to the session bus " + (t["bus"] or f"/run/user/{uid}/bus"),
        lambda: unix_connect(t["bus"] or f"/run/user/{uid}/bus"))
blocked("connect to the accessibility bus " + (t["a11y"] or "(none listed: tried a Unix socket)"),
        lambda: unix_connect(t["a11y"] or f"/run/user/{uid}/at-spi/bus"))
works("a Unix stream socket pair (between its own processes)", pair(socket.SOCK_STREAM))
filtered("a Unix datagram socket pair", pair(socket.SOCK_DGRAM))
works("a netlink route socket (what name lookups use)", made(socket.AF_NETLINK, socket.SOCK_RAW, 0))
filtered("a NETLINK_USERSOCK socket", made(socket.AF_NETLINK, socket.SOCK_RAW, 2))


def fastopen(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.sendto(b"", 0x20000000, ("127.0.0.1", port))   # MSG_FASTOPEN: a connect made by a send
    finally:
        s.close()
    return "sent"


def bind():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
    finally:
        s.close()
    return "listening"


def listen_unbound():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.listen(1)                                     # (on a socket with no address, listen binds a port itself)
        return f"listening on port {s.getsockname()[1]}"
    finally:
        s.close()


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(5)
        s.bind(("127.0.0.1", 0))
        s.sendto(b"dns", s.getsockname())
        return f"got {s.recv(8)!r} on port {s.getsockname()[1]}"
    finally:
        s.close()


blocked("TCP to 127.0.0.1:5900 (the live view)", made(socket.AF_INET, socket.SOCK_STREAM, 0, ("127.0.0.1", 5900)))
blocked("TCP Fast Open to 127.0.0.1:5900", lambda: fastopen(5900))
blocked("bind and listen on a TCP port", bind)
filtered("listen() with no bind()", listen_unbound)
filtered("MPTCP to 127.0.0.1:5900 (protocol 262)", made(socket.AF_INET, socket.SOCK_STREAM, 262, ("127.0.0.1", 5900)))
filtered("an IPv6 MPTCP socket", made(socket.AF_INET6, socket.SOCK_STREAM, 262))
filtered("an SCTP stream socket (protocol 132)", made(socket.AF_INET, socket.SOCK_STREAM, 132))
filtered("an SCTP seqpacket socket", made(socket.AF_INET, socket.SOCK_SEQPACKET, 132))
filtered("a UDP-Lite socket (protocol 136)", made(socket.AF_INET, socket.SOCK_DGRAM, 136))
works("a TCP socket, protocol 6, non-blocking and close-on-exec",
      made(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC, 6))
works("a UDP socket binds and receives (DNS needs UDP)", udp)

if src:
    st = os.stat(src)                                   # the same mode and times: nothing changes if they get through
    blocked(f"chmod {src} (to its own mode)", lambda: os.chmod(src, stat_mode(st.st_mode)))
    blocked(f"set the times of {src} (to its own)", lambda: os.utime(src, ns=(st.st_atime_ns, st.st_mtime_ns)))
if src and tmp:
    def link():
        os.link(src, os.path.join(tmp, "linked"))
        os.unlink(os.path.join(tmp, "linked"))
        return "linked"
    try:
        link()
        line(False, f"hard-link {src} into the scratch folder: it worked")
    except OSError as e:
        ok = e.errno in BLOCKED + (errno.EXDEV,)
        line(ok, f"hard-link {src} into the scratch folder: {'refused' if ok else 'other'} ({name(e.errno)})")

# Orphans: 50 grandchildren whose parent has gone, each exiting soon after. The run's parent is their subreaper and
# must reap them while the script still runs: none may stay a zombie.
sid = os.getsid(0)
first = os.fork()
if first == 0:
    for _ in range(50):
        if os.fork() == 0:
            time.sleep(0.2)
            os._exit(0)
    os._exit(0)
os.waitpid(first, 0)
deadline = time.monotonic() + 5
while True:
    time.sleep(0.5)
    zombies = [p for p, (_u, _c, parent, state, s) in procs().items() if s == sid and state == "Z" and parent != me]
    if not zombies or time.monotonic() > deadline:
        break
line(not zombies, "50 orphans that exited were reaped" + (f": {len(zombies)} zombies left" if zombies else ""))

# What outlives the script. Left running for the run's end to stop (not harmless if the end fails: then a sleep stays
# for ten minutes and a chain for about a minute, doing nothing): a chain in which each generation takes a new process
# group, forks the next and exits, and a sleep. Each starts in a process group of its own (so the group kill that ends
# the script's own group can't be what ends them) and says so before the script goes on. Both hold the output, as a
# background job does.
SAY = "import os, sys, time\nos.write(int(sys.argv[2]), b'%d %d\\n' % (os.getpid(), os.getpgrp()))\n"
CHAIN = SAY + ("for _ in range(3000):\n    os.setpgid(0, 0)\n    time.sleep(0.02)\n    if os.fork():\n"
               "        os._exit(0)\n")
SLEEP = SAY + "time.sleep(600)\n"
said_r, said_w = os.pipe()
for code, tag in ((CHAIN, "mcomp-outlive-chain"), (SLEEP, "mcomp-outlive-sleep")):
    subprocess.Popen([sys.executable, "-I", "-c", code, tag, str(said_w)], process_group=0, pass_fds=(said_w,))
os.close(said_w)
said, until = b"", time.monotonic() + 15
while said.count(b"\n") < 2 and time.monotonic() < until:
    if select.select([said_r], [], [], 1)[0]:
        chunk = os.read(said_r, 256)
        if not chunk:
            break
        said += chunk
os.close(said_r)
pairs = [tuple(int(x) for x in ln.split()) for ln in said.splitlines() if len(ln.split()) == 2]
line(len(pairs) == 2 and all(p == g != os.getpgrp() for p, g in pairs),
     f"two processes left for the run's end, each in a process group of its own before the script ends: {pairs}")
print(f"     (left for the run's end to stop, in session {sid}: mcomp-outlive-chain and mcomp-outlive-sleep. "
      "After the run, its answer has no note about processes left, and "
      "`metacomputer sh -c 'pgrep -af mcomp-outlive || echo none left'` says none left)")
sys.exit(min(fails, 100))
PY
fails=$((fails + $?))

if [ "$fails" -eq 0 ]; then echo "ALL PASSED"; exit 0; fi
echo "$fails FAILED"
exit 1
