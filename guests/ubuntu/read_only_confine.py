"""The confinement of `metacomputer sh --read-only` on this guest (its manifest's parts.read_only_confine).

The Mac sends it with the shell channel's VM half (lib/vm_shell_guest.py) on every --read-only run, so a computer built
before it existed gets it too, with no rebuild. The VM half runs it as

    python3 -I read_only_confine.py --status-fd N -- bash --noprofile --norc SCRIPT [ARGS...]

and runs a --read-only script on this guest no other way. It is the script's parent (not confined itself):

- it makes a fresh scratch folder (the script's TMPDIR), forks, waits and relays the script's exit code;
- once the script ends, or once it's stopped itself (SIGTERM, SIGINT or SIGHUP: the Mac's deadline, ssh going away;
  the VM half going away: its own PR_SET_PDEATHSIG), it kills the script's process group, then every process left,
  round by round (it's their subreaper: each is its child once its parent has gone), and removes the scratch folder
  without following a link. Nothing the script started outlives the run.

The child, before it runs the command: its own session (setsid: its process group is the script's own),
PR_SET_PDEATHSIG, every descriptor above 2 closed, DISPLAY, WAYLAND_DISPLAY, XAUTHORITY, DBUS_SESSION_BUS_ADDRESS,
AT_SPI_BUS_ADDRESS and SSH_AUTH_SOCK out of its environment and TMPDIR the scratch folder, PR_SET_NO_NEW_PRIVS, then:

- Landlock, at the best ABI the kernel reports, handling every filesystem right that ABI has: read and execute
  everywhere but /dev (there, /dev/null readable and writable, /dev/zero, full, random and urandom readable, and
  nothing else: no terminal, input, sound or other device); every right in the scratch folder. With ABI 4 or later, TCP
  connect only to ports 80 and 443 and no TCP bind; with ABI 6 or later, abstract Unix sockets and signals scoped to
  the run too.
- seccomp, a BPF program built here for aarch64 or x86_64 (any other architecture, i386 and x32 included, is killed):
  EPERM for sockets of any family but IPv4 and IPv6 (only when Landlock can limit TCP: ABI 4) and netlink (but
  NETLINK_USERSOCK), and socket pairs but Unix stream and seqpacket ones; for io_uring, ptrace,
  process_vm_readv/writev, pidfd_getfd, bpf, perf_event_open, setsid, SysV IPC, POSIX message queues and keyrings;
  for what Landlock leaves open on a file the script can only read: chmod, chown, extended attributes, times (the
  utime calls), the FS_IOCTLS (flags, version, fsxattr, encryption, verity), a lease (F_SETLEASE) and, below ABI 3,
  truncate(2); signals only 0 (a check) or to the sender's own process group (kill(0, SIG): setpgid is allowed, so
  `timeout` ends what it started); F_SETOWN, F_SETOWN_EX, FIOSETOWN and SIOCSPGRP (SIGIO to another process),
  TIOCSTI and TIOCLINUX; MSG_FASTOPEN (a TCP connect made by a send, which Landlock's connect rule doesn't see); and
  the priority, scheduling, I/O priority and resource limits of any process but its own.
- before exec, a check: Landlock applied (restrict_self succeeded), and /proc/self/status says Seccomp 2 and
  NoNewPrivs 1.

It fails closed: no Landlock, an architecture it doesn't know, or any step that fails ends the run before the command
runs, with exit code CANT_CONFINE and one line on the status descriptor, "fail STEP DETAIL" (STEP one of STEPS, which
the Mac says in its own words before it refuses the run). A confined run writes "ok ABI NETWORK" there right before
exec (NETWORK "web", or "none" when the kernel's Landlock can't limit TCP (ABI 1-3): then the run gets no IPv4 or IPv6
socket at all). The descriptor closes at exec: the script never has it.

What it doesn't limit: reading (anything the desktop user can read, sent anywhere on ports 80 and 443), UDP (DNS needs
it), CPU, memory and processes, and a lock (flock, a read lock) held on a file it can read while it runs.

Standard library only (ctypes). Linux only: anywhere else it fails closed.
"""
import ctypes
import json
import os
import platform
import signal
import stat
import struct
import sys
import tempfile
import time

CANT_CONFINE = 97           # exit code: the run couldn't be confined, and nothing ran
STEPS = ("arch", "scratch", "process", "descriptors", "no_new_privs", "landlock_abi", "landlock", "seccomp", "check")
SCRATCH_PREFIX = "mcsh.ro."     # (the VM half's sweep removes mcsh.* folders over a day old: one a killed run left)
STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
DESKTOP_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "AT_SPI_BUS_ADDRESS",
               "SSH_AUTH_SOCK")
REAP_S = 5.0                # how long the end waits for the script's processes to be gone

# --- prctl -----------------------------------------------------------------------------------------------------------
PR_SET_PDEATHSIG, PR_SET_SECCOMP, PR_SET_CHILD_SUBREAPER = 1, 22, 36
PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS = 38, 39
SECCOMP_MODE_FILTER = 2

# --- Landlock (linux/landlock.h) ---------------------------------------------------------------------------------------
SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_ADD_RULE, SYS_LANDLOCK_RESTRICT_SELF = 444, 445, 446  # both architectures
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH, LANDLOCK_RULE_NET_PORT = 1, 2
FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
FS_REFER, FS_TRUNCATE, FS_IOCTL_DEV = 1 << 13, 1 << 14, 1 << 15
FS_FILE_RIGHTS = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV    # all a file's rule may hold
NET_BIND_TCP, NET_CONNECT_TCP = 1 << 0, 1 << 1
SCOPE_ABSTRACT_UNIX_SOCKET, SCOPE_SIGNAL = 1 << 0, 1 << 1
KNOWN_ABI = 7               # the newest ABI whose rights this knows; a newer kernel is used at this one
WEB_PORTS = (80, 443)
READ = FS_READ_FILE | FS_EXECUTE
DEV_READ = ("zero", "full", "random", "urandom")


def fs_rights(abi):
    """Every filesystem right Landlock ABI `abi` has: 13 at ABI 1, REFER at 2, TRUNCATE at 3, IOCTL_DEV at 5."""
    return (1 << (13 if abi < 2 else 14 if abi < 3 else 15 if abi < 5 else 16)) - 1


def ruleset_attr(abi):
    """struct landlock_ruleset_attr as ABI `abi` has it: handled_access_fs; handled_access_net from 4; scoped from 6."""
    if abi < 4:
        return struct.pack("<Q", fs_rights(abi))
    if abi < 6:
        return struct.pack("<QQ", fs_rights(abi), NET_BIND_TCP | NET_CONNECT_TCP)
    return struct.pack("<QQQ", fs_rights(abi), NET_BIND_TCP | NET_CONNECT_TCP,
                       SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL)


def path_beneath(access, fd):
    """struct landlock_path_beneath_attr (packed: 12 bytes)."""
    return struct.pack("<Qi", access, fd)


def net_port(access, port):
    """struct landlock_net_port_attr."""
    return struct.pack("<QQ", access, port)


def landlock_plan(abi, scratch, top):
    """The rules, in order: ("path", PATH, ACCESS, IS_DIR) and ("port", PORT, ACCESS). TOP: [(name, is_dir)], the
    folders and files at the top of / but dev (top_entries). Listing is allowed anywhere (/dev too); reading and
    running everywhere but /dev; in /dev, only null (written too), zero, full, random and urandom; the scratch folder
    gets every right; TCP (ABI 4 or later) connects to 80 and 443 only, and binds nowhere."""
    rules = [("path", "/", FS_READ_DIR, True)]
    for name, is_dir in top:
        if not name or "/" in name or name in (".", "..", "dev"):
            raise ValueError(f"not a name at the top of /: {name!r}")
        rules.append(("path", "/" + name, READ | (FS_READ_DIR if is_dir else 0), is_dir))
    rules.append(("path", "/dev/null", FS_READ_FILE | FS_WRITE_FILE | (FS_TRUNCATE if abi >= 3 else 0), False))
    rules += [("path", "/dev/" + n, FS_READ_FILE, False) for n in DEV_READ]
    rules.append(("path", scratch, fs_rights(abi), True))
    if abi >= 4:
        rules += [("port", p, NET_CONNECT_TCP) for p in WEB_PORTS]
    return rules


# --- seccomp ------------------------------------------------------------------------------------------------------------
AUDIT_ARCH_X86_64, AUDIT_ARCH_AARCH64 = 0xC000003E, 0xC00000B7
X32_SYSCALL_BIT = 0x40000000
RET_KILL_PROCESS, RET_ERRNO, RET_ALLOW = 0x80000000, 0x00050000, 0x7FFF0000
EPERM = 1
DENIED = RET_ERRNO | EPERM
# Classic BPF (linux/filter.h, linux/bpf_common.h).
LD_W_ABS, JEQ_K, JGE_K, JSET_K, RET_K = 0x20, 0x15, 0x35, 0x45, 0x06
# struct seccomp_data: int nr; __u32 arch; __u64 instruction_pointer; __u64 args[6] (little-endian on both).
NR_OFF, ARCH_OFF = 0, 4


def arg_lo(i):
    return 16 + 8 * i


def arg_hi(i):
    return 20 + 8 * i


AF_UNIX, AF_INET, AF_INET6, AF_NETLINK = 1, 2, 10, 16
NETLINK_USERSOCK = 2
SOCK_DGRAM = 2            # (its bit is set in SOCK_DGRAM, SOCK_RAW, SOCK_DCCP and SOCK_PACKET: not STREAM, SEQPACKET)
F_SETOWN, F_SETOWN_EX, F_SETLEASE = 8, 15, 1024
TIOCSTI, TIOCLINUX, FIOSETOWN, SIOCSPGRP = 0x5412, 0x541C, 0x8901, 0x8902
# A file's flags, version, fsxattr, encryption policy and verity, which its owner may change through a descriptor
# open only for reading (Landlock doesn't govern a regular file's ioctls).
FS_IOCTLS = {"FS_IOC_SETFLAGS": 0x40086602, "FS_IOC32_SETFLAGS": 0x40046602, "FS_IOC_SETVERSION": 0x40087602,
             "FS_IOC32_SETVERSION": 0x40047602, "FS_IOC_FSSETXATTR": 0x401C5820,
             "FS_IOC_SET_ENCRYPTION_POLICY": 0x800C6613, "FS_IOC_ENABLE_VERITY": 0x40806685}
MSG_FASTOPEN = 0x20000000
PRIO_PROCESS, PRIO_PGRP = 0, 1
IOPRIO_WHO_PROCESS, IOPRIO_WHO_PGRP = 1, 2

# The calls the filter looks at, by architecture (x86_64: arch/x86/entry/syscalls/syscall_64.tbl; aarch64: the
# generic table, include/uapi/asm-generic/unistd.h).
SYSCALLS = {
    "x86_64": {
        "ioctl": 16, "shmget": 29, "shmat": 30, "shmctl": 31, "socket": 41, "sendto": 44, "sendmsg": 46,
        "socketpair": 53, "kill": 62, "semget": 64, "semop": 65, "semctl": 66, "shmdt": 67, "msgget": 68,
        "msgsnd": 69, "msgrcv": 70, "msgctl": 71, "fcntl": 72, "truncate": 76, "chmod": 90, "fchmod": 91,
        "chown": 92, "fchown": 93, "lchown": 94, "ptrace": 101, "setsid": 112, "rt_sigqueueinfo": 129, "utime": 132,
        "setpriority": 141, "sched_setparam": 142, "sched_setscheduler": 144, "setxattr": 188, "lsetxattr": 189,
        "fsetxattr": 190, "removexattr": 197, "lremovexattr": 198, "fremovexattr": 199, "tkill": 200,
        "sched_setaffinity": 203, "semtimedop": 220, "tgkill": 234, "utimes": 235, "mq_open": 240, "mq_unlink": 241,
        "add_key": 248, "request_key": 249, "keyctl": 250, "ioprio_set": 251, "fchownat": 260, "futimesat": 261,
        "fchmodat": 268, "utimensat": 280, "rt_tgsigqueueinfo": 297, "perf_event_open": 298, "prlimit64": 302,
        "sendmmsg": 307, "process_vm_readv": 310, "process_vm_writev": 311, "sched_setattr": 314, "bpf": 321,
        "pidfd_send_signal": 424, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
        "pidfd_getfd": 438, "fchmodat2": 452, "setxattrat": 463, "removexattrat": 466,
    },
    "aarch64": {
        "setxattr": 5, "lsetxattr": 6, "fsetxattr": 7, "removexattr": 14, "lremovexattr": 15, "fremovexattr": 16,
        "fcntl": 25, "ioctl": 29, "ioprio_set": 30, "truncate": 45, "fchmod": 52, "fchmodat": 53, "fchownat": 54,
        "fchown": 55, "utimensat": 88, "ptrace": 117, "sched_setparam": 118, "sched_setscheduler": 119,
        "sched_setaffinity": 122, "kill": 129, "tkill": 130, "tgkill": 131, "rt_sigqueueinfo": 138,
        "setpriority": 140, "setsid": 157, "mq_open": 180, "mq_unlink": 181, "msgget": 186, "msgctl": 187,
        "msgrcv": 188, "msgsnd": 189, "semget": 190, "semctl": 191, "semtimedop": 192, "semop": 193, "shmget": 194,
        "shmctl": 195, "shmat": 196, "shmdt": 197, "socket": 198, "socketpair": 199, "sendto": 206, "sendmsg": 211,
        "add_key": 217, "request_key": 218, "keyctl": 219, "rt_tgsigqueueinfo": 240, "perf_event_open": 241,
        "prlimit64": 261, "sendmmsg": 269, "process_vm_readv": 270, "process_vm_writev": 271, "sched_setattr": 274,
        "bpf": 280, "pidfd_send_signal": 424, "io_uring_setup": 425, "io_uring_enter": 426,
        "io_uring_register": 427, "pidfd_getfd": 438, "fchmodat2": 452, "setxattrat": 463, "removexattrat": 466,
    },
}
# The calls only x86_64 has (the generic table, aarch64's, has only their *at forms).
X86_64_ONLY = ("chmod", "chown", "lchown", "utime", "utimes", "futimesat")
ARCHES = {"x86_64": AUDIT_ARCH_X86_64, "aarch64": AUDIT_ARCH_AARCH64}
# Refused whatever their arguments: io_uring (its operations open sockets and send without these checks), reaching
# another process (ptrace, process_vm_*, pidfd_getfd), the kernel's own programs and counters (bpf, perf_event_open),
# a new session (setsid), what outlives a run outside the filesystem (SysV IPC, POSIX message queues, keyrings), and
# what Landlock doesn't govern on a file the script can only read: its mode, owner, times and extended attributes
# (the scratch folder's too: a call can't be told apart by where its file is).
ALWAYS_DENIED = ("io_uring_setup", "io_uring_enter", "io_uring_register", "ptrace", "process_vm_readv",
                 "process_vm_writev", "pidfd_getfd", "bpf", "perf_event_open", "setsid",
                 "shmget", "shmat", "shmctl", "shmdt", "msgget", "msgsnd", "msgrcv", "msgctl", "semget", "semop",
                 "semtimedop", "semctl", "mq_open", "mq_unlink", "add_key", "request_key", "keyctl",
                 "chmod", "fchmod", "fchmodat", "fchmodat2", "chown", "fchown", "lchown", "fchownat",
                 "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr", "setxattrat",
                 "removexattrat", "utime", "utimes", "futimesat", "utimensat")
# Refused below Landlock ABI 3, which can't govern truncate(2) by path (its ftruncate needs a descriptor open for
# writing: the scratch folder's alone).
DENIED_BELOW_ABI3 = ("truncate",)


class Asm:
    """A classic BPF program with labels: jumps name a label (or None: the next instruction)."""

    def __init__(self):
        self.ins, self.labels = [], {}

    def label(self, name):
        if name in self.labels:
            raise ValueError(f"label {name} twice")
        self.labels[name] = len(self.ins)

    def ld(self, off):
        self.ins.append((LD_W_ABS, None, None, off))

    def jeq(self, k, jt, jf=None):
        self.ins.append((JEQ_K, jt, jf, k))

    def jge(self, k, jt, jf=None):
        self.ins.append((JGE_K, jt, jf, k))

    def jset(self, k, jt, jf=None):
        self.ins.append((JSET_K, jt, jf, k))

    def ret(self, k):
        self.ins.append((RET_K, None, None, k))

    def assemble(self):
        """The program's bytes (struct sock_filter, 8 bytes each). A jump that can't be expressed raises ValueError."""
        out = []
        for i, (code, jt, jf, k) in enumerate(self.ins):
            offs = []
            for target in (jt, jf):
                if target is None:
                    offs.append(0)
                    continue
                d = self.labels[target] - (i + 1)     # (forward only, at most 255 ahead)
                if not 0 <= d <= 255:
                    raise ValueError(f"a jump from {i} to {target} doesn't fit")
                offs.append(d)
            out.append(struct.pack("<HBBI", code, offs[0], offs[1], k & 0xFFFFFFFF))
        if len(out) > 4096:
            raise ValueError("the program is too long")
        return b"".join(out)


def seccomp_program(machine, abi):
    """The filter's bytes for MACHINE ("aarch64" or "x86_64") under Landlock ABI `abi`: IPv4 and IPv6 sockets only
    from ABI 4 (Landlock limits their TCP), truncate(2) refused below ABI 3. KeyError for an architecture it doesn't
    know."""
    t, audit = SYSCALLS[machine], ARCHES[machine]
    web = abi >= 4
    a = Asm()
    a.ld(ARCH_OFF)
    a.jeq(audit, None, "kill")                      # another architecture's calls (i386, arm32): killed
    a.ld(NR_OFF)
    if machine == "x86_64":
        a.jge(X32_SYSCALL_BIT, "kill")              # x32's numbers: killed
    for name, where in (("socket", "socket"), ("socketpair", "pair"), ("kill", "kill_sig"), ("tkill", "sig1"),
                        ("rt_sigqueueinfo", "sig1"),
                        ("pidfd_send_signal", "sig1"), ("tgkill", "sig2"), ("rt_tgsigqueueinfo", "sig2"),
                        ("fcntl", "fcntl"), ("ioctl", "ioctl"), ("sendto", "flags3"), ("sendmmsg", "flags3"),
                        ("sendmsg", "flags2"), ("setpriority", "prio"), ("ioprio_set", "ioprio"),
                        ("sched_setaffinity", "self0"), ("sched_setscheduler", "self0"), ("sched_setparam", "self0"),
                        ("sched_setattr", "self0"), ("prlimit64", "prlimit")):
        a.jeq(t[name], where)
    for name in ALWAYS_DENIED + (DENIED_BELOW_ABI3 if abi < 3 else ()):
        if name in t:                               # (X86_64_ONLY's aren't in aarch64's table)
            a.jeq(t[name], "deny")
    a.ret(RET_ALLOW)                                # every other call
    a.label("socket")                               # socket(domain, type, protocol)
    a.ld(arg_lo(0))
    a.jeq(AF_INET, "inet")
    a.jeq(AF_INET6, "inet")
    a.jeq(AF_NETLINK, "netlink")
    a.ret(DENIED)                                   # AF_UNIX and every other family
    a.label("inet")
    a.ret(RET_ALLOW if web else DENIED)
    a.label("netlink")
    a.ld(arg_lo(2))
    a.jeq(NETLINK_USERSOCK, "deny", "allow")
    a.label("pair")                                 # socketpair(domain, type, ...): a Unix stream or seqpacket pair
    a.ld(arg_lo(0))                                 # (a datagram one could send to any datagram socket by its path)
    a.jeq(AF_UNIX, None, "deny")
    a.ld(arg_lo(1))
    a.jset(SOCK_DGRAM, "deny", "allow")
    a.label("kill_sig")                             # kill(pid, sig): its own group (pid 0), or a check (sig 0)
    a.ld(arg_lo(0))
    a.jeq(0, "allow")
    a.label("sig1")                                 # tkill(tid, sig), rt_sigqueueinfo(tgid, sig, ...), pidfd_send_signal
    a.ld(arg_lo(1))
    a.jeq(0, "allow", "deny")
    a.label("sig2")                                 # tgkill(tgid, tid, sig), rt_tgsigqueueinfo(tgid, tid, sig, ...)
    a.ld(arg_lo(2))
    a.jeq(0, "allow", "deny")
    a.label("fcntl")                                # fcntl(fd, cmd, ...): who gets the descriptor's SIGIO
    a.ld(arg_lo(1))
    a.jeq(F_SETOWN, "deny")
    a.jeq(F_SETOWN_EX, "deny")
    a.jeq(F_SETLEASE, "deny", "allow")              # (a lease holds up another process's open)
    a.label("ioctl")                                # ioctl(fd, cmd, ...): the kernel reads cmd's low 32 bits
    a.ld(arg_lo(1))
    a.jeq(TIOCSTI, "deny")
    a.jeq(TIOCLINUX, "deny")
    a.jeq(FIOSETOWN, "deny")
    for k in FS_IOCTLS.values():
        a.jeq(k, "deny")
    a.jeq(SIOCSPGRP, "deny", "allow")
    a.label("flags3")                               # sendto(fd, buf, len, flags, ...), sendmmsg(fd, vec, n, flags)
    a.ld(arg_lo(3))
    a.jset(MSG_FASTOPEN, "deny", "allow")
    a.label("flags2")                               # sendmsg(fd, msg, flags)
    a.ld(arg_lo(2))
    a.jset(MSG_FASTOPEN, "deny", "allow")
    a.label("prio")                                 # setpriority(which, who, prio): its own process or group only
    a.ld(arg_lo(1))
    a.jeq(0, None, "deny")
    a.ld(arg_lo(0))
    a.jeq(PRIO_PROCESS, "allow")
    a.jeq(PRIO_PGRP, "allow", "deny")
    a.label("ioprio")                               # ioprio_set(which, who, ioprio): the same
    a.ld(arg_lo(1))
    a.jeq(0, None, "deny")
    a.ld(arg_lo(0))
    a.jeq(IOPRIO_WHO_PROCESS, "allow")
    a.jeq(IOPRIO_WHO_PGRP, "allow", "deny")
    a.label("self0")                                # sched_set*(pid, ...): its own (0) only
    a.ld(arg_lo(0))
    a.jeq(0, "allow", "deny")
    a.label("prlimit")                              # prlimit64(pid, resource, new, old): another's only read
    a.ld(arg_lo(0))
    a.jeq(0, "allow")
    a.ld(arg_lo(2))
    a.jeq(0, None, "deny")
    a.ld(arg_hi(2))
    a.jeq(0, "allow", "deny")
    a.label("allow")                                # (last: classic BPF jumps only forward)
    a.ret(RET_ALLOW)
    a.label("deny")
    a.ret(DENIED)
    a.label("kill")
    a.ret(RET_KILL_PROCESS)
    return a.assemble()


# --- the kernel ---------------------------------------------------------------------------------------------------------
class Kernel:
    """The calls the confinement makes into the kernel (a test hands in its own: nothing here runs without Linux)."""

    def __init__(self):
        self._libc = None

    def libc(self):
        if self._libc is None:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.syscall.restype = ctypes.c_long
            libc.syscall.argtypes = [ctypes.c_long] * 7
            libc.prctl.restype = ctypes.c_int
            libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
            self._libc = libc
        return self._libc

    @staticmethod
    def _check(r):
        if r < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        return r

    def syscall(self, nr, *args):
        args = list(args) + [0] * (6 - len(args))
        return self._check(self.libc().syscall(nr, *args))

    def prctl(self, option, arg2=0, arg3=0, arg4=0, arg5=0):
        return self._check(self.libc().prctl(option, arg2, arg3, arg4, arg5))

    def machine(self):
        return platform.machine() if sys.platform.startswith("linux") and struct.calcsize("P") == 8 else ""

    def landlock_abi(self):
        try:
            return self.syscall(SYS_LANDLOCK_CREATE_RULESET, 0, 0, LANDLOCK_CREATE_RULESET_VERSION)
        except OSError:
            return 0

    def landlock_create_ruleset(self, attr):
        buf = ctypes.create_string_buffer(attr, len(attr))
        return self.syscall(SYS_LANDLOCK_CREATE_RULESET, ctypes.addressof(buf), len(attr), 0)

    def landlock_add_rule(self, ruleset, rule_type, attr):
        buf = ctypes.create_string_buffer(attr, len(attr))
        return self.syscall(SYS_LANDLOCK_ADD_RULE, ruleset, rule_type, ctypes.addressof(buf), 0)

    def landlock_restrict_self(self, ruleset):
        return self.syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0)

    def seccomp(self, program):
        class Fprog(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
        buf = ctypes.create_string_buffer(program, len(program))
        prog = Fprog(len(program) // 8, ctypes.addressof(buf))
        return self.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(prog))

    def setsid(self):
        return os.setsid()

    def children(self):
        return children_left()

    def open_path(self, path):
        return os.open(path, getattr(os, "O_PATH", 0) | os.O_CLOEXEC)

    def is_dir(self, fd):
        return stat.S_ISDIR(os.fstat(fd).st_mode)

    def close(self, fd):
        os.close(fd)

    def top_entries(self, root="/"):
        """[(name, is_dir)] at the top of ROOT (/), but dev and anything that leads to ROOT or into its dev: by its
        resolved path, by device and inode (ROOT itself), and by device (a filesystem dev, dev/pts, dev/shm or
        dev/mqueue is on)."""
        top = os.stat(root)
        dev = os.path.realpath(os.path.join(root, "dev"))
        devices = set()
        for p in ("dev", "dev/pts", "dev/shm", "dev/mqueue"):
            try:
                devices.add(os.stat(os.path.join(root, p)).st_dev)
            except OSError:
                pass
        devices.discard(top.st_dev)                 # (a dev that's only a folder on / itself: its path alone counts)
        out = []
        for name in sorted(os.listdir(root)):
            if name == "dev":
                continue
            try:
                st = os.stat(os.path.join(root, name))
                real = os.path.realpath(os.path.join(root, name))
            except OSError:
                continue                            # a link to nothing: nothing to read there
            if ((st.st_dev, st.st_ino) == (top.st_dev, top.st_ino) or st.st_dev in devices
                    or real == dev or real.startswith(dev + "/")):
                continue
            out.append((name, stat.S_ISDIR(st.st_mode)))
        return out

    def close_from(self, low, keep):
        """Close every descriptor from LOW up but KEEP."""
        top = os.sysconf("SC_OPEN_MAX") if hasattr(os, "sysconf") else 65536
        os.closerange(low, keep)
        os.closerange(keep + 1, max(keep + 2, top))

    def proc_status(self):
        with open("/proc/self/status") as f:
            return dict(line.split(":", 1) for line in f.read().splitlines() if ":" in line)

    def exec(self, cmd, env):
        os.execvpe(cmd[0], cmd, env)


class Fail(Exception):
    """A step that failed: the run is refused (fail closed)."""

    def __init__(self, step, detail=""):
        super().__init__(step)
        self.step = step
        self.detail = detail if isinstance(detail, str) else f"{type(detail).__name__}: {detail}"


def say(fd, line):
    """One status line (printable ASCII, at most 300 bytes): atomic on a pipe."""
    clean = "".join(c if " " <= c <= "~" else "?" for c in line)[:300]
    try:
        os.write(fd, (clean + "\n").encode("ascii"))
    except OSError:
        pass


def scrubbed_env(environ, scratch):
    env = {k: v for k, v in environ.items() if k not in DESKTOP_ENV}
    env["TMPDIR"] = scratch
    return env


def apply_landlock(k, abi, scratch):
    """The ruleset (landlock_plan), added rule by rule, then restrict_self. Any failure raises (OSError, ValueError).
    A path that can't be opened is left out (less to read), but the scratch folder and / must be there."""
    ruleset = k.landlock_create_ruleset(ruleset_attr(abi))
    try:
        for rule in landlock_plan(abi, scratch, k.top_entries()):
            if rule[0] == "port":
                k.landlock_add_rule(ruleset, LANDLOCK_RULE_NET_PORT, net_port(rule[2], rule[1]))
                continue
            _, path, access, is_dir = rule
            try:
                fd = k.open_path(path)
            except OSError:
                if path in ("/", scratch):
                    raise
                continue
            try:
                if k.is_dir(fd) != is_dir:
                    raise ValueError(f"{path} changed kind")
                k.landlock_add_rule(ruleset, LANDLOCK_RULE_PATH_BENEATH, path_beneath(access, fd))
            finally:
                k.close(fd)
        k.landlock_restrict_self(ruleset)
    finally:
        k.close(ruleset)


def confine(k, status_fd, scratch, parent, environ):
    """Every step before exec, in order; Fail at the first that fails. Returns (env, abi, network)."""
    try:
        k.setsid()
        k.prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
        if os.getppid() != parent:
            raise Fail("process", "its parent is gone")
    except OSError as e:
        raise Fail("process", e)
    try:
        k.close_from(3, status_fd)
        os.set_inheritable(status_fd, False)
    except OSError as e:
        raise Fail("descriptors", e)
    env = scrubbed_env(environ, scratch)
    try:
        k.prctl(PR_SET_NO_NEW_PRIVS, 1)
        if k.prctl(PR_GET_NO_NEW_PRIVS) != 1:
            raise Fail("no_new_privs", "not set")
    except OSError as e:
        raise Fail("no_new_privs", e)
    machine = k.machine()
    if machine not in ARCHES:
        raise Fail("arch", machine or "not Linux")
    abi = k.landlock_abi()
    if not isinstance(abi, int) or abi < 1:
        raise Fail("landlock_abi", "no Landlock in this kernel (or it's turned off)")
    abi = min(abi, KNOWN_ABI)
    try:
        apply_landlock(k, abi, scratch)
    except (OSError, ValueError) as e:
        raise Fail("landlock", e)
    web = abi >= 4
    try:
        k.seccomp(seccomp_program(machine, abi))
    except (OSError, ValueError, KeyError) as e:
        raise Fail("seccomp", e)
    try:
        st = k.proc_status()
    except OSError as e:
        raise Fail("check", e)
    if st.get("Seccomp", "").strip() != "2" or st.get("NoNewPrivs", "").strip() != "1":
        raise Fail("check", f"Seccomp {st.get('Seccomp', '?').strip()}, NoNewPrivs {st.get('NoNewPrivs', '?').strip()}")
    return env, abi, "web" if web else "none"


def child(k, status_fd, scratch, cmd, parent):
    """The script's side of the fork: never returns."""
    try:
        for s in STOP_SIGNALS + (signal.SIGPIPE, signal.SIGXFSZ):
            signal.signal(s, signal.SIG_DFL)            # (Python ignores SIGPIPE: the script shouldn't)
        signal.pthread_sigmask(signal.SIG_SETMASK, ())
        env, abi, network = confine(k, status_fd, scratch, parent, os.environ)
    except Fail as f:
        say(status_fd, f"fail {f.step} {f.detail}")
        os._exit(CANT_CONFINE)
    except BaseException as e:      # noqa: BLE001  (anything unforeseen: refused, never run unconfined)
        say(status_fd, f"fail process {type(e).__name__}")
        os._exit(CANT_CONFINE)
    say(status_fd, f"ok {abi} {network}")
    try:
        k.exec(cmd, env)
    except BaseException as e:      # noqa: BLE001
        try:
            os.write(2, f"metacomputer sh: can't run {cmd[0]}: {getattr(e, 'strerror', None) or type(e).__name__}\n"
                     .encode("utf-8", "replace"))
        except OSError:
            pass
    os._exit(127)


# --- the parent's end of a run ------------------------------------------------------------------------------------------
def kill_group(pgid):
    """SIGKILL to the script's process group (its leader's pid), and to the leader itself (before its setsid). Only
    while the leader is unreaped (its zombie keeps the number)."""
    if not pgid:
        return
    for f in (os.killpg, os.kill):
        try:
            f(pgid, signal.SIGKILL)
        except OSError:
            pass


def children_left(proc="/proc"):
    """This process's children (every orphan of the run's is one: the subreaper), by their parent in PROC/N/stat."""
    me, out = os.getpid(), []
    try:
        names = os.listdir(proc)
    except OSError:
        return out
    for n in names:
        if n.isdigit():
            try:
                with open(f"{proc}/{n}/stat", "rb") as f:
                    st = f.read(4096)
                if int(st[st.rindex(b")") + 2:].split()[1]) == me:
                    out.append(int(n))
            except (OSError, ValueError, IndexError):
                pass
    return out


def end_all(wait_s=REAP_S, children=children_left):
    """End every process the run left, round by round until there's none or WAIT_S has passed: each child of this
    process killed by its pid, and reaped. A process in another group (setpgid: `timeout`, job control) or deeper
    down is this one's child once its parent has gone, so the next round ends it. Never by process group: once the
    script's leader is reaped, its number could be another's. True when none is left."""
    deadline = time.monotonic() + wait_s
    while True:
        for pid in children():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            while True:
                pid, _ = os.waitpid(-1, os.WNOHANG)
                if pid == 0:
                    break
        except ChildProcessError:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)


DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def _open_dir(name, dir_fd):
    """A folder in DIR_FD, never through a link; one the script made unreadable is made the owner's first."""
    try:
        fd = os.open(name, DIR_FLAGS, dir_fd=dir_fd)
    except PermissionError:
        os.chmod(name, 0o700, dir_fd=dir_fd)        # (seen as a folder, not a link, and nothing of the run is left)
        fd = os.open(name, DIR_FLAGS, dir_fd=dir_fd)
    try:
        if stat.S_IMODE(os.fstat(fd).st_mode) & 0o700 != 0o700:
            os.fchmod(fd, 0o700)
    except OSError:
        os.close(fd)
        raise
    return fd


def remove_tree(path):
    """Remove PATH and everything in it, never following a link: by descriptor, one folder at a time (the way back up
    is each folder's own ..), so any depth takes a few descriptors. True when it's gone; on any error it stops."""
    parent, name = os.path.split(os.path.abspath(path))
    try:
        base = os.open(parent, DIR_FLAGS & ~getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return False
    cur = None
    try:
        if not stat.S_ISDIR(os.stat(name, dir_fd=base, follow_symlinks=False).st_mode):
            os.unlink(name, dir_fd=base)
            return True
        cur = _open_dir(name, base)
        stack = [[name, None]]                      # [folder's name, its subfolders still to remove]
        while True:
            frame = stack[-1]
            if frame[1] is None:
                frame[1] = []
                with os.scandir(cur) as it:
                    for e in it:
                        if e.is_dir(follow_symlinks=False):
                            frame[1].append(e.name)
                        else:
                            os.unlink(e.name, dir_fd=cur)
            if frame[1]:
                sub = frame[1].pop()
                nxt = _open_dir(sub, cur)
                os.close(cur)
                cur = nxt
                stack.append([sub, None])
                continue
            stack.pop()
            if not stack:
                break
            up = os.open("..", DIR_FLAGS, dir_fd=cur)
            os.close(cur)
            cur = up
            os.rmdir(frame[0], dir_fd=cur)
        os.close(cur)
        cur = None
        os.rmdir(name, dir_fd=base)
        return True
    except OSError:
        return False
    finally:
        if cur is not None:
            os.close(cur)
        os.close(base)


def fail(status_fd, step, detail):
    say(status_fd, f"fail {step} {Fail(step, detail).detail}")
    return CANT_CONFINE


def run(status_fd, cmd, k=None):
    """The whole run: the exit code to leave with (the script's; 128+N for a signal; CANT_CONFINE)."""
    k = k or Kernel()
    st = {"child": None, "stop": 0}

    def stop(signum, _frame):
        if not st["stop"]:
            st["stop"] = signum
        kill_group(st["child"])

    for s in STOP_SIGNALS:
        signal.signal(s, stop)
    parent = os.getppid()
    try:
        machine = k.machine()
        if machine not in ARCHES:                       # first: nothing below runs but on Linux
            return fail(status_fd, "arch", machine or "not Linux")
        k.prctl(PR_SET_PDEATHSIG, signal.SIGTERM)       # the VM half gone: stop the run too
        k.prctl(PR_SET_CHILD_SUBREAPER, 1)              # the script's orphans are reaped here
        if parent == 1 or os.getppid() != parent:
            return fail(status_fd, "process", "its parent is gone")
    except Exception as e:      # noqa: BLE001  (OSError, a missing call: refused, never run unconfined)
        return fail(status_fd, "process", e)
    if st["stop"]:
        return 128 + st["stop"]
    try:
        scratch = tempfile.mkdtemp(prefix=SCRATCH_PREFIX)
    except OSError as e:
        return fail(status_fd, "scratch", e)
    me = os.getpid()
    try:
        try:
            pid = os.fork()
        except OSError as e:
            return fail(status_fd, "process", e)
        if pid == 0:
            child(k, status_fd, scratch, cmd, me)       # (never returns)
        st["child"] = pid
        if st["stop"]:
            kill_group(pid)
        try:
            os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
        except ChildProcessError:
            pass
        kill_group(pid)                                 # its group, while the leader's zombie still holds its id
        try:
            _, status = os.waitpid(pid, 0)
            st["child"] = None
            code = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else (
                os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status))
        except ChildProcessError:
            st["child"] = None
            code = CANT_CONFINE
        if st["stop"]:
            return 128 + st["stop"]
        return 128 - code if code < 0 else code
    finally:
        if os.getpid() == me:
            end_all(children=k.children)
            remove_tree(scratch)


USAGE = ("usage: read_only_confine.py --status-fd N -- COMMAND [ARGS...]\n"
         "  (lib/vm_shell_guest.py runs it for `metacomputer sh --read-only`: see its docstring)")


class Usage(Exception):
    pass


def parse(argv):
    """(status_fd, command): --status-fd N (3 or more) once, then -- and the command."""
    fd, i = None, 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            cmd = argv[i + 1:]
            if fd is None or not cmd:
                raise Usage("--status-fd N and a command after -- are needed")
            return fd, cmd
        if a == "--status-fd" or a.startswith("--status-fd="):
            if fd is not None:
                raise Usage("--status-fd given twice")
            if "=" in a:
                v = a.split("=", 1)[1]
            else:
                i += 1
                v = argv[i] if i < len(argv) else ""
            if not (v.isascii() and v.isdigit() and 3 <= int(v) <= 65535):
                raise Usage("--status-fd needs a descriptor number (3 or more)")
            fd = int(v)
        else:
            raise Usage(f"unknown argument {a[:40]!r}")
        i += 1
    raise Usage("no command: -- COMMAND [ARGS...]")


def main(argv):
    if argv in (["-h"], ["--help"]) or (argv[:1] in (["-h"], ["--help"])):
        print(USAGE)
        return 0
    try:
        status_fd, cmd = parse(argv)
    except Usage as e:
        print(f"read_only_confine.py: {e}\n{USAGE}", file=sys.stderr)
        return 2
    if os.environ.get("MCOMP_PARSE_ONLY") == "1":   # tests/test_help.py's valid forms: taken, nothing done
        print("parse-only: read_only_confine.py: taken " + json.dumps(
            {"flags": [], "values": ["--status-fd"], "words": 0, "max_words": 0}))
        return 99
    return run(status_fd, cmd)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
