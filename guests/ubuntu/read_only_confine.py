"""The confinement of `metacomputer sh --read-only` on this guest (its manifest's parts.read_only_confine).

The Mac sends it with the shell channel's VM half (lib/vm_shell_guest.py) on every --read-only run, so a computer built
before it existed gets it too, with no rebuild. The VM half runs it as

    python3 -I read_only_confine.py --status-fd N -- bash --noprofile --norc SCRIPT [ARGS...]

and runs a --read-only script on this guest no other way. It is the script's parent (not confined itself):

- it leads the run's session (the VM half starts it in a new one; else it makes one), and every process of the run
  stays in that session (setsid is refused there) and descends from it (it's their subreaper), each group made by
  setpgid's own new group only (joining one is refused). So every group of the run has a member whose parent is in
  the session but not the group (the parent itself, or another process of the run): no group is ever orphaned
  while it lives, and the kernel never continues one (an orphaned group with a stopped process gets SIGHUP and
  SIGCONT);
- it makes a fresh scratch folder (the script's TMPDIR), forks, waits and relays the script's exit code; while it waits
  it reaps every other child it has (the run's orphans: it's their subreaper), so none stays a zombie;
- once the script ends, or once it's stopped itself (SIGTERM, SIGINT or SIGHUP: the Mac's deadline, ssh going away;
  the VM half going away: its own PR_SET_PDEATHSIG; the VM half signals it by its pid), it ends the run's session
  (end_session): each process stopped, round by round until two full looks in a row find none running and none new
  (a stopped process can't fork, and nothing in the run can continue one: no SIGCONT, no orphaned group), then each
  killed and reaped, round by round until a full look finds none (one running again stopped first), within END_S. Then it removes the scratch folder
  without following a link (within REMOVE_S), and says how the end went on the status descriptor: "end clean"; "end
  kept" when every process ended but the scratch folder couldn't all be removed in time; "end left N" ("end unknown":
  /proc couldn't be read) when processes of the run were still there at the deadline, and then the scratch folder is
  kept. What's kept, the VM half's day-old sweep removes, and the Mac says so. A process still there keeps the
  confinement (Landlock and seccomp stay with it, and can't be dropped).

The child, before it runs the command: its own process group (setpgid(0, 0), in the session the parent leads),
PR_SET_PDEATHSIG, every descriptor above 2 closed, DISPLAY, WAYLAND_DISPLAY, XAUTHORITY, DBUS_SESSION_BUS_ADDRESS,
AT_SPI_BUS_ADDRESS and SSH_AUTH_SOCK out of its environment and TMPDIR the scratch folder, PR_SET_NO_NEW_PRIVS, then:

- Landlock, at the best ABI the kernel reports (MIN_ABI, 3: Linux 6.2, or later; below it an open with O_TRUNC could
  empty a file it can only read, so it refuses), handling every filesystem right that ABI has: read and execute
  everywhere but /dev (there, /dev/null readable and writable, /dev/zero, full, random and urandom readable, and nothing
  else: no terminal, input, sound or other device); every right in the scratch folder. With ABI 4 or later, TCP
  connect only to ports 80 and 443 and no TCP bind; with ABI 6 or later, abstract Unix sockets and signals scoped to
  the run too (then a signal to a process outside the run is refused, a check with signal 0 too).
- seccomp, a BPF program built here for aarch64 or x86_64 (any other architecture, i386 and x32 included, is killed):
  EPERM for sockets of any family but IPv4 and IPv6 (only when Landlock can limit TCP: ABI 4; then only TCP, as a
  stream socket of protocol 0 or 6, UDP, a datagram socket of protocol 0 or 17, and ping's ICMP datagram socket: no
  MPTCP, SCTP, UDP-Lite, raw or seqpacket socket, which Landlock's TCP rules don't see) and netlink (but
  NETLINK_USERSOCK), listen (a listen on an unbound socket binds a port Landlock doesn't check), and socket pairs but
  Unix stream and seqpacket ones; for io_uring, ptrace, process_vm_readv/writev, pidfd_getfd, bpf, perf_event_open,
  setsid, SysV IPC, POSIX message queues and keyrings; setpgid but to make a new group (its pgid 0, or its pid: never
  joining another group, the parent's among them); for what Landlock leaves open on a file the script can only
  read: chmod, chown, extended attributes, times (utime calls), file_setattr, the FS_IOCTLS (flags, version, fsxattr,
  encryption, verity) and a lease (F_SETLEASE); signals: kill and pidfd_send_signal only as a check (signal 0) or, for
  kill, to the sender's own process group (kill(0, SIG): setpgid is allowed, so `timeout` ends what it started); a
  thread's signal (tkill, tgkill) and a queued one (rt_sigqueueinfo, rt_tgsigqueueinfo) with any signal from ABI 6,
  where Landlock keeps every signal inside the run, and below it only a check, or SIGURG for tkill and tgkill (ignored
  unless a program asks for it; Go's runtime preempts its own threads with it), so raise() and pthread_kill with any
  other signal fail there; never a signal that stops or continues a process (SIGCONT, SIGSTOP, SIGTSTP, SIGTTIN,
  SIGTTOU: STOP_CONT_FIRST to _LAST), by kill, tkill, tgkill or the queued calls, nor as the signal a parent gets when
  its child ends (clone's), a process gets when its parent does (PR_SET_PDEATHSIG) or for its I/O (F_SETSIG); clone3
  and timer_create, whose signal is in memory the filter can't read, get ENOSYS (glibc falls back to clone, coreutils
  timeout to alarm); F_SETOWN, F_SETOWN_EX, FIOSETOWN and SIOCSPGRP (SIGIO to another process), TIOCSTI and
  TIOCLINUX; MSG_FASTOPEN (a TCP connect made by a send, which Landlock's connect rule doesn't see); and the priority,
  scheduling, I/O priority and resource limits of any process but its own.
- before exec, a check: Landlock applied (restrict_self succeeded), and /proc/self/status says Seccomp 2 and
  NoNewPrivs 1.

It fails closed: no Landlock, a Landlock older than ABI 3, an architecture it doesn't know, or any step that fails ends
the run before the command runs, with exit code CANT_CONFINE and one line on the status descriptor, "fail STEP DETAIL"
(STEP one of STEPS, which the Mac says in its own words before it refuses the run). A confined run writes "ok ABI
NETWORK" there right before exec (NETWORK "web", or "none" when the kernel's Landlock can't limit TCP (ABI 3): then the
run gets no IPv4 or IPv6 socket at all). The descriptor closes at exec: the script never has it.

What it doesn't limit: reading (anything the desktop user can read, sent anywhere on ports 80 and 443), UDP (DNS needs
it: a UDP socket may bind a port and receive on it, and send to any port), CPU, memory and processes, and a lock
(flock, a read lock) held on a file it can read while it runs.

Standard library only (ctypes). Linux only: anywhere else it fails closed.
"""
import ctypes
import errno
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
STEPS = ("arch", "scratch", "process", "descriptors", "no_new_privs", "landlock_abi", "landlock_old", "landlock",
         "seccomp", "check")
SCRATCH_PREFIX = "mcsh.ro."     # (the VM half's sweep removes mcsh.* folders over a day old: one a killed run left)
STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
DESKTOP_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "AT_SPI_BUS_ADDRESS",
               "SSH_AUTH_SOCK")
END_S = 15.0                # the end's bound: the run's processes stopped, then killed and reaped (end_session)
KILL_S = 3.0                # the part of END_S kept for killing, however long stopping took
FULL_EVERY = 8              # a full look (the stopped ones checked again) at least every this many rounds
REMOVE_S = 4.0              # removing the scratch folder, after the end (what's left then is the day-old sweep's)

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
MIN_ABI = 3                 # the oldest it confines with (Linux 6.2): TRUNCATE, without which an open with O_TRUNC
                            # empties a file the script can only read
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
    gets every right; TCP (ABI 4 or later) connects to 80 and 443 only, and binds nowhere. ValueError below MIN_ABI."""
    if abi < MIN_ABI:
        raise ValueError(f"Landlock ABI {abi} is older than {MIN_ABI}")
    rules = [("path", "/", FS_READ_DIR, True)]
    for name, is_dir in top:
        if not name or "/" in name or name in (".", "..", "dev"):
            raise ValueError(f"not a name at the top of /: {name!r}")
        rules.append(("path", "/" + name, READ | (FS_READ_DIR if is_dir else 0), is_dir))
    rules.append(("path", "/dev/null", FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE, False))
    rules += [("path", "/dev/" + n, FS_READ_FILE, False) for n in DEV_READ]
    rules.append(("path", scratch, fs_rights(abi), True))
    if abi >= 4:
        rules += [("port", p, NET_CONNECT_TCP) for p in WEB_PORTS]
    return rules


# --- seccomp ------------------------------------------------------------------------------------------------------------
AUDIT_ARCH_X86_64, AUDIT_ARCH_AARCH64 = 0xC000003E, 0xC00000B7
X32_SYSCALL_BIT = 0x40000000
RET_KILL_PROCESS, RET_ERRNO, RET_ALLOW = 0x80000000, 0x00050000, 0x7FFF0000
EPERM, ENOSYS = 1, 38
DENIED = RET_ERRNO | EPERM
NOT_HERE = RET_ERRNO | ENOSYS   # (a call its callers can do without: glibc falls back from clone3 to clone, coreutils
                                # timeout from timer_create to alarm, each on ENOSYS)
# Classic BPF (linux/filter.h, linux/bpf_common.h).
LD_W_ABS, ALU_AND_K, JEQ_K, JGE_K, JSET_K, RET_K = 0x20, 0x54, 0x15, 0x35, 0x45, 0x06
MISC_TAX, JEQ_X = 0x07, 0x1D        # X = A; jump if A == X (seccomp's checker allows both)
# struct seccomp_data: int nr; __u32 arch; __u64 instruction_pointer; __u64 args[6] (little-endian on both).
NR_OFF, ARCH_OFF = 0, 4


def arg_lo(i):
    return 16 + 8 * i


def arg_hi(i):
    return 20 + 8 * i


AF_UNIX, AF_INET, AF_INET6, AF_NETLINK = 1, 2, 10, 16
NETLINK_USERSOCK = 2
SOCK_STREAM, SOCK_DGRAM = 1, 2   # (SOCK_DGRAM's bit is set in SOCK_RAW, SOCK_DCCP and SOCK_PACKET too: not SEQPACKET)
SOCK_NONBLOCK, SOCK_CLOEXEC = 0o4000, 0o2000000     # a socket's type flags (both architectures)
IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMPV6 = 1, 6, 17, 58
SIGURG = 23                 # Linux's number on both architectures (not this module's host's: a Mac's is 16)
# SIGCONT, SIGSTOP, SIGTSTP, SIGTTIN and SIGTTOU (18 to 22, both architectures): the signals that stop or continue a
# process. Only the run's end (unconfined) stops and continues the run's processes, so the run sends none of them.
STOP_CONT_FIRST, STOP_CONT_LAST = 18, 22
CSIGNAL = 0xFF              # clone's flags: the signal its parent gets when the child ends
F_SETOWN, F_SETOWN_EX, F_SETSIG, F_SETLEASE = 8, 15, 10, 1024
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
        "ioctl": 16, "shmget": 29, "shmat": 30, "shmctl": 31, "socket": 41, "sendto": 44, "sendmsg": 46, "listen": 50,
        "socketpair": 53, "clone": 56, "kill": 62, "semget": 64, "semop": 65, "semctl": 66, "shmdt": 67, "msgget": 68,
        "msgsnd": 69, "msgrcv": 70, "msgctl": 71, "fcntl": 72, "chmod": 90, "fchmod": 91, "chown": 92, "fchown": 93,
        "lchown": 94, "ptrace": 101, "setpgid": 109, "setsid": 112, "rt_sigqueueinfo": 129, "utime": 132,
        "setpriority": 141, "sched_setparam": 142, "sched_setscheduler": 144, "prctl": 157, "setxattr": 188,
        "lsetxattr": 189, "fsetxattr": 190, "removexattr": 197, "lremovexattr": 198, "fremovexattr": 199, "tkill": 200,
        "sched_setaffinity": 203, "semtimedop": 220, "timer_create": 222, "tgkill": 234, "utimes": 235, "mq_open": 240,
        "mq_unlink": 241, "add_key": 248, "request_key": 249, "keyctl": 250, "ioprio_set": 251, "fchownat": 260,
        "futimesat": 261, "fchmodat": 268, "utimensat": 280, "rt_tgsigqueueinfo": 297, "perf_event_open": 298,
        "prlimit64": 302, "sendmmsg": 307, "process_vm_readv": 310, "process_vm_writev": 311, "sched_setattr": 314,
        "bpf": 321, "pidfd_send_signal": 424, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
        "clone3": 435, "pidfd_getfd": 438, "fchmodat2": 452, "setxattrat": 463, "removexattrat": 466,
        "file_setattr": 469,
    },
    "aarch64": {
        "setxattr": 5, "lsetxattr": 6, "fsetxattr": 7, "removexattr": 14, "lremovexattr": 15, "fremovexattr": 16,
        "fcntl": 25, "ioctl": 29, "ioprio_set": 30, "fchmod": 52, "fchmodat": 53, "fchownat": 54, "fchown": 55,
        "utimensat": 88, "timer_create": 107, "ptrace": 117, "sched_setparam": 118, "sched_setscheduler": 119,
        "sched_setaffinity": 122, "kill": 129, "tkill": 130, "tgkill": 131, "rt_sigqueueinfo": 138, "setpriority": 140,
        "setpgid": 154, "setsid": 157, "prctl": 167, "mq_open": 180, "mq_unlink": 181, "msgget": 186, "msgctl": 187,
        "msgrcv": 188, "msgsnd": 189, "semget": 190, "semctl": 191, "semtimedop": 192, "semop": 193, "shmget": 194,
        "shmctl": 195, "shmat": 196, "shmdt": 197, "socket": 198, "socketpair": 199, "listen": 201, "sendto": 206,
        "sendmsg": 211, "add_key": 217, "request_key": 218, "keyctl": 219, "clone": 220, "rt_tgsigqueueinfo": 240,
        "perf_event_open": 241, "prlimit64": 261, "sendmmsg": 269, "process_vm_readv": 270, "process_vm_writev": 271,
        "sched_setattr": 274, "bpf": 280, "pidfd_send_signal": 424, "io_uring_setup": 425, "io_uring_enter": 426,
        "io_uring_register": 427, "clone3": 435, "pidfd_getfd": 438, "fchmodat2": 452, "setxattrat": 463,
        "removexattrat": 466, "file_setattr": 469,
    },
}
# The calls only x86_64 has (the generic table, aarch64's, has only their *at forms).
X86_64_ONLY = ("chmod", "chown", "lchown", "utime", "utimes", "futimesat")
ARCHES = {"x86_64": AUDIT_ARCH_X86_64, "aarch64": AUDIT_ARCH_AARCH64}
# Refused whatever their arguments: io_uring (its operations open sockets and send without these checks), reaching
# another process (ptrace, process_vm_*, pidfd_getfd), the kernel's own programs and counters (bpf, perf_event_open),
# a new session (setsid: the run's end finds every process it started by its session), listening (listen on a socket
# with no address binds a port Landlock's bind rule never sees), what outlives a run outside the filesystem (SysV IPC,
# POSIX message queues, keyrings), and what Landlock doesn't govern on a file the script can only read: its mode,
# owner, times, flags and extended attributes (the scratch folder's too: a call can't be told apart by where its file
# is). file_setattr (Linux 6.17) sets what the FS_IOC_FSSETXATTR ioctl does; an older kernel hasn't got it.
ALWAYS_DENIED = ("io_uring_setup", "io_uring_enter", "io_uring_register", "ptrace", "process_vm_readv",
                 "process_vm_writev", "pidfd_getfd", "bpf", "perf_event_open", "setsid", "listen",
                 "shmget", "shmat", "shmctl", "shmdt", "msgget", "msgsnd", "msgrcv", "msgctl", "semget", "semop",
                 "semtimedop", "semctl", "mq_open", "mq_unlink", "add_key", "request_key", "keyctl",
                 "chmod", "fchmod", "fchmodat", "fchmodat2", "chown", "fchown", "lchown", "fchownat",
                 "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr", "setxattrat",
                 "removexattrat", "file_setattr", "utime", "utimes", "futimesat", "utimensat")
# Refused with ENOSYS, so callers take their fallback: the two calls that name a signal where the filter can't read it
# (clone3's exit signal and timer_create's, in a struct in memory). Either could otherwise have SIGCONT sent to a
# stopped process of the run (its parent when a child ends; itself when a timer fires).
NOT_HERE_CALLS = ("clone3", "timer_create")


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

    def and_(self, k):
        self.ins.append((ALU_AND_K, None, None, k))

    def jeq(self, k, jt, jf=None):
        self.ins.append((JEQ_K, jt, jf, k))

    def jge(self, k, jt, jf=None):
        self.ins.append((JGE_K, jt, jf, k))

    def jset(self, k, jt, jf=None):
        self.ins.append((JSET_K, jt, jf, k))

    def tax(self):
        self.ins.append((MISC_TAX, None, None, 0))

    def jeq_x(self, jt, jf=None):
        self.ins.append((JEQ_X, jt, jf, 0))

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


def not_stop_or_cont(a):
    """The accumulator a signal: refused when it stops or continues a process (STOP_CONT_FIRST to _LAST), else
    allowed."""
    a.jge(STOP_CONT_FIRST, None, "allow")
    a.jge(STOP_CONT_LAST + 1, "allow", "deny")


def seccomp_program(machine, abi):
    """The filter's bytes for MACHINE ("aarch64" or "x86_64") under Landlock ABI `abi`: IPv4 and IPv6 sockets (TCP, UDP
    and ping only) from ABI 4 (Landlock limits their TCP); a thread's and a queued signal with any signal but a stop or
    continue from ABI 6 (Landlock scopes signals). KeyError for an architecture it doesn't know, ValueError below
    MIN_ABI."""
    if abi < MIN_ABI:
        raise ValueError(f"Landlock ABI {abi} is older than {MIN_ABI}")
    t, audit = SYSCALLS[machine], ARCHES[machine]
    web, scoped = abi >= 4, abi >= 6
    a = Asm()
    a.ld(ARCH_OFF)
    a.jeq(audit, None, "kill")                      # another architecture's calls (i386, arm32): killed
    a.ld(NR_OFF)
    if machine == "x86_64":
        a.jge(X32_SYSCALL_BIT, "kill")              # x32's numbers: killed
    # (from ABI 6: any signal but a stop or continue, Landlock keeps it inside the run; below it, a check or SIGURG)
    signals = ((("tkill", "any1"), ("tgkill", "any2"), ("rt_sigqueueinfo", "any1"), ("rt_tgsigqueueinfo", "any2"))
               if scoped else (("tkill", "thread1"), ("tgkill", "thread2"), ("rt_sigqueueinfo", "sig1"),
                               ("rt_tgsigqueueinfo", "sig2")))
    for name, where in (("socket", "socket"), ("socketpair", "pair"), ("kill", "kill_sig"),
                        ("pidfd_send_signal", "sig1")) + signals + (("prctl", "prctl"), ("clone", "clone"),
                        ("setpgid", "setpgid"),
                        ("fcntl", "fcntl"), ("ioctl", "ioctl"), ("sendto", "flags3"), ("sendmmsg", "flags3"),
                        ("sendmsg", "flags2"), ("setpriority", "prio"), ("ioprio_set", "ioprio"),
                        ("sched_setaffinity", "self0"), ("sched_setscheduler", "self0"), ("sched_setparam", "self0"),
                        ("sched_setattr", "self0"), ("prlimit64", "prlimit")):
        a.jeq(t[name], where)
    for name in ALWAYS_DENIED:
        if name in t:                               # (X86_64_ONLY's aren't in aarch64's table)
            a.jeq(t[name], "deny")
    for name in NOT_HERE_CALLS:
        a.jeq(t[name], "nosys")
    a.ret(RET_ALLOW)                                # every other call
    a.label("socket")                               # socket(domain, type, protocol)
    a.ld(arg_lo(0))
    if web:                                         # (below ABI 4: no IPv4 or IPv6 socket at all)
        a.jeq(AF_INET, "inet4")
        a.jeq(AF_INET6, "inet6")
    a.jeq(AF_NETLINK, None, "deny")                 # AF_UNIX and every other family
    a.ld(arg_lo(2))
    a.jeq(NETLINK_USERSOCK, "deny", "allow")
    if web:                                         # TCP, UDP and ping's ICMP only: Landlock's TCP rules see TCP
        for family, icmp in (("inet4", IPPROTO_ICMP), ("inet6", IPPROTO_ICMPV6)):     # alone (not MPTCP, SCTP...)
            a.label(family)
            a.ld(arg_lo(1))
            a.and_(~(SOCK_NONBLOCK | SOCK_CLOEXEC))     # the type without its flags
            a.jeq(SOCK_STREAM, "tcp")
            a.jeq(SOCK_DGRAM, None, "deny")             # (raw, seqpacket, DCCP, packet: refused)
            a.ld(arg_lo(2))
            a.jeq(0, "allow")
            a.jeq(IPPROTO_UDP, "allow")
            a.jeq(icmp, "allow", "deny")                # (UDP-Lite and the rest: refused)
        a.label("tcp")
        a.ld(arg_lo(2))
        a.jeq(0, "allow")
        a.jeq(IPPROTO_TCP, "allow", "deny")             # (MPTCP, SCTP and the rest: refused)
    a.label("pair")                                 # socketpair(domain, type, ...): a Unix stream or seqpacket pair
    a.ld(arg_lo(0))                                 # (a datagram one could send to any datagram socket by its path)
    a.jeq(AF_UNIX, None, "deny")
    a.ld(arg_lo(1))
    a.jset(SOCK_DGRAM, "deny", "allow")
    a.label("kill_sig")                             # kill(pid, sig): its own group (pid 0) with any signal but a
    a.ld(arg_lo(0))                                 # stop or continue, or a check (sig 0)
    a.jeq(0, "any1")
    a.label("sig1")                                 # pidfd_send_signal(fd, sig, ...), rt_sigqueueinfo(tgid, sig, ...):
    a.ld(arg_lo(1))                                 # a check only
    a.jeq(0, "allow", "deny")
    if not scoped:
        a.label("sig2")                             # rt_tgsigqueueinfo(tgid, tid, sig, ...): a check only
        a.ld(arg_lo(2))
        a.jeq(0, "allow", "deny")
        a.label("thread1")                          # tkill(tid, sig): a check, or SIGURG (Go's preemption)
        a.ld(arg_lo(1))
        a.jeq(0, "allow")
        a.jeq(SIGURG, "allow", "deny")
        a.label("thread2")                          # tgkill(tgid, tid, sig): the same
        a.ld(arg_lo(2))
        a.jeq(0, "allow")
        a.jeq(SIGURG, "allow", "deny")
    a.label("prctl")                                # prctl(option, arg2, ...): PR_SET_PDEATHSIG's signal
    a.ld(arg_lo(0))
    a.jeq(PR_SET_PDEATHSIG, "any1", "allow")
    a.label("clone")                                # clone(flags, ...): the signal its parent gets at the child's end
    a.ld(arg_lo(0))
    a.and_(CSIGNAL)
    not_stop_or_cont(a)
    a.label("setpgid")                              # setpgid(pid, pgid): only a new group, pgid 0 or pgid == pid
    a.ld(arg_lo(0))                                 # (joining another would let it orphan, or un-orphan, a group:
    a.tax()                                         # the kernel continues an orphaned group's stopped processes)
    a.ld(arg_lo(1))
    a.jeq(0, "allow")
    a.jeq_x("allow", "deny")
    a.label("any1")                                 # a signal (argument 1, then 2): any but a stop or continue
    a.ld(arg_lo(1))
    not_stop_or_cont(a)
    a.label("any2")
    a.ld(arg_lo(2))
    not_stop_or_cont(a)
    a.label("fcntl")                                # fcntl(fd, cmd, ...): who gets the descriptor's SIGIO
    a.ld(arg_lo(1))
    a.jeq(F_SETOWN, "deny")
    a.jeq(F_SETOWN_EX, "deny")
    a.jeq(F_SETLEASE, "deny")                       # (a lease holds up another process's open)
    a.jeq(F_SETSIG, None, "allow")                  # F_SETSIG: the signal for its I/O (and dnotify's), sent to the
    a.ld(arg_lo(2))                                 # process itself (dnotify sets it the owner)
    not_stop_or_cont(a)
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
    a.label("nosys")
    a.ret(NOT_HERE)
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

    def getsid(self):
        return os.getsid(0)

    def setpgid(self):
        return os.setpgid(0, 0)

    def pids(self):
        """Every process's number, newest (highest) first."""
        return sorted((int(n) for n in os.listdir("/proc") if n.isdigit()), reverse=True)

    def member(self, pid, sid):
        return proc_member(pid, sid)

    def send(self, pid, sid, sig):
        """SIG to process PID only while it's in session SID: through a pidfd opened first, its session read after,
        so a number taken by another process meanwhile is never signalled. True when it was sent."""
        try:
            fd = os.pidfd_open(pid)
        except OSError:
            return False
        try:
            if proc_session(pid) != sid:
                return False
            signal.pidfd_send_signal(fd, sig)
            return True
        except OSError:
            return False
        finally:
            os.close(fd)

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
        k.setpgid()                                 # its own group, in the session the parent leads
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
    if abi < MIN_ABI:
        raise Fail("landlock_old", f"Landlock ABI {abi}; {MIN_ABI} (Linux 6.2) or later is needed")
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
    """SIGKILL to the script's process group (its leader's pid), and to the leader itself (before its setpgid). Only
    while the leader is unreaped (its zombie keeps the number)."""
    if not pgid:
        return
    for f in (os.killpg, os.kill):
        try:
            f(pgid, signal.SIGKILL)
        except OSError:
            pass


def _after_comm(stat_line):
    return stat_line[stat_line.rindex(b")") + 2:].split()


def proc_session(pid, proc="/proc"):
    """Process PID's session (PROC/PID/stat), or None."""
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            return int(_after_comm(f.read(4096))[3])
    except (OSError, ValueError, IndexError):
        return None


def proc_member(pid, sid, proc="/proc"):
    """(parent, state) of process PID when it's in session SID, else None. State, from each of its threads
    (PROC/PID/task/*/stat) alone: "dead" (every one Z or X), "stopped" (every live one T or t) or "run" (anything
    else). A signal pending for it doesn't count: a thread still running with a stop pending may be in the middle of
    a fork, whose child isn't in /proc yet."""
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            fields = _after_comm(f.read(4096))
        if int(fields[3]) != sid:
            return None
        parent, states = int(fields[1]), set()
        for t in os.listdir(f"{proc}/{pid}/task"):
            try:
                with open(f"{proc}/{pid}/task/{t}/stat", "rb") as f:
                    states.add(_after_comm(f.read(4096))[0][:1])
            except (OSError, ValueError, IndexError):
                pass
        states = states or {fields[0][:1]}
        if states <= {b"Z", b"X"}:
            return parent, "dead"
        return parent, "stopped" if states <= {b"T", b"t", b"Z", b"X"} else "run"
    except (OSError, ValueError, IndexError):
        return None


def wait_leader(pid, waitid=os.waitid, waitpid=os.waitpid):
    """Wait for the script's leader to end, reaping every other child meanwhile: the run's orphans are this process's
    (the subreaper's), and each would otherwise stay a zombie, holding one of the desktop user's processes, until the
    run ends. The leader's own zombie is left (WNOWAIT): it holds the session's number through the end. Its waitid
    result, or None when it isn't a child."""
    while True:
        try:
            r = waitid(os.P_ALL, 0, os.WEXITED | os.WNOWAIT)
        except ChildProcessError:
            return None
        if r is None or r.si_pid == pid:
            return r
        try:
            waitpid(r.si_pid, 0)
        except ChildProcessError:
            pass


def exit_code(r):
    """The run's exit code from the leader's waitid result: its own, or 128 plus the signal that ended it."""
    if r is None:
        return CANT_CONFINE
    return r.si_status & 0xFF if r.si_code == os.CLD_EXITED else 128 + r.si_status


def _reap(pid):
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass


def end_session(k, sid, keep, wait_s=None, kill_s=None):
    """End every process of the run's session SID, the one this process leads (never looked at itself): every process
    the run started is in it, whatever its group, since setsid is refused there. First each is stopped, round by round (a stopped process can't fork), until two full
    looks in a row find none running and no process the first didn't (a fork that lands between two looks is seen);
    then each is killed, and reaped, round by round until a full look finds none (before each round's kills, one
    found running again is stopped, as the stopping does). A round looks only at what it hasn't
    seen stopped, newest first, so a chain that forks as fast as it can is caught; every FULL_EVERY rounds, and before
    the end of the stopping, a full look checks the stopped ones again, and one running again (nothing in the run can
    continue it, and no group of it can be orphaned while this process leads the session) is stopped again. KEEP,
    the script's leader, is neither counted nor reaped once it's a zombie: it holds its group's number (kill_group's)
    until the caller reaps it. Bounded by WAIT_S (END_S), KILL_S (KILL_S) of it kept for killing. How many are left:
    0 when none is, -1 when /proc couldn't be read."""
    wait_s, kill_s = END_S if wait_s is None else wait_s, KILL_S if kill_s is None else kill_s
    start = time.monotonic()
    stop_by, kill_by = start + wait_s - kill_s, start + wait_s
    me = os.getpid()

    def look(skip=frozenset()):                     # (never itself: it leads the session)
        return {p: k.member(p, sid) for p in k.pids() if p not in skip and p != me}

    try:
        skip, quiet, full, rounds = set(), None, True, 0
        while time.monotonic() < stop_by:
            rounds += 1
            full = full or rounds % FULL_EVERY == 0
            seen = look() if full else look(skip)
            running = [p for p, m in seen.items() if m and m[1] == "run"]
            for p in running:
                k.send(p, sid, signal.SIGSTOP)
            still = {p for p, m in seen.items() if not m or m[1] != "run"}
            if not full:
                skip |= still
                full = not running                      # none new running: a full look decides
                if running:
                    quiet = None
                continue
            skip = still                                # (one running again leaves it, and was stopped again)
            members = {p for p, m in seen.items() if m}
            if running:
                quiet, full = None, False
            elif quiet is not None and members <= quiet:
                break                                   # two full looks in a row: none running, none new
            else:
                quiet = members                         # the next look, a full one too, confirms
        while True:
            left = {p: m for p, m in look().items() if m and not (p == keep and m[1] == "dead")}
            if not left:
                return 0
            if time.monotonic() >= kill_by:
                return len(left)
            for p, (_parent, state) in left.items():    # one running again is stopped first, as above
                if state == "run":
                    k.send(p, sid, signal.SIGSTOP)
            for p, (parent, state) in left.items():
                if state != "dead":
                    k.send(p, sid, signal.SIGKILL)
                elif parent == me:
                    _reap(p)
            time.sleep(0.005)
    except OSError:
        return -1


DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
O_PATH = getattr(os, "O_PATH", 0)


def _open_dir(name, dir_fd):
    """A folder in DIR_FD, never through a link (O_NOFOLLOW). One the script made unreadable (mkdir with mode 0) is
    made the owner's first through a descriptor of that very entry, never by its name again: O_PATH|O_NOFOLLOW (a link
    there is the link itself, and refused), checked to be a folder, chmodded and opened again through /proc/self/fd."""
    try:
        fd = os.open(name, DIR_FLAGS, dir_fd=dir_fd)
    except PermissionError:
        fd = _open_unreadable(name, dir_fd)
    try:
        if stat.S_IMODE(os.fstat(fd).st_mode) & 0o700 != 0o700:
            os.fchmod(fd, 0o700)
    except OSError:
        os.close(fd)
        raise
    return fd


def _open_unreadable(name, dir_fd):
    if not O_PATH:          # (no O_PATH: not Linux, this Mac's tests) the entry itself, a link never followed
        os.chmod(name, 0o700, dir_fd=dir_fd, follow_symlinks=False)
        return os.open(name, DIR_FLAGS, dir_fd=dir_fd)
    pfd = os.open(name, O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        if not stat.S_ISDIR(os.fstat(pfd).st_mode):
            raise NotADirectoryError(errno.ENOTDIR, "not a folder", name)
        os.chmod(f"/proc/self/fd/{pfd}", 0o700)
        return os.open(f"/proc/self/fd/{pfd}", DIR_FLAGS & ~os.O_NOFOLLOW)
    finally:
        os.close(pfd)


def remove_tree(path, deadline=None):
    """Remove PATH and everything in it, never following a link: by descriptor, one folder at a time (the way back up
    is each folder's own ..), so any depth takes a few descriptors. True when it's gone; on any error, or once DEADLINE
    (time.monotonic) has passed (looked at before each entry, so a folder of many files doesn't run past it), it
    stops, and what's left stays."""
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
            if deadline is not None and time.monotonic() > deadline:
                return False
            frame = stack[-1]
            if frame[1] is None:
                frame[1] = []
                with os.scandir(cur) as it:
                    for e in it:
                        if deadline is not None and time.monotonic() > deadline:
                            return False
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
        if k.getsid() != os.getpid():                   # it leads the run's session (the VM half starts it so; else
            k.setsid()                                  # it makes one): no group of the run can be orphaned while it
        if k.getsid() != os.getpid():                   # lives, so the kernel never continues one (an orphaned
            return fail(status_fd, "process", "it doesn't lead its session")    # group's stopped get SIGCONT)
    except Exception as e:      # noqa: BLE001  (OSError, a missing call: refused, never run unconfined)
        return fail(status_fd, "process", e)
    if st["stop"]:
        return 128 + st["stop"]
    try:
        scratch = tempfile.mkdtemp(prefix=SCRATCH_PREFIX)
    except OSError as e:
        return fail(status_fd, "scratch", e)
    me, pid = os.getpid(), None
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
        r = wait_leader(pid)                            # (every other child reaped meanwhile)
        kill_group(pid)                                 # its group, while the leader's zombie still holds its id
        if st["stop"]:
            return 128 + st["stop"]
        return exit_code(r)
    finally:
        if os.getpid() == me:
            left = end_session(k, me, keep=pid) if pid else 0     # (its session: it leads it)
            st["child"] = None                          # (the leader's number is free once it's reaped)
            if pid:
                _reap(pid)
            gone = left == 0 and remove_tree(scratch, time.monotonic() + REMOVE_S)
            say(status_fd, "end clean" if gone else "end kept" if left == 0 else f"end left {left}" if left > 0
                else "end unknown")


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
