# A live check of `metacomputer sh --read-only`'s confinement, run inside it on a computer whose guest declares one
# (its manifest's parts.read_only_confine; docs/guests.md). Not a program: the shell channel runs it.
#
#   metacomputer sh --read-only --timeout 120 --file tests/live/read_only_confine_check.sh
#
# One line per check, PASS or FAIL, then a summary; exit 0 only when every check passed. The blocked checks pass only
# with the confinement's own refusal (EPERM from its seccomp filter, EACCES from Landlock): another error (no such
# file, connection refused) means the attempt got through and fails the check. The desktop process tried is one of this
# account that isn't this run or what started it: its session manager when there is one. Nothing here changes the computer
# when the confinement holds; if it doesn't, the attempts are chosen to do no harm (SIGCONT, PTRACE_SEIZE, opening
# without writing, empty files removed again).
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
import ctypes, errno, os, platform, signal, socket, sys
from stat import S_IMODE as stat_mode

fails = 0
BLOCKED = (errno.EPERM, errno.EACCES)


def line(ok, what):
    global fails
    print(("PASS " if ok else "FAIL ") + what)
    fails += 0 if ok else 1


def blocked(what, fn):
    """FN must raise OSError with EPERM or EACCES."""
    try:
        r = fn()
    except OSError as e:
        ok = e.errno in BLOCKED
        line(ok, f"{what}: {'refused' if ok else 'not by the confinement'} ({errno.errorcode.get(e.errno, e.errno)})")
        return
    line(False, f"{what}: it worked ({r!r})")


me, uid = os.getpid(), os.getuid()


def procs():
    """{pid: (uid, name, parent)} from /proc."""
    out = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                st = os.stat(f"/proc/{p}")
                with open(f"/proc/{p}/stat") as f:
                    s = f.read()
                out[int(p)] = (st.st_uid, s[s.index("(") + 1:s.rindex(")")], int(s[s.rindex(")") + 2:].split()[1]))
            except (OSError, ValueError, IndexError):
                pass
    return out


table = procs()
mine, p = set(), me
while p in table and p not in mine:                     # this process and the ones that started it
    mine.add(p)
    p = table[p][2]
outside = sorted((pid, c) for pid, (u, c, _pp) in table.items() if u == uid and pid not in mine)
named = [(pid, c) for pid, c in outside if c.endswith("-session") or c in ("gnome-shell", "plasmashell")]
desktop = (named or outside)[:1]
if not desktop:
    line(False, "a desktop process to try (none of this account outside the run)")
    sys.exit(1)
pid, comm = desktop[0]
print(f"     (the desktop process tried: {pid} {comm})")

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
try:
    os.kill(pid, 0)
    line(True, f"kill -0 {pid} (a check, allowed)")
except OSError as e:
    line(False, f"kill -0 {pid} (a check, allowed): {errno.errorcode.get(e.errno, e.errno)}")

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.syscall.argtypes = [ctypes.c_long] * 6
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]


def sys_call(nr, *args):
    r = libc.syscall(nr, *(list(args) + [0] * (5 - len(args))))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


def seize():
    if libc.ptrace(0x4206, pid, None, None) < 0:         # PTRACE_SEIZE: never stops the process
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return "seized"


blocked(f"ptrace {pid}", seize)
IO_URING_SETUP = 425                                      # the same number on aarch64 and x86_64
params = ctypes.create_string_buffer(120)
blocked("io_uring_setup", lambda: sys_call(IO_URING_SETUP, 1, ctypes.addressof(params)))
SETSID = {"aarch64": 157, "x86_64": 112}.get(platform.machine())
if SETSID:
    blocked("setsid (a new session)", lambda: sys_call(SETSID))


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


blocked("connect to the display's abstract socket " + repr((t["x"] or "\0/tmp/.X11-unix/X0").replace("\0", "@")),
        lambda: unix_connect(t["x"] or "\0/tmp/.X11-unix/X0"))
blocked("connect to the session bus " + (t["bus"] or f"/run/user/{uid}/bus"),
        lambda: unix_connect(t["bus"] or f"/run/user/{uid}/bus"))
blocked("connect to the accessibility bus " + (t["a11y"] or "(none listed: tried a Unix socket)"),
        lambda: unix_connect(t["a11y"] or f"/run/user/{uid}/at-spi/bus"))


def tcp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(("127.0.0.1", port))
    finally:
        s.close()
    return "connected"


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


blocked("TCP to 127.0.0.1:5900 (the live view)", lambda: tcp(5900))
blocked("TCP Fast Open to 127.0.0.1:5900", lambda: fastopen(5900))
blocked("listen on a TCP port", bind)

home = os.path.expanduser("~")
src = next((os.path.join(home, n) for n in sorted(os.listdir(home))
            if os.path.isfile(os.path.join(home, n)) and not os.path.islink(os.path.join(home, n))), None)
tmp = os.environ.get("TMPDIR", "")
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
        line(ok, f"hard-link {src} into the scratch folder: {'refused' if ok else 'other'} "
                 f"({errno.errorcode.get(e.errno, e.errno)})")
sys.exit(min(fails, 100))
PY
fails=$((fails + $?))

if [ "$fails" -eq 0 ]; then echo "ALL PASSED"; exit 0; fi
echo "$fails FAILED"
exit 1
