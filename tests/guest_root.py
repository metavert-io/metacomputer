"""An Ubuntu guest's own scripts, run on this Mac in a folder that stands in for the computer's root.

What sets a guest up, starts it and finishes it runs there as root: guests/ubuntu/provision/, guests/ubuntu/remote/ and
the providers' guest/ folders. GuestRoot runs those scripts whole and as they are, with nothing of this Mac's touched:
every absolute path in them is moved under the folder (moved), and PATH holds only harmless tools and stand-ins for
whatever changes a system (apt-get, systemctl, useradd, passwd, sshd as a server ...), each call logged with the account
that made it (calls); a stand-in refuses a path outside the folder. Those scripts end processes too: ps and pgrep list
none of this Mac's, and kill never reaches one (its word is replaced in the text, and bash's own is covered).

The folder has a guest's two sides. The user's side is what the desktop user controls: their home, /tmp and their
runtime folder. Everything else is root's. A program run with runuser can write only the user's side and can't read
what's root's alone (macOS's sandbox-exec holds it to that, where a guest has file permissions), so a link the user
planted there gets them nothing; root's commands follow it, as in a guest. by_root lists what root itself made, changed
or deleted on the user's side, whatever did it: that side is compared around every program run as the user. Owners are
kept in a table (chown, install -o, and who made what), since nothing here can really change one.

A script can end at any moment (a full disk, a power cut). After keep_states, what the computer starts sshd and its
network with is copied whenever it changed, before each call and in the middle of each file that cp and install write:
states() is what would be there if the script had ended then.
"""
import fcntl
import json
import os
import re
import shutil
import signal
import stat as st_
import subprocess
import sys
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UBUNTU = os.path.join(LAB, "guests", "ubuntu")
# The providers whose computers are set up through a bootstrap of their own, and start their desktop their own way.
SANDBOXES = sorted(n for n in os.listdir(os.path.join(LAB, "providers"))
                   if os.path.exists(os.path.join(LAB, "providers", n, "guest", "bootstrap.sh")))
# The top-level names moved under the folder. /dev stays this Mac's (null, urandom, fd), but for its shared memory.
TOP = "etc|opt|var|usr|run|root|home|tmp|proc|dev/shm|bin|sbin|lib|sys|boot|mnt|media|srv|snap|swapfile|\\.sprite"
PATH_START = re.compile(r"(?<![\w./~$}\]*?%+@-])/(?=(?:" + TOP + r")(?![\w-]))")
KILL_WORD = re.compile(r"""(?<![\w.$/"'-])kill(?=\s+(?:-|"|\$|\d|%))""")
# / itself, as a word of a shell script (never the / of a sum or of a comment).
ROOT_WORD = re.compile(r"(?m)(?<=\s)/(?=\s*(?:$|[;)]|\|\||&&))")
# Harmless programs of this Mac's, by name: reading, text, and files (whose calls are logged when they change any).
TOOLS = ("awk basename bash cat cmp comm cut diff dirname env expr false grep egrep head join ls nl od paste pr printf pwd "
         "readlink realpath rev seq sh sleep sort sum tail test tr true tty uniq wc xargs which uuidgen ssh-keygen gzip "
         "gunzip").split()
CHANGERS = "chmod ln mkdir mkfifo mktemp mv rmdir tar tee touch truncate".split()
LOGGED = ("adduser addgroup apt apt-cache apt-get apt-mark dconf deluser dpkg dpkg-query fallocate gpasswd groupadd "
          "groupdel hostnamectl ldd locale-gen loginctl lxd modinfo modprobe mount umount netplan nft passwd pkill pgrep "
          "killall kill pro ps reboot shutdown poweroff snap ss sudo swapon swapoff sync mkswap sysctl systemctl systemd-run "
          "systemd-tmpfiles tailscale timedatectl udevadm ufw unattended-upgrade update-alternatives update-ca-certificates "
          "update-initramfs update-locale userdel usermod visudo logger journalctl ip df firefox "
          "google-chrome-stable certutil xauth crontab debconf-set-selections fc-cache sprite-env unshare").split()
SPECIAL = ("chown chgrp convert cp date dbus-run-session find flock getent hostname id install jq nsenter rm runuser sed setsid "
           "sha256sum sshd stat uname useradd Xvfb").split()
# What a computer starts sshd and its network with (keep_states).
STARTS_WITH = "etc/ssh/sshd_config.d etc/systemd/system etc/metacomputer opt/metacomputer/bin".split()


class GuestRoot:
    def __init__(self, td, version="24.04", arch="arm64", files=None):
        import tempfile
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="g", dir=td))
        for p in ("etc/ssh/sshd_config.d etc/sudoers.d etc/apt/sources.list.d etc/apt/keyrings etc/cloud etc/X11 "
                  "etc/xdg/xfce4/panel etc/cron.daily etc/default opt var/lib/cloud/instance var/log usr/bin usr/sbin usr/local/bin "
                  "usr/local/sbin usr/share usr/lib run/user root/.ssh home tmp proc dev/shm boot lib/modules/6.8.0-1 "
                  "standin").split():
            os.makedirs(os.path.join(self.d, p))
        for a, b in (("bin", "usr/bin"), ("sbin", "usr/sbin")):
            os.symlink(b, os.path.join(self.d, a))
        os.chmod(self.p("/root"), 0o700)
        os.chmod(self.p("/tmp"), 0o1777)
        self.write("/etc/os-release", f'PRETTY_NAME="Ubuntu {version} LTS"\nID=ubuntu\nVERSION_ID="{version}"\n'
                                      f'VERSION="{version} LTS"\n')
        self.write("/etc/environment", 'PATH="/usr/bin"\n')
        self.write("/etc/fstab", "")
        self.write("/etc/hosts", "127.0.0.1 localhost\n")
        self.write("/etc/resolv.conf", "# Its stub, systemd-resolved's.\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n")
        self.write("/etc/passwd", f"root:x:0:0:root:{self.d}/root:/bin/bash\n")
        self.write("/etc/group", "root:x:0:\nsudo:x:27:\nautologin:x:900:\n")
        self.write("/proc/meminfo", "MemTotal:        8000000 kB\n")
        self.write("/proc/mounts", "/dev/vda1 / ext4 rw,relatime 0 0\n")
        self.write("/proc/uptime", "100.00 100.00\n")
        self.write("/proc/sys/kernel/random/boot_id", "6b1f0c2e-0000-4000-8000-000000000001\n")
        self.write("/etc/xdg/xfce4/panel/default.xml", "<panel/>\n")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "guest", "-f",
                        self.p("/etc/ssh/ssh_host_ed25519_key")], check=True)
        self.write("/etc/ssh/sshd_config", f"Include {self.d}/etc/ssh/sshd_config.d/*.conf\n"
                   f"HostKey {self.d}/etc/ssh/ssh_host_ed25519_key\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\n")
        self.answers = {
            "dpkg --print-architecture": arch, "systemctl is-enabled --quiet systemd-networkd.service": "",
            "dpkg-query -W -f=${Version} libreoffice-core": "4:24.2.7-0ubuntu0.24.04.4",
            "apt-cache policy firefox": "firefox:\n  Installed: (none)\n  Candidate: 140.0\n  Version table:\n     140.0 1000\n"
                                        "       1000 https://packages.mozilla.org/apt mozilla/main Packages\n"}
        self._standins()
        for path, text in (files or {}).items():
            self.write(path, text)
        self.note()

    # --- paths and files -------------------------------------------------------------------------------------------
    def p(self, path):
        """A guest's path, here."""
        return self.d + path

    def moved(self, text):
        """A script (or a settings file) with every absolute path moved under the folder. A try whether a local port
        answers is taken as answered (it would ask this Mac)."""
        text = re.sub(r'exec 3<>"?/dev/tcp/[^)"]*"?', "true", text)
        text = re.sub(r"(?m)^PATH=/usr/local/sbin:\S*$", 'PATH="$GUEST_PATH"', text)
        text = KILL_WORD.sub(self.p("/usr/bin/kill"), text)
        if text.startswith("#!/bin/"):
            text = ROOT_WORD.sub(self.d, text)
        return PATH_START.sub(self.d + "/", text)

    def write(self, path, text, mode=None):
        f = self.p(path)
        os.makedirs(os.path.dirname(f), exist_ok=True)
        with open(f, "wb" if isinstance(text, bytes) else "w") as fh:
            fh.write(text)
        if mode is not None:
            os.chmod(f, mode)
        return f

    def read(self, path):
        """A file's text (None when it isn't there), with this folder's own paths as the guest has them."""
        try:
            with open(self.p(path), errors="replace") as f:
                return f.read().replace(self.d, "")
        except OSError:
            return None

    def copy(self, src, dest):
        """A file or a folder of the repository's to dest, each text file moved (modes kept)."""
        if os.path.isdir(src):
            for dp, dns, fns in os.walk(src):
                dns[:] = [x for x in dns if x != "__pycache__"]
                os.makedirs(os.path.join(self.p(dest), os.path.relpath(dp, src)), exist_ok=True)
                for fn in fns:
                    self.copy(os.path.join(dp, fn), os.path.join(dest, os.path.relpath(dp, src), fn))
            return
        with open(src, "rb") as f:
            b = f.read()
        try:
            b = self.moved(b.decode()).encode()
        except UnicodeDecodeError:
            pass
        self.write(dest, b, st_.S_IMODE(os.stat(src).st_mode))

    # --- accounts and who may write what ---------------------------------------------------------------------------
    def account(self, name, uid, home=None, make_home=True):
        """An account; its home belongs to it."""
        home = home or f"/home/{name}"
        with open(self.p("/etc/passwd"), "a") as f:
            f.write(f"{name}:x:{uid}:{uid}:{name}:{self.p(home)}:/bin/bash\n")
        with open(self.p("/etc/group"), "a") as f:
            f.write(f"{name}:x:{uid}:\n")
        if make_home:
            os.makedirs(self.p(home), exist_ok=True)
            os.chmod(self.p(home), 0o750)
            self.owned(home, uid)
        self.note()

    def owned(self, path, uid):
        with _State(self.d) as s:
            s["owners"][os.path.normpath(self.p(path))] = uid

    def owner(self, path):
        with _State(self.d) as s:
            return _owner(self.d, s, self.p(path))

    def note(self):
        """What's on the user's side now is where the comparison starts (a test planted it, not root)."""
        with _State(self.d) as s:
            s["seen"], s["by_root"], s["calls"] = _snapshot(self.d), [], []

    def by_root(self):
        """What root made, changed or deleted on the user's side since note(): [[what, path], ...]."""
        with _State(self.d) as s:
            _compare(self.d, s)
            return [[w, p.replace(self.d, "")] for w, p in s["by_root"]]

    def calls(self, name=None, who=None):
        """The logged calls, as "who: program arguments", in order."""
        with _State(self.d) as s:
            got = [c for c in s["calls"] if (name is None or c[1] == name) and (who is None or c[0] == who)]
        return [f"{c[0]}: {' '.join(c[1:])}".replace(self.d, "") for c in got]

    def root_on_user_side(self):
        """Root's calls of a program that changes files, on a path of the user's side."""
        with _State(self.d) as s:
            got = [c for c in s["calls"] if c[0] == "root" and c[1] in (*CHANGERS, "chown", "chgrp", "cp", "install", "sed")]
        return [" ".join(c[1:]).replace(self.d, "") for c in got if any(_user_side(self.d, a) for a in c[2:])]

    def keep_states(self):
        """From now on, a copy of what the computer starts sshd and its network with, each time it changed (states)."""
        os.makedirs(self.p("/standin/states"), exist_ok=True)

    def states(self):
        """Those copies in order: each one's folder (at), its files, by path, with their inode, size and time, and the
        calls it's between (after, next)."""
        out = []
        for n in sorted(os.listdir(self.p("/standin/states"))):
            at = self.p("/standin/states/" + n)
            with open(os.path.join(at, "state.json")) as f:
                out.append(dict(json.loads(f.read().replace(self.d + "/", "/")), at=at))
        return out

    # --- running ---------------------------------------------------------------------------------------------------
    def env(self, **extra):
        path = ":".join(self.p(x) for x in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"))
        return dict({"PATH": path, "GUEST_PATH": path, "HOME": self.p("/root"), "LANG": "C",
                     "BASH_ENV": self.p("/standin/kill.sh")}, **extra)

    def run(self, script, *args, stdin="", timeout=120, **env):
        """A script of the guest's (its path in the repository, or its text), as root: (exit status, everything it
        said, with this folder's paths as the guest has them). What it left in the background has ended too."""
        text = script
        if "\n" not in script:
            with open(script if os.path.isabs(script) else os.path.join(LAB, script)) as f:
                text = f.read()
        self.write("/standin/answers.json", json.dumps(self.answers))
        self.runs = getattr(self, "runs", 0) + 1
        f = self.write(f"/standin/run-{self.runs}.sh", self.moved(text))
        with open(self.p("/standin/out"), "w+") as out:
            p = subprocess.Popen(["/bin/bash", f, *[self.moved(a) for a in args]], stdin=subprocess.PIPE, stdout=out,
                                 stderr=subprocess.STDOUT, text=True, env=self.env(**env), cwd=self.d,
                                 start_new_session=True)
            try:
                p.communicate(stdin, timeout=timeout)
                end = time.monotonic() + 30
                while _group_runs(p.pid) and time.monotonic() < end:
                    time.sleep(0.02)
            finally:                # this run's own processes, never another's
                if _group_runs(p.pid):
                    os.killpg(p.pid, signal.SIGKILL)
                p.wait()
            out.seek(0)
            return p.returncode, out.read().replace(self.d, "")

    def _standins(self):
        start = (f"import sys; sys.path.insert(0, {json.dumps(os.path.join(LAB, 'tests'))}); import guest_root; "
                 "sys.exit(guest_root.standin(sys.argv[1], sys.argv[2], sys.argv[3:]))")
        self.write("/standin/kill.sh", f'kill() {{ "{self.d}/usr/bin/kill" "$@"; }}\n')
        for name in TOOLS:
            real = next((os.path.join(x, name) for x in ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
                         if os.path.exists(os.path.join(x, name))), None)
            if real:
                os.symlink(real, self.p("/usr/bin/" + name))
        body = f"#!/bin/sh\nexec {sys.executable} -I -S -c '{start}' {self.d} " + '"${0##*/}" "$@"\n'
        for name in (*CHANGERS, *LOGGED, *SPECIAL):
            for d in ("/usr/bin/", "/usr/sbin/"):
                self.write(d + name, body, 0o755)

    # --- a provider's computer --------------------------------------------------------------------------------------
    def provider(self, name):
        """What a computer of a provider's has before the setup, as its bootstrap looks for it, and its bootstrap's
        folder; returns the folder."""
        if name == "vercel":
            self.answers["nft list table inet metacomputer_vercel"] = "tcp dport 23456 meta skuid != 0 counter reject"
            os.makedirs(self.p("/run/vercel/share"))
            self._socket("/run/vercel/share/init.sock")
        elif name == "cloudflare":
            os.makedirs(self.p("/run/cloudchamber"))
            self.answers.update({"ip -4 route show default": "default via 10.0.0.1 dev eth0",
                                 "ip -4 -o addr show": "2: eth0    inet 10.0.0.2/24 scope global eth0"})
        elif name == "sprites":
            self.write("/.sprite/api.sock", "")
            os.makedirs(self.p("/.sprite/bin"))
            os.symlink(self.p("/usr/bin/sprite-env"), self.p("/.sprite/bin/sprite-env"))
            # The session's namespaces, as in-session and the bootstrap tell them: unshare (70), its init (71), sshd (72).
            self.write("/run/metacomputer/session.pid", "70\n")
            self.write("/proc/70/cmdline", "unshare\0--mount\0--pid\0--\0hide-sprite-api\0")
            for pid in ("71", "72", "self"):
                self.write(f"/proc/{pid}/mountinfo", self.moved("1 2 0:3 / /.sprite rw,nosuid - tmpfs sprite-hidden rw\n"))
                os.makedirs(self.p(f"/proc/{pid}/ns"))
                for ns in ("mnt", "pid"):
                    os.symlink(f"{ns}:[{'1' if pid == 'self' else '2'}]", self.p(f"/proc/{pid}/ns/{ns}"))
            self.answers.update({"pgrep -P 70": "71", "pgrep -x sshd": "72"})
        folder = "/tmp/bootstrap.test"
        self.copy(os.path.join(LAB, "providers", name, "guest"), folder)
        for n in ("keys-guest", "keys-admin"):
            self.write(f"{folder}/{n}", f"restrict,pty ssh-ed25519 AAAA {n}\n")
        with _State(self.d) as s:
            s["owners"][self.p(folder)] = 0
        os.chmod(self.p(folder), 0o700)
        self.note()
        return folder

    def _socket(self, path):
        import socket
        was = os.open(".", os.O_RDONLY)
        try:
            os.chdir(os.path.dirname(self.p(path)))     # a socket's name has to be short
            socket.socket(socket.AF_UNIX).bind(os.path.basename(path))
        finally:
            os.fchdir(was)
            os.close(was)

    # --- the setup's payload ---------------------------------------------------------------------------------------
    def payload(self, target="remote", provider=None, dest="/opt/metacomputer-payload", **versions):
        """The payload scripts/remote-build.sh uploads for a target, its texts moved; returns its guest path."""
        self.copy(os.path.join(UBUNTU, "provision"), dest)
        self.copy(os.path.join(UBUNTU, "remote"), dest + "/remote")
        if provider:
            self.copy(os.path.join(LAB, "providers", provider, "guest"), f"{dest}/{target}")
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
        for n in ("fill.pub", "proxy.pub"):
            self.write(f"{dest}/{n}", key + "\n")
        for n in ("keys-guest", "keys-admin"):
            self.write(f"{dest}/{n}", f"restrict,pty {key} {n}\n")
        self.write(f"{dest}/egress", "internet\n")
        for n in ("mozilla-repo-signing-key.gpg", "google-linux-signing-key.pub"):
            self.write(f"{dest}/{n}", "a key\n")
        drv = self.write("/standin/driver/cua-driver", "#!/bin/sh\necho cua-driver 0.0\n", 0o755)
        import tarfile
        with tarfile.open(self.p(f"{dest}/driver.tar.gz"), "w:gz") as t:
            t.add(os.path.dirname(drv), arcname="driver")
        with open(self.p(f"{dest}/driver.tar.gz"), "rb") as f:
            import hashlib
            sha = hashlib.sha256(f.read()).hexdigest()
        env = dict({"GUEST_USER": "cua", "ADMIN_USER": "cuaadmin", "CUA_DRIVER_VERSION": "0.0", "MCOMP_EGRESS": "internet",
                    "CUA_DRIVER_TARBALL": "driver.tar.gz", "CUA_DRIVER_SHA256": sha, "MCOMP_TARGET": target,
                    "MCOMP_BROWSERS": '"firefox chrome"', "MCOMP_IDLE_STOP": "15", "MCOMP_VIRTUAL_AUDIO": "on"}, **versions)
        self.write(f"{dest}/versions.env", "".join(f"{k}={v}\n" for k, v in env.items()))
        os.chmod(self.p(dest), 0o700)
        return dest


def _group_runs(pgid):
    """Whether any process of a run's own group is there."""
    try:
        os.killpg(pgid, 0)
        return True
    except OSError:
        return False


# --- the state the stand-ins share --------------------------------------------------------------------------------------
class _State:
    """standin/state.json, read and written under a lock (a program in the background may log at the same time)."""

    def __init__(self, d):
        self.f = os.path.join(d, "standin", "state.json")

    def __enter__(self):
        self.lock = open(self.f + ".lock", "w")
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        try:
            with open(self.f) as f:
                self.s = json.load(f)
        except OSError:
            self.s = {"owners": {}, "seen": {}, "by_root": [], "calls": []}
        return self.s

    def __exit__(self, *_a):
        with open(self.f + ".new", "w") as f:
            json.dump(self.s, f)
        os.replace(self.f + ".new", self.f)
        self.lock.close()


def _sides(d):
    """The folders the desktop user controls: their home and the maintenance account's (each its own account's), /tmp,
    and every runtime folder."""
    out = [os.path.join(d, "tmp")]
    for base in ("home", "run/user"):
        b = os.path.join(d, base)
        out += [os.path.join(b, n) for n in sorted(os.listdir(b))] if os.path.isdir(b) else []
    return out


def _user_side(d, path):
    """Whether a path (as written: a link isn't followed) is on the user's side: in a home, /tmp or a runtime folder.
    The home and the runtime folder themselves are entries of root's folders."""
    q = os.path.normpath(path)
    return any(q.startswith(os.path.join(d, b) + "/") and (b == "tmp" or q[len(os.path.join(d, b)) + 1:].count("/") >= 1)
               for b in ("tmp", "home", "run/user"))


def _snapshot(d):
    out = {}
    for side in _sides(d):
        for dp, dns, fns in os.walk(side):
            for n in dns + fns:
                f = os.path.join(dp, n)
                try:
                    s = os.lstat(f)
                except OSError:
                    continue
                out[f] = [s.st_mode, s.st_ino, 0 if st_.S_ISDIR(s.st_mode) else s.st_size,
                          0 if st_.S_ISDIR(s.st_mode) else s.st_mtime_ns]
    return out


def _compare(d, s):
    """What changed on the user's side since the last look is root's doing: noted, and what it made is root's."""
    now = _snapshot(d)
    for f in sorted(set(now) | set(s["seen"])):
        if now.get(f) == s["seen"].get(f):
            continue
        what = "made" if f not in s["seen"] else "deleted" if f not in now else "changed"
        s["by_root"].append([what, f])
        if what == "made":
            s["owners"].setdefault(f, 0)
    s["seen"] = now


def _keep(d, coming=None):
    """While a test keeps the states: what the computer would start with if the script ended here, when it changed.
    coming: what this call still has to do, when it's asked in the middle of one."""
    at = os.path.join(d, "standin", "states")
    if not os.path.isdir(at):
        return
    with _State(d) as s:
        now = {}
        for dp, _dns, fns in (x for top in STARTS_WITH for x in os.walk(os.path.join(d, top))):
            for n in fns:
                f = os.path.join(dp, n)
                i = os.lstat(f)
                now["/" + os.path.relpath(f, d)] = [i.st_ino, i.st_size, i.st_mtime_ns]
        if now == s.get("state"):
            return
        s["state"] = now
        to = os.path.join(at, f"{len(os.listdir(at)):04d}")
        os.makedirs(to)
        for f in now:
            os.makedirs(os.path.dirname(to + f), exist_ok=True)
            shutil.copy2(d + f, to + f, follow_symlinks=False)
        did = ["", *(" ".join(c[1:]) for c in s["calls"])]
        after, coming = (did[-1], coming) if coming else (did[-2], did[-1])
        with open(os.path.join(to, "state.json"), "w") as f:
            json.dump({"after": after, "next": coming, "files": now}, f)


def _settle(d):
    """Root asks about the user's side: what changed there since the last look is root's doing, unless a program of the
    user's runs now."""
    if _who() != "root":
        return
    with open(os.path.join(d, "standin", "runuser.lock"), "w") as one:
        try:
            fcntl.flock(one, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return
        with _State(d) as s:
            _compare(d, s)


def _owner(d, s, path):
    q = os.path.normpath(path)
    if q in s["owners"]:
        return s["owners"][q]
    for base in ("home", "run/user"):
        b = os.path.join(d, base) + "/"
        if q.startswith(b):
            top = b + q[len(b):].split("/")[0]
            if q != top:
                return s["owners"].get(top, 0)
    return 1001 if q.startswith(os.path.join(d, "tmp") + "/") else 0


# --- the stand-ins: this file, run as the program's name ----------------------------------------------------------------
def _who():
    return os.environ.get("GUEST_AS") or os.environ.get("USER") or "root"


def _account(d, name):
    with open(os.path.join(d, "etc", "passwd")) as f:
        for ln in f:
            w = ln.rstrip("\n").split(":")
            if len(w) > 5 and name in (w[0], w[2]):
                return w
    return None


def _answer(d, line):
    """A test's answer to a call: that of the longest start it matches, as text or [status, text]."""
    with open(os.path.join(d, "standin", "answers.json")) as f:
        got = json.load(f)
    for k in sorted(got, key=len, reverse=True):
        if line == k or line.startswith(k + " ") or line.replace(d, "").startswith(k):
            v = got[k]
            return (v[0], v[1]) if isinstance(v, list) else (0, v)
    return None


def _elsewhere(d, arg):
    """Whether an argument is a path outside the folder (/dev's files aside)."""
    v = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
    q = os.path.normpath(v)
    return v.startswith("/") and not v.startswith("/dev/") and q != d and not q.startswith(d + "/")


def _real(name):
    return next(os.path.join(x, name) for x in ("/usr/bin", "/bin", "/usr/sbin", "/sbin") if os.path.exists(os.path.join(x, name)))


def _profile(d, name, home):
    """What an account may do, for sandbox-exec: write its own side (its home, /tmp, its runtime folder), and read all
    but what's root's alone (a folder or file that others can't open)."""
    uid = _account(d, name)[2]
    mine = [home, os.path.join(d, "tmp"), os.path.join(d, "run", "user", uid), os.path.join(d, "standin")]
    alone = []
    for dp, dns, fns in os.walk(d):
        for n in list(dns) + fns:
            f = os.path.join(dp, n)
            if any(f == m or f.startswith(m + "/") for m in mine) or os.path.islink(f):
                continue
            m = os.lstat(f).st_mode
            if not m & 0o007:
                alone.append(f)
                if n in dns:
                    dns.remove(n)

    def paths(kind, fs):
        return " ".join(f"({kind} {json.dumps(f)})" for f in fs)
    return ("(version 1)(allow default)(deny file-write*)(allow file-write* " + paths("subpath", mine)
            + ' (literal "/dev/null") (literal "/dev/zero") (regex #"^/dev/(tty|fd|std)"))'
            + (f"(deny file-read* {paths('subpath', alone)})" if alone else ""))


def standin(d, name, a):
    line = " ".join([name, *a])
    with _State(d) as s:
        s["calls"].append([_who(), name, *a])
    _keep(d)
    away = [x for x in a if _elsewhere(d, x) and not (name == "sed" and re.search(r"/[a-z]?$", x))]
    away = away if name in (*CHANGERS, *SPECIAL) else []
    if away:                        # a path that wasn't moved: never one of this Mac's
        sys.stderr.write(f"{name}: {away[0]} is outside the stand-in guest: nothing was done\n")
        return 97
    said = _answer(d, line)
    if said is not None:
        sys.stdout.write(said[1] + ("\n" if said[1] and not said[1].endswith("\n") else ""))
        return said[0]
    fn = globals().get("do_" + name.replace("-", "_").lower())
    if fn:
        return fn(d, a) or 0
    if name in CHANGERS:
        os.execv(_real(name), [name, *a])
    return 0                        # logged, nothing more


def do_kill(d, a):
    return 1                        # nothing of the guest's runs here


do_pkill = do_kill


def do_pgrep(d, a):
    """Nothing runs, but for the X server once its stand-in has started (a test answers for the rest)."""
    return 0 if "Xvfb" in a and os.path.exists(os.path.join(d, "standin", "xvfb-up")) else 1


def do_id(d, a):
    names = [x for x in a if not x.startswith("-")]
    w = _account(d, names[0] if names else _who())
    if w is None:
        sys.stderr.write(f"id: '{names[0]}': no such user\n")
        return 1
    print(w[0] if "-un" in a or "-n" in a else w[2])


def do_getent(d, a):
    if a[0] in ("ahostsv4", "hosts", "ahosts"):
        print("192.0.2.80 STREAM " + a[1])
        return 0
    with open(os.path.join(d, "etc", a[0])) as f:
        got = [ln for ln in f if len(a) < 2 or ln.split(":")[0] == a[1] or ln.split(":")[2] == a[1]]
    sys.stdout.write("".join(got))
    return 0 if got else 2


def do_useradd(d, a):
    name = a[-1]
    home = a[a.index("--home-dir") + 1] if "--home-dir" in a else os.path.join(d, "home", name)
    words = a[a.index("--comment") + 1] if "--comment" in a else ""
    uid = {"cua": 1001, "cuaadmin": 1002}.get(name, 990 + len(name))
    with open(os.path.join(d, "etc", "passwd"), "a") as f:
        f.write(f"{name}:x:{uid}:{uid}:{words}:{home}:/bin/bash\n")
    with open(os.path.join(d, "etc", "group"), "a") as f:
        f.write(f"{name}:x:{uid}:\n")
    if "--create-home" in a:
        os.makedirs(home, exist_ok=True)
        os.chmod(home, 0o750)
        with _State(d) as s:
            s["owners"][home] = uid


def do_groupadd(d, a):
    with open(os.path.join(d, "etc", "group"), "a") as f:
        f.write(f"{a[-1]}:x:901:\n")


def do_runuser(d, a):
    user, cmd = None, list(a)
    while cmd:
        x = cmd.pop(0)
        if x == "-u":
            user = cmd.pop(0)
        elif x == "--":
            break
        else:
            cmd.insert(0, x)
            break
    w = _account(d, user or "")
    if w is None or not cmd:
        sys.stderr.write(f"runuser: user {user} does not exist\n")
        return 1
    with open(os.path.join(d, "standin", "runuser.lock"), "w") as one:
        fcntl.flock(one, fcntl.LOCK_EX)   # one at a time: what changes meanwhile is this account's doing
        with _State(d) as s:
            _compare(d, s)          # what changed until now, root did
        env = dict(os.environ, GUEST_AS=w[0], USER=w[0], LOGNAME=w[0])
        r = subprocess.run(["/usr/bin/sandbox-exec", "-p", _profile(d, w[0], w[5]), *cmd], env=env)
        with _State(d) as s:
            now = _snapshot(d)
            for f in set(now) - set(s["seen"]):
                s["owners"].setdefault(f, int(w[2]))
            s["seen"] = now
    return r.returncode


def _uid(d, spec):
    w = _account(d, spec.split(":")[0].split(".")[0])
    return int(w[2]) if w else int(spec.split(":")[0])


def do_chown(d, a):
    rec = any(x in ("-R", "--recursive") or (x[0] == "-" and x[1:2] != "-" and "R" in x) for x in a if x.startswith("-"))
    link = "-h" in a or "--no-dereference" in a
    rest = [x for x in a if not x.startswith("-")]
    uid = _uid(d, rest[0])
    with _State(d) as s:
        for f in rest[1:]:
            if not os.path.lexists(f):
                sys.stderr.write(f"chown: cannot access '{f}'\n")
                return 1
            if _user_side(d, f) or (rec and any(m == f or m.startswith(f.rstrip("/") + "/") for m in _sides(d))):
                if _who() == "root":
                    s["by_root"].append(["chown", f])
            top = f if link or rec else os.path.realpath(f)
            s["owners"][os.path.normpath(top)] = uid
            for dp, dns, fns in os.walk(top) if rec else ():
                for n in dns + fns:
                    s["owners"][os.path.join(dp, n)] = uid


def do_chgrp(d, a):
    return 0


def do_install(d, a):
    """GNU install's -d, -D, -o, -g, -m: a folder that's there already, or a link to one, gets the owner and mode; a
    file that's there is replaced (its own link, not what it leads to)."""
    a, mode, owner, folder, parents, files = list(a), 0o755, None, False, False, []
    while a:
        x = a.pop(0)
        if x in ("-o", "-g", "-m"):
            v = a.pop(0)
            if x == "-o":
                owner = v
            elif x == "-m":
                mode = int(v, 8)
        elif x == "-d":
            folder = True
        elif x == "-D":
            parents = True
        elif x == "--":
            files += a
            break
        elif x.startswith("-"):
            sys.stderr.write(f"install (stand-in): {x}?\n")
            return 1
        else:
            files.append(x)
    uid = _uid(d, owner) if owner else int(_account(d, _who())[2])
    done = []
    try:
        if folder:
            for f in files:
                os.makedirs(f, exist_ok=True)
                os.chmod(f, mode)
                done.append(os.path.realpath(f))
        else:
            dest = files.pop()
            if parents:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
            for f in files:
                t = os.path.join(dest, os.path.basename(f)) if os.path.isdir(dest) else dest
                with open(f, "rb") if f != "/dev/stdin" else sys.stdin.buffer as src:
                    b = src.read()
                if os.path.lexists(t):
                    os.unlink(t)
                with open(t, "wb") as out:
                    _keep(d, f"the rest of install's {t}")
                    out.write(b)
                os.chmod(t, mode)
                done.append(os.path.join(os.path.realpath(os.path.dirname(t)), os.path.basename(t)))
    except OSError as e:
        sys.stderr.write(f"install: {e.filename}: {e.strerror}\n")
        return 1
    with _State(d) as s:
        for f in done:
            s["owners"][os.path.normpath(f)] = uid
            if owner and owner != "root" and _who() == "root" and _user_side(d, f):
                s["by_root"].append(["chown", f])


def do_cp(d, a):
    """GNU cp, with -r (a link in the source stays one; a link where a folder should go is an error), -p, -f and
    --preserve=mode,timestamps; a file that's there is written through (a link is followed)."""
    opts, files = [x for x in a if x.startswith("-")], [x for x in a if not x.startswith("-")]
    keep = any(x.startswith("--preserve") or x in ("-p", "-a", "-rp", "-pr") for x in opts)
    rec = any(x in ("-r", "-R", "-a", "-rp", "-pr", "--recursive") for x in opts)
    dest, bad = files.pop(), []

    def one(src, dst):
        if os.path.islink(src) and rec:
            if os.path.lexists(dst):
                os.unlink(dst)
            os.symlink(os.readlink(src), dst)
        elif os.path.isdir(src):
            if os.path.lexists(dst) and not os.path.isdir(dst) or os.path.islink(dst):
                bad.append(f"cp: cannot overwrite non-directory '{dst}' with directory '{src}'")
                return
            os.makedirs(dst, exist_ok=True)
            for n in sorted(os.listdir(src)):
                one(os.path.join(src, n), os.path.join(dst, n))
            if keep:
                os.chmod(dst, st_.S_IMODE(os.stat(src).st_mode))
        else:
            with open(src, "rb") as f, open(dst, "wb") as g:
                _keep(d, f"the rest of cp's {dst}")
                g.write(f.read())
            if keep or not os.path.exists(dst):
                os.chmod(dst, st_.S_IMODE(os.stat(src).st_mode))
    try:
        for f in files:
            into = os.path.isdir(dest) and not f.endswith("/.")
            one(os.path.normpath(f), os.path.join(dest, os.path.basename(f)) if into else os.path.normpath(dest))
    except OSError as e:
        bad.append(f"cp: {e.filename}: {e.strerror}")
    sys.stderr.write("".join(b + "\n" for b in bad))
    return 1 if bad else 0


def do_stat(d, a):
    """GNU stat -c FORMAT (a link isn't followed without -L): %u %g %U %a %F %s %Y %i %h."""
    follow, fmt, files, a = False, "%n", [], list(a)
    while a:
        x = a.pop(0)
        if x == "-L":
            follow = True
        elif x in ("-c", "-Lc", "--format"):
            follow, fmt = follow or x == "-Lc", a.pop(0)
        elif x.startswith("-c"):
            fmt = x[2:]
        elif x != "--":
            files.append(x)
    rc = 0
    _settle(d)
    for f in files:
        try:
            s_ = os.stat(f) if follow else os.lstat(f)
        except OSError:
            sys.stderr.write(f"stat: cannot statx '{f}': No such file or directory\n")
            rc = 1
            continue
        with _State(d) as s:
            uid = _owner(d, s, os.path.realpath(f) if follow else f)
        w = _account(d, str(uid))
        kind = {st_.S_IFDIR: "directory", st_.S_IFLNK: "symbolic link", st_.S_IFSOCK: "socket", st_.S_IFIFO: "fifo"}.get(
            st_.S_IFMT(s_.st_mode), "regular file" if s_.st_size else "regular empty file")
        out = {"%u": uid, "%g": uid, "%U": w[0] if w else "UNKNOWN", "%G": w[0] if w else "UNKNOWN", "%s": s_.st_size,
               "%a": f"{st_.S_IMODE(s_.st_mode):o}", "%F": kind, "%Y": int(s_.st_mtime), "%i": s_.st_ino, "%h": s_.st_nlink,
               "%n": f}
        print(re.sub(r"%[ugUGsaFYihn]", lambda m: str(out[m.group(0)]), fmt))
    return rc


def do_rm(d, a):
    os.execv(_real("rm"), ["rm", *["-x" if x == "--one-file-system" else x for x in a]])


def do_find(d, a):
    """find, with -user read from the table of owners (every file here is this Mac's user's)."""
    if "-user" not in a:
        os.execv(_real("find"), ["find", *a])
    a, i = list(a), a.index("-user")
    uid, no = _uid(d, a[i + 1]), a[i - 1] in ("!", "-not")
    act = [x for x in a if x in ("-delete", "-print", "-print0", "-quit")]
    _settle(d)
    del a[i - 1 if no else i:i + 2]
    r = subprocess.run([_real("find"), *[x for x in a if x not in act]], stdout=subprocess.PIPE, text=True)
    for f in sorted(r.stdout.splitlines(), reverse="-delete" in act):
        with _State(d) as s:
            if (_owner(d, s, f) == uid) == no:
                continue
        if "-delete" in act:
            os.unlink(f) if os.path.islink(f) or not os.path.isdir(f) else os.rmdir(f)
        else:
            print(f)
        if "-quit" in act:
            break
    return r.returncode


def do_sed(d, a):
    a = list(a)
    if "-i" in a:
        a.insert(a.index("-i") + 1, "")
    os.execv(_real("sed"), ["sed", *a])


def do_date(d, a):
    if a in (["-Is"], ["--iso-8601=seconds"]):
        print(time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()))
    elif a == ["+%s%N"]:
        print(time.time_ns())
    else:
        os.execv("/bin/date", ["date", *a])


def do_flock(d, a):
    return 0


def do_setsid(d, a):
    a = a[1:] if a and a[0] in ("-f", "-w") else a
    os.execvp(a[0], a)


def do_nsenter(d, a):
    a = a[a.index("--") + 1:]
    os.execvp(a[0], a)


def do_hostname(d, a):
    print("guest")


def do_uname(d, a):
    print({"-r": "6.8.0-1", "-m": "aarch64"}.get(a[0] if a else "", "Linux"))


def do_jq(d, a):
    sys.stdout.write(sys.stdin.read())


def do_sha256sum(d, a):
    import hashlib
    for ln in sys.stdin.read().splitlines():
        want, f = ln.split(None, 1)
        with open(f.strip(), "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() != want:
                print(f"{f}: FAILED")
                return 1


def do_fallocate(d, a):
    open(a[-1], "w").close()


do_convert = do_fallocate


def do_apt_get(d, a):
    """apt-get changes nothing here; asked what it would do (-s), it says what the test has it say."""
    if "-s" in a:
        rc, said = _answer(d, "apt-get -s") or (0, "")
        print(said)
        return rc


def do_update_locale(d, a):
    with open(os.path.join(d, "etc", "default", "locale"), "w") as f:
        f.write("\n".join(a) + "\n")


def do_nft(d, a):
    """The tables that are loaded, by family and name: -f loads a file's (not with -c), delete and list take one."""
    f = os.path.join(d, "standin", "nft-tables")
    have = set()
    if os.path.exists(f):
        with open(f) as fh:
            have = set(fh.read().splitlines())
    one = " ".join(a[2:4])
    if "-f" in a and "-c" not in a:
        src = a[a.index("-f") + 1]
        with open(src) if src != "-" else sys.stdin as fh:
            have |= set(re.findall(r"(?m)^table (\S+ \S+) \{", fh.read()))
    elif a[:1] in (["list"], ["delete"]) and one not in have:
        sys.stderr.write("Error: No such file or directory\n")
        return 1
    elif a[:1] == ["delete"]:
        have.discard(one)
    elif a[:1] == ["list"]:
        print(f"table {one} {{\n}}")
    with open(f, "w") as fh:
        fh.write("\n".join(sorted(have)))


def do_sshd(d, a):
    """sshd's own look at its settings is this Mac's sshd's, on the guest's settings; a server is only logged."""
    if "-t" in a or "-T" in a:
        its = [] if "-f" in a else ["-f", os.path.join(d, "etc", "ssh", "sshd_config")]
        r = subprocess.run(["/usr/sbin/sshd", *a, *its], capture_output=True, text=True)
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        return r.returncode


def do_xvfb(d, a):
    """The X server: its lock and its socket, as the account it runs as (nothing keeps running). Ubuntu's takes only a
    socket folder that's root's own, and never makes one itself unless it's root."""
    import socket
    n = a[0].lstrip(":")
    lock, folder = os.path.join(d, "tmp", f".X{n}-lock"), os.path.join(d, "tmp", ".X11-unix")
    with _State(d) as s:
        ok = os.path.isdir(folder) and not os.path.islink(folder) and _owner(d, s, folder) == 0
    if os.path.lexists(lock) or not ok:
        sys.stderr.write(f"(EE) Server is already active for display {n}\n" if ok else "(EE) no listening sockets\n")
        return 1
    with open(lock, "w") as f:
        f.write("      4242\n")
    os.chdir(folder)                # a socket's name has to be short
    if os.path.lexists("X" + n):
        os.unlink("X" + n)
    socket.socket(socket.AF_UNIX).bind("X" + n)
    open(os.path.join(d, "standin", "xvfb-up"), "w").close()


def do_dbus_run_session(d, a):
    """The desktop's session: it says it's ready (what session-init writes), when there's an X server."""
    if not os.path.exists(os.path.join(d, "standin", "xvfb-up")):
        sys.stderr.write("xfce4-session: Cannot open display: .\n")
        return 1
    r = os.path.join(os.environ["XDG_RUNTIME_DIR"], "metacomputer")
    os.makedirs(r, exist_ok=True)
    with open(os.path.join(r, "session-ready"), "w") as f:
        f.write("ready\n")
