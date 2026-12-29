"""What on this Mac could stand between a controlling Mac's key line and the host agent (docs/hosts.md, "What could
get in the line's way"), as sshd itself says it: the effective settings of the sshd that serves the line, from its
own configuration dump (`sshd -T`, with that sshd's own settings files and options, for this connection), and the
account's login shell. Read by `metacomputer host doctor` here and by the agent's hello: host add and host status
refuse a host it finds a "stop" on (lib/hostkit/hosts.py check_agent: REMOVE THE LINE NOW).

The login shell runs before the line's command (sshd hands the line to it), so any variable a shell reads that the
connecting Mac can set is a way in, whatever the line does after: BASH_ENV=$(command) runs in bash before env -i.
So sshd may take no variable from it but the locale ones macOS's own settings take (AcceptEnv LANG LC_*), and none
from ~/.ssh/environment (PermitUserEnvironment no), and run nothing else instead of the line (ForceCommand none,
ChrootDirectory none).

Which sshd, with which settings (serving_sshd): the listener among this process's parents, with every -f and -o of
its own command line, in order (sshd takes the last -f), or an sshd among them whose own command line is readable
(an `sshd -i -f ...` started by launchd): its arguments; or, with neither (an sshd launchd starts for each connection
and whose command line has gone), Remote Login's own job, launchd's com.openssh.sshd, which runs /usr/sbin/sshd -i
with no settings file or option of its own, but only when it's the one launchd job that runs an sshd. Anything else
(parents that can't be read, a command line that can't be read exactly, another sshd job) can't be told: a stop.

What `sshd -T` needs, run as this account (no root): a host key it can read, since the system's are root's only (it
stops with "no hostkeys available" otherwise): a throwaway one, made for the run (-h; it changes nothing checked
here). Every settings file it reads must be readable by this account (macOS's are): one that isn't makes it fail, a
stop. An Include whose folder this account can't list matches nothing for it but may for root: a stop (from its own
-ddd account of what it included). Its Match blocks are evaluated by it, for this connection (-C: this account, the
controller's address and the address and port it reached, from SSH_CONNECTION; 127.0.0.1 and 22 where they aren't
known). One evaluation speaks only for this connection, so any Match block with a criterion other than User and
Group (which are fixed for this account) is a stop, whether it held for this one or not; so is a Match line that can't
be read whole from what sshd says of it (_lines_read).

Each finding is {"level", "what"}:
    stop   in the way, unsafe, or not known: as above, and a login shell other than /bin/zsh, /bin/bash or /bin/sh;
           "unsure" is there too when the check itself couldn't be made (Unknown), so nothing says either way
    check  may be: another source of keys (AuthorizedKeysCommand, an AuthorizedKeysFile elsewhere)
    note   worth knowing: what the login shell reads before the line, which sshd it is, /etc/ssh/sshrc

What it can't see: Tailscale SSH (which ignores authorized_keys: reach this Mac's own sshd), what the login shell's
own startup files print, and settings edited since the listener started (it reads the files as they are now).
Nothing is changed."""
import os
import pwd
import re
import stat
import subprocess
import tempfile

SSHD = "/usr/sbin/sshd"
KEYGEN = "/usr/bin/ssh-keygen"
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
# The login shells the line is taken through, and what each reads before the line's command (so: what sshd may never
# take from the connecting computer).
SHELLS = {
    "/bin/zsh": "ZDOTDIR and HOME (its .zshenv, read for every command), and /etc/zshenv",
    "/bin/bash": "BASH_ENV (its value expanded, $(...) included: no file is needed), SHELLOPTS and BASHOPTS (with PS4: "
                 "code), ENV when it runs as sh, and HOME (~/.bashrc, when it sees sshd started it)",
    "/bin/sh": "what the shell /private/var/select/sh names reads (bash in sh mode unless changed: ENV, SHELLOPTS, "
               "BASHOPTS and PS4)",
}
# sshd's own options (sshd.c's getopt string): those that take a value, and those that don't.
WITH_VALUE, FLAGS = set("CEbcfghkopu"), set("46DGQRTdeiqrtV")


# sshd -T reads the settings files as they are now; a running sshd keeps what it loaded when it started.
RESTART = ("sshd -T reads sshd's settings files as they are now, not what a running sshd loaded when it started: "
           "restart Remote Login after changing sshd's settings (System Settings > General > Sharing > Remote Login, "
           "off and on; or restart the listener), then run host add again")


class Unknown(Exception):
    """What can't be told about the sshd that serves the line: the host isn't taken (a stop)."""


def _parent(pid):
    """(its parent's pid, its command line as ps shows it), or None when ps can't say."""
    try:
        out = subprocess.run(["/bin/ps", "-ww", "-o", "ppid=", "-o", "command=", "-p", str(pid)], capture_output=True,
                             text=True, timeout=5, env=ENV, stdin=subprocess.DEVNULL).stdout.split(None, 1)
    except (OSError, subprocess.SubprocessError):
        return None
    return (int(out[0]), out[1].strip()) if len(out) == 2 and out[0].isdigit() else None


def listener_args(argv):
    """(the sshd program, its settings arguments: every -f and -o, in order) from a listener's command line, as its
    process title shows it (its words joined by spaces); Unknown when that can't be read exactly (a word that isn't one
    of sshd's options or their values: a value with a space in it, which the title can't keep apart)."""
    if not argv or not argv[0].startswith("/") or not os.access(argv[0], os.X_OK):
        raise Unknown(f"the listener's program ({(argv or ['?'])[0][:80]}) isn't one this account can run")
    out, i = [], 1
    while i < len(argv):
        w = argv[i]
        if len(w) < 2 or w[0] != "-" or w == "--":
            raise Unknown(f"the listener's command line can't be read exactly (at {w[:40]!r})")
        j = 1
        while j < len(w):
            ch = w[j]
            if ch in FLAGS:
                j += 1
                continue
            if ch not in WITH_VALUE:
                raise Unknown(f"the listener's command line has an option this check doesn't know (-{ch})")
            if j + 1 < len(w):
                val = w[j + 1:]
            elif i + 1 < len(argv):
                i += 1
                val = argv[i]
            else:
                raise Unknown(f"the listener's -{ch} has no value")
            if ch == "f" and not val.startswith("/"):
                raise Unknown(f"the listener's settings file ({val[:60]}) is relative to a folder this check can't know")
            if ch in "fo":
                out += [f"-{ch}", val]
            break
        i += 1
    return argv[0], out


def launchctl(*args):
    """launchctl ARGS: (exit status, what it printed, what it said on stderr); (1, "", why) when it can't run or
    doesn't end in time."""
    try:
        r = subprocess.run(["/bin/launchctl", *args], capture_output=True, text=True, timeout=10, env=ENV,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.SubprocessError) as e:
        return 1, "", type(e).__name__


# launchctl's own answer for a domain that isn't there (no GUI session for the account, say): the only failure that
# counts as a domain with no jobs. Any other (a time-out, "Operation not permitted") can't say there are none.
NO_DOMAIN = re.compile(r"^Could not find domain for ", re.M)


def _job(text):
    """(program, [arguments]) of a launchd job as launchctl print shows it."""
    prog = (re.search(r"^\tprogram = (.*)$", text, re.M) or [None, ""])[1].strip()
    m = re.search(r"^\targuments = \{\n((?:[^\n]*\n)*?)\t\}", text, re.M)
    return prog, [ln.strip() for ln in (m.group(1) if m else "").splitlines() if ln.strip()]


def sshd_jobs():
    """Every launchd job this account can see (the system's, its GUI session's, its own) that runs an sshd: its
    program or one of its arguments names one (sshd, sshd-keygen-wrapper, sshd-session...). [(domain/label, program,
    arguments)]. Unknown when a domain or a job in it can't be read; only launchctl's own "not found" answers count as
    none: a domain that isn't there (no GUI session, say), or a job gone between the listing and its print."""
    uid, out = os.getuid(), []
    for domain in ("system", f"gui/{uid}", f"user/{uid}"):
        rc, text, err = launchctl("print", domain)
        if rc != 0:
            if domain != "system" and rc == 112 and NO_DOMAIN.search(err):
                continue                             # launchctl: no such domain (no GUI session, say): no jobs there
            raise Unknown(f"launchd's {domain} jobs can't be listed (launchctl print {domain}: "
                          + (err.strip().splitlines() or [f"exit {rc}"])[-1][:120] + "), so whether one runs an sshd "
                          "can't be told")
        m = re.search(r"^\tservices = \{\n((?:[^\n]*\n)*?)\t\}", text, re.M)
        if not m:
            raise Unknown(f"launchd's {domain} jobs can't be read (launchctl print {domain})")
        for ln in m.group(1).split("\n"):
            if not ln.strip():
                continue
            # A job's pid, its last exit status or why it's kept, then its label: all the rest, spaces included.
            listed = re.fullmatch(r"\s*\d+ +\S+(?: *\t| +)(.+)", ln)
            if listed is None:
                raise Unknown(f"launchd's {domain} jobs can't be read (launchctl print {domain}: {ln.strip()[:60]!r})")
            label = listed[1]
            rc, job, err = launchctl("print", f"{domain}/{label}")
            if rc != 0:
                if rc == 113 and re.search(r'^Could not find service "' + re.escape(label) + '" in domain for ', err, re.M):
                    continue        # launchctl: gone since it was listed (short-lived jobs, as Spotlight's mdworker.shared.*)
                raise Unknown(f"launchd's job {domain}/{label} can't be read, so whether it runs an sshd can't be told")
            prog, args = _job(job)
            if any("sshd" in w.lower() for w in [prog, *args]):
                out.append((f"{domain}/{label}", prog, args))
    return out


def remote_login():
    """Remote Login's own sshd, for a connection no listener among this process's parents serves: launchd's
    com.openssh.sshd runs /usr/libexec/sshd-keygen-wrapper, which runs /usr/sbin/sshd -i with no settings file or option
    of its own (macOS's base system, in Recovery, adds -oPamServiceName and -oAppleBaseSystem, which change nothing
    checked here). Taken only when it's the one launchd job that runs an sshd (sshd_jobs): with any other (a custom
    `sshd -i -f ...` job, say), which one served this connection can't be told, and Unknown."""
    jobs = sshd_jobs()
    if jobs != [("system/com.openssh.sshd", "/usr/libexec/sshd-keygen-wrapper", ["sshd-keygen-wrapper"])]:
        raise Unknown("launchd's jobs that run an sshd aren't Remote Login's own alone ("
                      + (", ".join(f"{j[0]}: {' '.join([j[1], *j[2]])[:80]}" for j in jobs[:4]) or "none") + "), so which "
                      "one served this connection, and with which settings, can't be told")
    return SSHD, [], "Remote Login's own sshd (launchd's com.openssh.sshd: /usr/sbin/sshd -i)"


def serving_sshd(under_sshd=True):
    """(program, settings arguments, which one it is) of the sshd that serves this process (module docstring): the
    listener among its parents (its title shows its command line), or an sshd among them whose own command line is
    readable (an `sshd -i -f ...` a launchd job started): those arguments, never another's; with neither, Remote
    Login's own job, when it's launchd's only sshd. UNDER_SSHD false (host doctor, run at a terminal): with no sshd
    among its parents, Remote Login's the same way."""
    pid, seen, sshd_seen = os.getppid(), 0, False
    while pid > 1 and seen < 64:
        seen += 1
        got = _parent(pid)
        if got is None:
            raise Unknown("this process's parents can't be read (ps), so which sshd serves it can't be told")
        ppid, cmd = got
        words = cmd.split()
        if words[:1] == ["sshd:"] and "[listener]" in words:
            prog, args = listener_args(words[1:words.index("[listener]")])
            return prog, args, "its listener: " + " ".join(words[1:words.index("[listener]")])[:200]
        if words and os.path.basename(words[0]) == "sshd":
            prog, args = listener_args(words)            # its own command line, as it is (an inetd-style -i one)
            return prog, args, "its sshd: " + " ".join(words)[:200]
        if words and os.path.basename(words[0].rstrip(":")).startswith("sshd"):
            sshd_seen = True
        pid = ppid
    if pid != 1:
        raise Unknown("this process's parents go on too long to tell which sshd serves it")
    if sshd_seen or not under_sshd:
        return remote_login()
    raise Unknown("no sshd is among this process's parents, so which settings serve the line can't be told")


def _listable(pattern):
    """Whether this account could see every file an Include's PATTERN (absolute, as sshd resolved it) matches: each
    folder on the way exists and can be searched, the last can be listed, and none on the way has a wildcard (one
    that can't be listed would hide matches root sees). A folder that isn't there matches nothing for root either."""
    parts = pattern.split("/")[1:]
    if not pattern.startswith("/") or any(set("*?[") & set(p) for p in parts[:-1]):
        return False
    path = "/"
    for p in parts[:-1]:
        path = os.path.join(path, p)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode):
            return True
    return os.access(path, os.R_OK | os.X_OK)


def _connection(conn):
    """sshd -T's -C for this connection: the controller's address, and the address and port it reached (SSH_CONNECTION:
    "client port server port"), checked to look like addresses; 127.0.0.1 and 22 where they aren't known."""
    words = (conn if conn is not None else os.environ.get("SSH_CONNECTION") or "").split()
    ok = lambda w: bool(w) and len(w) <= 45 and all(c in "0123456789abcdefABCDEF.:" for c in w)  # noqa: E731
    addr = words[0] if len(words) == 4 and ok(words[0]) else "127.0.0.1"
    laddr = words[2] if len(words) == 4 and ok(words[2]) else "127.0.0.1"
    lport = words[3] if len(words) == 4 and words[3].isdigit() else "22"
    return addr, laddr, lport


# sshd says which Match and Include lines it read only in its debug lines (-ddd), whose words change with its version.
# So it's asked about two lines of this check's own as well (dump): a version that says those otherwise can't be read,
# where it would seem to have none.
OWN = "Include {pattern}\nMatch User mcomp-check\n"
CUT = 1020                   # sshd cuts a debug line at this many characters, or one more (its log.c)
# A Match line that every version splits alike: plain words, or whole ones in double quotes, and a comment perhaps.
# Before 9.9 sshd split it by rules of its own (misc.c strdelim); one before 10.0 gives no line's number with it.
ALIKE = re.compile(r"""(?:(?:[^\s"'\\=#][^\s"'\\=]*|"[^"\\]*")(?:[ \t]+|$))*(?:#.*)?""")


def _lines_read(said):
    """The Match and Include lines sshd read, from its debug lines (SAID): ([(line, or None where it gives none,
    criteria) of every Match block], [Include patterns it matched nothing for], [every Include pattern, as sshd
    resolved it]). Unknown when one can't be read to its end, or as this sshd reads it."""
    blocks, missed, included, checked = [], [], [], 0
    for ln in said.split("\n"):
        include = re.match(r"debug2: .* line \d+: (new include|no match for) (.+)", ln)
        match = ln.startswith("debug3: checking syntax for 'Match ")
        if (include or match) and len(ln) >= CUT:
            raise Unknown("sshd's settings have a Match or Include line longer than what sshd -T says of it")
        if include:
            (included if include[1] == "new include" else missed).append(include[2])
        if match:
            m = re.fullmatch(r"debug3: checking syntax for 'Match (.*)'(?: on line (\d+))?", ln)
            if m is None or not (m[2] or ALIKE.fullmatch(_plain(m[1]))):
                raise Unknown(f"a Match line of sshd's settings ({ln[29:109]}) is written in a way that can't be read for "
                              "this version of sshd (names go in it as they are, or whole in double quotes)")
            blocks.append((m[2], m[1]))
        checked += ln.startswith("debug3: checking match for '")
    if checked != len(blocks):
        raise Unknown("sshd -T didn't say how each Match block applies")
    return blocks, missed, included


def dump(program, args, user, conn=None):
    """sshd's own effective settings for a connection to USER (sshd -T -ddd, with ARGS, a throwaway host key and -C):
    ({keyword: [values]}, [Include patterns it matched nothing for], [(line, criteria) of every Match block], [every
    Include pattern, as sshd resolved it]). Unknown when it can't run or its answer can't be read."""
    addr, laddr, lport = _connection(conn)
    td = tempfile.mkdtemp(prefix="mcomp-sshd-T-")

    def ask(args):
        try:
            return subprocess.run([program, "-T", "-ddd", *args, "-h", os.path.join(td, "hk"), "-C",
                                   f"user={user},host={addr},addr={addr},laddr={laddr},lport={lport}"],
                                  capture_output=True, text=True, timeout=30, env=ENV, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as e:
            raise Unknown(f"sshd -T couldn't run as this account ({type(e).__name__})") from None
    try:
        r = subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(td, "hk")], capture_output=True,
                           timeout=30, env=ENV, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            raise Unknown("couldn't make the throwaway host key sshd -T needs (ssh-keygen)")
        nothing = os.path.join(td, "none*")
        with open(os.path.join(td, "own"), "w") as f:
            f.write(OWN.format(pattern=nothing))
        own, r = ask(["-f", os.path.join(td, "own")]), ask(args)
    finally:
        for f in ("hk", "hk.pub", "own"):       # what was made there, then the folder (nothing else is in it)
            try:
                os.remove(os.path.join(td, f))
            except OSError:
                pass
        try:
            os.rmdir(td)
        except OSError:
            pass
    errs = [ln for ln in r.stderr.splitlines() if not ln.startswith("debug")]
    if r.returncode != 0:
        raise Unknown("sshd -T, as this account, didn't give this sshd's settings ("
                      + (errs[-1][:200] if errs else f"exit {r.returncode}") + ")")
    settings = {}
    for ln in r.stdout.splitlines():
        kw, _, val = ln.partition(" ")
        if not re.fullmatch(r"[a-z0-9]+", kw):
            raise Unknown("sshd -T's answer can't be read")
        settings.setdefault(kw, []).append(val.strip())
    blocks, missed, included = _lines_read(own.stderr)
    if not {"port", "permituserenvironment", "forcecommand", "chrootdirectory"} <= set(settings) \
            or "load_server_config: filename" not in r.stderr or [crit for _, crit in blocks] != ["User mcomp-check"] \
            or (missed, included) != ([nothing], [nothing]):
        raise Unknown("sshd -T's answer isn't the one this check reads")
    blocks, missed, included = _lines_read(r.stderr)
    return settings, missed, blocks, included


def _plain(text):
    """TEXT from sshd's debug lines as its settings file has it: sshd writes a backslash twice there, and a byte that
    isn't printable ASCII as a backslash and three octal digits (its vis.c). For reading only: what's shown is sshd's."""
    return os.fsdecode(re.sub(rb"\\(\\|[0-7]{3})", lambda m: b"\\" if m[1] == b"\\" else bytes([int(m[1], 8) & 255]),
                              os.fsencode(text)))


def _words(text):
    """TEXT's words as sshd splits a settings line (misc.c argv_split, which it parses Match lines with): blanks apart,
    what's in single or double quotes kept together and the quotes taken off, a backslash dropped only before a quote,
    another backslash or, outside quotes, a space, and nothing from an unquoted word that starts with # on (a comment).
    Unknown when a quote isn't closed (sshd refuses such a line)."""
    words, cur, quote, i = [], None, "", 0
    while i < len(text):
        ch, nxt = text[i], text[i + 1:i + 2]
        if cur is None:
            if ch in " \t":
                i += 1
                continue
            if ch == "#":
                break                                # a comment, to the end of the line
            cur = []
        if ch == "\\" and nxt and (nxt in "'\"\\" or (nxt == " " and not quote)):
            cur.append(nxt)
            i += 1
        elif not quote and ch in " \t":
            words.append("".join(cur))
            cur = None
        elif not quote and ch in "'\"":
            quote = ch
        elif ch == quote:
            quote = ""
        else:
            cur.append(ch)
        i += 1
    if quote:
        raise Unknown("a Match line of sshd's settings has a quote that isn't closed")
    if cur is not None:
        words.append("".join(cur))
    return words


def _keywords(criteria):
    """The criteria's names in a Match line (as sshd printed it: names, then values, or NAME=VALUE), read as sshd reads
    them (_words: an inline comment isn't criteria)."""
    words = _words(_plain(criteria))
    names, i = [], 0
    while i < len(words):
        k, given, _ = words[i].lower().partition("=")
        names.append(k)
        i += 1 if given or k == "all" else 2
    return names


def _env_ok(pattern):
    """An AcceptEnv value within macOS's own (LANG LC_*): every name it takes is LANG or starts with LC_."""
    return pattern == "LANG" or pattern.startswith("LC_")


def sshd_findings(program=None, args=None, user=None, conn=None, under_sshd=True):
    """The findings on the sshd that serves the line (serving_sshd), or on PROGRAM with ARGS."""
    user = user or pwd.getpwuid(os.getuid()).pw_name
    out = []
    try:
        if program is None:
            program, args, which = serving_sshd(under_sshd)
        else:
            which = f"{program} {' '.join(args or [])}"[:200]
        settings, missed, blocks, included = dump(program, args or [], user, conn)
        blocks = [(line, crit, set(_keywords(crit))) for line, crit in blocks]
    except Unknown as e:
        return [{"level": "stop", "what": f"{e}: the host isn't taken", "unsure": True}]
    out.append({"level": "note", "what": f"the sshd serving the line: {which}; its settings as sshd -T gives them"})
    out.append({"level": "note", "what": RESTART})

    def stop(what):
        out.append({"level": "stop", "what": what})
    bad = [name for line in settings.get("acceptenv", []) for name in line.split() if not _env_ok(name)]
    if bad:
        stop(f"sshd takes {' '.join(bad[:6])} from the connecting computer (AcceptEnv): a variable it takes reaches "
             "this account's login shell before the line's command (BASH_ENV=$(...) for bash; ZDOTDIR or HOME for "
             "zsh). It must be LANG LC_* at most (macOS's own)")
    for kw, safe, why in (("permituserenvironment", "no", "sshd reads ~/.ssh/environment and environment= options into "
                           "the login shell's environment before the line's command. It must be no (sshd's default)"),
                          ("forcecommand", "none", "sshd runs that instead of every key's own command, the line's too, "
                           "so the agent doesn't run and whatever that is gets the key"),
                          ("chrootdirectory", "none", "the line's absolute paths aren't there")):
        vals = settings.get(kw, [])
        if vals != [safe]:
            stop(f"{kw} {' '.join(vals)[:60]}: {why}")
    if settings.get("usedns", ["no"]) != ["no"]:
        stop(f"UseDNS {' '.join(settings['usedns'])[:20]}: sshd may match the controller by the name its address resolves "
             "to, not by the address this check used, so what it gives that connection can't be told from here. It "
             "must be no (sshd's default)")
    for pattern in included:
        # A wildcard in a folder's name: this account sees the folders it can list, root's sshd every one, and sshd
        # says nothing when some matched (only when none did), so what root reads there can't be told.
        if any(set("*?[") & set(part) for part in pattern.split("/")[:-1]):
            stop(f"Include {pattern[:120]} has a wildcard in a folder's name: folders this account can't list may hold "
                 "files root's sshd reads, which can't be checked")
    for pattern in missed:
        if not _listable(_plain(pattern)):
            stop(f"Include {pattern[:120]} matches nothing this account can see, but may match what root sees: "
                 "what it says can't be checked")
    for line, crit, names in blocks:
        # One -C evaluation speaks only for this connection: a block by address, host, port or anything else but User
        # and Group (fixed for this account, so sshd evaluated them exactly) makes the answer depend on the connection,
        # whether it held for this one (it may hide what another gets) or not (another may get what it sets).
        if names - {"user", "group", "all"}:
            at = f"line {line}: " if line else ""
            stop(f"a Match block ({at}Match {crit[:80]}) depends on the connection (criteria other than User "
                 "and Group): what another connection to this account gets can't be told from this one, so a host "
                 "with one isn't taken (docs/hosts.md)")
    if settings.get("authorizedkeyscommand", ["none"]) != ["none"]:
        out.append({"level": "check", "what": f"AuthorizedKeysCommand {settings['authorizedkeyscommand'][0][:60]}: "
                    "sshd also takes keys from it, and a line it gives for this key could carry other options"})
    akf = " ".join(settings.get("authorizedkeysfile", [])).split()
    if not any(w in (".ssh/authorized_keys", "%h/.ssh/authorized_keys") for w in akf):
        out.append({"level": "check", "what": f"AuthorizedKeysFile {' '.join(akf)[:60]}: sshd reads keys there, not "
                    "from ~/.ssh/authorized_keys"})
    if os.path.exists("/etc/ssh/sshrc"):
        out.append({"level": "note", "what": "sshd runs /etc/ssh/sshrc before every command, the line's too (restrict "
                    "keeps only ~/.ssh/rc from running): it must print nothing"})
    return out


def shell_findings(shell=None):
    shell = shell if shell is not None else (pwd.getpwuid(os.getuid()).pw_shell or "")
    if shell not in SHELLS:
        return [{"level": "stop", "what": f"this account's login shell is {shell[:60] or 'none'}: sshd runs the line's "
                 "command through it, and the line is taken only through /bin/zsh, /bin/bash or /bin/sh "
                 "(chsh -s /bin/zsh)"}]
    return [{"level": "note", "what": f"this account's login shell is {shell}, which reads before the line's command: "
             f"{SHELLS[shell]}. None of them may come from the connecting computer (AcceptEnv no wider than LANG LC_*, "
             "PermitUserEnvironment no)"}]


def findings(under_sshd=True, shell=None):
    found = sshd_findings(under_sshd=under_sshd) + shell_findings(shell)
    return sorted(found, key=lambda f: {"stop": 0, "check": 1}.get(f["level"], 2))


def shell_name(shell=None):
    shell = shell if shell is not None else (pwd.getpwuid(os.getuid()).pw_shell or "")
    return os.path.basename(shell)[:20]
