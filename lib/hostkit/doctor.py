"""What on this Mac could stand between a controlling Mac's key line and the host agent (docs/hosts.md, "What could
get in the line's way"), as far as it can be told without root: the settings of the sshd that serves the line (the
system's, /etc/ssh/sshd_config, or the one its listener was started with: sshd_config_in_use), every file they
include, and the account's login shell. Read by `metacomputer host doctor` here and by the agent's hello: host add
and host status refuse a host it finds a "stop" on (lib/hostkit/hosts.py check_agent: REMOVE THE LINE NOW).

The login shell runs before the line's command (sshd hands the line to it), so any variable a shell reads that the
connecting Mac can set is a way in, whatever the line does after: BASH_ENV=$(command) runs in bash before env -i.
So sshd may take no variable from it but the locale ones macOS's own settings take (AcceptEnv LANG LC_*), and
none from ~/.ssh/environment (PermitUserEnvironment no), in every Match block that could apply to this account too.

Each finding is {"level", "what"}:
    stop   in the way, or unsafe: AcceptEnv wider than LANG LC_*, PermitUserEnvironment that isn't no, a
           ForceCommand or ChrootDirectory, globally or in a Match block that could apply to this account (its User
           and Group criteria are checked; any other one could hold, so it counts), a settings file that can't be
           read, a login shell other than /bin/zsh, /bin/bash or /bin/sh
    check  may be: another source of keys (AuthorizedKeysCommand, AuthorizedKeysFile elsewhere)
    note   worth knowing: what the login shell reads before the line, /etc/ssh/sshrc

What it can't see: Tailscale SSH (which ignores authorized_keys: reach this Mac's own sshd), what the login shell's
own startup files print, and an sshd started with another settings file whose command line this account can't read.
Pure reads; nothing is changed."""
import fnmatch
import glob
import grp
import os
import pwd
import re
import subprocess

SSHD_CONFIG = "/etc/ssh/sshd_config"
INCLUDE_DEPTH = 8
# The login shells the line is taken through, and what each reads before the line's command (so: what sshd may never
# take from the connecting computer).
SHELLS = {
    "/bin/zsh": "ZDOTDIR and HOME (its .zshenv, read for every command), and /etc/zshenv",
    "/bin/bash": "BASH_ENV (its value expanded, $(...) included: no file is needed), SHELLOPTS and BASHOPTS (with PS4: "
                 "code), ENV when it runs as sh, and HOME (~/.bashrc, when it sees sshd started it)",
    "/bin/sh": "what the shell /private/var/select/sh names reads (bash in sh mode unless changed: ENV, SHELLOPTS, "
               "BASHOPTS and PS4)",
}


def _env_ok(pattern):
    """An AcceptEnv pattern within macOS's own (LANG LC_*): every name it takes is LANG or starts with LC_."""
    return pattern == "LANG" or pattern.startswith("LC_")


def _account():
    pw = pwd.getpwuid(os.getuid())
    names = set()
    try:
        gids = os.getgrouplist(pw.pw_name, pw.pw_gid)
    except OSError:
        gids = [pw.pw_gid]
    for g in gids:
        try:
            names.add(grp.getgrgid(g).gr_name)
        except KeyError:
            pass
    return pw.pw_name, names


def _plist_match(plist, values):
    """sshd's pattern-list match: a pattern of the comma-separated list matches one of VALUES (shell-style, * and ?),
    and no negated one (!pattern) does."""
    hit = False
    for p in plist.split(","):
        neg = p.startswith("!")
        p = p[1:] if neg else p
        if p and any(fnmatch.fnmatchcase(v, p) for v in values):
            if neg:
                return False
            hit = True
    return hit


def could_apply(criteria, user, groups):
    """Whether a Match block (its criteria, the words after Match) could apply to a connection to this account: its
    User and Group criteria are checked against it; any other (Address, Host, LocalAddress, LocalPort, RDomain, ...)
    could hold for some connection, so it counts. All criteria must hold, as sshd has it."""
    words = criteria.split()
    i = 0
    while i < len(words):
        k = words[i].lower()
        if k == "all":
            i += 1
            continue
        if i + 1 >= len(words):
            return True                      # one it can't read counts
        v = words[i + 1]
        if (k == "user" and not _plist_match(v, [user])) or (k == "group" and not _plist_match(v, sorted(groups))):
            return False
        i += 2
    return True


def _lines(text):
    for n, ln in enumerate(text.splitlines(), 1):
        t = ln.strip()
        if not t or t.startswith("#"):
            continue
        m = re.match(r"(\S+?)\s*(?:=\s*|\s+)(.*)$", t) or re.match(r"(\S+)()$", t)
        yield n, m.group(1).lower(), m.group(2).strip()


def sshd_findings(config=None, account=None):
    """The findings on the settings file CONFIG (sshd_config_in_use() when None) and what it includes, in place
    (relative Includes in /etc/ssh, globs sorted). A Match block inside an included file ends with it (sshd may keep
    it longer: then what follows counts as applying everywhere, which is stricter)."""
    config = config or sshd_config_in_use()
    user, groups = account or _account()
    out = []

    def add(level, what, where, block):
        if block is not None:
            what = f"{what}, in a Match block that could apply to this account ({block[0]})"
        out.append({"level": level, "what": f"{what} ({where})"})

    def judge(kw, val, where, block):
        if block is not None and not block[1]:
            return                           # a Match block that can't apply to this account
        if kw == "acceptenv":
            bad = [p for p in val.split() if not _env_ok(p)]
            if bad:
                add("stop", f"sshd takes {' '.join(bad[:6])} from the connecting computer (AcceptEnv): a variable it "
                    "takes reaches this account's login shell before the line's command (BASH_ENV=$(...) for bash; "
                    "ZDOTDIR or HOME for zsh). It must be LANG LC_* at most (macOS's own)", where, block)
        elif kw == "permituserenvironment" and val.lower() != "no":
            add("stop", f"PermitUserEnvironment {val[:40]}: sshd reads ~/.ssh/environment and environment= options into "
                "the login shell's environment before the line's command. It must be no (sshd's default)", where, block)
        elif kw == "forcecommand" and val.lower() != "none":
            add("stop", f"ForceCommand {val[:60]}: sshd runs that instead of every key's own command, the line's too, so "
                "the agent doesn't run and whatever that is gets the key", where, block)
        elif kw == "chrootdirectory" and val.lower() != "none":
            add("stop", f"ChrootDirectory {val[:60]}: the line's absolute paths aren't there", where, block)
        elif kw == "authorizedkeyscommand" and val.lower() != "none":
            add("check", f"AuthorizedKeysCommand {val[:60]}: sshd also takes keys from it, and a line it gives for this "
                "key could carry other options", where, block)
        elif kw == "authorizedkeysfile" and not any(w in (".ssh/authorized_keys", "%h/.ssh/authorized_keys")
                                                     for w in val.split()):
            add("check", f"AuthorizedKeysFile {val[:60]}: sshd reads keys there, not from ~/.ssh/authorized_keys",
                where, block)

    def scan(path, block, depth):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read(1 << 20)
        except OSError as e:
            out.append({"level": "stop", "what": f"couldn't read {path} ({e.strerror or e}): what it says can't be "
                        "checked, so the host isn't taken"})
            return
        for n, kw, val in _lines(text):
            where = f"{path} line {n}"
            if kw == "include":
                if depth >= INCLUDE_DEPTH:
                    out.append({"level": "stop", "what": f"Includes nested too deep to check ({where})"})
                    continue
                for pat in val.split():
                    pat = pat if pat.startswith("/") else os.path.join(os.path.dirname(SSHD_CONFIG), pat)
                    for inc in sorted(glob.glob(pat)):
                        scan(inc, block, depth + 1)
            elif kw == "match":
                block = None if val.lower() == "all" else (f"{where}: Match {val[:80]}", could_apply(val, user, groups))
            else:
                judge(kw, val, where, block)
    scan(config, None, 0)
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


def sshd_config_in_use():
    """The settings file of the sshd that runs this process: the -f its listener was started with, when one of this
    process's ancestors shows it (an sshd started by hand, or by a test), else the system's (Remote Login's sshd, which
    launchd starts without one). One that can't be told (a relative -f) is a path that can't be read: a stop."""
    pid, seen = os.getppid(), set()
    while pid > 1 and pid not in seen and len(seen) < 32:
        seen.add(pid)
        try:
            out = subprocess.run(["/bin/ps", "-ww", "-o", "ppid=", "-o", "command=", "-p", str(pid)], capture_output=True,
                                 text=True, timeout=5, env={"PATH": "/usr/bin:/bin"}).stdout.split(None, 1)
        except (OSError, subprocess.SubprocessError):
            break
        if len(out) != 2 or not out[0].isdigit():
            break
        words = out[1].split()
        if words and os.path.basename(words[0].rstrip(":")).startswith("sshd"):
            for i, w in enumerate(words):
                if w == "-f" and i + 1 < len(words):
                    return words[i + 1] if words[i + 1].startswith("/") else "(a relative -f: " + words[i + 1][:60] + ")"
                if w.startswith("-f") and len(w) > 2:
                    return w[2:] if w[2:].startswith("/") else "(a relative -f: " + w[2:62] + ")"
        pid = int(out[0])
    return SSHD_CONFIG


def findings(config=None, shell=None):
    found = sshd_findings(config) + shell_findings(shell)
    return sorted(found, key=lambda f: {"stop": 0, "check": 1}.get(f["level"], 2))


def shell_name(shell=None):
    shell = shell if shell is not None else (pwd.getpwuid(os.getuid()).pw_shell or "")
    return os.path.basename(shell)[:20]
