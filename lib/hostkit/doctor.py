"""What on this Mac could stand between a controlling Mac's key line and the host agent (docs/hosts.md, "What could
get in the line's way"), as far as it can be told without root: this Mac's sshd settings as its files say them
(/etc/ssh/sshd_config and what it includes; `sshd -T` needs root), and the account's login shell. Read by
`metacomputer host doctor` here and by the agent's hello (host add and host status show it on the controller).

Each finding is {"level", "what"}:
    stop   in the way, or unsafe: sshd runs something else than the line's command (ForceCommand, ChrootDirectory),
           or hands the connecting Mac's variables to the login shell before it (AcceptEnv beyond LANG and LC_*,
           PermitUserEnvironment), or the login shell isn't one the line works with
    check  may be: the same inside a Match block (it wins where it applies), another source of keys
           (AuthorizedKeysCommand, AuthorizedKeysFile), a settings file that can't be read
    note   worth knowing: bash as the login shell, /etc/ssh/sshrc

What it can't see: a Match block's conditions (it says the block), Tailscale SSH (which ignores authorized_keys:
reach this Mac's own sshd), and what the login shell's own startup file prints. Pure reads; nothing is changed."""
import glob
import os
import pwd
import re

SSHD_CONFIG = "/etc/ssh/sshd_config"
POSIX_SHELLS = ("zsh", "bash", "sh", "ksh", "dash")
INCLUDE_DEPTH = 8


def _env_ok(pattern):
    """An AcceptEnv pattern that only takes locale variables (macOS's own: LANG LC_*)."""
    return pattern in ("LANG", "LANGUAGE") or (pattern.startswith("LC_") and "?" not in pattern[:3])


def _entries(path, depth=0):
    """(keyword in lowercase, value, file, line number) for each setting of an sshd settings file, its Includes
    followed in place (relative ones in /etc/ssh, globs sorted); ("unreadable", why, file, 0) for one that can't be
    read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read(1 << 20)
    except OSError as e:
        yield ("unreadable", e.strerror or str(e), path, 0)
        return
    for n, ln in enumerate(text.splitlines(), 1):
        t = ln.strip()
        if not t or t.startswith("#"):
            continue
        m = re.match(r"(\S+?)\s*(?:=\s*|\s+)(.*)$", t) or re.match(r"(\S+)()$", t)
        kw, val = m.group(1).lower(), m.group(2).strip()
        if kw == "include":
            if depth >= INCLUDE_DEPTH:
                yield ("unreadable", "Includes nested too deep", path, n)
                continue
            for pat in val.split():
                pat = pat if pat.startswith("/") else os.path.join(os.path.dirname(SSHD_CONFIG), pat)
                for inc in sorted(glob.glob(pat)):
                    yield from _entries(inc, depth + 1)
            continue
        yield (kw, val, path, n)


def sshd_findings(config=SSHD_CONFIG):
    out, match = [], None

    def add(level, what, where):
        if match is not None and level == "stop":
            level, what = "check", f"{what}, in a Match block ({match}): it applies where that block does"
        out.append({"level": level, "what": f"{what} ({where})"})
    for kw, val, path, n in _entries(config):
        where = f"{path} line {n}" if n else path
        if kw == "unreadable":
            out.append({"level": "check", "what": f"couldn't read {path} ({val}): this check doesn't see what it says"})
        elif kw == "match":
            match = None if val.lower() == "all" else f"{path} line {n}: Match {val[:80]}"
        elif kw == "acceptenv":
            bad = [p for p in val.split() if not _env_ok(p)]
            if bad:
                add("stop", f"sshd takes {' '.join(bad[:6])} from the connecting computer (AcceptEnv): those variables "
                    "reach this account's login shell before the line's command (BASH_ENV for bash; ZDOTDIR or HOME "
                    "for zsh). Keep it to LANG LC_* (macOS's own)", where)
        elif kw == "permituserenvironment" and val.lower() != "no":
            add("stop", f"PermitUserEnvironment {val[:40]}: sshd reads ~/.ssh/environment and environment= options into "
                "the login shell's environment before the line's command. Set it to no", where)
        elif kw == "forcecommand" and val.lower() != "none":
            add("stop", f"ForceCommand {val[:60]}: sshd runs that instead of every key's own command, the line's too, so "
                "the agent never runs and whatever that is gets the key", where)
        elif kw == "chrootdirectory" and val.lower() != "none":
            add("stop", f"ChrootDirectory {val[:60]}: the line's absolute paths aren't there", where)
        elif kw == "authorizedkeyscommand" and val.lower() != "none":
            add("check", f"AuthorizedKeysCommand {val[:60]}: sshd also takes keys from it, and a line it gives for this "
                "key could carry other options", where)
        elif kw == "authorizedkeysfile" and not any(w in (".ssh/authorized_keys", "%h/.ssh/authorized_keys")
                                                     for w in val.split()):
            add("check", f"AuthorizedKeysFile {val[:60]}: sshd reads keys there, not from ~/.ssh/authorized_keys", where)
    if os.path.exists("/etc/ssh/sshrc"):
        out.append({"level": "note", "what": "sshd runs /etc/ssh/sshrc before every command, the line's too (restrict "
                    "keeps only ~/.ssh/rc from running): it must print nothing"})
    return out


def shell_findings(shell=None):
    shell = shell if shell is not None else (pwd.getpwuid(os.getuid()).pw_shell or "")
    base = os.path.basename(shell)
    if base not in POSIX_SHELLS:
        return [{"level": "stop", "what": f"this account's login shell is {shell[:60] or 'none'}: sshd runs the line's "
                 "command through it, and the line needs zsh, bash or sh (chsh -s /bin/zsh)"}]
    if base == "bash":
        return [{"level": "note", "what": "this account's login shell is bash, which reads BASH_ENV before any command: "
                 "sshd must take no variable from the connecting computer but LANG and LC_* (AcceptEnv)"}]
    return []


def findings(config=SSHD_CONFIG, shell=None):
    return sshd_findings(config) + shell_findings(shell)


def shell_name(shell=None):
    shell = shell if shell is not None else (pwd.getpwuid(os.getuid()).pw_shell or "")
    return os.path.basename(shell)[:20]
