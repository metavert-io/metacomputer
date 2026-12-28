#!/usr/bin/env python3
"""The Mac hosts this Mac controls (docs/hosts.md): `metacomputer host add|list|status|remove`, and the one way this
Mac reaches a host's agent.

    hosts.py add NAME --ssh ACCOUNT@ADDRESS [--port N] [--checkout DIR] [--python PATH] [--fingerprint SHA256:...]
    hosts.py list [--json] | status NAME [--json] | remove NAME
    hosts.py made-by NAME             the provider that made host NAME for this Mac (its HOST_PROVIDER; before its
                                      settings exist, or when they can't be read, its record's), or nothing
    hosts.py doctor [--json]          on a host: what could stand in a controller's key line's way there

A host a provider made for this Mac (`vm create --on PLACE --os OS` where the place's manifest says its computers of
that OS are VMs on a Mac host it makes: lib/cloud/manifests.py mac_host_os) is one like any other here, with one more
setting, HOST_PROVIDER (that provider's name), written by its own code (providers/<name>/); its life there (ending it
once this Mac's last VM on it is deleted) is that provider's, so `host remove` hands it on (bin/metacomputer).

A host is a place (`vm create NAME --on HOST`): its settings are config/hosts/NAME.env (0600; this Mac's, never
committed), its keys ~/.ssh/metacomputer@hosts/NAME/ (0700): this Mac's own key for it (`controller`, made here, its
private half never leaves this Mac) and the host's pinned host key (known_hosts, under the name mchost-NAME).

`add` makes the key and prints the one line the host's owner adds to that account's authorized_keys there:
`command="/usr/bin/env -i ... PYTHON -I -E -B CHECKOUT/lib/hostkit/agent.py --controller ID",restrict KEY`
(words.key_line): the key may run only the host agent, started with a clean environment, with no terminal and no
forwarding of any kind. CHECKOUT is the host's metacomputer checkout (--checkout; /Users/ACCOUNT/metacomputer unless
given), PYTHON its Python 3.9+ (--python; Homebrew's unless given), both absolute paths. Then it pins the host's key on first contact: its fingerprint is shown
for you to confirm at your own terminal (or given with --fingerprint, read on the host itself: `ssh-keygen -lf
/etc/ssh/ssh_host_ed25519_key.pub` there), never taken on trust. Then it checks the line works (the agent's hello).
Run it again after the host's owner has added the line: it goes on from where it is.

Every connection to a host: no ssh config file (-F /dev/null), only this key, only the pinned host key, nothing
forwarded, the request as the agent's protocol words (lib/hostkit/words.py) and nothing else."""
import argparse
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.dirname(HERE)
LAB = os.path.dirname(LIB)
sys.path.insert(0, LIB)
from hostkit import words as W  # noqa: E402

HOSTS_DIR = os.path.join(LAB, "config", "hosts")
# A provider-made host's record (its own code writes it: RECORDS_DIR/NAME/remote.json, with the provider's name in
# "provider"), there from before the host's settings are written (a setup under way, or one cut off) until it's ended.
RECORDS_DIR = os.path.join(LAB, ".run-hosts")
SSH = "/usr/bin/ssh"
KEYS = ("HOST_SSH", "HOST_PORT", "HOST_CONTROLLER", "HOST_PYTHON", "HOST_CHECKOUT")
# A setting only a host a provider made has: that provider's registered name (lib/cloud/registry.py), never another word.
OPTIONAL = ("HOST_PROVIDER",)
PROVIDER_WORD = re.compile(r"[a-z][a-z0-9_]{0,40}")
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
ALIAS_PREFIX = "mchost-"


class Refused(ValueError):
    """What can't be done with a host, in words."""


def say(*lines):
    for ln in lines:
        print(ln)


# --- a host's settings and keys --------------------------------------------------------------------------------------
def home():
    return os.environ.get("HOME") or os.path.expanduser("~")


def keys_root():
    return os.path.join(home(), ".ssh", "metacomputer@hosts")


def key_dir(name):
    return os.path.join(keys_root(), check_name(name))


def check_name(name):
    if not isinstance(name, str) or not W.HOST_NAME.fullmatch(name):
        raise Refused(f"{W.shown(name, 30)!r} isn't a host's name (a letter, then up to 23 lowercase letters, digits "
                      "and dashes)")
    return name


def check_address(addr):
    """An IPv4 or IPv6 address or a DNS name, nothing else (no user@, no port, nothing option-like; no scoped or
    link-local address, as lib/cloud/transport.py check_host: a %zone is an interface of this Mac's, and a link-local
    address is whoever answers on that link). This Mac's own loopback is taken (this Mac as its own host)."""
    if not isinstance(addr, str) or not addr or addr.startswith("-") or len(addr) > 253:
        raise Refused("the host's address: an IP address or a DNS name")
    if "%" in addr:
        raise Refused(f"{W.shown(addr, 60)!r} is a scoped address (%zone): give the host's own address or a DNS name")
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        from cloud import transport
        if not transport.HOST_NAME.fullmatch(addr) or addr.replace(".", "").isdigit():
            raise Refused(f"{W.shown(addr, 60)!r} isn't an IP address or a DNS name") from None
        return addr
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise Refused(f"{addr} isn't a computer's own address (unspecified, multicast or link-local)")
    return str(ip)


def host_file(name):
    return os.path.join(HOSTS_DIR, check_name(name) + ".env")


def read_host(name):
    """{HOST_SSH, HOST_PORT, HOST_CONTROLLER, HOST_PYTHON, HOST_CHECKOUT, account, address, port} of host NAME, from
    its settings file,
    every line checked (a comment, or KEY=VALUE of a key it has); Refused when it isn't there or isn't that."""
    p = host_file(name)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise Refused(f"there's no host called {name} (metacomputer host list; metacomputer host add {name} --ssh "
                      "ACCOUNT@ADDRESS adds one)") from None
    with os.fdopen(fd) as f:
        text = f.read(8192)
    out = {}
    for ln in text.splitlines():
        if not ln.strip() or ln.startswith("#"):
            continue
        k, eq, v = ln.partition("=")
        if not eq or k not in KEYS + OPTIONAL or k in out:
            raise Refused(f"config/hosts/{name}.env: {W.shown(ln, 60)!r} isn't one of its settings")
        out[k] = v
    if set(out) - set(OPTIONAL) != set(KEYS):
        raise Refused(f"config/hosts/{name}.env doesn't have every setting ({', '.join(KEYS)})")
    if "HOST_PROVIDER" in out:
        from cloud import registry
        if not PROVIDER_WORD.fullmatch(out["HOST_PROVIDER"]) or out["HOST_PROVIDER"] not in registry.PROVIDERS:
            raise Refused(f"config/hosts/{name}.env: HOST_PROVIDER isn't a provider's name")
    acct, at, addr = out["HOST_SSH"].partition("@")
    if not at or not W.ACCOUNT.fullmatch(acct):
        raise Refused(f"config/hosts/{name}.env: HOST_SSH is ACCOUNT@ADDRESS")
    out.update(account=acct, address=check_address(addr), name=name)
    if not out["HOST_PORT"].isdigit() or not 1 <= int(out["HOST_PORT"]) <= 65535:
        raise Refused(f"config/hosts/{name}.env: HOST_PORT is a port")
    out["port"] = int(out["HOST_PORT"])
    try:
        W.agent_argv(out["HOST_PYTHON"], out["HOST_CHECKOUT"], out["HOST_CONTROLLER"])
    except W.Refused as e:
        raise Refused(f"config/hosts/{name}.env: HOST_CONTROLLER, HOST_PYTHON or HOST_CHECKOUT isn't one ({e})") from None
    if "HOST_PROVIDER" not in out:
        # A `host add` run again on a host a provider made used to drop this line: its record still names the provider
        # (for the same controller id: your own host under a name one had before isn't that provider's).
        p = record_provider(name, out["HOST_CONTROLLER"])
        if p:
            out["HOST_PROVIDER"] = p
    return out


def write_host(name, values):
    os.makedirs(HOSTS_DIR, mode=0o700, exist_ok=True)
    body = ["# metacomputer: a Mac host this Mac controls (metacomputer host add; docs/hosts.md). Plain KEY=value lines.",
            *(f"{k}={values[k]}" for k in KEYS + OPTIONAL if k in values)]
    fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=HOSTS_DIR)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(body) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, host_file(name))


def hosts():
    """The hosts this checkout has settings for: {name: settings}, each read strictly (one that doesn't read is left
    out of this dict and said by `host list`)."""
    out = {}
    try:
        files = sorted(os.listdir(HOSTS_DIR))
    except FileNotFoundError:
        return out
    for f in files:
        if f.endswith(".env") and W.HOST_NAME.fullmatch(f[:-4]):
            try:
                out[f[:-4]] = read_host(f[:-4])
            except Refused:
                pass
    return out


def names():
    """The hosts' names (the places they are), whether or not each one's settings read."""
    try:
        return sorted(f[:-4] for f in os.listdir(HOSTS_DIR) if f.endswith(".env") and W.HOST_NAME.fullmatch(f[:-4]))
    except FileNotFoundError:
        return []


def own_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise Refused(f"{path} isn't a folder of this account's own")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(path, 0o700)
    return path


def public_key(path):
    with open(path) as f:
        parts = f.read(4096).split()
    k = " ".join(parts[:2])
    if not W.KEY.fullmatch(k):
        raise Refused(f"{path} isn't an ed25519 public key")
    return k


def make_key(path, comment):
    """An ed25519 key at PATH (PATH.pub beside it), made once."""
    if os.path.exists(path):
        return
    own_dir(os.path.dirname(path))
    subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", path], check=True,
                   stdin=subprocess.DEVNULL)


def known_hosts(name):
    return os.path.join(key_dir(name), "known_hosts")


def pinned(name):
    """The host's pinned key ("ssh-ed25519 AAAA...") or None."""
    try:
        with open(known_hosts(name)) as f:
            for ln in f:
                p = ln.split()
                if len(p) >= 3 and p[0] == ALIAS_PREFIX + name and W.KEY.fullmatch(f"{p[1]} {p[2]}"):
                    return f"{p[1]} {p[2]}"
    except OSError:
        pass
    return None


def fingerprint(key):
    r = subprocess.run(["/usr/bin/ssh-keygen", "-lf", "-"], input=key + "\n", capture_output=True, text=True, timeout=10)
    m = FINGERPRINT.search(r.stdout or "")
    if r.returncode != 0 or not m:
        raise Refused("couldn't read the host key's fingerprint")
    return m.group()


# --- reaching a host's agent -----------------------------------------------------------------------------------------
# host add's and host status's hello: the probe variable (an sshd that takes it takes BASH_ENV and the like too) and
# ssh's "Authenticated to" line (this Mac's key got in, so what answered ran with it).
CHECK_OPTS = (f"-oSetEnv={W.ENV_PROBE}=1", "-oLogLevel=VERBOSE")
GOT_IN = "Authenticated to "
SSH_LINES = (GOT_IN, "Transferred: ", "Bytes per second")       # ssh's own, at that LogLevel, when all goes well
CHECK_S = 60                                                   # that hello's whole time
AGENT_SAYS = "metacomputer host: "                             # how the agent starts whatever it says on stderr


def ssh_argv(h, line, program=None, extra=()):
    """The ssh command that sends request LINE (mchost/1 ...) to host H's agent: 16 words at most after the program (the
    vault pins a tunnel's words: at most 16), each one the vault takes (letters, digits and ._:/@=+_-). EXTRA: options
    of host add's check (CHECK_OPTS), never in the vault's words."""
    W.parse(line)
    return [program or SSH, "-F/dev/null", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            f"-oIdentityFile={os.path.join(key_dir(h['name']), 'controller')}",
            f"-oUserKnownHostsFile={known_hosts(h['name'])}", "-oGlobalKnownHostsFile=/dev/null",
            "-oStrictHostKeyChecking=yes", f"-oHostKeyAlias={ALIAS_PREFIX}{h['name']}", "-oConnectTimeout=15",
            "-oServerAliveInterval=15", "-oClearAllForwardings=yes", *extra, f"-p{h['port']}",
            f"{h['account']}@{h['address']}", *line.split(" ")]


def ask(h, op, *words, stdin=None, timeout=120, stream=None, extra=()):
    """Send one request to host H's agent: (exit status, its JSON answer or None, what it said on stderr). STREAM: a
    binary file its stderr goes to as it comes, escaped (lib/termsafe.py), for a request that takes a while."""
    rc, out, err = run_request(h, op, *words, stdin=stdin, timeout=timeout, stream=stream, extra=extra)
    try:
        ans = json.loads(out.decode("utf-8").strip().splitlines()[-1]) if out.strip() else None
    except (UnicodeDecodeError, ValueError, IndexError):
        ans = None
    return rc, ans if isinstance(ans, dict) else None, err


class TimedOut(Refused):
    """A request that didn't end within its time: its ssh was stopped. OUT and ERR: what it had said by then."""

    def __init__(self, msg, out=b"", err=""):
        super().__init__(msg)
        self.out, self.err = out, err


MAX_ANSWER = 1 << 20                    # bytes of an agent's answer (stdout) kept, at most


def run_request(h, op, *words, stdin=None, timeout=120, stream=None, extra=()):
    """The ssh of one request to host H's agent: (exit status, its stdout, its stderr). One deadline, TIMEOUT seconds,
    for all of it (its stdin written as ssh takes it, its answer, its exit), whether its stderr is streamed (STREAM:
    a binary file it goes to as it comes, escaped) or not: past it, ssh is stopped (SIGKILL) and TimedOut is raised,
    in words (why()). An ssh that goes away before it has taken its stdin ends the writing, not the request: its exit
    status and what it said tell why."""
    import selectors
    import termsafe
    if pinned(h["name"]) is None:
        raise Refused(f"the host {h['name']}'s key isn't pinned yet: metacomputer host add {h['name']} --ssh "
                      f"{h['HOST_SSH']} pins it")
    if not os.path.isfile(os.path.join(key_dir(h["name"]), "controller")):
        raise Refused(f"this Mac has no key for the host {h['name']} (deleted when its line wasn't safe: REMOVE THE LINE "
                      f"NOW). {without_key(h, computers_seen(h['name']))}")
    argv = ssh_argv(h, W.command(op, *words), extra=extra)
    env = {k: v for k, v in os.environ.items() if k in ("HOME", "USER", "LOGNAME", "PATH", "TMPDIR", "LANG")}
    deadline = time.monotonic() + timeout
    p = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, start_new_session=True)
    sel = selectors.DefaultSelector()
    pending = memoryview(stdin) if stdin is not None else None
    if pending is not None:
        os.set_blocking(p.stdin.fileno(), False)
        sel.register(p.stdin, selectors.EVENT_WRITE)
    sel.register(p.stdout, selectors.EVENT_READ)
    sel.register(p.stderr, selectors.EVENT_READ)
    out, err, line = bytearray(), [], b""

    def said(chunk, last=False):
        nonlocal line
        whole = (line + chunk).split(b"\n")
        line = whole.pop()                       # a line not ended yet: kept for the next chunk, or the last
        if last and line:
            whole, line = whole + [line], b""
        for ln in whole:
            t = ln.decode("utf-8", "replace") + "\n"
            err.append(t)
            if len(err) > 40:           # the last ones, and ssh's own word that the key got in, whatever came after it
                del err[1 if err[0].startswith(GOT_IN) else 0]
            if stream is not None:
                try:
                    stream.write(termsafe.escape_for_terminal(t).encode())
                    stream.flush()
                except OSError:
                    pass

    def stop(why_now):
        try:
            p.kill()
        except OSError:
            pass
        p.wait()
        for f in (p.stdin, p.stdout, p.stderr):
            try:
                if f:
                    f.close()
            except OSError:
                pass
        said(b"", last=True)
        e = "".join(err)
        raise TimedOut(f"{why_now}: its ssh was stopped" + (f" ({why(255, e, h['name'])})" if e.strip() else ""),
                       bytes(out), e)
    try:
        reading = 2
        while reading:
            left = deadline - time.monotonic()
            if left <= 0:
                stop(f"the host {h['name']} didn't answer {op} within {timeout:g} s")
            for key, _ in sel.select(min(left, 1.0)):
                f = key.fileobj
                if f is p.stdin:
                    try:
                        n = os.write(f.fileno(), pending[:65536])
                        pending = pending[n:]
                    except BlockingIOError:
                        continue
                    except (BrokenPipeError, ConnectionResetError):
                        pending = pending[:0]
                    if not len(pending):
                        sel.unregister(f)
                        try:
                            f.close()
                        except OSError:
                            pass
                    continue
                chunk = os.read(f.fileno(), 65536)
                if not chunk:
                    sel.unregister(f)
                    reading -= 1
                elif f is p.stdout:
                    out += chunk[:max(0, MAX_ANSWER - len(out))]
                else:
                    said(chunk)
        try:
            rc = p.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            stop(f"the host {h['name']}'s ssh didn't end within {timeout:g} s ({op})")
    finally:
        sel.close()
    said(b"", last=True)
    for f in (p.stdout, p.stderr):
        f.close()
    return rc, bytes(out), "".join(err)


def why(rc, err, name):
    """What a failed request means, in words: the host's own line when its agent refused, else what ssh says."""
    lines = [ln for ln in err.splitlines() if ln.strip()]
    mine = [ln[len("metacomputer host: "):] for ln in lines if ln.startswith("metacomputer host: ")]
    if mine:
        import termsafe
        return termsafe.escape_for_terminal(mine[-1][:400])
    if rc == 255 and any("Permission denied" in ln for ln in lines):
        return (f"the host {name} doesn't take this Mac's key yet: its owner adds the line `metacomputer host add "
                f"{name}` printed to that account's ~/.ssh/authorized_keys")
    if rc == 255 and any("Host key verification failed" in ln or "REMOTE HOST IDENTIFICATION" in ln for ln in lines):
        return (f"the host {name} answered with another host key than the one pinned: nothing was sent. If it was set up "
                f"again, metacomputer host remove {name}, then host add again (and check its fingerprint)")
    if rc == 255:
        import termsafe
        return f"couldn't reach the host {name} over SSH ({termsafe.escape_for_terminal((lines or ['no answer'])[-1][:200])})"
    return f"the host {name}'s agent failed (exit {rc})"


# The request, in what something that isn't the agent says: a shell that took it for a program to run ("no such file or
# directory: mchost/1"), or a program for one other thing ("unrecognized command 'mchost/1 hello'").
REQUEST = re.compile(r"(?<![A-Za-z0-9/._-])" + re.escape(W.PROTOCOL) + r"(?![A-Za-z0-9])")
AN_AGENT = re.compile(re.escape(W.PROTOCOL.partition("/")[0]) + r"/[0-9]{1,4}")      # any version's protocol


def check_agent(h):
    """What answers this Mac's key on host H, and what that means here: {"verdict", "why": words, "answer": hello's}. The
    whole table is in docs/hosts.md, and tests/test_hosts.py checks each row of it. The verdicts:

        ok       the agent the line names, for this Mac's id, and its own check found nothing in the line's way
        pending  nothing ran with the key: it isn't taken yet, or the host can't be reached
        again    the key got in, and what came back proves nothing: the connection dropped, no answer in time, the
                 agent's own refusal, its Python or checkout not there, its check of sshd's settings not made. The host
                 isn't taken as set up, the key stays, and it's asked again
        remove   proof that the line isn't safe there (the host's own check found what lets code run before it or
                 instead of it, or this Mac's variables get through), or that something else answered: only then is
                 this Mac's key deleted"""
    import termsafe
    try:
        rc, out, err = run_request(h, "hello", timeout=CHECK_S, extra=CHECK_OPTS)
    except TimedOut as e:
        rc, out, err = None, e.out, e.err
    name = h["name"]
    said = [ln for ln in out.decode("utf-8", "replace").splitlines() if ln.strip()]
    lines = err.splitlines()
    got_in = next((i for i, ln in enumerate(lines) if ln.startswith(GOT_IN)), None)
    lines = [ln for ln in lines[0 if got_in is None else got_in + 1:] if ln.strip() and not ln.startswith(SSH_LINES)]
    ans = hello_in(said)
    ours = ans is not None and ans.get("controller") == h["HOST_CONTROLLER"] and bool(
        AN_AGENT.fullmatch(str(ans.get("protocol"))))

    def found(verdict, why, answer=None):
        return {"verdict": verdict, "answer": answer, "why": why}

    def shown(lns):
        return termsafe.escape_for_terminal(" | ".join(lns)[:300]) or "nothing"
    if ours and ans["protocol"] == W.PROTOCOL:
        checks = [c for c in ans["checks"] if isinstance(c, dict)] if isinstance(ans.get("checks"), list) else []
        stops = [c for c in checks if c.get("level") == "stop"]
        proof = [str(c.get("what"))[:400] for c in stops if not not_made(c)]
        if proof:
            return found("remove", "the host's own check (host doctor, in its agent's answer) finds what lets code run in "
                         "that account's login shell before the line's command, or runs instead of it: "
                         + termsafe.escape_for_terminal("; ".join(proof[:4])), ans)
        if ans.get("env_from_client"):
            return found("remove", "the host's sshd takes variables from the connecting computer (its AcceptEnv: this Mac's "
                         f"probe variable {W.ENV_PROBE} got through), and they reach that account's login shell before the "
                         "line's command: BASH_ENV (bash), ZDOTDIR or HOME (zsh) would let this key run code there. Its "
                         "owner keeps AcceptEnv to LANG LC_* (macOS's own) first", ans)
        # It's the agent, and nothing shows the line unsafe. Taken as set up only when its own check says so.
        if stops:
            return found("again", f"the host {name}'s own check (host doctor, in its agent's answer) couldn't tell whether "
                         "its line is safe there: "
                         + termsafe.escape_for_terminal("; ".join(str(c.get("what"))[:400] for c in stops[:4])), ans)
        if not checks:
            return found("again", f"the host {name}'s agent answered without its own check of that Mac's SSH settings, so "
                         "nothing says its line is safe there: update metacomputer on the host", ans)
        if rc == 0 and hello_in(said[-1:]) is None:
            return found("again", f"something on the host {name} printed after its agent's answer: {shown(said[-1:])}", ans)
        if rc == 0:
            return found("ok", "", ans)
    elif ours:
        return found("again", f"the host {name}'s agent speaks {ans['protocol']}, and this Mac {W.PROTOCOL}: update "
                     "metacomputer on the older of the two")
    elif got_in is None and rc in (255, None):
        return found("pending", why(255, "\n".join(lines), name) if rc == 255 else f"the host {name} didn't answer in time")
    else:
        # Something else answered: another line's agent; what ended well without the agent's answer, or said words on its
        # standard output and nothing else (the agent says there only its answer); what took the request for a program.
        theirs = [ln for ln in lines if not ln.startswith(AGENT_SAYS)] + [ln for ln in said if not ln.startswith("{")]
        if ans is not None or rc == 0 or (said and not lines and rc is not None and rc <= 128) \
                or any(REQUEST.search(ln) for ln in theirs):
            return found("remove", "this Mac's key got in, but what answered isn't the host agent the line names ("
                         + (f"exit {rc}" if rc is not None else f"no end in {CHECK_S} s")
                         + f"; it said: {shown(said[:2] + lines[-2:])}). Something in that Mac's SSH runs instead of the "
                         "line's command (a ForceCommand, a Match block, a ChrootDirectory, an AuthorizedKeysCommand, "
                         "another line for this key, Tailscale SSH); whatever answers may give this key more than the "
                         "agent's fixed operations")
    if rc is None:
        return found("again", f"this Mac's key got in, but the host {name}'s agent didn't answer in {CHECK_S} s")
    if rc == 255:
        return found("again", f"this Mac's key got in, but the connection to the host {name} ended before its agent was "
                     f"done: {shown(lines[-1:])}")
    if any(ln.startswith(AGENT_SAYS) for ln in lines):
        return found("again", f"this Mac's key got in, but the host {name}'s agent couldn't answer: {why(rc, err, name)}")
    return found("again", f"this Mac's key got in, but the host {name}'s line didn't run its agent to the end (exit {rc}; it "
                 f"said: {shown(([] if ours else said[:2]) + lines[-2:])}): its Python or its metacomputer checkout may not "
                 "be where the line names them (--python, --checkout), or is being updated")


def hello_in(said):
    """The last of these lines of a request's output that is an agent's answer (a JSON object naming its protocol), or
    None."""
    for ln in reversed(said):
        try:
            d = json.loads(ln) if ln.lstrip().startswith("{") else None
        except ValueError:
            continue
        if isinstance(d, dict) and "protocol" in d:
            return d
    return None


def not_made(c):
    """Whether a "stop" of the host's own check says only that it couldn't be made (doctor.py's Unknown): marked so, or,
    from a host whose metacomputer is older, by the words that one ended with."""
    return bool(c.get("unsure")) or str(c.get("what")).endswith(": the host isn't taken")


def try_again(h):
    """What to do about a verdict "again"."""
    return (f"Nothing in that shows the line is unsafe, so this Mac's key for it stays. Try again: metacomputer host status "
            f"{h['name']}. If it keeps saying this, metacomputer host doctor on the host says what's in the way "
            "(docs/hosts.md)")


def remove_now(h, reason):
    """REMOVE THE LINE NOW, first and plainly: which line, why, and what this Mac did about it."""
    return (f"REMOVE THE LINE NOW from {h['HOST_SSH']}'s ~/.ssh/authorized_keys (the one ending in "
            f"metacomputer-controller-{h['HOST_CONTROLLER']}). Why: {reason}. On the host, `metacomputer host doctor` "
            "says what in its SSH settings may be in the way (docs/hosts.md, What could get in the line's way); "
            "restart Remote Login after changing sshd's settings, then host add again")


def drop_key(name):
    """This Mac's key for host NAME, both halves: gone, so its line on the host can't be used from here (its settings
    and its pinned host key stay, for this checkout's computers there and the next host add)."""
    d = key_dir(name)
    for f in ("controller", "controller.pub"):
        try:
            os.remove(os.path.join(d, f))
        except FileNotFoundError:
            pass


def key_gone(h, computers):
    """What deleting this Mac's key for host H means for this checkout's COMPUTERS there."""
    return (f"This Mac's key for {h['name']} was deleted, so that line can't be used from here any more. "
            + without_key(h, computers))


def without_key(h, computers):
    """The way on from having no key for host H, with this checkout's COMPUTERS there (None: they couldn't be read)."""
    name, those = h["name"], ""
    if computers:
        those = f"This checkout's computers there ({', '.join(computers)}) can't be reached until "
    elif computers is None:
        those = "This checkout's computers there, if any (their settings couldn't be read), can't be reached until "
    p = h.get("HOST_PROVIDER")
    if p:
        # Nobody can add a line there any more (the key its setup used is gone): what's left is to end the host.
        return (f"{made_label(p)} made that host for this Mac and bills it until it's ended, so it stays listed here. End "
                "it: " + ("metacomputer vm delete NAME --forget for each computer on it, in your own terminal, then "
                          if computers != [] else "") + f"metacomputer host remove {name}")
    return (f"{those + 'the host is safe again and ' if those else 'Once the host is safe again, '}"
            f"metacomputer host add {name} --ssh {h['HOST_SSH']} --port {h['port']} --checkout {h['HOST_CHECKOUT']} "
            f"--python {h['HOST_PYTHON']} makes a new key and line (the same controller id, {h['HOST_CONTROLLER']}, so they "
            "are its computers again once its owner adds it)")


def forget_host(name):
    """This Mac's settings and key for host NAME (and its pinned key): gone, so its key line can't be used from here."""
    try:
        os.remove(host_file(name))
    except FileNotFoundError:
        pass
    d = key_dir(name)
    if os.path.isdir(d) and not os.path.islink(d):
        for f in ("controller", "controller.pub", "known_hosts"):
            try:
                os.remove(os.path.join(d, f))
            except FileNotFoundError:
                pass
        try:
            os.rmdir(d)
        except OSError:
            say(f"(left {d}: it holds files host add didn't make)")


def show_checks(ans):
    import termsafe
    for c in (ans or {}).get("checks") or []:
        if isinstance(c, dict) and c.get("level") in ("stop", "check", "note"):
            say(f"  host doctor, {c['level']}: {termsafe.escape_for_terminal(str(c.get('what'))[:300])}")


def computers_on(name):
    """This checkout's computers on host NAME (config/vms/ files whose PLACE is it)."""
    import labconfig
    try:
        return sorted(c["name"] for c in labconfig.computers(LAB) if c.get("place") == name)
    except Exception as e:  # noqa: BLE001
        raise Refused(f"couldn't read this checkout's computers' settings ({e})") from None


def computers_seen(name):
    """The same for a message, which is said either way: None when their settings can't be read."""
    try:
        return computers_on(name)
    except Refused:
        return None


# --- the commands ----------------------------------------------------------------------------------------------------
def cmd_add(a):
    name = check_name(a.name)
    acct, at, addr = (a.ssh or "").partition("@")
    if not at or not W.ACCOUNT.fullmatch(acct):
        raise Refused("--ssh ACCOUNT@ADDRESS: the host's account (the one whose authorized_keys gets the line) and its "
                      "address")
    addr = check_address(addr)
    port = a.port or "22"
    if not str(port).isdigit() or not 1 <= int(port) <= 65535:
        raise Refused("--port: the host's SSH port")
    if a.fingerprint is not None and not FINGERPRINT.fullmatch(a.fingerprint):
        raise Refused("--fingerprint: the host key's SHA256 fingerprint (SHA256:..., as ssh-keygen -lf prints it)")
    python = a.python or W.DEFAULT_PYTHON
    if not W.PYTHON_PATH.fullmatch(python):
        raise Refused("--python: the host's Python 3.9 or later, an absolute path of plain characters ending in /python3 "
                      f"(Homebrew's, {W.DEFAULT_PYTHON}, unless given)")
    checkout = (a.checkout or f"/Users/{acct}/metacomputer").rstrip("/")
    if not W.ABS_PATH.fullmatch(checkout):
        raise Refused("--checkout: the host's metacomputer checkout, an absolute path of plain characters (no ~, no spaces)")
    import placement
    if placement.place_name(name, providers=placement.PROVIDERS, hosts={}):
        raise Refused(f"{name} is a place's name already (local, mac, cloud, server or a provider's): choose another")
    target = f"{acct}@{addr}"
    keep = {}
    if os.path.exists(host_file(name)):
        h = read_host(name)
        if (h["HOST_SSH"], h["HOST_PORT"], h["HOST_PYTHON"], h["HOST_CHECKOUT"]) != (target, str(port), python, checkout):
            raise Refused(f"the host {name} is {h['HOST_SSH']} port {h['HOST_PORT']} (checkout {h['HOST_CHECKOUT']}, "
                          f"Python {h['HOST_PYTHON']}) already: metacomputer host remove {name} first to change it")
        cid = h["HOST_CONTROLLER"]
        keep = {k: h[k] for k in OPTIONAL if k in h}        # (who made it: what ends it, and what says it bills)
    else:
        if name in computers_any():
            raise Refused(f"{name} is a computer's name here: a host's name is a place (--on {name}), so choose another")
        cid = "".join([secrets.choice("abcdefghijklmnopqrstuvwxyz")]
                      + [secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(5)])
    own_dir(os.path.dirname(keys_root()))
    own_dir(keys_root())
    own_dir(key_dir(name))
    key = os.path.join(key_dir(name), "controller")
    make_key(key, f"metacomputer-controller-{cid}")
    write_host(name, {**keep, "HOST_SSH": target, "HOST_PORT": str(port), "HOST_CONTROLLER": cid, "HOST_PYTHON": python,
                      "HOST_CHECKOUT": checkout})
    h = read_host(name)
    line = W.key_line(python, checkout, cid, public_key(key + ".pub"))
    say(f"metacomputer: the host {name} ({target}, port {port}), controller id {cid} there.",
        "On the host, its owner adds this one line to that account's ~/.ssh/authorized_keys:", "", line, "",
        "What it allows: this Mac's key may run only metacomputer's host agent there (its forced command, started with",
        "a clean environment: env -i, then an isolated Python), which does only its fixed operations on the VMs it",
        "keeps for this Mac (docs/hosts.md): no shell, no terminal, no port, agent or X11 forwarding. Nothing else of",
        f"that account's is reachable with it. It runs {checkout}/{W.AGENT_IN_CHECKOUT} with {python} there",
        "(--checkout, --python if they're elsewhere).")
    hk = pinned(name)
    if hk is None:
        hk = first_contact(h, a.fingerprint)
    else:
        say(f"The host's key is pinned already: {fingerprint(hk)}")
    v = check_agent(h)
    if v["verdict"] == "pending":
        say("", f"Not working yet: {v['why']}.",
            f"Once the line is there: metacomputer host status {name} (or this again).")
        return 3
    if v["verdict"] == "remove":
        # The warning and the key first, whatever else here can't be read.
        print(f"metacomputer: {remove_now(h, v['why'])}.", file=sys.stderr)
        drop_key(name)
        on = computers_seen(name)
        if on == [] and not h.get("HOST_PROVIDER"):
            forget_host(name)
            print(f"metacomputer: this Mac's key for {name} was deleted and the host wasn't saved, so that line can't be "
                  "used from here any more. Once the host is fixed: host add again (a new key and line)", file=sys.stderr)
        else:
            print(f"metacomputer: {key_gone(h, on)}", file=sys.stderr)
        return 1
    if v["verdict"] != "ok":
        say("", f"Not working yet: {v['why']}.", try_again(h) + ".")
        return 3
    ans = v["answer"]
    say("", f"The host's agent answers: {describe(ans)}.")
    show_checks(ans)
    say(f"Make a VM there: metacomputer vm create NAME --on {name} [--os OS]")
    return 0


def computers_any():
    import labconfig
    try:
        return {c["name"] for c in labconfig.computers(LAB)}
    except Exception:  # noqa: BLE001
        return set()


def first_contact(h, want):
    """The host's key, read on first contact (ssh-keyscan), shown and pinned once the person, at their own terminal,
    confirms it or gave its fingerprint (--fingerprint, read on the host itself). Refused otherwise, and always
    when it isn't the person at their own terminal (owners.at_user_terminal), --fingerprint or not: a fingerprint on
    the command line proves nothing about who read it (a program can pass on the one this same unauthenticated read
    gives), so pinning is the person's step, as approving a VM is."""
    name = h["name"]
    import owners
    if not owners.at_user_terminal((0, 1)):
        raise Refused("pinning a host's key on first contact is yours to do, at your own terminal (not through an agent "
                      "or a script), --fingerprint too: a fingerprint given on the command line can come from the same "
                      "unauthenticated read of the key. Run it there: metacomputer host add "
                      f"{name} --ssh {h['HOST_SSH']} [--fingerprint SHA256:... as you read it on the host]")
    try:
        r = subprocess.run(["/usr/bin/ssh-keyscan", "-T", "10", "-t", "ed25519", "-p", str(h["port"]), h["address"]],
                           capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        raise Refused(f"couldn't reach {h['address']} port {h['port']} to read its host key") from None
    keys = sorted({f"{p[1]} {p[2]}" for p in (ln.split() for ln in r.stdout.splitlines() if not ln.startswith("#"))
                   if len(p) >= 3 and W.KEY.fullmatch(f"{p[1]} {p[2]}")})
    if len(keys) != 1:
        raise Refused(f"{h['address']} port {h['port']} gave {'no' if not keys else 'more than one'} ed25519 host key: "
                      "nothing was pinned")
    fp = fingerprint(keys[0])
    say("", f"The host's key, read now from {h['address']}: {fp} (ed25519).",
        "Check it on the host itself before you pin it: there, ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
    if want is not None:
        if want != fp:
            raise Refused(f"that isn't the fingerprint you gave ({want}): nothing was pinned. Someone may be in between, "
                          "or it's another computer")
        say("It's the fingerprint you gave (--fingerprint).")
    else:
        sys.stdout.write("Type yes to pin it: ")
        sys.stdout.flush()
        if sys.stdin.readline().strip() != "yes":
            raise Refused("not pinned")
    fd, tmp = tempfile.mkstemp(prefix=".known_hosts.", dir=key_dir(name))
    with os.fdopen(fd, "w") as f:
        f.write(f"{ALIAS_PREFIX}{name} {keys[0]}\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, known_hosts(name))
    say(f"Pinned as {ALIAS_PREFIX}{name}.")
    return keys[0]


def describe(ans):
    host = ans.get("host") or {}
    lim = ", ".join(f"{x.get('running')} of {x.get('max')} {W.shown(x.get('label'), 20)} VMs running"
                    for x in ans.get("limits") or [] if isinstance(x, dict))
    return (f"macOS {W.shown(host.get('system') or '?', 20)} ({W.shown(host.get('arch') or '?', 10)}), this Mac's "
            f"controller id {W.shown(ans.get('controller'), 10)}, {int(ans.get('vms') or 0)} VM(s) of this Mac's there"
            + (f"; {lim}" if lim else ""))


def cmd_list(a):
    rows = []
    for n in names():
        try:
            h = read_host(n)
            hk = pinned(n)
            rows.append({"name": n, "ssh": h["HOST_SSH"], "port": h["port"], "controller": h["HOST_CONTROLLER"],
                         "pinned": fingerprint(hk) if hk else None, "computers": computers_on(n),
                         "made_by": h.get("HOST_PROVIDER")})
        except Refused as e:
            rows.append({"name": n, "problem": str(e)})
    if a.json:
        print(json.dumps({"hosts": rows}, sort_keys=True))
        return 0
    if not rows:
        say("No Mac hosts yet (metacomputer host add NAME --ssh ACCOUNT@ADDRESS).")
    for r in rows:
        if "problem" in r:
            say(f"{r['name']}: {r['problem']}")
            continue
        say(f"{r['name']:<16} {r['ssh']} port {r['port']}  controller {r['controller']}  host key "
            f"{r['pinned'] or 'not pinned yet'}  computers here: {', '.join(r['computers']) or 'none'}"
            + (f"  made by {made_label(r['made_by'])}" if r.get("made_by") else ""))
    return 0


def cmd_status(a):
    h = read_host(check_name(a.name))
    hk = pinned(h["name"])
    out = {"name": h["name"], "ssh": h["HOST_SSH"], "port": h["port"], "controller": h["HOST_CONTROLLER"],
           "pinned": fingerprint(hk) if hk else None, "computers": computers_on(h["name"])}
    ok = False
    if hk and not os.path.isfile(os.path.join(key_dir(h["name"]), "controller")):
        out["problem"] = f"this Mac has no key for it (deleted when its line wasn't safe). {without_key(h, out['computers'])}"
    elif hk:
        v = check_agent(h)
        if v["verdict"] == "ok":
            rc2, lst, err2 = ask(h, "list", timeout=60)
            out.update(agent=v["answer"], vms=(lst or {}).get("vms") if rc2 == 0 else None)
            ok = True
        elif v["verdict"] == "remove":
            drop_key(h["name"])
            out["problem"] = f"{remove_now(h, v['why'])}. {key_gone(h, out['computers'])}"
            out["key_deleted"] = True
        else:
            out["problem"] = v["why"] + (f". {try_again(h)}" if v["verdict"] == "again" else "")
    else:
        out["problem"] = f"its host key isn't pinned yet: metacomputer host add {h['name']} --ssh {h['HOST_SSH']}"
    if a.json:
        print(json.dumps(out, sort_keys=True))
        return 0 if ok else 1
    say(f"host {h['name']}: {h['HOST_SSH']} port {h['port']}, this Mac's controller id there {h['HOST_CONTROLLER']}",
        f"  host key   {out['pinned'] or 'not pinned'}")
    if ok:
        say(f"  agent      {describe(out['agent'])}")
        show_checks(out["agent"])
        for v in out.get("vms") or []:
            say(f"  vm         {W.shown(v.get('name'), 20)}: {W.shown(v.get('state'), 12)}, "
                f"{W.shown(v.get('os_label') or v.get('os') or '?', 12)} {W.shown(v.get('os_version') or '', 12)} "
                f"(there: {W.shown(v.get('host_vm'), 30)})")
    else:
        say(f"  problem    {out['problem']}")
    say(f"  computers  {', '.join(out['computers']) or 'none'} (this checkout's settings)")
    return 0 if ok else 1


def made_label(provider):
    from cloud import manifests
    try:
        return manifests.manifest(provider)["label"]
    except Exception:  # noqa: BLE001
        return provider


def made_by(name):
    """The provider that made host NAME for this Mac, or None (one added with host add): its settings' HOST_PROVIDER;
    when it has no settings yet (a setup under way, or one cut off) or they can't be read, the provider its record names
    (record_provider). Refused when neither says."""
    try:
        return read_host(name).get("HOST_PROVIDER")
    except Refused:
        p = record_provider(name)
        if p:
            return p
        raise


def record_provider(name, controller=None):
    """The registered provider a provider-made host's record names (RECORDS_DIR/NAME/remote.json, read without following
    a link), or None. CONTROLLER: only a record of the host with this controller id counts."""
    try:
        fd = os.open(os.path.join(RECORDS_DIR, check_name(name), "remote.json"), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as f:
            rec = json.loads(f.read(65536))
        p = rec.get("provider")
    except (OSError, ValueError, AttributeError):
        return None
    if controller is not None and rec.get("controller") != controller:
        return None
    from cloud import registry
    return p if isinstance(p, str) and PROVIDER_WORD.fullmatch(p) and p in registry.PROVIDERS else None


def cmd_made_by(a):
    try:
        p = made_by(check_name(a.name))
    except Refused:
        return 1
    if p:
        print(p)
    return 0


def cmd_remove(a):
    name = check_name(a.name)
    if not os.path.exists(host_file(name)):
        raise Refused(f"there's no host called {name} (metacomputer host list)")
    try:
        p = read_host(name).get("HOST_PROVIDER")
    except Refused:
        p = record_provider(name)       # settings that can't be read: still removed, unless a provider made the host
    if p:
        raise Refused(f"{name} was made by {made_label(p)} for this Mac: metacomputer host remove {name} ends it there "
                      "(with that provider's credentials in its environment); this program alone doesn't")
    on = computers_on(name)
    if on:
        raise Refused(f"this checkout still has computers on {name} ({', '.join(on)}): metacomputer vm delete NAME "
                      "each first (that deletes them on the host too); nothing was removed")
    try:
        h = read_host(name)
        cid, target = h["HOST_CONTROLLER"], h["HOST_SSH"]
    except Refused:
        cid, target = None, None
    # Its settings, this Mac's key for it and its pinned key: the three files host add makes there, and the folder once
    # it's empty (anything else in it is left, and said).
    forget_host(name)
    say(f"metacomputer: removed the host {name} from this Mac: its settings (config/hosts/{name}.env) and this Mac's key "
        "for it, so this Mac can't reach it any more.",
        "On the host, its owner removes the line from that account's ~/.ssh/authorized_keys"
        + (f" ({target}): the one ending in metacomputer-controller-{cid}" if cid else "") + ".",
        "VMs this Mac left there, if any, are the host owner's to delete there: metacomputer list shows them"
        + (f" as {cid}-NAME; metacomputer vm delete {cid}-NAME deletes one" if cid else "") + ".")
    return 0


def cmd_doctor(a):
    """On a host: what could stand in a controller's key line's way here (lib/hostkit/doctor.py), and what the line
    needs. Exit 1 when something is in the way."""
    from hostkit import doctor
    found = doctor.findings(under_sshd=False)
    if a.json:
        print(json.dumps({"checks": found, "shell": doctor.shell_name(), "checkout": LAB}, sort_keys=True))
        return 1 if any(f["level"] == "stop" for f in found) else 0
    say("metacomputer host doctor: what could stand between a controlling Mac's key line and this Mac's host agent,",
        "as the sshd that serves it says (sshd -T; run here, not through sshd: Remote Login's own).",
        f"  this checkout   {LAB}   (host add --checkout {LAB})",
        f"  login shell     {doctor.shell_name() or '?'}")
    for f in found:
        say(f"  {f['level']:<6}          {f['what']}")
    if not any(f["level"] in ("stop", "check") for f in found):
        say("  nothing in the way that its settings files show (Tailscale SSH isn't seen here: docs/hosts.md)")
    return 1 if any(f["level"] == "stop" for f in found) else 0


def main(argv=None):
    import strictargs
    ap = strictargs.Parser(prog="metacomputer host")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("add")
    p.add_argument("name")
    p.add_argument("--ssh", required=True)
    p.add_argument("--port")
    p.add_argument("--fingerprint")
    p.add_argument("--checkout")
    p.add_argument("--python")
    p = sub.add_parser("list")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("status")
    p.add_argument("name")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("remove")
    p.add_argument("name")
    p = sub.add_parser("made-by")
    p.add_argument("name")
    p = sub.add_parser("doctor")
    p.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        return {"add": cmd_add, "list": cmd_list, "status": cmd_status, "remove": cmd_remove,
                "doctor": cmd_doctor, "made-by": cmd_made_by}[a.cmd](a)
    except (Refused, W.Refused) as e:
        print(f"metacomputer: {e}", file=sys.stderr)
        return 1
    except subprocess.SubprocessError as e:
        print(f"metacomputer: {type(e).__name__}: the host didn't answer in time", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
