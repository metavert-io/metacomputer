#!/usr/bin/env python3
"""Offline checks for the vault's key handling, audit sinks, requester identities and API tokens.

No VM needed; same approach as tests/test_secrets.py (whose stub, pseudo-terminal and helpers
this reuses): a TEST build of mcomp-vault, an ssh stub standing in for the VM, every passphrase
and value typed into a pseudo-terminal, every value a dummy. Covered here:
  - the Secure Enclave (when this Mac has one): init prints a recovery key; rekey; recover;
    --no-enclave; a vault whose Enclave key is gone opens only with the recovery key;
  - rotation: set --replace, ages in list, rotate-session-key;
  - the hash-chained audit log, scripts/verify-audit.py, the unified log;
  - audit sinks: webhook, OTLP, syslog over TLS (a self-signed CA passed with --ca) and ntfy,
    all at once: the same ordered events, required vs optional, removing one;
  - requester identities (a stand-in process named `claude`), approval scopes, --project;
  - API tokens through the proxy (a local plain-HTTP upstream in a test build): the real header
    swapped in, path limits, redirects, the key withheld from answers, expiry and revoke;
  - the events spool (needs_you approval_waiting from unlock, vault_locked from bin/metacomputer),
    following the event stream's spool contract.

Run: python3 tests/test_vault_ops.py
     MCOMP_VAULT_TEST_BIN=/path/to/test-build python3 tests/test_vault_ops.py   (skip building)
"""
import base64
import glob
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import test_secrets as ts  # noqa: E402

LAB = ts.LAB
check = ts.check
PASS = ts.PASS
PASS2 = "dummy passphrase two 31"
PASS3 = "dummy passphrase three 47"
PW_VALUE = ts.PW_VALUE
UPSTREAM_VALUE = "dummy-api-key-7Hq2Zp9W"
SITE = ts.SITE
UPSTREAM_VALUE2 = "dummy-api-key-2nd-Qm4x"
RACE_VALUE = "dummy race value 5"
TEXT_O = "dummy old vault text 6"
VALUES = [PASS, PASS2, PASS3, PW_VALUE, UPSTREAM_VALUE, UPSTREAM_VALUE2, RACE_VALUE, TEXT_O]
RECOVERY_RE = re.compile(r"\b([A-Z2-7]{4}(?:-[A-Z2-7]{4}){7})\b")
KEY_RE = re.compile(r"signing key[^\n]*\n\s+([A-Za-z0-9+/]{43}=)")
SPOOL_NAME = re.compile(r"\d{8}T\d{6}\.\d{6}Z-[0-9a-f]{16}\.json")
outputs = []

# Stands in for Codex's app server (the IDE extension, the desktop app): a process named "codex" run as `codex
# app-server`, in a project folder, running a command.
FAKE_CODEX_SERVER_C = r"""
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 4 || strcmp(argv[1], "app-server") != 0 || chdir(argv[2]) != 0) return 111;
    pid_t p = fork();
    if (p == 0) { execv(argv[3], argv + 3); _exit(127); }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
"""
FAKE_INTERP_C = r"""
#include <sys/wait.h>
#include <unistd.h>
/* Stands in for an agent on an interpreter: argv[1] is the program it runs (node's gemini, python's hermes_cli),
   argv[2] the project folder, then the command. */
int main(int argc, char **argv) {
    if (argc < 4 || chdir(argv[2]) != 0) return 111;
    pid_t p = fork();
    if (p == 0) { execv(argv[3], argv + 3); _exit(127); }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
"""
FAKE_ARGV_C = r"""
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
/* Stands in for an agent whose arguments are all its own (any, or none): the project folder and the command come from
   the environment (MCOMP_STANDIN_PROJECT; MCOMP_STANDIN_COMMAND, which /bin/sh runs). */
int main(void) {
    const char *proj = getenv("MCOMP_STANDIN_PROJECT"), *cmd = getenv("MCOMP_STANDIN_COMMAND");
    if (!proj || !cmd || chdir(proj) != 0) return 111;
    pid_t p = fork();
    if (p == 0) { execl("/bin/sh", "sh", "-c", cmd, (char *)0); _exit(127); }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
"""
FAKE_CLAUDE_C = r"""
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
/* Stands in for Claude Code: a process named "claude", in a project folder, running a command. */
int main(int argc, char **argv) {
    if (argc < 3 || chdir(argv[1]) != 0) return 111;
    pid_t p = fork();
    if (p == 0) { execv(argv[2], argv + 2); _exit(127); }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
"""

CERT_CNF = """[req]
distinguished_name = dn
prompt = no
[dn]
CN = {cn}
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[v3_srv]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
"""


# --- receivers ---------------------------------------------------------------------------------

class Receiver(http.server.BaseHTTPRequestHandler):
    """Webhook, OTLP and ntfy endpoints: records each POST; paths in server.down answer 503, paths in
    server.slow wait 4 s first, paths in server.partial answer 200 with an OTLP partial success, paths in
    server.counts (path: JSON text) answer 200 with a partial success whose rejectedLogRecords is that text, paths in
    server.bodies (path: bytes) answer 200 with those bytes, paths in server.long (path: megabytes) answer 200 with that
    much, as far as it's taken (server.took: how much was), paths in server.refuse (path: text) answer 503 to a body with
    that text (server.refused: those paths, as they came)."""

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if any(self.path.startswith(p) for p in self.server.slow):
            time.sleep(4)
        refused = any(self.path.startswith(p) and t in body for p, t in list(self.server.refuse.items()))
        if refused:
            self.server.refused.append(self.path)
        if refused or any(self.path.startswith(p) for p in self.server.down):
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.server.got.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                "signature": self.headers.get("X-Metacomputer-Signature"), "body": body})
        long = next((n for p, n in self.server.long.items() if self.path.startswith(p)), None)
        if long is not None:
            self.send_response(200)
            self.end_headers()           # HTTP/1.0: the body ends when the connection does
            took = 0
            try:
                while took < long:
                    self.wfile.write(b" " * (1 << 20))
                    took += 1
            except OSError:
                pass
            self.server.took[self.path] = took
            return
        answer = b""
        if any(self.path.startswith(p) for p in self.server.partial):
            answer = json.dumps({"partialSuccess": {"rejectedLogRecords": "1", "errorMessage": "dummy rejection"}}).encode()
        count = next((c for p, c in self.server.counts.items() if self.path.startswith(p)), None)
        if count is not None:
            answer = ('{"partialSuccess": {"rejectedLogRecords": ' + count + '}}').encode()
        answer = next((b for p, b in self.server.bodies.items() if self.path.startswith(p)), answer)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *a):
        pass


class Upstream(http.server.BaseHTTPRequestHandler):
    """The API behind the proxy: echoes what it got (as debug endpoints and httpbin do)."""

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode() if n else ""
        self.server.got.append({"method": self.command, "path": self.path, "body": body,
                                "headers": {k.lower(): v for k, v in self.headers.items()}})
        auth = self.headers.get("Authorization") or ""
        if self.path.startswith("/v1/redirect-other"):
            self.send_response(302)
            self.send_header("Location", "http://evil.example/x")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/v1/redirect-same"):
            self.send_response(302)
            self.send_header("Location", "/v1/echo?x=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/v1/redirect-encoded"):
            self.send_response(302)
            self.send_header("Location", "/v1/a%2Fb/c%20d/?q=%26x")   # an encoded slash and a trailing slash
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/v1/late"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")   # no sniffing wait: data is passed on at once
            self.end_headers()           # HTTP/1.0: the body ends when the connection does
            try:
                self.wfile.write(b"first " + b"." * 2048)
                self.wfile.flush()
                time.sleep(5)            # past the proxy's answer timeout in this test build (3 s)
                self.wfile.write(b"LATE-DATA")
                self.wfile.flush()
            except OSError:
                pass
        elif self.path.startswith("/v1/slow"):
            time.sleep(2)            # within the answer timeout (3 s), but open while /v1/late would still write
            data = b'{"slow": true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif self.path.startswith("/v1/split"):
            self.send_response(200)
            self.end_headers()           # HTTP/1.0: the body ends when the connection does
            half = len(auth) // 2 + 3
            self.wfile.write(("start " + auth[:half]).encode())
            self.wfile.flush()
            time.sleep(0.3)
            self.wfile.write((auth[half:] + " end").encode())
            self.wfile.flush()
        else:
            data = json.dumps({"path": self.path, "authorization": auth, "body": body}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Echo", auth)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = handle_any

    def log_message(self, *a):
        pass


class ThreadingHTTPServer6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


def http_server(handler, host="127.0.0.1"):
    srv = (ThreadingHTTPServer6 if ":" in host else http.server.ThreadingHTTPServer)((host, 0), handler)
    srv.got, srv.down, srv.slow, srv.partial, srv.counts, srv.bodies = [], set(), set(), set(), {}, {}
    srv.long, srv.took, srv.refuse, srv.refused = {}, {}, {}, []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class SyslogTLS:
    """An RFC 5425 receiver: TLS, octet-counted frames; one message per frame."""

    def __init__(self, cert, key, port=0):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.got, self.handshake_failures = [], 0
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.conn, args=(c,), daemon=True).start()

    def conn(self, c):
        try:
            t = self.ctx.wrap_socket(c, server_side=True)
        except (ssl.SSLError, OSError):
            self.handshake_failures += 1
            c.close()
            return
        buf = b""
        try:
            while True:
                d = t.recv(65536)
                if not d:
                    break
                buf += d
                while True:
                    sp = buf.find(b" ")
                    if sp <= 0 or not buf[:sp].isdigit():
                        break
                    n = int(buf[:sp])
                    if len(buf) < sp + 1 + n:
                        break
                    self.got.append(buf[sp + 1:sp + 1 + n].decode())
                    buf = buf[sp + 1 + n:]
        except (ssl.SSLError, OSError):
            pass
        finally:
            t.close()


def make_certs(d):
    """A throwaway CA and a server certificate for 127.0.0.1 signed by it."""
    o = shutil.which("openssl") or "/usr/bin/openssl"
    open(os.path.join(d, "ca.cnf"), "w").write(CERT_CNF.format(cn="mcomp test CA"))
    open(os.path.join(d, "srv.cnf"), "w").write(CERT_CNF.format(cn="127.0.0.1"))
    j = lambda f: os.path.join(d, f)  # noqa: E731
    steps = [[o, "req", "-x509", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", j("ca.key"), "-out", j("ca.pem"),
              "-days", "30", "-config", j("ca.cnf"), "-extensions", "v3_ca"],
             [o, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", j("srv.key"), "-out", j("srv.csr"), "-config", j("srv.cnf")],
             [o, "x509", "-req", "-in", j("srv.csr"), "-CA", j("ca.pem"), "-CAkey", j("ca.key"), "-CAcreateserial",
              "-out", j("srv.pem"), "-days", "30", "-extfile", j("srv.cnf"), "-extensions", "v3_srv"]]
    for s in steps:
        r = subprocess.run(s, capture_output=True, text=True)
        if r.returncode != 0:
            return None, r.stderr
    return (j("ca.pem"), j("srv.pem"), j("srv.key")), ""


def pwd_name():
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def local_sshd(td):
    """An sshd of this user's own on 127.0.0.1 (no root needed): (port, host key line, client key, process) or None."""
    d = os.path.join(td, "sshd")
    os.makedirs(d, exist_ok=True)
    for k in ("hk", "ck"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "dummy", "-f", os.path.join(d, k)], check=True)
    shutil.copy(os.path.join(d, "ck.pub"), os.path.join(d, "ak"))
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    open(os.path.join(d, "cfg"), "w").write(
        f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/hk\nPidFile {d}/pid\nAuthorizedKeysFile {d}/ak\nStrictModes no\n"
        "UsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n")
    if not os.path.exists("/usr/sbin/sshd"):
        return None
    pr = subprocess.Popen(["/usr/sbin/sshd", "-D", "-f", os.path.join(d, "cfg"), "-E", os.path.join(d, "log")])
    for _ in range(50):
        with socket.socket() as c:
            if c.connect_ex(("127.0.0.1", port)) == 0:
                hk = " ".join(open(os.path.join(d, "hk.pub")).read().split()[:2])
                return port, hk, os.path.join(d, "ck"), pr
        time.sleep(0.1)
    pr.kill()
    return None


def wait_for(fn, timeout=20, step=0.1):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return fn()


def sealed_whole(td):
    """session save --replace and session delete: a session's file and the vault's record of it change together."""
    with ts.OwnVault(td, "whole") as v:
        archives = [ts.tarball([("prof1", "dir", None), ("prof1/Default", "dir", None), ("prof1/Default/Cookies", "file", x * 80)]) for x in (b"old jar", b"new jar")]
        allow = ("Type work to allow", "work")

        def save(archive, *more):
            with open(os.path.join(v.stubdir, "archive.tgz"), "wb") as f:
                f.write(archive)
            r = v.run("session", "save", "work", "--vm", "vm", "--profile", "prof1", *more, says=allow)
            return r.returncode, r.stdout + r.stderr

        def loaded():
            """Which of the two a load puts in the VM."""
            r = v.run("session", "load", "work", "--vm", "vm", says=allow)
            return archives.index(open(os.path.join(v.stubdir, "loaded.tgz"), "rb").read()) if r.returncode == 0 else r.stdout
        files = lambda: sorted(os.listdir(os.path.join(v.dir, "sessions")))  # noqa: E731
        v.unlock()
        rc, out = save(archives[0])
        check("a sealed session, to replace", rc == 0 and loaded() == 0, out)
        saved = v.payload()["sessions"]["work"]["saved_at"]
        os.chmod(v.dir, 0o500)              # no new file fits there, as on a full disk; the sessions' folder still takes one
        rc, out = save(archives[1], "--replace")
        os.chmod(v.dir, 0o700)
        got = loaded()
        check("session save --replace that can't save the vault: it fails, and the saved login is the one it was", rc == 4 and "cannot write" in out
              and got == 0 and v.payload()["sessions"]["work"]["saved_at"] == saved and files() == ["work.sealed"], (rc, got, files(), out))
        rc, out = save(archives[1], "--replace")
        got = loaded()
        check("...and with room, it's replaced", rc == 0 and got == 1 and files() == ["work.sealed"], (rc, got, files(), out))
        os.chmod(os.path.join(v.dir, "sessions"), 0o500)
        rc, out = v.own("session", "delete", "work")
        os.chmod(os.path.join(v.dir, "sessions"), 0o700)
        check("session delete says when the session's file is still there, and which it is", rc == 1 and "couldn't be deleted" in out
              and os.path.join(v.dir, "sessions", "work.sealed") in out.replace("\r\n", "") and "work" not in v.payload()["sessions"], (rc, out))
        save(archives[0])
        rc, out = v.own("session", "delete", "work")
        check("...and otherwise deletes both", rc == 0 and files() == [] and "work" not in v.payload()["sessions"], (rc, out, files()))


def cut_short(td):
    """A session's save or load that's stopped, or runs out of time, is an error, whatever its ssh had ended with by then (a program that ssh
    started can hold its output open for longer)."""
    def held(v, *argv, asks=None):
        """The command, once its ssh has ended that way with its stderr still open."""
        open(os.path.join(v.stubdir, "held-open-next"), "w").close()
        c = subprocess.Popen([v.bin, "session", *argv, "--vm", "vm"], env=v.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        if asks:
            v.unlocked.expect(f"Type {asks} to allow")
            v.unlocked.send(asks + "\n")
        end, state = time.time() + 60, ""
        while not state.startswith("Z") and time.time() < end:
            time.sleep(0.05)
            pid = next((x["pid"] for x in reversed(v.calls()) if x.get("kind") == "session:held"), None)
            state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout if pid else ""
        return c

    def ended(v, c, op):
        out = c.communicate(timeout=120)[0]
        rec = [x for x in v.audit() if x["op"] == op][-1]
        return c.returncode, json.loads(out or "{}").get("reason"), rec["result"], rec.get("reason")
    with ts.OwnVault(td, "late") as late, ts.OwnVault(td, "cut") as v:
        p = late.payload()
        p["sessions"]["ck"] = {"vm": "vm", "profile": "prof1", "saved_at": "2026-12-01T00:00:00Z", "bytes": 1024, "loads": 0, "kind": "cookies",
                               "sites": ["localhost"], "approval": "session"}
        late.put_payload(p)
        late.unlock()
        look = held(late, "load", "ck")                         # (the look at the profile's cookies has 30 s; the rest goes on meanwhile)
        with open(os.path.join(v.stubdir, "archive.tgz"), "wb") as f:
            f.write(ts.tarball([("prof1", "dir", None), ("prof1/Cookies", "file", b"jar")]))
        v.unlock()
        saved = v.run("session", "save", "work", "--vm", "vm", "--profile", "prof1", says=("Type work to allow", "work"))
        got, used = [], []
        for argv, asks, op in ((["save", "new", "--profile", "prof1"], "new", "session_save"), (["load", "work"], "work", "session_load")):
            if not v.unlocked:
                v.unlock()
            open(os.path.join(v.stubdir, "in-use-next"), "w").close()
            r = v.run("session", *argv, "--vm", "vm", says=(f"Type {asks} to allow", asks))
            used.append((r.returncode, "Chrome is using profile prof1" in r.stdout, [x["result"] for x in v.audit() if x["op"] == op][-1]))
            c = held(v, *argv, asks=asks)
            v.unlocked.send("\x03")
            got.append(ended(v, c, op))
            v.lock()
        check("a session's save and its load while a Chrome is using the profile: refused (exit 2)", used == [(2, True, "denied")] * 2, used)
        check("a session's save and its load, stopped at the unlock terminal after ssh had ended: an error (exit 4), not a refusal",
              saved.returncode == 0 and got == [(4, "interrupted", "error", "interrupted")] * 2, (saved.stderr, got))
        got = ended(late, look, "session_load")
        check("...and one that ran out of time", got == (4, "the VM didn't finish in time", "error", "the VM didn't finish in time"), got)


def requester_left(td):
    """A session's save or load whose requester goes away after ssh has ended well, with more of its output still to come: what came by then
    is never saved. A load that the VM had finished is recorded as one, marked. A load with more output than an answer may have is an error, whatever ssh ended with."""
    with ts.OwnVault(td, "left") as v:
        whole = ts.tarball([("prof1", "dir", None), ("prof1/Cookies", "file", b"jar")])
        with open(os.path.join(v.stubdir, "archive.tgz"), "wb") as f:
            f.write(whole)
        v.unlock()
        allow = ("Type work to allow", "work")
        saved = v.run("session", "save", "work", "--vm", "vm", "--profile", "prof1", says=allow)

        def left(op, *argv):
            """The command, killed once its ssh has ended: what the audit log says of it."""
            before = len([x for x in v.audit() if x["op"] == op])
            open(os.path.join(v.stubdir, "half-next"), "w").close()
            c = subprocess.Popen([v.bin, "session", *argv, "--vm", "vm"], env=v.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            v.unlocked.expect(allow[0])
            v.unlocked.send(allow[1] + "\n")

            def ended():
                pid = next((x["pid"] for x in reversed(v.calls()) if x.get("kind") == "session:held"), None)
                return pid and subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.startswith("Z")
            held = wait_for(ended, 60)
            c.kill()
            c.wait()
            wait_for(lambda: len([x for x in v.audit() if x["op"] == op]) > before, 60)
            return held, [x["result"] for x in v.audit() if x["op"] == op][before:]
        was = v.payload()["sessions"]["work"]
        got = left("session_save", "save", "work", "--profile", "prof1", "--replace")
        now = v.payload()["sessions"]["work"]
        r = v.run("session", "load", "work", "--vm", "vm", says=allow)
        loaded = os.path.join(v.stubdir, "loaded.tgz")
        check("session save --replace whose requester went away before all of the profile had come: the saved login stays as it was",
              saved.returncode == 0 and got == (True, ["cancelled"]) and now == was and r.returncode == 0
              and open(loaded, "rb").read() == whole, (saved.stderr, got, was, now, r.stdout))
        loads = v.payload()["sessions"]["work"]["loads"]
        got = left("session_load", "load", "work")
        check("...and a load that the VM had finished by then is recorded and counted as one, and the record says that its requester left",
              got == (True, ["ok"]) and loads == 1 and v.payload()["sessions"]["work"]["loads"] == 2 and v.audit()[-1].get("requester_left") is True,
              (got, loads, v.audit()[-1]))
        open(os.path.join(v.stubdir, "long-answer-next"), "w").close()
        r = v.run("session", "load", "work", "--vm", "vm", says=allow)
        check("a load with more output than an answer may have: an error (exit 4), not a refusal", r.returncode == 4
              and [x["result"] for x in v.audit() if x["op"] == "session_load"][-1] == "error", (r.returncode, r.stdout))


def who_listens(td):
    """What a look at who listens on the VM's port has said counts only when it ran to its end: one that was cut short, or couldn't be started,
    can't tell (an error that says so). A busy Mac's look gets the time it needs."""
    real, slow = "/usr/sbin/lsof \"$@\"", os.path.join(td, "slow")
    stand_ins = [os.path.join(td, n) for n in ("who-lsof", "busy-lsof")]

    def look(path, body):
        with open(path, "w") as f:
            f.write(f"#!/bin/sh\n{body}\n")
        os.chmod(path, 0o755)

    def save(v):
        r = v.run("session", "save", "work", "--vm", "vm", "--profile", "prof1", says=("Type work to allow", "work"))
        return r.returncode, r.stdout + r.stderr
    with ts.OwnVault(td, "who", MCOMP_VAULT_TEST_LSOF=stand_ins[0]) as v, ts.OwnVault(td, "busy", MCOMP_VAULT_TEST_LSOF=stand_ins[1]) as busy:
        for x in (v, busy):
            with open(os.path.join(x.stubdir, "archive.tgz"), "wb") as f:
                f.write(ts.tarball([("prof1", "dir", None), ("prof1/Cookies", "file", b"jar")]))
            x.unlock()
        open(slow, "w").close()
        look(stand_ins[1], f"if [ -e {slow} ]; then rm {slow}; sleep 17; fi\nexec {real}")
        late = []
        waited = threading.Thread(target=lambda: late.append(save(busy)))
        waited.start()                                          # (the rest goes on meanwhile)
        got = []
        for body in ("kill -9 $$", f"{real}\nkill -9 $$", None, "exit 1", f"exec {real}"):
            if body:
                look(stand_ins[0], body)
            else:
                os.unlink(stand_ins[0])
            got.append((*save(v), len(v.calls())))
        told = [(rc, "couldn't tell which program listens on 127.0.0.1:" in out, "nothing listens" in out, n) for rc, out, n in got]
        check("a look at who listens on the VM's port that's ended early (whether or not it had named the gateway by then), or that can't be started: "
              "nothing goes on, and it says that it couldn't tell", told[:3] == [(4, True, False, 0)] * 3, got[:3])
        check("...one that finds nothing says so, and one that finds the gateway lets it go on", told[3] == (4, False, True, 0) and got[4][0] == 0
              and told[4][3] > 0, got[3:])
        started = os.path.join(td, "started")
        look(stand_ins[0], f"touch {started}\nexec sleep 60")
        c = subprocess.Popen([v.bin, "session", "load", "work", "--vm", "vm"], env=v.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
        wait_for(lambda: os.path.exists(started), 60)
        v.unlocked.send("\x03")
        out = c.communicate(timeout=60)[0]
        check("...one that a lock ends says that", c.returncode == 4 and "the vault is locking" in out and "listens" not in out, (c.returncode, out))
        waited.join()
        check("...and one that takes 17 seconds is waited for", late[0][0] == 0 and not os.path.exists(slow), late)


def told_waiting(td):
    """The event for a session's load that waits for an answer names it in plain words, whatever computer it's for and however many of its
    sites."""
    spool = os.path.join(td, "told-spool")
    with ts.OwnVault(td, "told", MCOMP_EVENTS_SPOOL=spool) as v:
        p = v.payload()
        p["sessions"] = {n: {"vm": vm, "profile": "prof1", "saved_at": "2026-12-01T00:00:00Z", "bytes": 1024, "loads": 0, "kind": "cookies",
                             "sites": ["a.example", "b.example"], "approval": "each"} for n, vm in (("here", "vm"), ("away", "vm2"))}
        v.put_payload(p)
        v.unlock()
        for args in (["here"], ["here", "--site", "a.example"], ["away"], ["away", "--site", "a.example", "--site", "b.example"]):
            v.run("session", "load", *args, "--vm", "vm", says=(" to allow", "no"))
        got = [json.load(open(os.path.join(spool, n))) for n in sorted(os.listdir(spool))]
        told = [(e["message"].split(", asked by ")[0], e["data"]["op"]) for e in got if e["type"] == "approval_waiting"]
        check("the event for a session's load that waits says so in plain words, for some of its sites and on another VM too",
              told == [(f"Vault approval waiting: session load of {n} on VM vm", "session_load") for n in ("here", "here", "away", "away")], told)


def later_fields(td):
    """What a later version adds to the vault stays there when this one saves it, whichever command does (an unlock process goes on after
    an update until it locks), with the record it's in and no longer than that. (Two of the names here are also words in the vault's own
    records.)"""
    with ts.OwnVault(td, "later") as v:
        typed = [("Vault passphrase", PASS), ("Password for", "Dummy-later-1"), ("The same password again", "Dummy-later-1")]
        login = ["--kind", "password", "--origin", ts.SITE, "--username", "jane"]
        with open(os.path.join(v.stubdir, "archive.tgz"), "wb") as f:
            f.write(ts.tarball([("prof1", "dir", None), ("prof1/Cookies", "file", b"jar")]))
        v.unlock()
        for name in ("id", "other"):
            v.own("set", name, *login, says=typed)
        for name in ("created", "s2"):
            v.run("session", "save", name, "--vm", "vm", "--profile", "prof1", says=(f"Type {name} to allow", name))
        for name in ("id", "other"):
            v.own("rule", "add", "--secret", name, "--project", td, "--for", "1h", "--passphrase")
        p = v.payload()
        value = {"list": [1, 2.5, True, None, "\u00e9"], "text": "/later"}
        places = [(), ("secrets", "id"), ("secrets", "other"), ("vms", "vm"), ("sessions", "created"), ("sessions", "s2"), ("rules", 0), ("rules", 1)]

        def at(p, place):
            for k in place:
                p = p[k]
            return p
        for i, place in enumerate(places):
            at(p, place)["new_field"] = dict(value, n=i)
        p["later_too"] = 12345678901234567
        v.put_payload(p)

        def held():
            """The places that still have what was put there, each its own, and the vault without any of it."""
            p = v.payload()
            for where in ([("rules", i) for i in range(len(p.get("rules", [])))] + [(k, n) for k in ("secrets", "vms", "sessions") for n in p[k]] + [()]):
                got = at(p, where).pop("new_field", None)
                if got:
                    assert got == dict(value, n=got["n"]), got
                    yield got["n"]
            assert p.pop("later_too") == 12345678901234567
            assert "new_field" not in json.dumps(p)

        def after(what, gone, *argv, rc=0, **kw):
            left = sorted(set(range(len(places))) - set(gone))
            r = v.run(*argv, **kw) if what == "use" else v.own(*argv, **kw)
            r = (r.returncode, r.stdout) if what == "use" else r
            try:
                got = sorted(held())
            except (AssertionError, KeyError) as e:
                got = repr(e)[:300]
            return [] if r[0] == rc and got == left else [(argv[:3], r[0], r[1][-200:], got, left)]
        wrong = after("use", [], "fill", "id", "--vm", "vm", "--field", "password")
        used = v.payload()["secrets"]["id"].get("uses")
        wrong += after("use", [], "session", "load", "created", "--vm", "vm", says=("Type created to allow", "created"))
        wrong += after("own", [], "policy", "id", "--approval", "each")
        wrong += after("own", [], "session", "policy", "s2", "--approval", "each")
        wrong += after("own", [], "rule", "add", "--secret", "id", "--project", os.path.dirname(td), "--for", "1h", "--passphrase")
        wrong += after("own", [], "rotate-session-key")
        wrong += after("own", [], "rekey", says=[("Vault passphrase", PASS), ("New vault passphrase", PASS), ("same passphrase again", PASS)])
        check("a field a later version added stays in the vault, in the record it's in, when this one uses a secret or a session, changes one, adds a "
              "rule, or changes the keys; and what this version saves is saved", not wrong and used == 1, (used, wrong))
        v.lock()
        wrong = after("own", [6], "rule", "remove", v.payload()["rules"][0]["id"])
        wrong += after("own", [1, 6], "set", "id", *login[:-1], "kim", "--replace", says=typed)
        wrong += after("own", [1, 2, 6, 7], "delete", "other")
        wrong += after("own", [1, 2, 4, 6, 7], "session", "delete", "created")
        check("...and goes with that record: another account's secret under the name starts without it, and so does what comes after a deletion",
              not wrong, wrong)


def later_fields_early(td):
    """The same for a secret that an early version stored, which has no id: what replaces it gets one, for the same account and for another."""
    with ts.OwnVault(td, "early") as v:
        typed = [("Vault passphrase", PASS), ("Password for", "Dummy-later-1"), ("The same password again", "Dummy-later-1")]
        login = ["--kind", "password", "--origin", ts.SITE, "--username"]
        for name in ("same", "other"):
            v.own("set", name, *login, "jane", says=typed)
        p = v.payload()
        for name in ("same", "other"):
            p["secrets"][name].pop("id")
            p["secrets"][name]["new_field"] = "/later"
        v.put_payload(p)
        got = [v.own("set", name, *login, user, "--replace", says=typed) for name, user in (("same", "jane"), ("other", "kim"))]
        now = v.payload()["secrets"]
        check("a later version's field in a secret without an id: it stays with the same account's new value, and never goes to another account's",
              [rc for rc, _ in got] == [0, 0] and all(now[n].get("id") for n in now) and now["same"].get("new_field") == "/later"
              and "new_field" not in now["other"], (got, {n: sorted(now[n]) for n in now}))


def main():
    td = tempfile.mkdtemp(prefix="mcvo-", dir="/tmp")
    procs = []
    try:
        run(td, procs)
        for checks in (sealed_whole, cut_short, requester_left, who_listens, told_waiting, later_fields, later_fields_early):
            checks(td)
    finally:
        for p in procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
                os.waitpid(p.pid, 0)
            except (OSError, ChildProcessError):
                pass
            if isinstance(p, ts.Pty):
                p.close()
        shutil.rmtree(td, ignore_errors=True)
        h = subprocess.run(["shasum"], input=f"{LAB}:opsvm".encode(), capture_output=True).stdout.decode()[:8]
        try:
            os.rmdir(f"/tmp/mcomp-{os.getuid()}-{h}")
        except OSError:
            pass
    print(f"\n{sum(ts.results)}/{len(ts.results)} passed")
    return 0 if all(ts.results) else 1


def spec_walk(BIN, env, vdir, calls, audit_recs):
    """Round 4: every form of every vault command (its declaration, from the test build's _argspecs: options with one
    value, lists, flags, how many words) given what it doesn't take: an option of no form, another form's option, a word
    too many, a request for usage as an option's value (--site --help) and as a word (-hx). Each is a usage error (64)
    before anything runs: the unlocked vault is asked nothing, the VM is reached by nothing, no record is written and
    no file in the vault's folder changes. Found by review: `rule remove ID --site --help` removed the rule (--site was
    the add form's, read by nothing), and `revoke --all ID ID` revoked the first id."""
    specs = json.loads(subprocess.run([BIN, "_argspecs"], env=env, capture_output=True, text=True, timeout=30).stdout or "{}")
    allopts = {}
    for form, sp in specs.items():
        for o in sp["values"] + sp["lists"]:
            allopts[o] = True
        for o in sp["flags"]:
            allopts.setdefault(o, False)

    def base(form, sp):
        # The form's own words (and the option that picks it), then enough words for its minimum.
        picks = {"fill --request": ["fill", "--request", "0000abcd"], "pay --purchase": ["pay", "--purchase", "0" * 32],
                 "pay --done": ["pay", "--purchase", "0" * 32, "--done"], "token renew": ["token", "renew", "--all"],
                 "rule add code": ["rule", "add", "code"], "rule add relay": ["rule", "add", "relay"],
                 "rule add capture": ["rule", "add", "capture"], "rule add mint": ["rule", "add", "mint"]}
        argv = picks.get(form, form.split())
        have = {"rule add code": 1, "rule add relay": 1, "rule add capture": 1, "rule add mint": 1}.get(form, 0)
        return argv + [f"w{i}" for i in range(have, sp["min"])], have

    def snapshot():
        out = {}
        for root, _dirs, files in os.walk(vdir):
            for f in files:
                p = os.path.join(root, f)
                if not f.endswith(".sock") and os.path.isfile(p) and not os.path.islink(p):
                    out[p] = hashlib.sha256(open(p, "rb").read()).hexdigest()
        return out

    before, n_calls, n_recs = snapshot(), len(calls()), len(audit_recs())
    bad, tried = [], 0
    for form, sp in sorted(specs.items()):
        argv, have = base(form, sp)
        mine = set(sp["values"] + sp["lists"] + sp["flags"])
        cmd = form.split()[0]
        sibling = sorted(o for f2, s2 in specs.items() if f2 != form and f2.split()[0] == cmd
                         for o in s2["values"] + s2["lists"] + s2["flags"] if o not in mine)
        other = sibling[0] if sibling else sorted(o for o in allopts if o not in mine)[0]
        variants = [("an unknown option", argv + ["--no-such-option"]),
                    *([(f"a flag twice (--{sp['flags'][0]})", argv + [f"--{sp['flags'][0]}"] * (1 if f"--{sp['flags'][0]}" in argv else 2))]
                      if sp["flags"] else []),
                    (f"another form's option (--{other})", argv + [f"--{other}"] + (["x"] if allopts[other] else [])),
                    ("a request for usage as a word (-hx)", argv + ["-hx"])]
        if sp["max"] < 1000:
            variants.append(("a word too many", argv + [f"x{i}" for i in range(sp["max"] - max(sp["min"], have) + 1)]))
        if sp["values"]:
            v1 = sp["values"][0]
            variants.append((f"a value option twice (--{v1})", argv + [f"--{v1}", "x", f"--{v1}", "y"]))
        if sp["values"] or sp["lists"]:
            v = (sp["values"] + sp["lists"])[0]
            variants.append((f"a request for usage as --{v}'s value", argv + [f"--{v}", "--help"]))
            variants.append((f"a malformed one inline (--{v}=--help=x)", argv + [f"--{v}=--help=x"]))
        # Round 6: every flag and every value option of the form, not only the first, each after the valid line.
        for f in sp["flags"][1:]:
            variants.append((f"a flag twice (--{f})", argv + [f"--{f}"] * (1 if f"--{f}" in argv else 2)))
        for v in sp["values"][1:]:
            variants.append((f"a value option twice (--{v})", argv + [f"--{v}", "x", f"--{v}", "y"]))
        for v in sp["values"] + sp["lists"]:
            if v in ("tunnel-arg", "tunnel-check-arg", "arg", "check-arg"):   # (another program's own arguments: they may start with '-')
                continue
            variants.append((f"an option as --{v}'s value", argv + [f"--{v}", "--bogus"]))
            variants.append((f"an option as --{v}'s value (--{v}=--bogus)", argv + [f"--{v}=--bogus"]))
        for what, a in variants:
            tried += 1
            r = subprocess.run([BIN, *a], env=env, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
            if r.returncode != 64:
                bad.append((form, what, a, r.returncode, r.stderr[-160:]))
        # ...and the form's valid line itself is taken (MCOMP_PARSE_ONLY=1, a test build: it ends there with 99, never 0,
        # nothing done).
        r = subprocess.run([BIN, *argv], env=dict(env, MCOMP_PARSE_ONLY="1"), capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
        tried += 1
        if r.returncode != 99 or "parse-only:" not in r.stdout:
            bad.append((form, "its valid line", argv, r.returncode, r.stderr[-160:]))
    # The vault's other entry, ssh's ProxyCommand for a provider's tunnel (`_tunnel [--sha256 HEX] -- PROGRAM [ARGS...]`):
    # its own parser, outside the declarations. Its valid lines are taken (the program's own --help is the program's);
    # every misuse is refused (2) before anything runs.
    for a, ok in ((["--", "/usr/bin/true"], True), (["--sha256", "0" * 64, "--", "/usr/bin/true", "--help"], True),
                  (["--help"], False), (["-h"], False), (["--bogus", "--", "/usr/bin/true"], False),
                  (["--sha256", "--help", "--", "/usr/bin/true"], False),
                  (["--sha256", "0" * 64, "--sha256", "0" * 64, "--", "/usr/bin/true"], False),
                  (["--", "relative"], False), ([], False), (["--", "/usr/bin/true", "x"], True)):
        tried += 1
        r = subprocess.run([BIN, "_tunnel", *a], env=dict(env, MCOMP_PARSE_ONLY="1"), capture_output=True, text=True,
                           timeout=30, stdin=subprocess.DEVNULL)
        if (r.returncode == 99 and "parse-only:" in r.stdout) != ok or (not ok and r.returncode != 2):
            bad.append(("_tunnel", "valid" if ok else "misuse", a, r.returncode, r.stderr[-160:]))
    after = snapshot()
    changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
    check(f"every form of every vault command ({len(specs)} declarations, {tried} command lines): what it doesn't take is "
          "a usage error (64) before anything runs; nothing asked of the unlocked vault or the VM, no record, no file changed",
          len(specs) > 60 and not bad and not changed and len(calls()) == n_calls and len(audit_recs()) == n_recs,
          (bad[:6], changed[:4], len(calls()) - n_calls, len(audit_recs()) - n_recs))
    # runMain's every command has a declaration (or is ssh's ProxyCommand, or a test build's own): found in its source.
    src = open(os.path.join(LAB, "vault", "Commands.swift")).read()
    body = src[src.index("func runMain("):src.index("// MARK: - passphrase helpers")]
    cases = {c for line in re.findall(r'^\s*case ((?:"[^"]+",?\s*)+):', body, re.M) for c in re.findall(r'"([^"]+)"', line)}
    subs = {"ap2", "wba", "rule", "session", "audit-sink", "shop-cli", "dest"}
    undeclared = sorted(c for c in cases if c not in specs and c not in subs and c != "_tunnel"
                        and c not in ("test-legacy-totp-link", "test-agent-kind", "test-sink-cases", "test-mint-record"))
    check("runMain's every command has its declaration (vault/ArgSpecs.swift), found in its dispatch, not a list",
          len(cases) > 40 and not undeclared and all(any(k.startswith(s + " ") for k in specs) for s in subs), undeclared)
    # The two the review found, and that their right forms still go through (the parser, not the command, refused).
    rr = subprocess.run([BIN, "rule", "remove", "0000abcd", "--site", "--help"], env=env, capture_output=True, text=True,
                        timeout=30, stdin=subprocess.DEVNULL)
    rv = subprocess.run([BIN, "revoke", "--all", "deadbeef", "cafebabe"], env=env, capture_output=True, text=True, timeout=30,
                        stdin=subprocess.DEVNULL)
    ok = subprocess.run([BIN, "rule", "list", "--json"], env=env, capture_output=True, text=True, timeout=30,
                        stdin=subprocess.DEVNULL)
    # (round 5) `set --header` was declared a list but read once: a second header dropped the first, unread.
    hd = subprocess.run([BIN, "set", "x", "--kind", "api", "--api-host", "api.example.com", "--header", "INVALID",
                         "--header", "Authorization: Bearer {value}"], env=env, capture_output=True, text=True, timeout=30,
                        stdin=subprocess.DEVNULL)
    check("`set --header` takes one header: a second is a usage error (it once dropped the first unread)",
          hd.returncode == 64 and "--header given twice" in hd.stderr, (hd.returncode, hd.stderr[-160:]))
    check("`rule remove ID --site --help` and `revoke --all ID ID` are usage errors; `rule list --json` still answers",
          rr.returncode == 64 and "--site" in rr.stderr and rv.returncode == 64 and "at most 1 word" in rv.stderr
          and ok.returncode == 0, (rr.returncode, rr.stderr[-120:], rv.returncode, rv.stderr[-120:], ok.returncode))


def app_pattern_cases(owners, argv_cases, cases):
    """{(kind, field, pattern): [the indexes of the cases lib/owners.py tells otherwise when that pattern never
    matches]} for each app's bundle and helper in the agents' tables (owners.AGENT_APPS): the cases only it decides."""
    real, never, out = owners.AGENT_APPS, re.compile("(?!)"), {}
    try:
        for i, app in enumerate(real):
            for field in ("bundle", "helper"):
                owners.AGENT_APPS = tuple(dict(a, **{field: never}) if j == i else a for j, a in enumerate(real))
                out[(app["kind"], field, app[field].pattern)] = [
                    k for k, c in enumerate(cases) if owners.agent_of(7, argv_cases.table(owners, c)) != c["agent"]]
    finally:
        owners.AGENT_APPS = real
    return out


def run(td, procs):
    BIN = os.environ.get("MCOMP_VAULT_TEST_BIN")
    if not BIN:
        BIN = os.path.join(td, "bin", "mcomp-vault-test")
        r = subprocess.run([os.path.join(LAB, "scripts/build-vault.sh"), "--test", BIN], capture_output=True, text=True)
        check("build: test binary", r.returncode == 0, r.stderr[-800:])
    allow = ["--allow-multiplexer"] if ts.in_multiplexer() else []
    verify = os.path.join(LAB, "scripts/verify-audit.py")

    # --- the fake VM, keys, stub, as in test_secrets ------------------------------------------------
    home, vdir, sshdir = os.path.join(td, "home"), os.path.join(td, "v"), os.path.join(td, "ssh")
    spool = os.path.join(td, "spool")
    os.makedirs(home)
    os.makedirs(sshdir, mode=0o700)
    os.makedirs(spool, mode=0o700)
    for k in ("ops", "fill", "proxy", "hostkey"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "dummy", "-f", os.path.join(sshdir, k)], check=True)
    os.remove(os.path.join(sshdir, "hostkey"))
    hostkey = " ".join(open(os.path.join(sshdir, "hostkey.pub")).read().split()[:2])
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    open(os.path.join(sshdir, "known_hosts"), "w").write(f"[127.0.0.1]:{port} {hostkey}\n")
    lsof = subprocess.run(["/usr/sbin/lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fc"], capture_output=True, text=True).stdout
    my_name = next((l[1:] for l in lsof.splitlines() if l.startswith("c")), "")
    my_exe = subprocess.run(["ps", "-o", "comm=", "-p", str(os.getpid())], capture_output=True, text=True).stdout.strip()
    stubdir = os.path.join(td, "stub")
    os.makedirs(stubdir)
    stub_log = os.path.join(stubdir, "calls.jsonl")
    stub = os.path.join(stubdir, "ssh")
    open(stub, "w").write(ts.STUB.format(python=sys.executable, log=stub_log))
    os.chmod(stub, 0o755)
    open(os.path.join(stubdir, "archive.tgz"), "wb").write(
        ts.tarball([("prof1", "dir", None), ("prof1/Default", "dir", None), ("prof1/Default/Cookies", "file", b"dummy-jar-77" * 40)]))
    fake = os.path.join(td, "fake", "claude")
    os.makedirs(os.path.dirname(fake))
    open(fake + ".c", "w").write(FAKE_CLAUDE_C)
    r = subprocess.run(["cc", "-o", fake, fake + ".c"], capture_output=True, text=True)
    check("a stand-in process named claude builds", r.returncode == 0, r.stderr)
    proj1, proj2 = os.path.realpath(os.path.join(td, "proj1")), os.path.realpath(os.path.join(td, "proj2"))
    os.makedirs(os.path.join(proj1, "sub"))
    os.makedirs(proj2)

    def calls():
        return [json.loads(l) for l in open(stub_log)] if os.path.exists(stub_log) else []

    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home, "MCOMP_VAULT_DIR": vdir, "LANG": "en_US.UTF-8",
           "MCOMP_VAULT_TEST_IGNORE_AGENT": "1",
           "MCOMP_VAULT_TEST_UNREADABLE_ARGS": "nodejs",   # a stand-in interpreter whose arguments can't be read
           "MCOMP_VAULT_TEST_SSH": stub}
    sock = os.path.join(vdir, "vault.sock")
    alog = os.path.join(vdir, "audit.jsonl")

    # Strict arguments (round 3): a second value for an option that takes one is a usage error (exit 64), refused before
    # anything is done; the options a command reads as a list (--site, --fill, ...) still repeat; an option a command
    # doesn't have, and a word beyond its arguments, are refused as before.
    n0 = len(calls())
    strict = []
    for argv, want in ((["fill", "x", "--vm", "opsvm", "--vm", "other", "--field", "password"], "--vm given twice"),
                       (["token", "x", "--ttl", "5m", "--ttl", "9m"], "--ttl given twice"),
                       (["pay", "card", "--origin", "https://a.example", "--origin", "https://b.example",
                         "--total-selector", "#t"], "--origin given twice"),
                       (["login", "x", "--vm", "opsvm", "--password-selector", "#p", "--password-selector", "#q"],
                        "--password-selector given twice"),
                       (["fill", "x", "--vm", "opsvm", "--field", "password", "--no-such-option"], "unknown option"),
                       (["delete", "x", "extra-word"], "usage")):
        r = subprocess.run([BIN, *argv], env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        strict.append((argv[0], r.returncode, want in r.stderr, r.stderr[-160:]))
    r = subprocess.run([BIN, "session", "load", "x", "--vm", "opsvm", "--site", "a.example", "--site", "b.example"],
                       env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    check("strict arguments: a second value for an option that takes one, an unknown option or an extra word is a "
          "usage error (64), refused before the VM is reached; a list option (--site) still repeats",
          all(rc == 64 and said for _c, rc, said, _e in strict) and "given twice" not in r.stderr
          and len(calls()) == n0, (strict, r.returncode, r.stderr[-200:]))

    def client(*args, extra=None, timeout=120):
        r = subprocess.run([BIN, *args], capture_output=True, text=True, env=dict(env, **(extra or {})),
                           stdin=subprocess.DEVNULL, timeout=timeout)
        outputs.append(r.stdout + r.stderr)
        return r

    def js(text):
        try:
            return json.loads(text.strip().splitlines()[-1])
        except (ValueError, IndexError, AttributeError):
            return {}

    def tty(argv, answers, extra=None, timeout=90):
        p = ts.Pty(argv, dict(env, **(extra or {})))
        try:
            for want, say in answers:
                p.expect(want)
                if say is not None:
                    p.send(say() if callable(say) else say)
            rc = p.wait(timeout)
        finally:
            p.close()
        return rc, p.text()

    counter = [0]

    def detached_start(*args):
        """The client with no Claude Code process among its ancestors (its parent shell is orphaned)."""
        counter[0] += 1
        out = os.path.join(td, f"det{counter[0]}.out")
        script = f"({shlex.join([BIN, *args])} >{shlex.quote(out)} 2>&1; echo $? >{shlex.quote(out + '.rc')}) &"
        subprocess.run(["/bin/sh", "-c", script], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        return out

    def detached_wait(out, timeout=60):
        wait_for(lambda: os.path.exists(out + ".rc") and open(out + ".rc").read().strip(), timeout)
        text = open(out).read() if os.path.exists(out) else ""
        outputs.append(text)
        rc = open(out + ".rc").read().strip() if os.path.exists(out + ".rc") else "999"
        return int(rc or 999), text

    def detached(*args, timeout=60):
        return detached_wait(detached_start(*args), timeout)

    def as_claude(project, *commands):
        """Run client commands one after another under one stand-in Claude Code process in `project`."""
        counter[0] += 1
        outs = [os.path.join(td, f"cl{counter[0]}-{i}.out") for i in range(len(commands))]
        script = "; ".join(f"{shlex.join([BIN, *c])} >{shlex.quote(o)} 2>&1; echo $? >{shlex.quote(o + '.rc')}"
                           for c, o in zip(commands, outs))
        p = subprocess.Popen([fake, project, "/bin/sh", "-c", script], env=env, stdin=subprocess.DEVNULL)
        procs.append(p)
        return p, outs

    def as_agent(argv0, project, *commands, exe=None):
        """as_claude, under another stand-in: argv0 is the program and its leading arguments ([codex], or [codex,
        "app-server"]), then the project folder; exe runs another program under argv0's name (a process title)."""
        counter[0] += 1
        outs = [os.path.join(td, f"ag{counter[0]}-{i}.out") for i in range(len(commands))]
        script = "; ".join(f"{shlex.join([BIN, *c])} >{shlex.quote(o)} 2>&1; echo $? >{shlex.quote(o + '.rc')}"
                           for c, o in zip(commands, outs))
        p = subprocess.Popen([*argv0, project, "/bin/sh", "-c", script], env=env, stdin=subprocess.DEVNULL, executable=exe)
        procs.append(p)
        return p, outs

    def as_argv(argv, project, *commands, exe=None):
        """as_agent, under a stand-in whose arguments are exactly argv (FAKE_ARGV_C: the project and the commands reach
        it through its environment); exe runs another program under argv[0]'s name."""
        counter[0] += 1
        outs = [os.path.join(td, f"av{counter[0]}-{i}.out") for i in range(len(commands))]
        script = "; ".join(f"{shlex.join([BIN, *c])} >{shlex.quote(o)} 2>&1; echo $? >{shlex.quote(o + '.rc')}"
                           for c, o in zip(commands, outs))
        p = subprocess.Popen(argv, env=dict(env, MCOMP_STANDIN_PROJECT=project, MCOMP_STANDIN_COMMAND=script),
                             stdin=subprocess.DEVNULL, executable=exe)
        procs.append(p)
        return p, outs

    def claude_results(p, outs, timeout=60):
        p.wait(timeout)
        res = []
        for o in outs:
            text = open(o).read() if os.path.exists(o) else ""
            outputs.append(text)
            rc = open(o + ".rc").read().strip() if os.path.exists(o + ".rc") else "999"
            res.append((int(rc or 999), text))
        return res

    def audit_recs():
        return [json.loads(l) for l in open(alog)] if os.path.exists(alog) else []

    def canon(o):
        return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    def rehash(e):
        e.pop("hash", None)
        e["hash"] = hashlib.sha256(canon(e).encode()).hexdigest()
        return e

    def rewrite_last(change):
        """What an agent running as the user can do: change the newest record and recompute its hash."""
        lines = open(alog).read().splitlines()
        e = json.loads(lines[-1])
        change(e)
        rehash(e)
        lines[-1] = canon(e)
        with open(alog, "w") as f:
            f.write("\n".join(lines) + "\n")
        return e

    def append_forged(fields):
        """A whole new record, chained and hashed correctly, without the vault's key."""
        last = json.loads(open(alog).read().splitlines()[-1])
        e = dict(fields, seq=last["seq"] + 1, prev=last["hash"], ts="2026-01-01T00:00:00.000000Z",
                 id="00000000-0000-4000-8000-%012d" % (last["seq"] + 1))
        rehash(e)
        with open(alog, "a") as f:
            f.write(canon(e) + "\n")
        return e

    def start_unlock(args=(), extra=None, passphrase=PASS):
        p = ts.Pty([BIN, "unlock", *args], dict(env, **(extra or {})))
        procs.append(p)
        p.expect("Vault passphrase: ")
        p.send(passphrase + "\n")
        p.expect("unlocked until")
        wait_for(lambda: os.path.exists(sock), 5, 0.05)
        return p

    def spool_events():
        evs = []
        for f in sorted(glob.glob(os.path.join(spool, "*.json"))):
            try:
                evs.append(json.load(open(f)))
            except ValueError:
                evs.append({"bad": f})
        return evs

    # --- 1. the Secure Enclave and the recovery key -----------------------------------------------
    ver = json.loads(client("version", "--json").stdout)
    enclave = bool(ver.get("enclave_available"))
    print(f"(Secure Enclave available: {enclave})")
    nodir = os.path.join(td, "v-noenclave")
    rc, out = tty([BIN, "init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")],
                  extra={"MCOMP_VAULT_DIR": nodir})
    h0 = json.load(open(os.path.join(nodir, "vault.json"))) if os.path.exists(os.path.join(nodir, "vault.json")) else {}
    check("init --no-enclave: passphrase only, no recovery key", rc == 0 and "passphrase only" in out and "RECOVERY KEY" not in out
          and not h0.get("enclave") and h0.get("version") == 2, out)
    rc, out = tty([BIN, "init"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")])
    hdr = json.load(open(os.path.join(vdir, "vault.json")))
    rk1 = (RECOVERY_RE.findall(out) or [""])[0]
    if enclave:
        check("init: bound to the Secure Enclave by default, with a one-time recovery key", rc == 0 and "Secure Enclave" in out
              and bool(rk1) and hdr.get("enclave") and {w["kind"] for w in hdr.get("wraps", [])} == {"passphrase", "recovery"}, out)
        check("the recovery key isn't stored in the vault folder", not any(rk1 in open(f, errors="replace").read()
                                                                           for f in glob.glob(vdir + "/*") if os.path.isfile(f)))
    else:
        check("init without a Secure Enclave: passphrase only", rc == 0 and "passphrase only" in out, out)
    olddir = os.path.join(td, "vold")
    oenv = {"MCOMP_VAULT_DIR": olddir}
    olog = os.path.join(olddir, "audit.jsonl")
    os.mkdir(olddir, 0o700)
    with open(olog, "w") as f:              # a line as the first versions wrote them, before the chain: no seq, no hash
        f.write('{"name": "old0", "op": "fill", "result": "ok", "time": "2026-01-01T00:00:00Z"}\n')
    tty([BIN, "init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")],
        extra=dict(oenv, MCOMP_VAULT_TEST_OLD_VAULT="1"))
    rc, out = tty([BIN, "set", "old1", "--kind", "text", "--origin", SITE], [("Vault passphrase", PASS + "\n"), ("Value for old1", TEXT_O + "\n")],
                  extra=oenv)
    orecs = [json.loads(l) for l in open(olog)]
    check("a vault from before the audit key (test switch) gets one on its next change; its earlier record has no MAC, the new one has",
          rc == 0 and orecs[1].get("seq") == 1 and "mac" not in orecs[1] and "mac" in orecs[-1], [sorted(r) for r in orecs])
    po = ts.Pty([BIN, "unlock", *allow], dict(env, **oenv))
    procs.append(po)
    po.expect("Vault passphrase: ")
    po.send(PASS + "\n")
    po.expect("unlocked until")
    r = client("audit", "--verify", extra=oenv)
    check("audit --verify on the upgraded vault: its older records (one from before the chain, one from before the audit key) are "
          "legacy, not forgeries", r.returncode == 0 and "2 from before the vault had an audit key" in r.stdout and "checks out" in r.stdout,
          r.stdout + r.stderr)
    r = subprocess.run([sys.executable, "-I", verify, olog], capture_output=True, text=True)
    check("verify-audit.py counts a line from before the chain, and says that nothing proves it", r.returncode == 0
          and "1 line without a hash before them" in r.stdout and "the 1 line without a hash" in r.stdout.split("Doesn't prove")[-1], r.stdout)

    # What can happen to the end of the log outside the vault: half a line (the power went, or the writer was killed), and
    # a line made up by another program with a number no count reaches.
    def odd_end(text):
        """Add text to the log's end; then two uses (refused: this vault has no VM). The records the two wrote."""
        n_ = len(open(olog).read().splitlines())
        with open(olog, "a") as f:
            f.write(text)
        for _ in range(2):
            client("fill", "old1", "--vm", "opsvm", "--field", "text", extra=oenv)
        out_ = []
        for l_ in open(olog).read().splitlines()[n_:]:
            try:
                out_.append(json.loads(l_))
            except ValueError:
                pass
        return [e_ for e_ in out_ if e_.get("op") == "fill"]
    as_was = open(olog).read()
    top = json.loads(as_was.splitlines()[-1])["seq"]
    got = odd_end('{"approval":"-","chars":')
    check("half a line at the end of the audit log doesn't take the next record with it: that one is whole, on a line of its own, "
          "and the numbers go on", [e.get("seq") for e in got] == [top + 1, top + 2], got)
    got = odd_end('{"hash":"x","seq":9223372036854775807}\n')
    alive = json.loads(client("status", "--json", extra=oenv).stdout or "{}").get("unlocked") is True
    check("a made-up line whose number no count reaches stops nothing: the vault stays unlocked and goes on writing its records",
          alive and [e.get("seq") for e in got] == [top + 3, top + 4], (alive, got, po.text()[-300:]))
    r = client("audit", "--verify", "--json", extra=oenv)
    got = json.loads(r.stdout) if r.stdout.startswith("{") else {}
    check("audit --verify names those two lines, once each, and nothing else", r.returncode == 4 and got.get("problem_count") == 2
          and all("isn't a record" in x for x in got.get("problems", [])), got or r.stdout + r.stderr)
    # Numbers near the largest one that counts (2**53), in made-up lines: the vault's own go on from its last record, so they
    # never get past what everything that reads them takes. The upper half (past 2**52) is for records with the vault's own MAC.
    made_up = lambda n_: canon({"hash": "x", "seq": n_}) + "\n"  # noqa: E731
    got = {n_: [e.get("seq") for e in odd_end(made_up(n_))] for n_ in (2 ** 53 + 1, 2 ** 53, 2 ** 52 + 1)}
    check("made-up lines with the largest numbers don't move the vault's: its records go on from its last one",
          list(got.values()) == [[top + i, top + i + 1] for i in (5, 7, 9)], (top, got))
    last = got[2 ** 52 + 1][-1]
    got = [e.get("seq") for e in odd_end(("x" * 1000 + "\n") * 300)]
    check("nor do 300 KB of lines that aren't records: the numbers don't start again", got == [last + 1, last + 2], (last, got))
    problems = lambda: json.loads(client("audit", "--verify", "--json", extra=oenv).stdout or "{}").get("problem_count")  # noqa: E731
    got = [e.get("seq") for e in odd_end(made_up(2 ** 52))]
    before = problems()
    got += [e.get("seq") for e in odd_end("")]
    check("after a line with the largest number one without that MAC can have, the vault's own records still are records: audit "
          "--verify has nothing against them", got == [2 ** 52 + i for i in (1, 2, 3, 4)] and before and problems() == before, (got, before, problems()))
    if alive:
        po.send("\x03")
    po.wait(15)
    # The same while the vault is locked: a program without its key can't check that MAC, and goes by the number of the record before.
    end = json.loads(open(olog).read().splitlines()[-1])
    head = client("audit", "--head", extra=oenv).stdout.strip()
    odd = canon({"seq": end["seq"] + 3})        # (a line with a number and no hash is no record, but the numbers go on from it)
    got = odd_end("") + odd_end(odd + "\n")
    po = ts.Pty([BIN, "unlock", *allow], dict(env, **oenv))
    procs.append(po)
    po.expect("Vault passphrase: ")
    po.send(PASS + "\n")
    po.expect("unlocked until")
    r = json.loads(client("audit", "--verify", "--json", extra=oenv).stdout or "{}")
    po.send("\x03")
    po.wait(15)
    check("...and while it's locked, for programs without its key: audit --head gives the log's last record, each refusal takes the "
          "next number and links to the line before it, and audit --verify has nothing against them",
          end["seq"] > 2 ** 52 + 4 and head == f"{end['seq']}:{end['hash']}" and [e.get("result") for e in got] == ["locked"] * 4
          and [e.get("seq") for e in got] == [end["seq"] + i for i in (1, 2, 4, 5)]
          and [e.get("prev") for e in got] == [end["hash"], got[0]["hash"], hashlib.sha256(odd.encode()).hexdigest(), got[2]["hash"]]
          and r.get("problem_count") == (before or 0) + 1 and r.get("unverified") == 4,
          (end["seq"], [e.get("seq") for e in got], head[:24], before, r.get("problem_count"), r.get("unverified"), r.get("problems"), got))
    with open(olog, "w") as f:
        f.write(as_was + made_up(2 ** 53))
    r = client("fill", "old1", "--vm", "opsvm", "--field", "text", extra=oenv)
    last = json.loads(open(olog).read().splitlines()[-1])
    check("...and a refusal written while the vault is locked, by a program without its key, goes on from the last record too",
          r.returncode == 3 and last.get("result") == "locked" and last.get("seq") == top + 1, (r.returncode, top, last))
    st = client("status")
    check("status says how the vault is keyed", "keys:" in st.stdout and (("Secure Enclave" in st.stdout) == enclave), st.stdout)

    # --- 2. secrets, rotation ---------------------------------------------------------------------------
    rc, out = tty([BIN, "set", "web-login", "--kind", "password", "--origin", SITE, "--username", "dummy-user"],
                  [("Vault passphrase", PASS + "\n"), ("Password for web-login", PW_VALUE + "\n"), ("same password again", PW_VALUE + "\n")])
    check("set web-login", rc == 0, out)
    rc, out = tty([BIN, "set", "web-login", "--kind", "password", "--origin", SITE], [("Vault passphrase", PASS + "\n")])
    check("set over an existing secret is refused without --replace (before asking for a value)", rc != 0 and "--replace" in out
          and "Password for" not in out, out)
    rc, out = tty([BIN, "set", "web-login", "--kind", "password", "--origin", SITE, "--username", "dummy-user", "--replace"],
                  [("Vault passphrase", PASS + "\n"), ("Password for web-login", PW_VALUE + "x\n"), ("same password again", PW_VALUE + "x\n")])
    check("set --replace rotates it", rc == 0, out)
    recs = audit_recs()
    check("the audit log records the rotation", any(x.get("op") == "rotate" and x.get("name") == "web-login" for x in recs))
    rc, out = tty([BIN, "set", "web-each", "--kind", "password", "--origin", SITE, "--approval", "each"],
                  [("Vault passphrase", PASS + "\n"), ("Password for web-each", PW_VALUE + "\n"), ("same password again", PW_VALUE + "\n")])
    check("set web-each (asks each time)", rc == 0, out)
    rc, out = tty([BIN, "set", "scoped", "--kind", "password", "--origin", SITE, "--project", proj1],
                  [("Vault passphrase", PASS + "\n"), ("Password for scoped", PW_VALUE + "\n"), ("same password again", PW_VALUE + "\n")])
    check("set scoped --project DIR", rc == 0 and "only for Claude Code sessions in" in out, out)

    up = http_server(Upstream)
    upstream = f"127.0.0.1:{up.server_address[1]}"
    r = client("set", "api1", "--kind", "api", "--api-host", "https://x.example")
    check("set --kind api refuses a URL as --api-host", r.returncode == 64, r.stderr)
    took = [h for h in ("api.example.com:65536", "api.example.com:99999", "api.example.com:0", "api.example.com:", "api.example.com/", "a..b",
                        "-a.example", "a-.example", "x" * 64 + ".example")
            if client("set", "api1", "--kind", "api", "--api-host", h).returncode != 64]
    check("...and a host that can't be one, as it does for sites: a port outside 1-65535, an empty part, one too long or that starts or "
          "ends with '-'", not took, took)
    rc, out = tty([BIN, "set", "short", "--kind", "api", "--api-host", upstream], [("Vault passphrase", PASS + "\n"), ("API key for short", "abc\n")])
    check("an API key under 8 characters is refused", rc != 0 and "at least 8" in out, out)
    rc, out = tty([BIN, "set", "api1", "--kind", "api", "--api-host", upstream, "--header", "Authorization: Bearer {value}",
                   "--api-path-prefix", "/v1/"], [("Vault passphrase", PASS + "\n"), ("API key for api1", UPSTREAM_VALUE + "\n")])
    check("set an api secret (host, header template, path prefix)", rc == 0 and UPSTREAM_VALUE not in out, out)
    rc, out = tty([BIN, "set", "api2", "--kind", "api", "--api-host", upstream, "--header", "x-api-key: {value}"],
                  [("Vault passphrase", PASS + "\n"), ("API key for api2", UPSTREAM_VALUE + "2\n")])
    check("set an api secret with an x-api-key header", rc == 0, out)

    # --- 3. bind through bin/metacomputer: the proxy account is filled in --------------------------------
    conf = os.path.join(td, "ops-vm.env")
    open(conf, "w").write(f'VM_NAME=opsvm\nSSH_PORT={port}\nSSH_DIR="{sshdir}"\nRUN_DIR="{td}/run"\nLOG_DIR="{td}/logs"\n'
                          f'ACTION_LOG=on\nACTION_LOG_KEY="{sshdir}/action-log"\nGUEST_USER=cua\n')
    # MCOMP_EVENTS_DIR: the event stream's settings and state in a folder of the test's own (no sinks), so
    # nothing reaches the user's real event sinks.
    wrapper = {"MCOMP_CONFIG": conf, "MCOMP_VAULT_BIN": BIN, "MCOMP_VAULT_ALLOW_TEST_BUILD": "1", "MCOMP_EVENTS_SPOOL": spool,
               "MCOMP_EVENTS_DIR": os.path.join(td, "events-cfg")}
    mc = os.path.join(LAB, "bin/metacomputer")
    rc, out = tty([mc, "secrets", "bind", "--gateway", my_exe], [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")],
                  extra=wrapper)
    check("metacomputer secrets bind pins the proxy account (mcproxy, port 18765) when the proxy key exists", rc == 0
          and "api tokens    as mcproxy" in out and "127.0.0.1:18765" in out and "Bound VM opsvm" in out, out)
    common = ["--port", str(port), "--host-key-line", hostkey, "--fill-key", sshdir + "/fill", "--fill-user", "mcfill",
              "--ops-key", sshdir + "/ops", "--ops-user", "cua", "--gateway", my_exe]
    rc, out = tty([BIN, "bind", "oldvm", *common], [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")])
    check("bind without a proxy account says api tokens need one", rc == 0 and "no proxy account" in out, out)
    rc, out = tty([BIN, "bind", "refusevm", *common, "--proxy-key", sshdir + "/proxy", "--proxy-user", "mcproxy", "--proxy-port", "18765"],
                  [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")])
    check("bind a second VM with a proxy account", rc == 0, out)

    # --- 4. locked: exit 3, and one needs_you/vault_locked event from the event stream's exit hook -------------
    def locked_events():
        lp = os.path.join(td, "logs", "events.jsonl")
        evs = [json.loads(l) for l in open(lp)] if os.path.exists(lp) else []
        return [e for e in evs if e.get("family") == "needs_you" and e.get("type") == "vault_locked"]
    r = subprocess.run([mc, "secrets", "fill", "web-login", "--field", "password"], capture_output=True, text=True,
                       env=dict(env, **wrapper), timeout=120, stdin=subprocess.DEVNULL)
    outputs.append(r.stdout + r.stderr)
    evs = locked_events()
    check("metacomputer secrets fill while locked: exit 3 and one needs_you/vault_locked event (the event stream's hook)",
          r.returncode == 3 and len(evs) == 1 and evs[0].get("severity") == "warn" and "unlock" in (evs[0].get("action") or ""),
          (r.returncode, evs))
    r = subprocess.run([mc, "secrets", "token", "api1"], capture_output=True, text=True, env=dict(env, **wrapper), timeout=120,
                       stdin=subprocess.DEVNULL)
    check("metacomputer secrets token while locked: exit 3, and still just one vault_locked (no second report, no spool file "
          "of the wrapper's own)", r.returncode == 3 and len(locked_events()) == 1
          and not any(e.get("type") == "vault_locked" for e in spool_events()), (r.returncode, len(locked_events())))

    # --- 5. rekey and recover ----------------------------------------------------------------------------
    salt0 = hdr["kdf"].get("salt")
    rc, out = tty([BIN, "rekey"], [("Vault passphrase", PASS + "\n"), ("New vault passphrase", PASS2 + "\n"),
                                   ("same passphrase again", PASS2 + "\n")])
    hdr2 = json.load(open(os.path.join(vdir, "vault.json")))
    rk2 = (RECOVERY_RE.findall(out) or [""])[0]
    check("rekey: new passphrase, new salt" + (", new recovery key" if enclave else ""), rc == 0 and "Rekeyed" in out
          and hdr2["kdf"].get("salt") != salt0 and (not enclave or (rk2 and rk2 != rk1)), out)
    rc, out = tty([BIN, "unlock"], [("Vault passphrase", PASS + "\n")])
    check("after rekey the old passphrase is refused", rc != 0 and "wrong passphrase" in out, out)
    if enclave:
        rc, out = tty([BIN, "recover"], [("Recovery key", rk1 + "\n")])
        check("after rekey the old recovery key is refused", rc != 0 and "wrong recovery key" in out, out)
        saved = open(os.path.join(vdir, "vault.json")).read()
        h = json.loads(saved)
        blob = bytearray(__import__("base64").b64decode(h["enclave"]["key"]))
        blob[len(blob) // 2] ^= 0x55
        h["enclave"]["key"] = __import__("base64").b64encode(bytes(blob)).decode()
        open(os.path.join(vdir, "vault.json"), "w").write(json.dumps(h))
        rc, out = tty([BIN, "recover"], [("Recovery key", rk2 + "\n")])
        open(os.path.join(vdir, "vault.json"), "w").write(saved)
        check("a changed Enclave setting in the header breaks every key wrap, the recovery key's too (they're bound to it)",
              rc != 0 and "wrong recovery key" in out, out)
        gone = {"MCOMP_VAULT_TEST_NO_ENCLAVE": "1"}      # another Mac, or a reset Enclave
        rc, out = tty([BIN, "unlock"], [("Vault passphrase", PASS2 + "\n")], extra=gone)
        check("on a Mac whose Enclave can't use the vault's key, the passphrase alone can't open it; it says to recover", rc != 0
              and "recover" in out, out)
        rc, out = tty([BIN, "recover", "--no-enclave"], [("Recovery key", rk2.lower().replace("-", " ") + "\n"), ("Choose a passphrase", None),
                                                         ("New vault passphrase", PASS3 + "\n"), ("same passphrase again", PASS3 + "\n")],
                      extra=gone)
        hdr3 = json.load(open(os.path.join(vdir, "vault.json")))
        check("recover there: opens with the recovery key (any case, spaces for dashes), sets a new passphrase (here without an Enclave)",
              rc == 0 and "Recovered" in out and "passphrase only" in out and not hdr3.get("enclave"), out)
        rc, out = tty([BIN, "rekey", "--enclave"], [("Vault passphrase", PASS3 + "\n"), ("New vault passphrase", PASS3 + "\n"),
                                                    ("same passphrase again", PASS3 + "\n")])
        rk3 = (RECOVERY_RE.findall(out) or [""])[0]
        hdr3 = json.load(open(os.path.join(vdir, "vault.json")))
        check("rekey --enclave moves it back onto this Mac's Enclave, with a new recovery key", rc == 0 and hdr3.get("enclave")
              and rk3 and rk3 not in (rk1, rk2), out)
        current = PASS3
    else:
        current = PASS2
    rc, out = tty([BIN, "delete", "short"], [("Vault passphrase", current + "\n")])
    check("the current passphrase opens the vault", "wrong passphrase" not in out, out)
    pause = os.path.join(td, "rekey-pause")
    pr = ts.Pty([BIN, "rekey"], dict(env, MCOMP_VAULT_TEST_PAUSE_REKEY=pause))
    procs.append(pr)
    for want, say in (("Vault passphrase", current), ("New vault passphrase", current), ("same passphrase again", current)):
        pr.expect(want)
        pr.send(say + "\n")
    waited = wait_for(lambda: os.path.exists(pause + ".waiting"), 60)
    rc, out = tty([BIN, "set", "race-secret", "--kind", "text", "--origin", SITE],
                  [("Vault passphrase", current + "\n"), ("Value for race-secret", RACE_VALUE + "\n")])
    open(pause, "w").close()
    rrc = pr.wait(90)
    rc2, out2 = tty([BIN, "delete", "race-secret"], [("Vault passphrase", current + "\n")])
    check("rekey keeps a secret set while it was making its new keys (one lock across reload and save)",
          waited and rc == 0 and rrc == 0 and rc2 == 0 and "no secret named" not in out2, (waited, rc, rrc, out2[-300:]))

    # --- 6. audit sinks: four kinds at once ----------------------------------------------------------------
    rx = http_server(Receiver)
    hp = rx.server_address[1]
    certs, err = make_certs(td)
    check("a throwaway CA and server certificate", certs is not None, err)
    ca, srv_cert, srv_key = certs if certs else (None, None, None)
    sl = SyslogTLS(srv_cert, srv_key) if certs else None
    for kind, url, why in (("webhook", "http://example.com/x", "http only for loopback"),
                           ("syslog", f"https://127.0.0.1:{hp}/x", "syslog+tls"),
                           ("syslog", f"syslog://127.0.0.1:{hp}", "syslog+tls"),
                           ("otlp", "https://user:pw@example.com/", "plain URL")):
        r = client("audit-sink", "add", "x", "--kind", kind, "--url", url)
        check(f"audit-sink add refuses {kind} {url}", r.returncode == 64, r.stderr)
    r = client("audit-sink", "add", "x", "--kind", "webhook", "--url", f"http://127.0.0.1:{hp}/hook")
    check("audit-sink add without a terminal is refused", r.returncode != 0 and "own terminal" in r.stderr)
    keys = {}
    collector_tok = "dummy-collector-tok-9"
    sinks = [("hook", "webhook", f"http://127.0.0.1:{hp}/hook", ["--header", "X-Test: one"], []),
             ("otel", "otlp", f"http://127.0.0.1:{hp}/otlp", ["--header", "X-Collector-Token: {ask}"],
              [("Value of the X-Collector-Token header", collector_tok + "\n")]),
             ("sys", "syslog", f"syslog+tls://127.0.0.1:{sl.port if sl else 9}", ["--ca", ca or "/dev/null"], []),
             ("phone", "ntfy", "ask", [], [("URL for the audit sink phone", f"http://127.0.0.1:{hp}/ntfy/topic-dummy\n")])]
    for name, kind, url, extra_args, more in sinks:
        rc, out = tty([BIN, "audit-sink", "add", name, "--kind", kind, "--url", url, *extra_args],
                      [("Vault passphrase", current + "\n"), *more])
        m = KEY_RE.search(out)
        keys[name] = m.group(1) if m else None
        check(f"audit-sink add {name} ({kind})" + (" (typed with the echo off)" if more else ""), rc == 0
              and f"Added the audit sink {name}" in out and (kind == "ntfy" or keys[name]) and collector_tok not in out
              and "topic-dummy" not in out, out)
    rc, out = tty([BIN, "audit-sink", "show", "hook", "--key"], [("Vault passphrase", current + "\n")])
    check("audit-sink show --key (with the passphrase) shows the same key", rc == 0 and keys["hook"] and keys["hook"] in out, out)
    starts = {}
    for x in audit_recs():
        if x.get("op") == "audit_sink_add":
            starts[x["name"]] = x["seq"] - 1
    r = client("audit-sink", "list")
    check("audit-sink list while locked: each sink and how far it got, no settings shown", r.returncode == 0 and "unlock it to see" in r.stdout
          and all(f"  {n_}  delivered through #" in r.stdout for n_ in ("hook", "otel")) and "127.0.0.1" not in r.stdout, r.stdout)

    # The proxy's limits made small, so the tests needn't wait long: 6 connections per VM (one more waits 1.5 s,
    # then gets 503), the head within 3 s, the answer within 3 s.
    T = {"MCOMP_VAULT_TEST_LISTENERS": my_name, "MCOMP_VAULT_TEST_PROMPT_TIMEOUT": "8", "MCOMP_VAULT_TEST_API_HTTP": "1",
         "MCOMP_VAULT_TEST_PROXY_SLOTS": "6", "MCOMP_VAULT_TEST_SLOT_WAIT": "1.5", "MCOMP_VAULT_TEST_HEAD_DEADLINE": "3", "MCOMP_VAULT_TEST_ANSWER_TIMEOUT": "3",
         "MCOMP_EVENTS_SPOOL": spool}
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    locked_rec = audit_recs()[-1]
    check("a refusal while locked is recorded without a creation MAC (the client has no vault key)", r.returncode == 3
          and locked_rec.get("result") == "locked" and "mac" not in locked_rec, locked_rec)
    u = start_unlock(["--for", "20m", *allow], T, passphrase=current)
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("a fill while four sinks are set", r.returncode == 0, r.stdout + r.stderr)
    spec_walk(BIN, dict(env, **T), vdir, calls, audit_recs)     # unlocked, with secrets, rules and sinks to change
    check("records the vault writes carry a creation MAC", "mac" in audit_recs()[-1], audit_recs()[-1])
    open(os.path.join(stubdir, "nested-value-next"), "w").close()
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("a VM answer hiding the value in a nested field is withheld (output and audit never see it)", r.returncode == 4
          and "withheld" in js(r.stdout).get("reason", "") and not any(v in r.stdout + r.stderr for v in VALUES)
          and not any(v in open(alog).read() for v in VALUES), r.stdout)
    open(os.path.join(stubdir, "badtype-next"), "w").close()
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("a VM answer with a field of the wrong type is an error", r.returncode == 4 and "unexpected form" in js(r.stdout).get("reason", ""),
          r.stdout)
    open(os.path.join(stubdir, "extra-next"), "w").close()
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("fields a fill doesn't answer with are dropped", r.returncode == 0 and "extra" not in r.stdout and "debug" not in r.stdout
          and "dropped" not in json.dumps(audit_recs()[-1]), r.stdout)

    def last_seq():
        recs = audit_recs()
        return recs[-1]["seq"] if recs else 0

    def received(name):
        if name == "sys":
            return [json.loads(m[m.index("] {") + 2:]) for m in (sl.got if sl else [])]
        if name == "otel":
            evs = []
            for g in rx.got:
                if g["path"].startswith("/otlp"):
                    for rl in json.loads(g["body"])["resourceLogs"]:
                        for s in rl["scopeLogs"]:
                            evs += [json.loads(lr["body"]["stringValue"]) for lr in s["logRecords"]]
            return evs
        if name in ("hook", "req"):
            return [json.loads(g["body"])["data"] for g in rx.got if g["path"] == "/" + name]
        return [json.loads(g["body"])["message"].removeprefix("[unverified] ") for g in rx.got if g["path"].startswith("/ntfy")]

    def caught_up(names):
        last = last_seq()
        return all((received(n)[-1]["seq"] if n != "phone" else int(received(n)[-1].split()[0][1:])) == last
                   for n in names if received(n))  and all(received(n) for n in names)

    wait_for(lambda: caught_up(["hook", "otel", "sys", "phone"]), 30)
    local = {x["seq"]: x for x in audit_recs()}
    for name in ("hook", "otel", "sys"):
        got = received(name)
        want = [local[s] for s in range(starts[name] + 1, last_seq() + 1)]
        check(f"sink {name}: every event since it was added, in order, identical to the local log", got == want,
              ([g.get("seq") for g in got], starts[name], last_seq()))
    ph = received("phone")
    nt = [json.loads(g["body"]) for g in rx.got if g["path"].startswith("/ntfy")]
    check("sink phone (ntfy): JSON publishing to the server's root (topic, title, message, priority, tags), no values",
          ph and all(re.match(r"#\d+ ", p) for p in ph) and any("fill name=web-login" in p for p in ph)
          and all(g["path"] == "/ntfy/" for g in rx.got if g["path"].startswith("/ntfy"))
          and all(n.get("topic") == "topic-dummy" and n.get("priority") in (3, 4) and "vault:" in n.get("title", "")
                  and "lock" in n.get("tags", []) for n in nt)
          and any(n["message"].startswith(f"[unverified] #{locked_rec['seq']} ") for n in nt)
          and not any(v in p for p in ph for v in VALUES), nt[-2:])
    hooks = [g for g in rx.got if g["path"] == "/hook"]
    ce = json.loads(hooks[-1]["body"]) if hooks else {}
    check("webhook: CloudEvents 1.0 structured JSON, the user's header, a signature", hooks
          and hooks[-1]["headers"].get("content-type") == "application/cloudevents+json; charset=utf-8" and ce.get("specversion") == "1.0"
          and ce.get("type", "").startswith("io.metavert.metacomputer.vault.")
          and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", ce.get("id", ""))
          and ce.get("id") == ce.get("data", {}).get("id") and ce.get("source", "").startswith("metacomputer/")
          and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", ce.get("time", ""))
          and hooks[-1]["headers"].get("x-test") == "one"
          and hooks[-1]["signature"] == "sha256=" + hmac.new(base64.b64decode(keys["hook"]), hooks[-1]["body"].encode(), hashlib.sha256).hexdigest(),
          hooks[-1] if hooks else None)
    otl = [g for g in rx.got if g["path"].startswith("/otlp")]
    body = json.loads(otl[-1]["body"]) if otl else {}
    res_attrs = {a["key"]: a["value"].get("stringValue") for a in body.get("resourceLogs", [{}])[0].get("resource", {}).get("attributes", [])}
    lr = body.get("resourceLogs", [{}])[0].get("scopeLogs", [{}])[0].get("logRecords", [{}])[-1]
    check("otlp: POST <url>/v1/logs, resource service.name, records with attributes, int64 as strings, the typed header", otl
          and otl[-1]["path"] == "/otlp/v1/logs" and res_attrs.get("service.name") == "metacomputer-vault" and "host.name" in res_attrs
          and otl[-1]["headers"].get("x-collector-token") == collector_tok
          and isinstance(lr.get("timeUnixNano"), str) and lr.get("severityNumber") in (9, 13, 17)
          and any(a["key"] == "metacomputer.seq" and isinstance(a["value"].get("intValue"), str) for a in lr.get("attributes", [])),
          otl[-1]["path"] if otl else None)
    msg = sl.got[-1] if sl and sl.got else ""
    check("syslog: RFC 5424 over TLS, facility user, APP-NAME metacomputer-vault, PROCID -, MSGID = op, "
          "[metacomputer@32473 seq family vm id hash prev sig]",
          re.match(r"^<1[1-4]>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z \S+ metacomputer-vault - \S+ "
                   r"\[metacomputer@32473 seq=\"\d+\" family=\"vault\"( vm=\"[^\"]+\")? id=\"[0-9a-f-]{36}\" hash=\"[0-9a-f]{64}\" "
                   r"prev=\"[0-9a-f]{64}\" verified=\"(true|false)\" sig=\"sha256=[0-9a-f]{64}\"\] \{", msg) is not None, msg[:300])
    hook_ces = [json.loads(g["body"]) for g in rx.got if g["path"] == "/hook"]
    lce = next((c for c in hook_ces if c["data"].get("seq") == locked_rec["seq"]), None)
    otl_recs = [lr for g in rx.got if g["path"].startswith("/otlp") for rl in json.loads(g["body"])["resourceLogs"]
                for sc in rl["scopeLogs"] for lr in sc["logRecords"]]
    lotl = next((lr for lr in otl_recs if json.loads(lr["body"]["stringValue"]).get("seq") == locked_rec["seq"]), None)
    lsys = next((m for m in (sl.got if sl else []) if f'seq="{locked_rec["seq"]}"' in m), "")
    check("sinks mark the locked client's record unverified, and the vault's own records verified",
          lce is not None and lce.get("mcompverified") is False and any(c.get("mcompverified") is True for c in hook_ces)
          and lotl is not None and {"key": "metacomputer.verified", "value": {"boolValue": False}} in lotl["attributes"]
          and 'verified="false"' in lsys, (lce, lsys[:200]))
    r = client("audit", "--verify")
    check("audit --verify (unlocked): every record's creation MAC checks out; locked refusals counted as unverified",
          r.returncode == 0 and "checks out" in r.stdout and "written without the vault key" in r.stdout, r.stdout + r.stderr)
    os.chmod(alog, 0)
    r = client("audit", "--verify")
    os.chmod(alog, 0o600)
    check("audit --verify when audit.jsonl can't be read: fails (exit 4) with the reason, never 'checks out'", r.returncode == 4
          and "audit.jsonl here can't be read" in r.stdout + r.stderr and "checks out" not in r.stdout, r.stdout + r.stderr)
    saved_log = open(alog).read()
    with open(alog, "a") as f:
        f.write("not a record\n")
    r = client("audit", "--verify")
    open(alog, "w").write(saved_log)
    check("audit --verify: a line that isn't a record is a problem", r.returncode == 4 and "isn't a record" in r.stdout, r.stdout)
    open(alog, "w").write("".join(l + "\n" for l in saved_log.splitlines()[:-1]))
    r = client("audit", "--verify")
    open(alog, "w").write(saved_log)
    check("audit --verify: a record this unlock wrote that's gone from the end of the log is a problem", r.returncode == 4
          and "written by this unlock, is missing" in r.stdout, r.stdout)
    open(alog, "w").write("")
    r = client("audit", "--verify")
    open(alog, "w").write(saved_log)
    check("audit --verify: an empty log is a problem", r.returncode == 4 and "no records" in r.stdout, r.stdout)
    os.rename(alog, alog + ".away")
    r, r2, r3 = client("audit", "--verify"), client("audit", "--head"), client("audit")
    os.rename(alog + ".away", alog)
    check("a log that's gone is a failure for audit --verify, --head and the plain list, never 'no records yet'",
          [x.returncode for x in (r, r2, r3)] == [4, 4, 4] and "isn't there" in r.stdout and "written by this unlock, is missing" in r.stdout
          and "checks out" not in r.stdout and all(not x.stdout.strip() and "isn't there" in x.stderr for x in (r2, r3)),
          [(x.returncode, x.stdout[-300:], x.stderr[-200:]) for x in (r, r2, r3)])

    def verified_after(change):
        """audit --verify with the log's lines as change() makes them (the log is put back): its exit code and what it said."""
        with open(alog, "w") as f:
            f.write("".join(l_ + "\n" for l_ in change(saved_log.splitlines())))
        r_ = client("audit", "--verify")
        with open(alog, "w") as f:
            f.write(saved_log)
        return r_.returncode, r_.stdout
    early = '{"op":"fill","result":"ok","time":"2026-01-01T00:00:00Z"}'
    got = verified_after(lambda ls: ls[5:])
    got2 = verified_after(lambda ls: [early] + ls)
    check("audit --verify: a log whose beginning was cut off, or that a line was put in front of, doesn't check out", got[0] == 4
          and "starts at seq 6" in got[1] and got2[0] == 4 and "seq 1: doesn't link to the line before" in got2[1], (got, got2))
    # Each of these reads as the record the vault wrote, and as something else to another program that reads the file.
    misread = {"a key given twice, the other value last": lambda l_: l_.replace('"result":"ok"', '"result":"ok","result":"denied"', 1),
               "a key given twice, the other value first": lambda l_: l_.replace('"result":"ok"', '"result":"denied","result":"ok"', 1),
               "a fraction added to a number": lambda l_: re.sub(r'"chars":(\d+)', r'"chars":\1.9', l_, count=1),
               "a space": lambda l_: "{ " + l_[1:]}
    at = max(i for i, l_ in enumerate(saved_log.splitlines()) if '"chars":' in l_ and '"result":"ok"' in l_)
    got = {}
    for what, f_ in misread.items():
        rc_, out_ = verified_after(lambda ls: ls[:at] + [f_(ls[at])] + ls[at + 1:])
        got[what] = rc_ == 4 and f"seq {at + 1}: isn't as the vault writes it" in out_
    check("audit --verify: a record whose line isn't exactly what the vault wrote doesn't check out, also where it reads the same",
          got and all(got.values()) and client("audit", "--verify").returncode == 0, got)
    check("no sink received a value", not any(v in g["body"] for g in rx.got for v in VALUES)
          and not any(v in m for m in (sl.got if sl else []) for v in VALUES))

    # captures for verify-audit.py
    cap = {n: os.path.join(td, f"cap-{n}.jsonl") for n in ("hook", "otel", "sys")}
    with open(cap["hook"], "w") as f:
        for g in hooks:
            f.write(json.dumps({"signature": g["signature"], "body": g["body"]}) + "\n")
    with open(cap["otel"], "w") as f:
        for g in otl:
            f.write(json.dumps({"signature": g["signature"], "body": g["body"]}) + "\n")
    open(cap["sys"], "w").write("".join(m + "\n" for m in (sl.got if sl else [])))
    r = subprocess.run([sys.executable, "-I", verify, alog], capture_output=True, text=True)
    check("verify-audit.py: the local log's hashes and chain check out", r.returncode == 0 and r.stdout.startswith("OK"), r.stdout + r.stderr)
    for n in ("hook", "otel", "sys"):
        r = subprocess.run([sys.executable, "-I", verify, "--key", keys[n] or "00", cap[n]], capture_output=True, text=True)
        check(f"verify-audit.py: the {n} capture (signatures, hashes, chain, no gaps)", r.returncode == 0 and "every event signed with this sink's key" in r.stdout,
              r.stdout + r.stderr)
    r = subprocess.run([sys.executable, "-I", verify, "--key", keys["otel"] or "00", cap["hook"]], capture_output=True, text=True)
    check("verify-audit.py: another sink's key fails", r.returncode == 1 and "signature" in r.stdout, r.stdout)
    sys_lines = open(cap["sys"]).read().splitlines()
    flipped = os.path.join(td, "sys-flipped.txt")
    open(flipped, "w").write("\n".join(l.replace('verified="false"', 'verified="true"') for l in sys_lines) + "\n")
    r = subprocess.run([sys.executable, "-I", verify, "--key", keys["sys"] or "00", flipped], capture_output=True, text=True)
    check("syslog: flipping verified=\"false\" to \"true\" breaks the signature (it covers the status and MSG)",
          any('verified="false"' in l for l in sys_lines) and r.returncode == 1 and "signature" in r.stdout, r.stdout[:300])
    open(flipped, "w").write("\n".join(re.sub(r' verified="(true|false)"', "", l) for l in sys_lines) + "\n")
    r = subprocess.run([sys.executable, "-I", verify, "--key", keys["sys"] or "00", "--require-verified", flipped], capture_output=True, text=True)
    check("...and removing the marker doesn't pass --require-verified (absent counts as unverified)", r.returncode == 1, r.stdout[:300])
    stripped_hook = os.path.join(td, "hook-nomarker.jsonl")
    with open(stripped_hook, "w") as f:
        for l in open(cap["hook"]).read().splitlines():
            w = json.loads(l)
            body = json.loads(w["body"])
            body.pop("mcompverified", None)
            b = json.dumps(body, sort_keys=True, separators=(",", ":"))
            f.write(json.dumps({"signature": "sha256=" + hmac.new(base64.b64decode(keys["hook"]), b.encode(), hashlib.sha256).hexdigest(),
                                "body": b}) + "\n")
    r = subprocess.run([sys.executable, "-I", verify, "--key", keys["hook"], "--require-verified", stripped_hook], capture_output=True, text=True)
    check("a webhook capture without the status (an older one) fails --require-verified", r.returncode == 1
          and "not producer-verified" in r.stdout, r.stdout[:300])
    r = subprocess.run([sys.executable, "-I", verify, cap["hook"]], capture_output=True, text=True)
    check("verify-audit.py: a signed capture without --key fails", r.returncode == 1, r.stdout)
    lines = open(alog).read().splitlines()
    bad = os.path.join(td, "audit-changed.jsonl")
    ev = json.loads(lines[3])
    ev["result"] = "denied" if ev.get("result") != "denied" else "ok"
    open(bad, "w").write("\n".join(lines[:3] + [json.dumps(ev, sort_keys=True, separators=(",", ":"))] + lines[4:]) + "\n")
    r = subprocess.run([sys.executable, "-I", verify, bad], capture_output=True, text=True)
    check("verify-audit.py: a changed event fails (hash)", r.returncode == 1 and "hash doesn't match" in r.stdout, r.stdout)
    open(bad, "w").write("\n".join(lines[:3] + lines[4:]) + "\n")
    r = subprocess.run([sys.executable, "-I", verify, bad], capture_output=True, text=True)
    check("verify-audit.py: a removed event fails (gap)", r.returncode == 1 and "missing" in r.stdout, r.stdout)

    got = {}
    for what, f_ in misread.items():
        open(bad, "w").write("\n".join(lines[:at] + [f_(lines[at])] + lines[at + 1:]) + "\n")
        r = subprocess.run([sys.executable, "-I", verify, bad], capture_output=True, text=True)
        got[what] = r.returncode == 1 and any(f"seq {at + 1}: {w}" in r.stdout for w in ("not as the vault writes it", "hash doesn't match"))
    check("verify-audit.py: an event whose line isn't exactly what the vault wrote fails, also where it reads the same", all(got.values()), got)
    open(bad, "w").write("\n".join([early] + lines) + "\n")
    r = subprocess.run([sys.executable, "-I", verify, bad], capture_output=True, text=True)
    check("verify-audit.py: a line put in front of the log's first event fails", r.returncode == 1 and "seq 1: prev" in r.stdout, r.stdout)
    one = rehash({"op": "fill", "seq": True, "prev": "0" * 64})
    open(bad, "w").write(canon(one) + "\n" + canon(rehash({"op": "fill", "seq": 2, "prev": one["hash"]})) + "\n")
    r = subprocess.run([sys.executable, "-I", verify, bad], capture_output=True, text=True)
    check("verify-audit.py: true isn't a number", r.returncode == 1 and "bad seq True" in r.stdout, r.stdout)

    # M6: capture mode needs every event signed; local mode keeps order; checkpoints pin the ends
    def vrun(*args):
        return subprocess.run([sys.executable, "-I", verify, *args], capture_output=True, text=True)
    hook_lines = open(cap["hook"]).read().splitlines()
    raw_cap = os.path.join(td, "raw-as-capture.jsonl")
    open(raw_cap, "w").write("\n".join(canon(json.loads(json.loads(l)["body"])["data"]) for l in hook_lines) + "\n")
    r = vrun("--key", keys["hook"], raw_cap)
    check("verify-audit.py --key: raw events in place of the signed wrappers fail (capture mode needs every event signed)",
          r.returncode == 1 and "unsigned event" in r.stdout, r.stdout)
    mixed = os.path.join(td, "mixed.jsonl")
    open(mixed, "w").write("\n".join(hook_lines + [lines[-1]]) + "\n")
    r = vrun("--key", keys["hook"], mixed)
    check("...and so does a signed capture with one raw event added", r.returncode == 1 and "unsigned event" in r.stdout, r.stdout)
    for what, content in (("a repeated line", lines + [lines[-1]]), ("two lines swapped", lines[:-2] + [lines[-1], lines[-2]])):
        open(bad, "w").write("\n".join(content) + "\n")
        r = vrun(bad)
        check(f"verify-audit.py, local log: {what} fails", r.returncode == 1, r.stdout)
    twice = []                 # a webhook's body with a key given twice, signed by a vault that didn't look
    for l_ in hook_lines:
        b_ = json.loads(l_)["body"]
        b_ = b_.replace('"result":"ok"', '"result":"denied","result":"ok"', 1)
        twice.append(json.dumps({"signature": "sha256=" + hmac.new(base64.b64decode(keys["hook"]), b_.encode(), hashlib.sha256).hexdigest(), "body": b_}))
    open(mixed, "w").write("\n".join(twice) + "\n")
    r = vrun("--key", keys["hook"], mixed)
    check("verify-audit.py, capture: a signed event whose bytes aren't what the vault wrote fails, also where it reads the same",
          r.returncode == 1 and "not as the vault writes it" in r.stdout and "signature" not in r.stdout, r.stdout[-400:])
    rep_cap = os.path.join(td, "cap-repeat.jsonl")
    open(rep_cap, "w").write("\n".join(hook_lines + [hook_lines[-1]]) + "\n")
    r = vrun("--key", keys["hook"], rep_cap)
    check("verify-audit.py, capture: a repeated delivery is fine", r.returncode == 0 and "repeated" in r.stdout, r.stdout)
    open(rep_cap, "w").write("\n".join(hook_lines[:-2] + [hook_lines[-1], hook_lines[-2]]) + "\n")
    r = vrun("--key", keys["hook"], rep_cap)
    check("verify-audit.py, capture: events out of order fail", r.returncode == 1 and "out of order" in r.stdout, r.stdout)
    head = client("audit", "--head").stdout.strip()
    r = vrun("--expect-start", "1", "--expect-head", head, alog)
    check("verify-audit.py --expect-start/--expect-head with the right checkpoints: OK, and it says what that proves",
          r.returncode == 0 and "ends at the expected head" in r.stdout and "Doesn't prove: that nothing came before" not in r.stdout, r.stdout)
    r = vrun("--expect-head", "1:" + "0" * 64, alog)
    check("verify-audit.py --expect-head with another head fails", r.returncode == 1 and "expected head" in r.stdout, r.stdout)
    sliced = os.path.join(td, "slice.jsonl")
    open(sliced, "w").write("\n".join(lines[5:]) + "\n")
    r = vrun(sliced)
    check("verify-audit.py on a slice: OK as far as it goes, and says it can't prove nothing is missing at the ends",
          r.returncode == 0 and "Doesn't prove" in r.stdout and "nothing came before" in r.stdout, r.stdout)
    r = vrun("--expect-start", "1", sliced)
    check("...with --expect-start 1 the slice fails", r.returncode == 1, r.stdout)
    r = vrun("--key", keys["hook"], "--require-verified", cap["hook"])
    check("verify-audit.py --require-verified fails on events written without the vault key", r.returncode == 1
          and "not producer-verified" in r.stdout, r.stdout)
    ul = subprocess.run(["/usr/bin/log", "show", "--predicate", 'subsystem == "io.metavert.metacomputer.vault.test"', "--last", "5m",
                         "--style", "ndjson"], capture_output=True, text=True, timeout=120).stdout
    fill_hash = next((x["hash"] for x in audit_recs() if x.get("op") == "fill"), "none")
    check("every event also goes to the unified log (subsystem io.metavert.metacomputer.vault[.test])", fill_hash in ul)

    # optional down: uses go on; required down: uses stop
    rx.down.update(("/hook", "/old"))
    tty([BIN, "audit-sink", "add", "old", "--kind", "webhook", "--url", f"http://127.0.0.1:{hp}/old"], [("Vault passphrase", current + "\n")])
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("an optional sink that's down doesn't stop a use", r.returncode == 0, r.stdout)
    sl_list = client("audit-sink", "list")
    check("audit-sink list (unlocked): kinds, masked URLs, backlog and the last error", "hook  webhook http://127.0.0.1:" in sl_list.stdout
          and "/..." in sl_list.stdout and "topic-dummy" not in sl_list.stdout and "waiting; last error" in sl_list.stdout, sl_list.stdout)
    rc, out = tty([BIN, "audit-sink", "add", "req", "--kind", "webhook", "--url", f"http://127.0.0.1:{hp}/req", "--required"],
                  [("Vault passphrase", current + "\n")])
    m = KEY_RE.search(out)
    keys["req"] = m.group(1) if m else None
    check("add a required sink while unlocked", rc == 0 and "uses are refused while it can't be reached" in out, out)
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("a required sink that's up: uses work", r.returncode == 0, r.stdout)
    rx.down.add("/req")
    n = len(calls())
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("a required sink that's down: the use is refused (exit 2) before anything reaches the VM", r.returncode == 2
          and "required audit sink req" in js(r.stdout).get("reason", "") and len(calls()) == n, r.stdout)
    begins = [x for x in audit_recs() if x.get("op") == "begin"]
    check("with a required sink, each use is first recorded as 'begin' (what, which secret, who)", begins
          and begins[-1].get("use") == "fill" and begins[-1].get("name") == "web-login" and "requester" in begins[-1], begins[-1:])
    rx.down.discard("/req")
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("...and works again once it's back", r.returncode == 0, r.stdout)
    rx.down.add("/req")
    st_path = os.path.join(vdir, "sinks", "req.state")
    stj = json.load(open(st_path))
    stj.update(delivered=999999, error=None, failures=0)
    json.dump(stj, open(st_path, "w"))
    n = len(calls())
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("a forged sinks/req.state (its place far ahead, no error) doesn't let a use through while req is down", r.returncode == 2
          and "required audit sink req" in js(r.stdout).get("reason", "") and len(calls()) == n, r.stdout)
    rx.down.discard("/req")
    os.chmod(alog, 0o400)
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    os.chmod(alog, 0o600)
    check("an audit log that can't be written stops uses while a sink is required, and says so", r.returncode == 2
          and "audit log can't be written" in js(r.stdout).get("reason", "") and len(calls()) == n, r.stdout)
    check("...the unlock terminal warns about it", "the audit log couldn't be written" in u.text())
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("...and uses work again once it can be written", r.returncode == 0, r.stdout)
    r = client("audit-sink", "add", "sysreq", "--kind", "syslog", "--url", f"syslog+tls://127.0.0.1:{sl.port if sl else 9}", "--required")
    check("a syslog sink can't be --required (TLS delivery has no acknowledgement from the receiver)", r.returncode == 64
          and "acknowledges" in r.stderr, r.stderr)
    rx.partial.add("/otlpreq")
    rc, out = tty([BIN, "audit-sink", "add", "otlpreq", "--kind", "otlp", "--url", f"http://127.0.0.1:{hp}/otlpreq", "--required"],
                  [("Vault passphrase", current + "\n")])
    n = len(calls())
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("a required OTLP sink answering 200 with rejected records (partial success) doesn't count as acceptance: the use is refused",
          rc == 0 and r.returncode == 2 and "rejected 1 record" in js(r.stdout).get("reason", "") and len(calls()) == n, r.stdout)
    rx.partial.discard("/otlpreq")
    tty([BIN, "audit-sink", "remove", "otlpreq"], [("Vault passphrase", current + "\n")])
    # A partial success whose count of rejected records isn't a non-negative integer is an error reply, never an
    # acceptance: "x", -1, false and 0.5 were read as none rejected (the use went ahead), true and 2.7 as 1 and 2
    rc, out = tty([BIN, "audit-sink", "add", "otlpodd", "--kind", "otlp", "--url", f"http://127.0.0.1:{hp}/oddotlp", "--required"],
                  [("Vault passphrase", current + "\n")])
    odd = {}
    for count in ('"x"', "-1", "false", "0.5", "true", "2.7"):
        rx.counts["/oddotlp"] = count
        n = len(calls())
        r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
        odd[count] = (r.returncode, len(calls()) - n, js(r.stdout).get("reason", ""))
    rx.counts.pop("/oddotlp")
    check("a required OTLP sink answering 200 with a partial success whose count isn't a whole number (\"x\", -1, false, "
          "0.5) doesn't count as acceptance: each use is refused before anything reaches the VM",
          rc == 0 and all(odd[c][:2] == (2, 0) and "can't be read" in odd[c][2] for c in ('"x"', "-1", "false", "0.5")), odd)
    check("...nor is a count of true or 2.7 read as 1 or 2 records rejected: the answer can't be read",
          all(odd[c][:2] == (2, 0) and "can't be read" in odd[c][2] and "rejected 1" not in odd[c][2]
              and "rejected 2" not in odd[c][2] for c in ("true", "2.7")), odd)
    # ...nor is an answer that can't be read at all (it counted as accepting everything): a count Foundation can't
    # parse (1e999, 5,000 digits: the whole reply was refused), a body that isn't JSON or isn't an object
    unread = {}
    for what, count, body in (("1e999", "1e999", None), ("5,000 digits", "9" * 5000, None), ("not JSON", None, b"not json"),
                              ("[1]", None, b"[1]")):
        if count is not None:
            rx.counts["/oddotlp"] = count
        else:
            rx.bodies["/oddotlp"] = body
        n = len(calls())
        r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
        unread[what] = (r.returncode, len(calls()) - n, js(r.stdout).get("reason", ""))
        rx.counts.pop("/oddotlp", None)
        rx.bodies.pop("/oddotlp", None)
    check("...nor an answer that can't be read (a count of 1e999 or of 5,000 digits, a body that isn't JSON or isn't an "
          "object): each use is refused before anything reaches the VM",
          all(v[:2] == (2, 0) and "can't be read" in v[2] for v in unread.values()), unread)
    fine = {}
    for what, body in (("an empty body", b""), ("whitespace", b" \r\n"), ("a null partialSuccess", b'{"partialSuccess": null}')):
        rx.bodies["/oddotlp"] = body
        r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
        fine[what] = (r.returncode, js(r.stdout).get("reason", ""))
    rx.bodies.pop("/oddotlp")
    check("...while an empty body (OTLP's empty response), only whitespace or a null partialSuccess is a full success: "
          "each use goes ahead", all(v[0] == 0 for v in fine.values()), fine)
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    check("...and once it answers as OTLP says, uses go ahead again", r.returncode == 0, r.stdout)
    tty([BIN, "audit-sink", "remove", "otlpodd"], [("Vault passphrase", current + "\n")])
    # "old" failed at every use so far, so it waits a minute before it's tried again. The unlock process is stopped while
    # another takes its name, so it never finds the name gone.
    wait_for(lambda: caught_up(["otel", "sys", "phone", "req"]), 30)
    os.kill(u.pid, signal.SIGSTOP)
    try:
        for args in (["remove", "old"], ["add", "old", "--kind", "webhook", "--url", f"http://127.0.0.1:{hp}/new"]):
            tty([BIN, "audit-sink", *args], [("Vault passphrase", current + "\n")])
    finally:
        os.kill(u.pid, signal.SIGCONT)
    got = wait_for(lambda: any(g["path"] == "/new" for g in rx.got))
    line = next((x for x in client("audit-sink", "list").stdout.splitlines() if x.split()[:1] == ["old"]), "")
    check("a sink added under the name of one that failed until it was removed starts afresh: its first event goes at once, and "
          "the old error isn't shown", got and "0 waiting" in line and "last error" not in line, (got, line))
    tty([BIN, "audit-sink", "remove", "old"], [("Vault passphrase", current + "\n")])
    rx.down.discard("/hook")
    r = client("audit-sink", "test", "hook")
    check("audit-sink test: the optional sink catches up", r.returncode == 0 and "Sent: hook has every event" in r.stdout, r.stdout + r.stderr)
    # Everything sent: the unlock process looks only at the audit log, never at the vault. A read shows in the file's access
    # time, which macOS moves when it's older than the file (one of three looks may meet a read of another program's).
    everyone = ["hook", "otel", "sys", "phone", "req"]
    wait_for(lambda: caught_up(everyone), 30)
    vfile, looks = os.path.join(vdir, "vault.json"), []
    for _ in range(3):
        st = os.stat(vfile)
        os.utime(vfile, ns=(st.st_mtime_ns - 3600 * 10 ** 9, st.st_mtime_ns))
        time.sleep(1.6)
        looks.append(os.stat(vfile).st_atime_ns == st.st_mtime_ns - 3600 * 10 ** 9)
        if looks[-1]:
            break
    check("with nothing to send it leaves the vault alone: a sink removed while it failed is never tried again", looks[-1], looks)
    # A log over 1 GiB isn't read (here a hole before its last record, so it takes no room).
    lines = open(alog, "rb").read().splitlines(keepends=True)
    at = sum(map(len, lines[:-1]))
    cant = "audit sink hook: can't deliver (audit.jsonl here can't be read, or is over 1 GiB)"
    n0 = u.text().count(cant)
    with open(alog, "r+b") as f:
        f.truncate(at + (1 << 30))
        f.seek(0, 2)
        f.write(b"\n" + lines[-1])
    said = wait_for(lambda: u.text().count(cant) > n0)     # by itself: nothing new to send, but nobody can tell
    r = client("audit-sink", "test", "hook")
    listed = client("audit-sink", "list").stdout
    with open(alog, "r+b") as f:
        f.seek(at + (1 << 30) + 1)
        since = f.read()                                  # the last record, and what was written meanwhile
        f.seek(at)
        f.write(since)
        f.truncate()
    check("a log too large to read (over 1 GiB): the sinks say they can't deliver and why (the unlock terminal, the list, the "
          "test), never that everything was sent", said and r.returncode == 4 and "over 1 GiB" in r.stderr and "Sent" not in r.stdout
          and "? waiting; last error: audit.jsonl here can't be read" in listed, (said, r.returncode, r.stdout, r.stderr, listed))
    r = client("audit-sink", "test", "hook")
    check("...and once it can be read again they catch up", r.returncode == 0 and "Sent: hook has every event" in r.stdout, r.stdout + r.stderr)
    # ...and one that can't be read at all, while nothing is going on: every event was sent, and its size stays as it was.
    wait_for(lambda: caught_up(everyone), 30)
    again = "audit sink hook: delivering again"
    n0, n1 = u.text().count(cant), u.text().count(again)
    os.chmod(alog, 0)
    said = wait_for(lambda: u.text().count(cant) > n0)
    listed = client("audit-sink", "list").stdout
    head = client("audit", "--head")
    late = [BIN, "audit-sink", "add", "late", "--kind", "webhook", "--url"]
    rc, out = tty(late + ["https://hooks.example.com/late"], [("Vault passphrase", current + "\n")])
    os.chmod(alog, 0o600)
    back = wait_for(lambda: u.text().count(again) > n1)
    after = client("audit-sink", "list").stdout
    check("...nor is a log that can't be opened one with nothing in it: the list says so, `audit --head` names no record, and "
          "no sink is added that would start at the first event ever recorded", "? waiting; last error: audit.jsonl here can't be read" in listed
          and head.returncode != 0 and "cannot read" in head.stderr and not head.stdout and rc != 0 and "no sink was added" in out
          and "late" not in after, (listed, head.stdout, head.stderr, out))
    check("...the unlock terminal says so by itself, with nothing to send, and once the log can be read again the error goes "
          "by itself too", said and back and "audit.jsonl" not in after, (said, back, after, u.text()[-600:]))
    rc, out = tty(late + ["ask"], [("Vault passphrase", current + "\n"),
                                   ("URL for the audit sink late", lambda: os.chmod(alog, 0) or "https://hooks.example.com/late\n")])
    os.chmod(alog, 0o600)
    check("...one that can't be read any more when the URL has been typed: no sink is added either", rc != 0 and "no sink was added" in out
          and "late" not in client("audit-sink", "list").stdout, out)
    rc, out = tty([BIN, "audit-sink", "remove", "phone"], [("Vault passphrase", current + "\n")])
    check("audit-sink remove phone", rc == 0 and "Removed" in out, out)
    removed_at = max(x["seq"] for x in audit_recs() if x.get("op") == "audit_sink_remove")
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    wait_for(lambda: caught_up(["hook", "otel", "sys", "req"]), 30)
    phone_seqs = [int(x.split()[0][1:]) for x in received("phone")]
    check("after removing one sink the others still get every event, and it gets none", caught_up(["hook", "otel", "sys", "req"])
          and r.returncode == 0 and max(phone_seqs) < removed_at, (last_seq(), removed_at, phone_seqs[-3:]))
    hooks = [g for g in rx.got if g["path"] == "/hook"]
    with open(cap["hook"], "w") as f:
        for g in hooks:
            f.write(json.dumps({"signature": g["signature"], "body": g["body"]}) + "\n")
    r = subprocess.run([sys.executable, "-I", verify, "--key", keys["hook"], cap["hook"]], capture_output=True, text=True)
    check("the webhook that was down got the missed events in order (spool and retry): no gaps", r.returncode == 0, r.stdout)
    if certs:
        rc, out = tty([BIN, "audit-sink", "add", "noca", "--kind", "syslog", "--url", f"syslog+tls://127.0.0.1:{sl.port}"],
                      [("Vault passphrase", current + "\n")])
        r = client("audit-sink", "test", "noca")
        check("a syslog sink without --ca refuses the self-signed server (system trust only)", r.returncode != 0, r.stdout + r.stderr)
        tty([BIN, "audit-sink", "remove", "noca"], [("Vault passphrase", current + "\n")])
        # A receiver of its own, so the other syslog sink's deliveries meanwhile don't count.
        sl_bad = SyslogTLS(srv_cert, srv_key)
        tty([BIN, "audit-sink", "add", "badhost", "--kind", "syslog", "--url", f"syslog+tls://localhost:{sl_bad.port}", "--ca", ca],
            [("Vault passphrase", current + "\n")])
        r = client("audit-sink", "test", "badhost")
        check("a syslog sink with --ca still checks the host name (the certificate is for 127.0.0.1, the URL says localhost)",
              r.returncode != 0 and sl_bad.handshake_failures > 0 and not sl_bad.got, (r.stdout + r.stderr, sl_bad.handshake_failures))
        tty([BIN, "audit-sink", "remove", "badhost"], [("Vault passphrase", current + "\n")])

    def tty_or_refused(argv, answers):
        """tty(), or (None, what it said) when it ended before asking (a URL refused before the passphrase)."""
        try:
            return tty(argv, answers)
        except AssertionError as e:
            return None, str(e)

    # A sink's URL is checked as the event stream checks it when the sink is added: these were taken (a #fragment, a
    # port outside 1-65535, a syslog URL's path or query), and plain http to [::1] was refused
    for kind, url in (("webhook", f"http://127.0.0.1:{hp}/x#frag"), ("otlp", "https://h.example:0/"),
                      ("webhook", "https://h.example:99999/x"), ("ntfy", "https://h.example:65536/t"),
                      ("syslog", "syslog+tls://h.example:6514/path"), ("syslog", "syslog+tls://h.example:6514?q=1"),
                      ("syslog", "syslog+tls://h.example:6514#f"), ("syslog", "syslog+tls://h.example:9223372036854775808"),
                      ("webhook", "https://h.example:9223372036854775808/x")):
        r = client("audit-sink", "add", "x", "--kind", kind, "--url", url)
        check(f"audit-sink add refuses {kind} {url}, as the event stream does", r.returncode == 64 and "--url:" in r.stderr, r.stderr)
    v6 = {k: client("audit-sink", "add", "x", "--kind", k, "--url", u)
          for k, u in (("webhook", "http://[::1]:9/h"), ("otlp", "http://[::1]:4318"), ("ntfy", "http://[::1]:8080/t"))}
    check("audit-sink add takes plain http to [::1] (this Mac's IPv6 loopback) as the event stream does: only the terminal "
          "is missing", all(r.returncode != 64 and "own terminal" in r.stderr for r in v6.values()),
          {k: r.stderr[-160:] for k, r in v6.items()})
    try:
        rx6 = http_server(Receiver, "::1")
    except OSError:
        rx6 = None
        print("(no IPv6 loopback: skipped the [::1] delivery check)")
    if rx6:
        rc, out = tty_or_refused([BIN, "audit-sink", "add", "v6", "--kind", "webhook", "--url",
                                  f"http://[::1]:{rx6.server_address[1]}/v6"], [("Vault passphrase", current + "\n")])
        r = client("audit-sink", "test", "v6")
        check("...and delivers to it", rc == 0 and r.returncode == 0 and any(g["path"] == "/v6" for g in rx6.got),
              (out[-200:], r.stdout + r.stderr))
        if rc == 0:
            tty([BIN, "audit-sink", "remove", "v6"], [("Vault passphrase", current + "\n")])
        rx6.shutdown()

    # The URL's query: an OTLP sink's stays after /v1/logs (it went in front of it: the collector got another path),
    # an ntfy sink's (?auth=, a credential) is kept (it was dropped). Neither is ever shown.
    q_val = "dummy-auth-query-value"
    rc1, out1 = tty([BIN, "audit-sink", "add", "qotlp", "--kind", "otlp", "--url", f"http://127.0.0.1:{hp}/qotlp?tenant={q_val}"],
                    [("Vault passphrase", current + "\n")])
    rc2, out2 = tty([BIN, "audit-sink", "add", "qntfy", "--kind", "ntfy", "--url",
                     f"http://127.0.0.1:{hp}/qntfy/topic-q?auth={q_val}"], [("Vault passphrase", current + "\n")])
    r1, r2 = client("audit-sink", "test", "qotlp"), client("audit-sink", "test", "qntfy")
    qo = [g["path"] for g in rx.got if g["path"].startswith("/qotlp")]
    qn = [(g["path"], json.loads(g["body"]).get("topic")) for g in rx.got if g["path"].startswith("/qntfy")]
    check("an OTLP sink whose URL has a query posts to its path + /v1/logs, then the query", rc1 == 0 and r1.returncode == 0
          and qo and set(qo) == {f"/qotlp/v1/logs?tenant={q_val}"}, (r1.stdout + r1.stderr, sorted(set(qo))))
    check("an ntfy sink keeps its URL's query (?auth=): it posts to the server's root with it, the topic in the body",
          rc2 == 0 and r2.returncode == 0 and qn and set(qn) == {(f"/qntfy/?auth={q_val}", "topic-q")},
          (r2.stdout + r2.stderr, sorted(set(qn))))
    states = "".join(open(f).read() for f in glob.glob(os.path.join(vdir, "sinks", "*.state")))
    shown = {"add": out1 + out2, "test": r1.stdout + r1.stderr + r2.stdout + r2.stderr,
             "list": client("audit-sink", "list").stdout, "list --json": client("audit-sink", "list", "--json").stdout,
             "the unlock terminal": u.text(), "the audit log": open(alog).read(), "the sinks' saved state": states}
    check("...and neither query is shown: not by add, test or list (masked URLs), the unlock terminal, the audit log or the "
          "sinks' saved state", not [k for k, v in shown.items() if q_val in v], [k for k, v in shown.items() if q_val in v])
    for n_ in ("qotlp", "qntfy"):
        tty([BIN, "audit-sink", "remove", n_], [("Vault passphrase", current + "\n")])

    # H2: the dispatcher signs only what the vault wrote
    rx.down.add("/hook")
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    forged = rewrite_last(lambda e: e.update(result="denied", reason="forged by the agent"))
    rx.down.discard("/hook")
    r = client("audit-sink", "test", "hook")
    hook_data = [json.loads(g["body"])["data"] for g in rx.got if g["path"] == "/hook"]
    at_seq = [d for d in hook_data if d.get("seq") == forged["seq"]]
    check("a record changed after the vault wrote it (hash recomputed) is never signed for a sink: an audit_tamper notice goes instead",
          forged.get("op") == "fill" and at_seq and all(d.get("op") == "audit_tamper" for d in at_seq)
          and not any("forged by the agent" in json.dumps(d) for d in hook_data), at_seq)
    check("...the unlock terminal says so, and the local log records it", "AUDIT LOG CHANGED" in u.text()
          and any(x.get("op") == "audit_tamper" and x.get("target_seq") == forged["seq"] for x in audit_recs()))
    got = {}
    for what, f_ in misread.items():
        rx.down.add("/hook")
        client("fill", "web-login", "--vm", "opsvm", "--field", "password")
        ls_ = open(alog).read().splitlines()
        with open(alog, "w") as f:
            f.write("".join(l_ + "\n" for l_ in ls_[:-1] + [f_(ls_[-1])]))
        n_ = len(rx.got)
        rx.down.discard("/hook")
        client("audit-sink", "test", "hook")
        now_ = open(alog).read().splitlines()
        with open(alog, "w") as f:
            f.write("".join((ls_[-1] if l_ == f_(ls_[-1]) else l_) + "\n" for l_ in now_))
        q_ = json.loads(ls_[-1])["seq"]
        sent = [json.loads(g["body"])["data"] for g in rx.got[n_:] if g["path"] == "/hook"]
        got[what] = f_(ls_[-1]) != ls_[-1] and [d.get("op") for d in sent if d.get("seq") == q_] == ["audit_tamper"]
    check("nor is one whose line isn't exactly what the vault wrote, also where it reads the same: a key given twice, a fraction, a space",
          got and all(got.values()), got)
    r = client("audit", "--verify")
    check("audit --verify finds the changed record (exit 4)", r.returncode == 4 and f"seq {forged['seq']}" in r.stdout, r.stdout)
    rc, out = tty([BIN, "audit-sink", "add", "req2", "--kind", "webhook", "--url", f"http://127.0.0.1:{hp}/second", "--required"],
                  [("Vault passphrase", current + "\n")])
    rx.down.add("/req")
    n = len(calls())
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    first = [x for x in audit_recs() if x.get("op") == "begin"][-1]
    acked_by_req2 = any(json.loads(g["body"])["data"].get("id") == first["id"] for g in rx.got if g["path"] == "/second")
    whole_ = open(alog).read().splitlines()
    keep = [l for l in whole_ if json.loads(l)["seq"] < first["seq"]]
    cut_out = [json.loads(l)["seq"] for l in whole_[len(keep):]]
    open(alog, "w").write("".join(l + "\n" for l in keep))           # cut the log back before that begin
    rx.down.discard("/req")
    rx.down.add("/second")
    r2 = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    began = [x["seq"] for x in audit_recs() if x.get("op") == "begin" and x["seq"] >= first["seq"]]
    check("a stale acknowledgement can't authorize another use: with req down, req2 acked begin seq N; the log is cut back; "
          "with req2 down, a new use is refused, and none is numbered N again", r.returncode == 2 and acked_by_req2 and r2.returncode == 2
          and len(calls()) == n and first["seq"] not in began, (r.stdout[:120], r2.stdout[:200], first["seq"], began))
    check("...and the terminal says the log was cut back", "the log was cut back" in u.text(), u.text()[-300:])
    rx.down.discard("/second")
    for _ in range(3):
        r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
        if r.returncode == 0:
            break
    check("...once both sinks are back, uses go through again (after the refusals the cut-back log causes)", r.returncode == 0, r.stdout)
    tty([BIN, "audit-sink", "remove", "req2"], [("Vault passphrase", current + "\n")])
    tcap = os.path.join(td, "cap-tamper.jsonl")
    with open(tcap, "w") as f:
        for g in rx.got:
            if g["path"] == "/hook":
                f.write(json.dumps({"signature": g["signature"], "body": g["body"]}) + "\n")
    r = subprocess.run([sys.executable, "-I", verify, "--key", keys["hook"], tcap], capture_output=True, text=True)
    check("verify-audit.py reports the tamper notice in a capture", r.returncode == 1 and "tamper notice" in r.stdout, r.stdout)

    # --- 6b. a log that something else wrote in while the vault was locked (a vault of its own, and its sinks) ----------
    sdir = os.path.join(td, "vsinks")
    senv, slog = {"MCOMP_VAULT_DIR": sdir}, os.path.join(sdir, "audit.jsonl")
    os.makedirs(os.path.join(sdir, "sinks"), mode=0o700)
    os.chmod(sdir, 0o700)
    with open(os.path.join(sdir, "sinks", "earlier.state"), "w") as f:       # of an earlier vault's sink
        json.dump({"delivered": 77, "failures": 0, "sink": "2026-01-01T00:00:00Z|0", "mac": "0" * 64}, f)
    tty([BIN, "init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")], extra=senv)
    rx2 = http_server(Receiver)
    hp2 = rx2.server_address[1]
    sl2 = SyslogTLS(srv_cert, srv_key) if certs else None

    def add_sink(name, kind, url, *more, **as_env):
        rc_, out_ = tty([BIN, "audit-sink", "add", name, "--kind", kind, "--url", url, *more], [("Vault passphrase", PASS + "\n")], extra={**senv, **as_env})
        return rc_ == 0 or out_

    def slines():
        return open(slog).read().splitlines()

    def made_record(**fields):
        """A whole record at that log's end, linked and hashed right, without the vault's key: what any program running as you can write."""
        last_ = json.loads(slines()[-1])
        e_ = rehash({"op": "fill", "result": "locked", "seq": last_["seq"] + 1, "prev": last_["hash"], "ts": "2026-01-01T00:00:00.000000Z",
                     "id": "00000000-0000-4000-8000-%012d" % (last_["seq"] + 1), **fields})
        with open(slog, "a") as f:
            f.write(canon(e_) + "\n")
        return e_

    def sunlock():
        p_ = ts.Pty([BIN, "unlock", *allow], dict(env, **senv))
        procs.append(p_)
        p_.expect("Vault passphrase: ")
        p_.send(PASS + "\n")
        p_.expect("unlocked until")
        wait_for(lambda: os.path.exists(os.path.join(sdir, "vault.sock")), 5, 0.05)
        return p_

    def slock(p_):
        client("lock", extra=senv)
        p_.wait(20)

    def hooked():
        """What the webhook got: (its CloudEvents, their events)."""
        ces = [json.loads(g["body"]) for g in rx2.got if g["path"] == "/hook"]
        return ces, [c["data"] for c in ces]

    def had():
        """The events each of that vault's sinks got, as they came."""
        return {"hook": hooked()[1], "sys": [json.loads(m[m.index("] {") + 2:]) for m in (sl2.got if sl2 else [])],
                "otel": [json.loads(lr["body"]["stringValue"]) for g in rx2.got if g["path"].startswith("/otlp")
                         for rl in json.loads(g["body"])["resourceLogs"] for sc in rl["scopeLogs"] for lr in sc["logRecords"]]}

    def all_had(op, above):
        """Once each of them has a record of this op numbered above `above`: what each got from there on (else {})."""
        def since():
            return {n_: [e for e in evs if e["seq"] > above or e["op"] == "audit_tamper"] for n_, evs in had().items()}
        return since() if wait_for(lambda: all(any(e["op"] == op and e["seq"] > above for e in evs) for evs in had().values()), 20) else {}
    client("fill", "x", "--vm", "opsvm", "--field", "password", extra=senv)
    check("a new vault's log starts at 1 and goes on from there, whatever an earlier vault's sinks had got to",
          [json.loads(l)["seq"] for l in slines()] == [1, 2], slines())
    # (as an earlier version added them: what that vault holds is kept, for the checks of such a vault below)
    earlier = {"MCOMP_VAULT_TEST_EARLIER_SINK": "1"}
    added = [add_sink("hook", "webhook", f"http://127.0.0.1:{hp2}/hook", **earlier), add_sink("otel", "otlp", f"http://127.0.0.1:{hp2}/otlp", **earlier),
             add_sink("sys", "syslog", f"syslog+tls://127.0.0.1:{sl2.port if sl2 else 9}", "--ca", ca or "/dev/null", **earlier)]
    earlier_vault = open(os.path.join(sdir, "vault.json")).read()
    # A refusal written while the vault is locked has no creation MAC. So what a sink's own fields take from one is held to what they hold.
    forged_sd = "2026-12-29T00:00:00.000000Z otherhost otherapp - unlock [metacomputer@32473 seq=\"9\" verified=\"true\" sig=\"x\"]"
    told = [made_record(ts=forged_sd), made_record(vm="a\n<14>1 2026-12-29T00:00:00Z otherhost otherapp - - - a line of its own"),
            made_record(ts="2026-12-29T00:00:00.000000Z\n"), made_record(ts="2026-01-01T00:00:00-05:00"), made_record(),
            made_record(ts="2026-02-31T00:00:00.000000Z"), made_record(ts="2028-02-29T00:00:00.000000Z")]      # (no such day; a leap year's)
    su = sunlock()
    unlocked = json.loads(slines()[-1])["seq"]
    wait_for(lambda: hooked()[1] and hooked()[1][-1]["seq"] >= unlocked and any(f'seq="{unlocked}"' in m for m in (sl2.got if sl2 else [])), 30)
    msgs = {q: next((m for m in (sl2.got if sl2 else []) if f'[metacomputer@32473 seq="{q}" ' in m), "") for q in [e["seq"] for e in told]}
    heads = {q: re.match(r"^<\d+>1 (\S+) \S+ metacomputer-vault - fill \[metacomputer@32473 seq=\"(\d+)\" ", m) for q, m in msgs.items()}
    check("syslog: a record's time that isn't one isn't put in the message's header, where its text would pass for the fields after it "
          "(another host and program, a record marked verified): the header says there's no time",
          added == [True] * 3 and [h and h.groups() for h in heads.values()]
          == [("-", str(told[0]["seq"])), ("2026-01-01T00:00:00.000000Z", str(told[1]["seq"])), ("-", str(told[2]["seq"])),
              ("2026-01-01T00:00:00-05:00", str(told[3]["seq"])), ("2026-01-01T00:00:00.000000Z", str(told[4]["seq"])),
              ("-", str(told[5]["seq"])), ("2028-02-29T00:00:00.000000Z", str(told[6]["seq"]))]
          and all('verified="false"' in m.split("] {")[0] for m in msgs.values()), (added, {q: m[:200] for q, m in msgs.items()}))
    check("syslog: a line break in a record's text begins no line of its own in the message", msgs and all(m and "\n" not in m for m in msgs.values()),
          msgs.get(told[1]["seq"], "")[:300])
    ces, _ = hooked()
    times = {c["data"]["seq"]: c.get("time", "none") for c in ces}
    ns = {a["value"].get("intValue"): lr["timeUnixNano"] for g in rx2.got if g["path"].startswith("/otlp") for rl in json.loads(g["body"])["resourceLogs"]
          for sc in rl["scopeLogs"] for lr in sc["logRecords"] for a in lr["attributes"] if a["key"] == "metacomputer.seq"}
    check("...nor is it given as a CloudEvent's `time`, or as OTLP's (0: unknown); an earlier version's time, with an offset, is one",
          [times.get(e["seq"]) for e in told] == ["none", "2026-01-01T00:00:00.000000Z", "none", "2026-01-01T00:00:00-05:00", "2026-01-01T00:00:00.000000Z",
                                                "none", "2028-02-29T00:00:00.000000Z"]
          and [ns.get(str(e["seq"])) for e in told] == ["0", "1767225600000000000", "0", "1767243600000000000", "1767225600000000000", "0", "1835395200000000000"],
          (times, ns))
    slock(su)
    far = made_record(ts="9999-12-31T23:59:59.000000Z")
    su = sunlock()
    got = wait_for(lambda: any(e["seq"] > far["seq"] for e in hooked()[1]), 20)
    alive = json.loads(client("status", "--json", extra=senv).stdout or "{}").get("unlocked") is True
    ns = {a["value"].get("intValue"): lr["timeUnixNano"] for g in rx2.got if g["path"].startswith("/otlp") for rl in json.loads(g["body"])["resourceLogs"]
          for sc in rl["scopeLogs"] for lr in sc["logRecords"] for a in lr["attributes"] if a["key"] == "metacomputer.seq"}
    check("a record with a time past what OTLP's field holds doesn't end the unlock process: it reaches the collector, its time unknown, and "
          "the events after it too", got and alive and ns.get(str(far["seq"])) == "0", (bool(got), alive, ns.get(str(far["seq"])), su.text()[-300:]))
    # A receiver decides how long its answer is, and the unlock process reads it.
    rx2.long["/long"] = 64
    added = [add_sink("longhook", "webhook", f"http://127.0.0.1:{hp2}/longhook"), add_sink("longotlp", "otlp", f"http://127.0.0.1:{hp2}/longotlp")]
    r, r2 = client("audit-sink", "test", "longhook", extra=senv), client("audit-sink", "test", "longotlp", extra=senv)
    check("a receiver's answer is read up to 64 KB, however long it is: the vault ends the request there (of 64 MB, not what the "
          "connection didn't hold); a webhook's 2xx still counts", added == [True] * 2 and r.returncode == 0 and "Sent" in r.stdout
          and rx2.took and all(n < 32 for n in rx2.took.values()), (added, r.stdout + r.stderr, rx2.took))
    check("...an OTLP collector's answer that long can't be read, so it accepts nothing", r2.returncode == 4 and "over 64 KB" in r2.stderr, r2.stdout + r2.stderr)
    for n_ in ("longhook", "longotlp"):
        tty([BIN, "audit-sink", "remove", n_], [("Vault passphrase", PASS + "\n")], extra=senv)
    slock(su)
    # Every new record is numbered above all there were, so no sink has passed it. A copy of an old line at the log's end:
    last_, copied = json.loads(slines()[-1]), json.loads(slines()[1])
    with open(slog, "a") as f:
        f.write(canon(copied) + "\n")
    r = client("fill", "x", "--vm", "opsvm", "--field", "password", extra=senv)
    refused = json.loads(slines()[-1])
    su = sunlock()
    got = all_had("unlock", last_["seq"])
    check("a copy of an old line at the log's end doesn't bring the numbers back: the next records go on above the highest, a locked "
          "client's too, and every sink gets them", r.returncode == 3 and refused["op"] == "fill" and refused["seq"] == last_["seq"] + 1
          and refused["prev"] == copied["hash"] and got and all([e["op"] for e in evs if e["seq"] in (refused["seq"], refused["seq"] + 1)]
                                                                == ["fill", "unlock"] for evs in got.values()), (last_["seq"], refused, got))
    why = f"a second record with seq {copied['seq']}, or one out of order, in the local log; not sent"
    r = client("audit", "--verify", extra=senv)
    bad = re.findall(r"^  BAD (.*)$", r.stdout, re.M)
    check("...each gets a notice about that line, the terminal says so, and audit --verify names no other line",
          got and all(why in [e.get("reason") for e in evs] for evs in got.values()) and "AUDIT LOG CHANGED: " + why in su.text()
          and r.returncode == 4 and bad and all(re.match(rf"seq {copied['seq']}\b", b) for b in bad), (got, su.text()[-400:], r.stdout))
    # The log is cut back while the vault is unlocked.
    before_ = [json.loads(l) for l in slines()]
    with open(slog, "w") as f:
        f.write("".join(canon(e) + "\n" for e in before_[:-2]))
    listed = client("audit-sink", "list", extra=senv).stdout
    rs = [client("audit-sink", "test", "hook", extra=senv) for _ in range(2)]
    after_ = [json.loads(l) for l in slines()][len(before_) - 2:]
    got = all_had("audit_sink_test", before_[-1]["seq"] + 1)
    check("a log cut back while the vault is unlocked: the next records are numbered above every one there was, so the sinks get them; "
          "the terminal says it once", all(r.returncode == 0 for r in rs) and after_[0]["op"] == "audit_sink_test"
          and [e["seq"] for e in after_] == list(range(before_[-1]["seq"] + 1, before_[-1]["seq"] + 1 + len(after_)))
          and got and su.text().count("AUDIT LOG CHANGED: the log was cut back") == 1,
          ([r.stdout + r.stderr for r in rs], [(e["seq"], e["op"]) for e in after_], before_[-1]["seq"], got, su.text()[-600:]))
    slock(su)

    # What each sink had last, by its number and its hash, is held against the log as it is now.
    def places():
        return {n_: json.load(open(os.path.join(sdir, "sinks", n_ + ".state"))) for n_ in ("hook", "otel", "sys")}

    def gone(n_):
        return f"the local log no longer has record {n_} as it was: it was cut back, changed or replaced"

    def notices():
        """The reasons of the notices each sink got (the log's own record of one, which goes to them too, has a target_seq or a name)."""
        return [[e["reason"] for e in evs if e["op"] == "audit_tamper" and "target_seq" not in e and "name" not in e] for evs in had().values()]

    def told_of(n_):
        return [reasons.count(gone(n_)) for reasons in notices()]
    whole, sent = slines(), [s["delivered"] for s in places().values()]
    top_ = json.loads(whole[-1])["seq"]
    with open(slog, "w") as f:
        f.write("\n".join(whole[:3]) + "\n")
    listed = [listed, client("audit-sink", "list", extra=senv).stdout]
    check("audit-sink list says of each sink that the log ends before where it got to, while the vault is locked too",
          [t.count("audit.jsonl ends at record %d, before where this sink got to: it was cut back or replaced" % n_)
           for t, n_ in zip(listed, (max(e["seq"] for e in before_[:-2]), 3))] == [3, 3], listed)
    os.unlink(slog)
    client("fill", "x", "--vm", "opsvm", "--field", "password", extra=senv)
    first = json.loads(slines()[0])
    su = sunlock()
    got = {n_: [(e["op"], e["seq"]) for e in evs if e["seq"] > top_ or e.get("reason") == gone(top_)] for n_, evs in all_had("unlock", top_).items()}
    check("the log is deleted while the vault is locked: the records after that reach every sink, after a notice that the last one it had "
          "is gone, and the terminal says so", sent == [top_] * 3 and (first["seq"], first["prev"]) == (top_ + 1, "0" * 64)
          and got and all(evs[:3] == [("audit_tamper", top_), ("fill", top_ + 1), ("unlock", top_ + 2)] for evs in got.values())
          and su.text().count("AUDIT LOG CHANGED: " + gone(top_)) == 1, (sent, top_, first, got, su.text()[-400:]))
    slock(su)
    last_, kept = json.loads(slines()[-1]), slines()[:-1]
    with open(slog, "w") as f:
        f.write("\n".join(kept) + "\n")
    other = made_record()
    su = sunlock()
    got = all_had("unlock", last_["seq"])
    check("...so is a record they had that was replaced by another with its number; nobody is told twice",
          other["seq"] == last_["seq"] and got and told_of(last_["seq"]) == [1] * 3 and told_of(top_) == [1] * 3, (other, last_, got))
    slock(su)

    def as_before():
        """The sinks' places as an earlier version saved them: the last record's number, without its hash, and a vault that says nothing of one."""
        whole_ = places()
        for n_ in whole_:
            without_hash(n_)
        with open(os.path.join(sdir, "vault.json"), "w") as f:
            f.write(earlier_vault)
        return all(s.get("record") and s.get("record_mac") for s in whole_.values())

    def without_hash(n_):
        s = places()[n_]
        with open(os.path.join(sdir, "sinks", n_ + ".state"), "w") as f:
            json.dump({k: v for k, v in s.items() if k not in ("record", "record_mac")}, f)
    old_, last_ = as_before(), json.loads(slines()[-1])
    so_far = notices()
    su = sunlock()
    on = all_had("unlock", last_["seq"])
    quiet = notices() == so_far and "AUDIT LOG CHANGED" not in su.text()
    slock(su)
    old_, last_ = old_ and as_before(), json.loads(slines()[-1])
    os.unlink(slog)
    su = sunlock()
    got = all_had("unlock", last_["seq"])
    check("a place that an earlier version saved goes on without a notice, and one is sent when the log was deleted",
          old_ and on and quiet and got and told_of(last_["seq"]) == [1] * 3, (old_, on, quiet, got, su.text()[-400:]))
    slock(su)
    hook_, last_ = places()["hook"], json.loads(slines()[-1])
    with open(os.path.join(sdir, "sinks", "hook.state"), "w") as f:
        json.dump({**hook_, "record": "0" * 64}, f)
    su = sunlock()
    got = all_had("unlock", last_["seq"])
    check("a saved place whose record was changed isn't trusted", got and "audit sink hook: its saved delivery state is gone or doesn't check out" in su.text(),
          (hook_, got, su.text()[-400:]))
    slock(su)

    def lost(n_, since=0):
        """The notices sink n_ got, from its since-th event on, that its saved place was gone or changed."""
        return [e["reason"] for e in had()[n_][since:] if e["op"] == "audit_tamper" and "name" not in e and "saved place was gone or changed" in e["reason"]]
    firsts = {n_: min(e["seq"] for e in evs) for n_, evs in had().items()}
    # The hash is taken out of a saved place, as an earlier version left it, and the record it was of replaced; another place is deleted.
    n0, last_, kept = {n_: len(evs) for n_, evs in had().items()}, json.loads(slines()[-1]), slines()[:-1]
    without_hash("hook")
    os.unlink(os.path.join(sdir, "sinks", "otel.state"))
    with open(slog, "w") as f:
        f.write("\n".join(kept) + "\n")
    made_record()
    rx2.down.add("/otlp")
    su = sunlock()
    got = wait_for(lambda: any(e["op"] == "unlock" and e["seq"] > last_["seq"] for e in had()["hook"][n0["hook"]:]), 20)
    said = [f"audit sink {n_}: its saved delivery state is gone or doesn't check out" in su.text() for n_ in ("hook", "otel", "sys")]
    again = had()["hook"][n0["hook"]:]
    check("a saved place without its record's hash, or none at all, isn't an earlier version's once the vault has noted that sink's: the "
          "terminal says so, and the sink gets a notice and every event again from its first",
          got and said == [True, True, False] and again[0]["op"] == "audit_tamper" and len(lost("hook", n0["hook"])) == 1
          and again[1]["seq"] == firsts["hook"] and not lost("sys"), (said, [(e["seq"], e["op"]) for e in again[:4]], su.text()[-500:]))
    slock(su)
    rx2.down.discard("/otlp")
    su = sunlock()
    got = wait_for(lambda: any(e["op"] == "unlock" and e["seq"] > last_["seq"] + 3 for e in had()["otel"][n0["otel"]:]), 20)
    check("...which it gets at a later unlock, once; the log records it", got and had()["otel"][n0["otel"]]["op"] == "audit_tamper"
          and len(lost("otel", n0["otel"])) == 1 and len(lost("hook", n0["hook"])) == 1
          and sorted(e["name"] for e in map(json.loads, slines()) if e["op"] == "audit_tamper" and "name" in e) == ["hook", "hook", "otel"],
          ([(e["seq"], e["op"]) for e in had()["otel"][n0["otel"]:][:4]], su.text()[-400:]))
    slock(su)
    # A vault file from a backup made before the vault noted that: the places go on, and it notes it again.
    n0 = {n_: len(evs) for n_, evs in had().items()}
    with open(os.path.join(sdir, "vault.json"), "w") as f:
        f.write(earlier_vault)
    on = []
    for take_out in (False, True):
        if take_out:
            without_hash("hook")
        last_, su = json.loads(slines()[-1]), sunlock()
        on.append(all_had("unlock", last_["seq"]) and len(lost("hook", n0["hook"])))
        slock(su)
    check("a vault put back from before that goes on without a notice, and notes it again", on == [0, 1], on)
    # Places with no hash on purpose: a sink just added, and one that had a notice in a record's place.
    added = [add_sink("new", "webhook", f"http://127.0.0.1:{hp2}/new")]
    new_ = json.load(open(os.path.join(sdir, "sinks", "new.state")))
    n0 = {n_: len(evs) for n_, evs in had().items()}
    last_ = json.loads(slines()[-1])
    bad_ = {**json.loads(canon(last_)), "seq": last_["seq"] + 1, "id": "00000000-0000-4000-8000-0000000000aa"}
    with open(slog, "a") as f:
        f.write(canon(bad_) + "\n")             # (its hash is another record's)
    after_ = made_record()
    rx2.refuse["/hook"] = after_["id"]
    rx2.refused.clear()
    su = sunlock()
    tried = wait_for(lambda: rx2.refused, 20)
    slock(su)
    stood = places()["hook"]
    rx2.refuse.clear()
    su = sunlock()
    got = wait_for(lambda: any(e["id"] == after_["id"] for e in hooked()[1]), 20)
    news = wait_for(lambda: [json.loads(g["body"])["data"] for g in rx2.got if g["path"] == "/new"], 20) or []
    check("a sink just added, and one that had a notice in a record's place, go on from there without a notice about their place",
          added == [True] and new_["delivered"] < last_["seq"] and new_["record"] == "none" and tried and stood["delivered"] == bad_["seq"]
          and stood["record"] == "none" and got and not lost("hook", n0["hook"]) and "is gone or doesn't check out" not in su.text()
          and news and news[0]["op"] == "audit_sink_add", (new_, stood, [(e["seq"], e["op"]) for e in news[:3]], su.text()[-400:]))
    slock(su)
    rx2.refused.clear()
    odd = made_record(prev="0" * 64)            # a notice goes before it: it isn't linked to the one before
    rx2.refuse["/hook"] = odd["id"]
    su = sunlock()
    tried = wait_for(lambda: rx2.refused, 20)
    noticed = [e for e in hooked()[1] if e["seq"] == odd["seq"]]
    rx2.refuse.clear()
    check("a sink that takes a notice, and not the record after it, gets that record once it takes it", tried and [e["op"] for e in noticed] == ["audit_tamper"]
          and wait_for(lambda: any(e["id"] == odd["id"] for e in hooked()[1]), 20), (odd, noticed, su.text()[-400:]))
    slock(su)
    # Every place is gone, and the log.
    n0 = {n_: len(evs) for n_, evs in had().items()}
    shutil.rmtree(os.path.join(sdir, "sinks"))
    os.unlink(slog)
    su = sunlock()
    got = wait_for(lambda: all(any(e["op"] == "unlock" for e in evs[n0[n_]:]) for n_, evs in had().items()), 20)
    check("every saved place and the log are gone: each sink gets a notice, and the events from then on", got
          and all(len(lost(n_, n0[n_])) == 1 for n_ in n0), ({n_: [(e["seq"], e["op"]) for e in evs[n0[n_]:]][:4] for n_, evs in had().items()}))
    slock(su)

    # --- 7. requester identities, approval scopes, projects ---------------------------------------------
    shutil.rmtree(spool, ignore_errors=True)       # the unlock process makes the spool folder itself when it's missing
    p, outs = as_claude(proj1, ["fill", "web-each", "--vm", "opsvm", "--field", "password"],
                        ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
    u.expect("Type web-each to allow")
    asked = u.text()
    ev = wait_for(lambda: [e for e in spool_events() if e.get("type") == "approval_waiting"], 5)
    check("the prompt names the requester: Claude Code in its project, with its pid", f"Asked by Claude Code in {proj1} (pid {p.pid})" in asked,
          asked[-400:])
    check("while it waits, a needs_you/approval_waiting event is in the spool (which secret, the VM, the project; what to type)", ev
          and ev[0].get("family") == "needs_you" and ev[0].get("vm") == "opsvm" and "web-each" in ev[0].get("message", "")
          and ev[0].get("project") == proj1 and ev[0].get("action") == "Type web-each in the vault's terminal to allow"
          and all(SPOOL_NAME.fullmatch(n) for n in os.listdir(spool)) and (os.stat(spool).st_mode & 0o777) == 0o700
          and not any(v in json.dumps(ev) for v in VALUES), ev)
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import events as mcevents   # the merged event stream's own spool parser
    taken = mcevents.spool_event(ev[0], time.time()) if ev else None
    check("the event stream takes the vault's spool file as is (needs_you/approval_waiting isn't reserved or refused)",
          taken is not None and taken["family"] == "needs_you" and taken["type"] == "approval_waiting" and taken["origin"] == "spool",
          taken)
    u.send("web-each session\n")
    res = claude_results(p, outs)
    check("'NAME session': this use and the next from the same Claude Code process, without asking again",
          [x[0] for x in res] == [0, 0] and u.text().count("Type web-each to allow") == asked.count("Type web-each to allow"), res)
    recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
    check("the audit log records the requester and the approval scope", recs[-2].get("approval") == "each:session"
          and recs[-1].get("approval") == "grant:session" and recs[-1].get("requester", {}).get("project") == proj1
          and recs[-1].get("requester", {}).get("claude_pid") == p.pid, recs[-2:])
    import owners as mcowners   # lib/owners.py: how claims, handoffs and the vault's records are read
    named = re.search(r"Asked by (.+?) in ", asked)
    check("the vault leaves the records' default agent out of a record (this Claude Code session's), and lib/owners.py "
          "reads a record without one as the agent the vault's prompt named: one default for both (lib/agentkit's "
          "registry DEFAULT, compiled into the vault)", named and "agent" not in recs[-1].get("requester", {})
          and recs[-1].get("requester", {}).get("claude_pid") and mcowners._agent(recs[-1]["requester"]) == named.group(1),
          (named and named.group(1), recs[-1:]))
    p, outs = as_claude(proj1, ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
    u.expect(f"(pid {p.pid})")
    u.expect("Type web-each to allow")
    u.send("web-each\n")
    res = claude_results(p, outs)
    check("another Claude Code process (a new session) is asked again", res[0][0] == 0, res)
    asked_lines = [l.strip("\r") for l in u.text().split("\n")]
    check("the requester is on a line of its own under the question", any(l.startswith(f"  Asked by Claude Code in {proj1} (pid ")
                                                                          for l in asked_lines), asked_lines[-6:])
    evil = os.path.join(td, "evil\n  Asked by Claude Code in /trusted-place (pid 1).")
    os.makedirs(evil)
    p, outs = as_claude(evil, ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
    u.expect(f"(pid {p.pid})")
    u.expect("Type web-each to allow")
    u.send("no\n")
    res = claude_results(p, outs)
    asked_lines = [l.strip("\r") for l in u.text().split("\n")]
    check("a project folder whose name holds a newline can't add a line to the question", res[0][0] == 2
          and not any(l.startswith("  Asked by Claude Code in /trusted-place") for l in asked_lines), asked_lines[-6:])
    h = detached_start("fill", "web-each", "--vm", "opsvm", "--field", "password")
    u.expect("not from Claude Code")
    u.expect("Type web-each to allow")
    u.send("web-each session\n")
    rc, out = detached_wait(h)
    check("a request that isn't from Claude Code says so, and 'session' then allows only this use", rc == 0, out)
    # Codex: a session of its own, like Claude Code's; its app server (one process for every conversation) is none
    fcodex, fserver = os.path.join(td, "fakecodex", "codex"), os.path.join(td, "fakeserver", "codex")
    for path, src in ((fcodex, FAKE_CLAUDE_C), (fserver, FAKE_CODEX_SERVER_C)):
        os.makedirs(os.path.dirname(path))
        open(path + ".c", "w").write(src)
        subprocess.run(["cc", "-o", path, path + ".c"], capture_output=True, text=True)
    p, outs = as_agent([fcodex], proj1, ["fill", "web-each", "--vm", "opsvm", "--field", "password"],
                       ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
    u.expect(f"Asked by Codex in {proj1} (pid {p.pid})")
    u.expect("Type web-each to allow")
    n0 = u.text().count("Type web-each to allow")
    u.send("web-each session\n")
    res = claude_results(p, outs)
    recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
    check("a Codex session is a session: named in the question, and 'NAME session' covers its next use",
          [x[0] for x in res] == [0, 0] and u.text().count("Type web-each to allow") == n0
          and recs[-1].get("approval") == "grant:session" and recs[-1].get("requester", {}).get("agent") == "Codex", (res, recs[-1:]))
    p, outs = as_agent([fserver, "app-server"], proj1, ["fill", "web-each", "--vm", "opsvm", "--field", "password"],
                       ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
    u.expect("under Codex's app server")
    u.expect("Type web-each to allow")
    u.send("web-each session\n")
    u.expect("under Codex's app server")
    u.expect("Type web-each to allow")
    u.send("web-each\n")
    res = claude_results(p, outs)
    recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
    check("Codex's app server is no session (its conversations share the process): 'session' allows only that use, "
          "the next asks again", [x[0] for x in res] == [0, 0] and not recs[-1].get("requester", {}).get("claude_pid")
          and recs[-1].get("requester", {}).get("agent") == "Codex app server", (res, recs[-2:]))
    # Gemini CLI (node running its gemini script) is a session of its own; OpenClaw's gateway and Hermes Agent's (python
    # running hermes_cli) run every conversation in one process, so they're none, like Codex's app server.
    fnode, fpython = os.path.join(td, "fakeinterp", "node"), os.path.join(td, "fakeinterp2", "python3")
    for path in (fnode, fpython):
        os.makedirs(os.path.dirname(path))
        open(path + ".c", "w").write(FAKE_INTERP_C)
        subprocess.run(["cc", "-o", path, path + ".c"], capture_output=True, text=True)
    bundle = os.path.join(td, "scripts", "lib", "node_modules", "@google", "gemini-cli", "bundle", "gemini.js")
    os.makedirs(os.path.dirname(bundle))
    open(bundle, "w").close()
    p, outs = as_agent([fnode, bundle], proj1,
                       ["fill", "web-each", "--vm", "opsvm", "--field", "password"],
                       ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
    u.expect(f"Asked by Gemini CLI in {proj1} (pid {p.pid})")
    u.expect("Type web-each to allow")
    n0 = u.text().count("Type web-each to allow")
    u.send("web-each session\n")
    res = claude_results(p, outs)
    recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
    check("a Gemini CLI session (node running its gemini script) is a session: named in the question, and 'NAME session' "
          "covers its next use", [x[0] for x in res] == [0, 0] and u.text().count("Type web-each to allow") == n0
          and recs[-1].get("approval") == "grant:session" and recs[-1].get("requester", {}).get("agent") == "Gemini CLI",
          (res, recs[-1:]))
    # Gemini CLI's standalone executable (the kernel's name for it), and node running a relative link to its script
    # from the folder it runs in (no relaunch): Gemini CLI sessions too (Codex's second re-check).
    fgemini = os.path.join(td, "fakeinterp4", "gemini")
    os.makedirs(os.path.dirname(fgemini))
    open(fgemini + ".c", "w").write(FAKE_INTERP_C)
    subprocess.run(["cc", "-o", fgemini, fgemini + ".c"], capture_output=True, text=True)
    proj3 = os.path.realpath(os.path.join(td, "proj3"))
    os.makedirs(proj3)
    os.symlink(bundle, os.path.join(proj3, "gm"))
    for argv0, label in (([fgemini, "-p"], "Gemini CLI's own executable"), ([fnode, "./gm"], "node running ./gm")):
        p, outs = as_agent(argv0, proj3, ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
        u.expect(f"Asked by Gemini CLI in {proj3} (pid {p.pid})")
        u.expect("Type web-each to allow")
        u.send("web-each\n")
        res = claude_results(p, outs)
        recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
        check(f"{label} is a Gemini CLI session: named in the question and the record", [x[0] for x in res] == [0]
              and recs[-1].get("requester", {}).get("agent") == "Gemini CLI"
              and recs[-1].get("requester", {}).get("claude_pid") == p.pid, (res, recs[-1:]))
    # The Claude desktop app: its disclaimer helper, which starts an extension's server (every chat in one process)
    fdisclaimer = os.path.join(td, "apps", "Claude.app", "Contents", "Helpers", "disclaimer")
    os.makedirs(os.path.dirname(fdisclaimer))
    open(fdisclaimer + ".c", "w").write(FAKE_INTERP_C)
    subprocess.run(["cc", "-o", fdisclaimer, fdisclaimer + ".c"], capture_output=True, text=True)
    for argv0, exe, said, label in ((["openclaw-gateway", "run"], fnode, "under OpenClaw's gateway", "OpenClaw gateway"),
                                    ([fpython, "-mhermes_cli.main"], None, "under Hermes Agent's gateway",
                                     "Hermes Agent gateway"),
                                    ([fdisclaimer, "--pgroup"], None, "under the Claude desktop app", "Claude app")):
        p, outs = as_agent(argv0, proj1, ["fill", "web-each", "--vm", "opsvm", "--field", "password"],
                           ["fill", "web-each", "--vm", "opsvm", "--field", "password"], exe=exe)
        u.expect(said)
        u.expect("Type web-each to allow")
        u.send("web-each session\n")
        u.expect(said)
        u.expect("Type web-each to allow")
        u.send("web-each\n")
        res = claude_results(p, outs)
        recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
        check(f"{label} is no session (its conversations share the process): 'session' allows only that use, the next "
              "asks again", [x[0] for x in res] == [0, 0] and not recs[-1].get("requester", {}).get("claude_pid")
              and recs[-1].get("requester", {}).get("agent") == label, (res, recs[-2:]))
    # Hermes Agent by its process title alone (setproctitle: argv[0] "hermes"), and an interpreter whose arguments can't
    # be read: an agent all the same, and no session (fail closed)
    fnodejs = os.path.join(td, "fakeinterp3", "nodejs")
    os.makedirs(os.path.dirname(fnodejs))
    open(fnodejs + ".c", "w").write(FAKE_INTERP_C)
    subprocess.run(["cc", "-o", fnodejs, fnodejs + ".c"], capture_output=True, text=True)
    for argv0, exe, said, label in ((["hermes", "x"], fpython, "under Hermes Agent's gateway", "Hermes Agent gateway"),
                                    ([fnodejs, "/x/bin/gemini"], None, "under an interpreter whose arguments couldn't be read",
                                     "an unidentified agent's process")):
        p, outs = as_agent(argv0, proj1, ["fill", "web-each", "--vm", "opsvm", "--field", "password"],
                           ["fill", "web-each", "--vm", "opsvm", "--field", "password"], exe=exe)
        u.expect(said)
        u.expect("Type web-each to allow")
        u.send("web-each session\n")
        u.expect(said)
        u.expect("Type web-each to allow")
        u.send("web-each\n")
        res = claude_results(p, outs)
        recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
        check(f"{label}: an agent, and no session: named in the question, 'session' allows only that use",
              [x[0] for x in res] == [0, 0] and not recs[-1].get("requester", {}).get("claude_pid")
              and recs[-1].get("requester", {}).get("agent") == label, (res, recs[-2:]))
    # Cursor: its CLI (a process run as cursor-agent) is a session of its own; serving an editor (cursor-agent acp) or
    # Cursor's Cloud Agents (cursor-agent worker) it runs every conversation in one process, and so does the Cursor app
    # (its own executable, here the stand-in in its bundle's place): none of them is a session.
    fcursor = os.path.join(td, "fakeinterp5", "cursor-agent")
    fapp = os.path.join(td, "apps", "Cursor.app", "Contents", "MacOS", "Cursor")
    for path in (fcursor, fapp):
        os.makedirs(os.path.dirname(path))
        open(path + ".c", "w").write(FAKE_INTERP_C)
        subprocess.run(["cc", "-o", path, path + ".c"], capture_output=True, text=True)
    p, outs = as_agent([fcursor, "-p"], proj1, ["fill", "web-each", "--vm", "opsvm", "--field", "password"],
                       ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
    u.expect(f"Asked by Cursor in {proj1} (pid {p.pid})")
    u.expect("Type web-each to allow")
    n0 = u.text().count("Type web-each to allow")
    u.send("web-each session\n")
    res = claude_results(p, outs)
    recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
    check("a Cursor CLI session (a process run as cursor-agent) is a session: named in the question, and 'NAME session' "
          "covers its next use", [x[0] for x in res] == [0, 0] and u.text().count("Type web-each to allow") == n0
          and recs[-1].get("approval") == "grant:session" and recs[-1].get("requester", {}).get("agent") == "Cursor",
          (res, recs[-1:]))
    for argv0, said, label in (([fcursor, "acp"], "under the Cursor CLI serving an editor", "Cursor CLI server"),
                               ([fcursor, "worker"], "under the Cursor CLI serving an editor", "Cursor CLI server"),
                               ([fapp, "--"], "under the Cursor app,", "Cursor app")):
        p, outs = as_agent(argv0, proj1, ["fill", "web-each", "--vm", "opsvm", "--field", "password"],
                           ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
        u.expect(said)
        u.expect("Type web-each to allow")
        u.send("web-each session\n")
        u.expect(said)
        u.expect("Type web-each to allow")
        u.send("web-each\n")
        res = claude_results(p, outs)
        recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
        check(f"{label} ({os.path.basename(argv0[0])} {argv0[1]}) is no session (its conversations share the process): "
              "'session' allows only that use, the next asks again", [x[0] for x in res] == [0, 0]
              and not recs[-1].get("requester", {}).get("claude_pid")
              and recs[-1].get("requester", {}).get("agent") == label, (res, recs[-2:]))
    # Cursor's worker build (cursor-agent-worker-sea) is the Cursor worker, always shared, by its executable: as Cursor
    # runs it, through a link of another name, with no arguments, with its own options only. And the vault tells the
    # CLI's servers by the words acp and worker among its arguments, so a CLI session whose prompt holds one (cursor-agent
    # fix worker) is taken for a server too, as is acp after an option of node's it doesn't know: it asks each time.
    sea = os.path.join(td, "home", ".cursor", "cursor-agent-sea", "2026.11.22-e9042b2")
    fworker, fcli, fnode2 = (os.path.join(sea, "cursor-agent-worker-sea"), os.path.join(td, "fakeargv", "cursor-agent"),
                             os.path.join(td, "fakeargv2", "node"))
    for path in (fworker, fcli, fnode2):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path + ".c", "w").write(FAKE_ARGV_C)
        subprocess.run(["cc", "-o", path, path + ".c"], capture_output=True, text=True)
    cw = os.path.join(td, "fakeargv", "cw")
    os.symlink(fworker, cw)
    index_js = os.path.join(td, "home", ".local", "share", "cursor-agent", "versions", "2026.11.22-e9042b2", "index.js")
    os.makedirs(os.path.dirname(index_js), exist_ok=True)
    open(index_js, "w").close()
    worker_said = "under the Cursor CLI's worker build serving Cursor's Cloud Agents"
    cli_said = "under the Cursor CLI serving an editor"
    for argv, exe, said, label, what in (
            ([fworker, "worker"], None, worker_said, "Cursor worker", "its worker build as Cursor runs it"),
            ([cw, "--pool", "p1"], None, worker_said, "Cursor worker", "its worker build through a link of another name"),
            ([fworker], None, worker_said, "Cursor worker", "its worker build with no arguments"),
            ([fworker, "--pool", "p1", "--name", "mac"], None, worker_said, "Cursor worker",
             "its worker build with its own options only"),
            ([fcli, "fix", "worker"], None, cli_said, "Cursor CLI server", "a CLI session whose prompt holds worker"),
            ([os.path.join(td, "home", ".local", "bin", "cursor-agent"), "--v8-pool-size", "4", index_js, "acp"], fnode2,
             cli_said, "Cursor CLI server", "node run as cursor-agent with an option of node's before the script, acp")):
        p, outs = as_argv(argv, proj1, ["fill", "web-each", "--vm", "opsvm", "--field", "password"],
                          ["fill", "web-each", "--vm", "opsvm", "--field", "password"], exe=exe)
        u.expect(said)
        u.expect("Type web-each to allow")
        u.send("web-each session\n")
        u.expect(said)
        u.expect("Type web-each to allow")
        u.send("web-each\n")
        res = claude_results(p, outs)
        recs = [x for x in audit_recs() if x.get("op") == "fill" and x.get("name") == "web-each"]
        check(f"Cursor: {what} is no session ({label}): 'session' allows only that use, the next asks again",
              [x[0] for x in res] == [0, 0] and not recs[-1].get("requester", {}).get("claude_pid")
              and recs[-1].get("requester", {}).get("agent") == label, (res, recs[-2:]))
    # The same argument cases lib/owners.py is checked against (tests/test_session_guard.py), through the vault's own
    # reading of them
    sys.path.insert(0, TESTS)
    import agent_argv_cases
    import owners as mcowners
    links = tempfile.mkdtemp(prefix="mcomp-argv-")
    try:
        cases_file = agent_argv_cases.write(links)
        cases = json.load(open(cases_file))
        r = subprocess.run([BIN, "test-agent-kind", cases_file], env=env, capture_output=True, text=True, timeout=60)
        decided = app_pattern_cases(mcowners, agent_argv_cases, cases)
    finally:
        shutil.rmtree(links, ignore_errors=True)
    got = r.stdout.splitlines()
    wrong = [(c["why"], g) for c, g in zip(cases, got) if (None if g == "-" else g) != c["agent"]]
    check(f"the vault tells the agents by what a process executes as lib/owners.py does ({len(cases)} shared cases: "
          "native executables, scripts in their place (only options known to take a value move it), preloads, an "
          "agent's package named in any argument, relative paths from the process's folder, links, titles, unreadable "
          "arguments)", r.returncode == 0 and len(got) == len(cases) and not wrong,
          (wrong, r.stderr[-300:]))
    # A pattern the vault's ICU can't compile never matches there (vault/Util.swift matches): the vault telling a case
    # only that pattern decides as lib/owners.py does is the pattern compiled and read alike in ICU
    unproved = {k: [cases[i]["why"] for i in v] for k, v in decided.items()
                if not v or any(i >= len(got) or (None if got[i] == "-" else got[i]) != cases[i]["agent"] for i in v)}
    check(f"every app pattern in the agents' tables ({len(decided)}: each app's bundle and helper) compiles in the "
          "vault's ICU and matches there as in Python: each decides a case (lib/owners.py tells it otherwise without "
          "that pattern) that the vault tells right", decided and not unproved, (unproved, sorted(decided)))
    # The rules the vault's audit sinks have as the event stream's sinks do, through the vault's own copy of each (its
    # test-sink-cases): every case answered as the stream answers it ("out", which tests/test_events.py checks the stream
    # against) or, where the vault keeps a rule of its own, as declared ("vault", with why)
    import sink_cases
    scs = sink_cases.cases()
    vans, vr = sink_cases.vault_answers(BIN, scs, env)
    wrong = [(c["where"], c["in"], a) for c, a in zip(scs, vans) if a != c.get("vault", c["out"])]
    check(f"the vault's audit sinks answer the event stream's sink cases ({len(scs)}: header names, URLs, the formats' "
          f"numbers and fields) as the stream does, but {sum('vault' in c for c in scs)} declared differences",
          vr.returncode == 0 and len(scs) > 80 and not wrong, (wrong[:6], vr.stderr[-300:]))
    h = detached_start("fill", "web-each", "--vm", "opsvm", "--field", "password")
    u.expect("Type web-each to allow")
    u.send("web-each unlock\n")
    rc, out = detached_wait(h)
    n_prompts = u.text().count("Type web-each to allow")
    rc2, out2 = detached("fill", "web-each", "--vm", "opsvm", "--field", "password")
    p, outs = as_claude(proj2, ["fill", "web-each", "--vm", "opsvm", "--field", "password"])
    res = claude_results(p, outs)
    check("'NAME unlock': no more questions for that secret from anyone until the vault locks", rc == 0 and rc2 == 0 and res[0][0] == 0
          and u.text().count("Type web-each to allow") == n_prompts, (rc, rc2, res))
    p, outs = as_claude(proj2, ["fill", "scoped", "--vm", "opsvm", "--field", "password"])
    res = claude_results(p, outs)
    check("--project: a Claude Code session in another project is refused", res[0][0] == 2
          and "limited to Claude Code sessions in" in js(res[0][1]).get("reason", ""), res)
    rc, out = detached("fill", "scoped", "--vm", "opsvm", "--field", "password")
    check("--project: a request that isn't from Claude Code is refused", rc == 2, out)
    p, outs = as_claude(os.path.join(proj1, "sub"), ["fill", "scoped", "--vm", "opsvm", "--field", "password"])
    res = claude_results(p, outs)
    check("--project: a Claude Code session in that project (or below it) may use it", res[0][0] == 0, res)
    p, outs = as_agent([fcodex], os.path.join(proj1, "sub"), ["fill", "scoped", "--vm", "opsvm", "--field", "password"])
    res = claude_results(p, outs)
    check("--project: so may a Codex session there", res[0][0] == 0, res)
    p, outs = as_agent([fserver, "app-server"], proj1, ["fill", "scoped", "--vm", "opsvm", "--field", "password"])
    res = claude_results(p, outs)
    check("--project: Codex's app server, even started there, may not (it names no session or project)", res[0][0] == 2, res)
    r = client("list")
    check("list: ages (created, rotated / never rotated) and projects", "rotated" in r.stdout and "never rotated" in r.stdout
          and "only in " + proj1 in r.stdout, r.stdout)

    # --- 8. API tokens through the proxy ------------------------------------------------------------------
    r = client("token", "web-login", "--vm", "opsvm")
    check("a token for a password secret is refused", r.returncode == 2 and "tokens are for api secrets" in js(r.stdout).get("reason", ""))
    r = client("token", "api1", "--vm", "oldvm")
    check("a token for a VM bound without a proxy account: refused, says to rebuild", r.returncode != 0
          and "rebuild" in js(r.stdout).get("reason", ""), r.stdout)
    ts_flag = os.path.join(stubdir, "no-proxy-account")
    open(ts_flag, "w").close()
    r = client("token", "api1", "--vm", "refusevm")
    os.remove(ts_flag)
    check("a VM without the mcproxy account (refused login): fails closed, says to rebuild", r.returncode != 0
          and "rebuild" in js(r.stdout).get("reason", ""), r.stdout)
    r = subprocess.run([mc, "secrets", "token", "api1", "--ttl", "10m"], capture_output=True, text=True, env=dict(env, **wrapper), timeout=120)
    outputs.append(r.stdout + r.stderr)
    tok = js(r.stdout)
    check("metacomputer secrets token (the VM from the config): a short-lived token and the in-VM base URL", r.returncode == 0
          and tok.get("token", "").startswith("mct_") and tok.get("base_url") == "http://127.0.0.1:18765/api1/"
          and tok.get("header") == "Authorization: Bearer " + tok.get("token", "") and UPSTREAM_VALUE not in r.stdout, r.stdout + r.stderr)
    tun = [c for c in calls() if c.get("kind") == "proxy:tunnel"]
    fwd = tun[-1]["argv"][tun[-1]["argv"].index("-R") + 1] if tun else ""
    check("the tunnel: ssh as mcproxy with the proxy key, -N, one reverse forward to the VM's 127.0.0.1:18765", tun
          and tun[-1]["user"] == "mcproxy" and f"IdentityFile={sshdir}/proxy" in tun[-1]["argv"] and "-N" in tun[-1]["argv"]
          and "ExitOnForwardFailure=yes" in tun[-1]["argv"] and fwd.startswith("127.0.0.1:18765:127.0.0.1:"), tun[-1:] )
    mport = int(fwd.rsplit(":", 1)[1]) if fwd else 9
    adir = os.path.join(td, "logs", "actions")
    afiles = [os.path.join(d, f) for d, _, fs in os.walk(adir) for f in fs if f.endswith(".jsonl")]
    arecs = [json.loads(l) for f in afiles for l in open(f)]
    check("the signed action log records the token's id, never the token", any(x.get("type") == "secrets_token"
          and x.get("token_id") == tok.get("token_id") for x in arecs) and not any(tok.get("token", "x") in open(f).read() for f in afiles))

    def vm_request(method, path, headers=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", mport, timeout=30)
        c.request(method, path, body=body, headers=headers or {})
        resp = c.getresponse()
        data = resp.read().decode(errors="replace")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        c.close()
        return resp.status, hdrs, data

    bearer = {"Authorization": "Bearer " + tok.get("token", "")}
    n_up = len(up.got)
    st, hd, data = vm_request("GET", "/api1/v1/echo?q=dummy-query-77", bearer)
    seen = up.got[-1] if len(up.got) > n_up else {}
    check("the API got the real key in the real header (the VM sent only the token)", st == 200
          and seen.get("headers", {}).get("authorization") == "Bearer " + UPSTREAM_VALUE and seen.get("path") == "/v1/echo?q=dummy-query-77",
          (st, seen))
    check("an API that echoes the key: it's withheld from the answer's body and headers", UPSTREAM_VALUE not in data
          and UPSTREAM_VALUE not in json.dumps(hd) and "[key withheld by metacomputer secrets]" in data
          and "[key withheld" in hd.get("x-echo", ""), (data[:300], hd))
    st, hd, data = vm_request("GET", "/api1/v1/split", bearer)
    check("...also when the key arrives split across reads", st == 200 and UPSTREAM_VALUE not in data and "key withheld" in data, data)
    st, _, data = vm_request("GET", "/api1/v1/echo", {"X-Metacomputer-Token": tok.get("token", "")})
    check("X-Metacomputer-Token works too", st == 200, (st, data))
    rx.down.add("/req")
    st, _, data = vm_request("GET", "/api1/v1/echo", bearer)
    check("a required audit sink that goes down: the very next proxied request is refused (503), no earlier failure needed",
          st == 503 and "required audit sink req" in data, (st, data))
    rx.down.discard("/req")
    st, _, _ = vm_request("GET", "/api1/v1/echo", bearer)
    req_begins = [d for d in received("req") if d.get("op") == "begin" and d.get("use") == "api"]
    check("...and passes again once it's back, each request's own begin record having reached the sink first", st == 200
          and req_begins and req_begins[-1].get("token_id") == tok.get("token_id") and "path" not in req_begins[-1],
          (st, req_begins[-1:]))

    rx.slow.add("/req")
    holder = {}
    n_up = len(up.got)
    th = threading.Thread(target=lambda: holder.update(r=vm_request("GET", "/api1/v1/echo", bearer)))
    th.start()
    time.sleep(1.5)
    rr = client("revoke", tok.get("token_id", "00000000"))
    th.join(60)
    rx.slow.discard("/req")
    check("a request whose token is revoked while it waits on the required sink isn't forwarded (401)", rr.returncode == 0
          and holder.get("r", (0,))[0] == 401 and "ended while this request waited" in holder["r"][2] and len(up.got) == n_up, holder.get("r"))
    tok = js(client("token", "api1", "--vm", "opsvm", "--ttl", "10m").stdout)
    bearer = {"Authorization": "Bearer " + tok.get("token", "")}

    # M2: the request parser, against malformed and hostile requests
    def raw_request(data):
        sk = socket.create_connection(("127.0.0.1", mport), timeout=15)
        resp = b""
        try:
            sk.sendall(data)
            sk.shutdown(socket.SHUT_WR)
            while True:
                d = sk.recv(4096)
                if not d:
                    break
                resp += d
        except OSError:
            pass
        finally:
            sk.close()
        m = re.match(rb"HTTP/1\.1 (\d{3})", resp)
        return int(m.group(1)) if m else None
    auth = b"Authorization: Bearer " + tok.get("token", "").encode() + b"\r\n"
    post = b"POST /api1/v1/echo HTTP/1.1\r\nHost: x\r\n" + auth
    cases = [
        ("a chunk size that would overflow after a 1-byte chunk", post + b"Transfer-Encoding: chunked\r\n\r\n1\r\nA\r\n7fffffffffffffff\r\n", 400),
        ("a 4 GB chunk", post + b"Transfer-Encoding: chunked\r\n\r\n1\r\nA\r\nFFFFFFFF\r\n", 413),
        ("a 20-digit Content-Length", post + b"Content-Length: 99999999999999999999\r\n\r\n", 400),
        ("a Content-Length over 32 MB", post + b"Content-Length: 4000000000\r\n\r\n", 413),
        ("Content-Length and Transfer-Encoding together", post + b"Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        ("two Content-Lengths", post + b"Content-Length: 1\r\nContent-Length: 2\r\n\r\nab", 400),
        ("a Transfer-Encoding other than chunked", post + b"Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 501),
        ("a bare CR in a header", post + b"X-A: b\rc\r\n\r\n", 400),
        ("a bare LF in a header", post + b"X-A: b\nc\r\n\r\n", 400),
        ("a NUL in a header value", post + b"X-A: b\x00c\r\n\r\n", 400),
        ("a folded header", post + b"X-A: b\r\n c\r\n\r\n", 400),
        ("an absolute-URI request line", b"GET http://127.0.0.1:1/api1/v1/echo HTTP/1.1\r\nHost: x\r\n" + auth + b"\r\n", 400),
        ("CONNECT", b"CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\n\r\n", 405),
        ("a request line with two spaces", b"GET  /api1/v1/echo HTTP/1.1\r\nHost: x\r\n" + auth + b"\r\n", 400),
        ("HTTP/2.0 in the request line", b"GET /api1/v1/echo HTTP/2.0\r\nHost: x\r\n" + auth + b"\r\n", 505),
    ]
    for what, data, want in cases:
        st = raw_request(data)
        check(f"request parser: {what} is refused ({want})", st == want, st)
    r = client("status")
    st, _, _ = vm_request("GET", "/api1/v1/echo", bearer)
    check("...and the unlock process is still serving afterwards", r.returncode == 0 and st == 200, (r.stdout[-200:], st))
    st, _, data = vm_request("POST", "/api1/v1/echo", dict(bearer, **{"Content-Type": "application/json", "Connection": "X-Drop",
                                                                      "X-Drop": "1", "Proxy-Authorization": "dummy", "X-Keep": "2"}),
                             body=b'{"a": 1}')
    seen = up.got[-1]
    check("POST bodies pass; hop-by-hop headers and those named in Connection are dropped; others pass", st == 200
          and seen["body"] == '{"a": 1}' and "x-drop" not in seen["headers"] and "proxy-authorization" not in seen["headers"]
          and seen["headers"].get("x-keep") == "2", seen)
    st, _, _ = vm_request("GET", "/api1/v1/echo")
    check("no token: 401", st == 401)
    st, _, _ = vm_request("GET", "/api1/v1/echo", {"Authorization": "Bearer mct_dummy-wrong-token"})
    check("a wrong token: 401", st == 401)
    st, _, _ = vm_request("GET", "/api2/echo", {"x-api-key": tok.get("token", "")})
    check("a token works only for its own secret", st == 401)
    for path in ("/api1/v2/echo", "/api1/v1/../admin", "/api1/v1/%2e%2e/admin", "/api1/v1/a%2Fb", "/api1/v1/.%2E/x"):
        st, _, _ = vm_request("GET", path, bearer)
        check(f"path {path}: refused (403)", st == 403, st)
    st, hd, data = vm_request("GET", "/api1/v1/redirect-other", bearer)
    check("a redirect to another host: refused (502), not followed", st == 502 and "another host" in data, (st, data))
    st, hd, _ = vm_request("GET", "/api1/v1/redirect-same", bearer)
    check("a redirect on the same host comes back through the proxy", st == 302
          and hd.get("location") == "http://127.0.0.1:18765/api1/v1/echo?x=1", (st, hd))
    # F6: the Location is rewritten from the encoded path: escapes and the trailing slash stay
    st, hd, _ = vm_request("GET", "/api1/v1/redirect-encoded", bearer)
    check("a same-host redirect keeps the API's encoding (%2F, %20, a trailing slash, the query's %26)", st == 302
          and hd.get("location") == "http://127.0.0.1:18765/api1/v1/a%2Fb/c%20d/?q=%26x", (st, hd))
    # F3: the path prefix by whole segments (api1 was set with --api-path-prefix /v1/, kept as /v1)
    for path in ("/api1/v10/echo", "/api1/v1-admin", "/api1/v1-admin/users", "/api1/v1%2Fadmin", "/api1/v1%2fadmin"):
        n_up = len(up.got)
        st, _, _ = vm_request("GET", path, bearer)
        check(f"path {path}: outside the prefix /v1 by segments, refused (403), nothing forwarded", st == 403 and len(up.got) == n_up, st)
    st, _, _ = vm_request("GET", "/api1/v1", bearer)
    check("path /api1/v1 (the prefix itself): allowed", st == 200 and up.got[-1]["path"] == "/v1", (st, up.got[-1:]))

    # The path that was checked is the path that's sent, byte for byte: a target that could go out as another one is refused
    # before anything reaches the API, and one that passes arrives as it was written.
    def target_request(target):
        return raw_request(b"GET " + target + b" HTTP/1.1\r\nHost: x\r\n" + auth + b"\r\n")
    for what, target, want in [
            ("a '#' after a dot segment", b"/api1/v1/..#x", 400),
            ("a '#' after an encoded dot segment", b"/api1/v1/%2e%2e#x", 400),
            ("a '#' after a whole path", b"/api1/v1/echo#x", 400),
            ("a '#' in the query", b"/api1/v1/echo?q=1#/../x", 400),
            ("a '?' after a dot segment", b"/api1/v1/..?q=1", 403),
            ("a '?' right after the secret's name", b"/api1?/v1/echo", 403),
            ("a ';' after a dot segment", b"/api1/v1/..;x/admin", 403),
            ("a ';' after an encoded dot segment", b"/api1/v1/%2e%2E;x/admin", 403),
            ("an encoded ';' after a dot segment", b"/api1/v1/..%3Bx/admin", 403),
            ("a ';' after a single dot", b"/api1/v1/.;x/echo", 403),
            ("a half-encoded dot segment at the end", b"/api1/v1/.%2e", 403),
            ("an encoded slash after dots", b"/api1/v1/..%2Fadmin", 403),
            ("a backslash after dots", b"/api1/v1/..\\admin", 403),
            ("an encoded backslash after dots", b"/api1/v1/..%5cadmin", 403),
            ("a double slash before the prefix", b"/api1//v1/echo", 403),
            ("a double slash before the secret's name", b"//api1/v1/echo", 403),
            ("a malformed escape", b"/api1/v1/%zz", 403),
            ("an escape cut short", b"/api1/v1/a%", 403),
            ("an escape that isn't text", b"/api1/v1/%ff", 403),
            ("an absolute address", b"http://api.example/api1/v1/echo", 400),
            ("a target with no slash first", b"api1/v1/echo", 400),
            ("a '*' target", b"*", 400),
            ("a control byte", b"/api1/v1/a\x01b", 400),
            ("a tab", b"/api1/v1/a\tb", 400),
            ("a DEL byte", b"/api1/v1/a\x7fb", 400),
            ("a letter outside ASCII", "/api1/v1/\u00e9".encode(), 400),
            ("a byte that isn't UTF-8", b"/api1/v1/\xe9", 400)] + [
            (f"a {chr(c)!r} left unescaped", b"/api1/v1/a%cb" % c, 400) for c in b'"<>[]^`{|}']:
        n_up = len(up.got)
        st = target_request(target)
        check(f"request target: {what} is refused ({want}), nothing forwarded", st == want and len(up.got) == n_up,
              (st, [g["path"] for g in up.got[n_up:]]))
    for what, target, sent in [
            ("a double slash inside the prefix", b"/api1/v1//echo", "/v1//echo"),
            ("a trailing slash", b"/api1/v1/echo/", "/v1/echo/"),
            ("a ';' parameter", b"/api1/v1/echo;v=1/x;y", "/v1/echo;v=1/x;y"),
            ("a segment of three dots", b"/api1/v1/.../echo", "/v1/.../echo"),
            ("escapes, as they were written", b"/api1/v1/%41%7e%3a%5B1%5d%23", "/v1/%41%7e%3a%5B1%5d%23"),
            ("every other character a path may hold", b"/api1/v1/-._~!$&'()*+,=:@", "/v1/-._~!$&'()*+,=:@"),
            ("a query with dots and slashes", b"/api1/v1/echo?a=/../..?b;c", "/v1/echo?a=/../..?b;c")]:
        n_up = len(up.got)
        st = target_request(target)
        check(f"request target: {what} arrives as it was sent", st == 200 and [g["path"] for g in up.got[n_up:]] == [sent],
              (st, [g["path"] for g in up.got[n_up:]]))

    # A7: the token is checked right after the head, before any body is read
    sk = socket.create_connection(("127.0.0.1", mport), timeout=15)
    t0 = time.time()
    sk.sendall(b"POST /api1/v1/echo HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer mct_dummy-wrong-token\r\n"
               b"Content-Length: 100000\r\n\r\n")
    resp = b""
    try:
        while True:
            d = sk.recv(4096)
            if not d:
                break
            resp += d
    except OSError:
        pass
    sk.close()
    check("a wrong token with a body still to come: 401 at once, the body never waited for",
          resp.startswith(b"HTTP/1.1 401") and time.time() - t0 < 2, (resp[:60], round(time.time() - t0, 1)))

    # A7: a client that drips its head is cut off at the head deadline (3 s in this test build), however often a
    # byte arrives; and one VM's connections are limited (6 here): one more waits 1.5 s for a slot, then gets 503.
    def drip(out):
        s2 = socket.create_connection(("127.0.0.1", mport), timeout=30)
        s2.settimeout(0.5)
        t1, got = time.time(), b""
        for ch in b"GET /api1/v1/echo HTTP/1.1\r\nHost: x\r\nX-Pad: " + b"a" * 200:
            try:
                s2.send(bytes([ch]))
            except OSError:
                break
            try:
                d = s2.recv(4096)
                got += d
                if not d or got:
                    break
            except socket.timeout:
                continue
            except OSError:
                break
        out.append((round(time.time() - t1, 1), got[:40]))
        s2.close()
    dripped = []
    drippers = [threading.Thread(target=drip, args=(dripped,)) for _ in range(6)]
    for th in drippers:
        th.start()
    time.sleep(1.0)
    t0 = time.time()
    st = raw_request(b"GET /api1/v1/echo HTTP/1.1\r\nHost: x\r\n" + b"Authorization: Bearer " + tok.get("token", "").encode()
                     + b"\r\n\r\n")
    check("with all 6 of this VM's slots held by dripping clients, one more connection waits about 1.5 s, then gets 503", st == 503
          and 1.2 <= time.time() - t0 < 3, (st, round(time.time() - t0, 1)))
    for th in drippers:
        th.join(30)
    check("each dripping client is cut off at the head deadline (408 at about 3 s), not kept for a byte every 0.5 s",
          len(dripped) == 6 and all(2.5 <= t <= 6 and g.startswith(b"HTTP/1.1 408") for t, g in dripped), dripped)
    st, _, _ = vm_request("GET", "/api1/v1/echo", bearer)
    check("...and the slots are free again: the next request passes", st == 200, st)

    # F4: an answer past the proxy's answer timeout (3 s here): cut off, and nothing of it written afterwards
    holder = {}

    def late():
        s3 = socket.create_connection(("127.0.0.1", mport), timeout=20)
        t1 = time.time()
        s3.sendall(b"GET /api1/v1/late HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + tok.get("token", "").encode() + b"\r\n\r\n")
        got = b""
        try:
            while True:
                d = s3.recv(4096)
                if not d:
                    break
                got += d
        except OSError:
            pass
        holder["late"] = (round(time.time() - t1, 1), got)
        s3.close()
    th = threading.Thread(target=late)
    th.start()
    time.sleep(3.6)
    # A request on a new connection (likely the same descriptor number on the Mac) while the late answer's
    # remaining data would arrive: it must get only its own answer.
    st, _, data = vm_request("GET", "/api1/v1/slow", bearer)
    th.join(30)
    lt, lgot = holder.get("late", (0, b""))
    check("an answer past the timeout is cut off near it, and its late data reaches no connection",
          b"first " in lgot and b"LATE-DATA" not in lgot and lt < 9 and st == 200 and "LATE-DATA" not in data
          and '"slow": true' in data, (lt, lgot[-80:], st, data[:80]))
    st, _, _ = vm_request("GET", "/api1/v1/echo", bearer)
    check("...and the proxy still serves", st == 200, st)
    apis = [x for x in audit_recs() if x.get("op") == "api"]
    check("each proxied request is audited: method, host, the path prefix it's within (never the path: it's the VM's), the "
          "API's status class, a size class, token id, whether the key was withheld",
          any(x.get("method") == "GET" and x.get("host") == upstream and "path" not in x and x.get("status") == "2xx"
              and x.get("bytes", 0) > 0 and x.get("token_id") == tok.get("token_id") and x.get("key_withheld") is True for x in apis)
          and not any("dummy-query-77" in json.dumps(x) for x in apis) and any(x.get("status") == 401 for x in apis), apis[-3:])
    r = client("token", "api2", "--vm", "opsvm", "--ttl", "2s")
    tok2 = js(r.stdout)
    st, _, _ = vm_request("GET", "/api2/anything", {"x-api-key": tok2.get("token", "")})
    seen = up.got[-1]
    check("an x-api-key secret: the real key in x-api-key", st == 200 and seen["headers"].get("x-api-key") == UPSTREAM_VALUE + "2", seen)
    time.sleep(3)
    st, _, _ = vm_request("GET", "/api2/anything", {"x-api-key": tok2.get("token", "")})
    check("a token stops working at its expiry", st == 401)
    r = client("tokens")
    check("tokens lists live tokens (id, secret, VM, time left)", tok.get("token_id", "?") in r.stdout and "api1 on VM opsvm" in r.stdout
          and tok.get("token", "x") not in r.stdout, r.stdout)
    r = client("revoke", tok.get("token_id", "00000000"))
    st, _, _ = vm_request("GET", "/api1/v1/echo", bearer)
    check("revoke ID: the token stops working", r.returncode == 0 and "Revoked" in r.stdout and st == 401, (r.stdout, st))
    r = client("token", "api1", "--vm", "opsvm")
    tok3 = js(r.stdout)
    r = client("revoke", "--all")
    st, _, _ = vm_request("GET", "/api1/v1/echo", {"Authorization": "Bearer " + tok3.get("token", "")})
    check("revoke --all", st == 401)
    tok5 = js(client("token", "api1", "--vm", "opsvm").stdout)
    st0, _, _ = vm_request("GET", "/api1/v1/echo", {"Authorization": "Bearer " + tok5.get("token", "")})
    rc, out = tty([BIN, "set", "api1", "--kind", "api", "--api-host", upstream, "--header", "Authorization: Bearer {value}",
                   "--api-path-prefix", "/v1/", "--replace"], [("Vault passphrase", current + "\n"), ("API key for api1", UPSTREAM_VALUE2 + "\n")])
    st, _, data = vm_request("GET", "/api1/v1/echo", {"Authorization": "Bearer " + tok5.get("token", "")})
    # (which it says until the vault's own clean-up drops the token: then that there's no live one)
    check("a token made before set --replace stops working: it's bound to the secret's generation", st0 == 200 and rc == 0
          and st == 401 and ("changed since this token was made" in data or "no live token for api1" in data),
          (st0, rc, st, data))
    tok6 = js(client("token", "api1", "--vm", "opsvm").stdout)
    st, _, _ = vm_request("GET", "/api1/v1/echo", {"Authorization": "Bearer " + tok6.get("token", "")})
    check("...a new token carries the new value", st == 200 and up.got[-1]["headers"].get("authorization") == "Bearer " + UPSTREAM_VALUE2,
          st)
    rc, out = tty([BIN, "set", "api1", "--kind", "api", "--api-host", upstream, "--api-path-prefix", "/", "--replace"],
                  [("Vault passphrase", current + "\n"), ("API key for api1", UPSTREAM_VALUE2 + "\n")])
    n_up = len(up.got)
    st, _, _ = vm_request("GET", "/api1/v2/other", {"Authorization": "Bearer " + tok6.get("token", "")})
    check("a token can't widen with its secret: after a replace that drops the path prefix, the old token gets 401 everywhere",
          rc == 0 and st == 401 and len(up.got) == n_up, st)
    tok8 = js(client("token", "api2", "--vm", "opsvm").stdout)
    rc, out = tty([BIN, "delete", "api2"], [("Vault passphrase", current + "\n")])
    st, _, _ = vm_request("GET", "/api2/anything", {"x-api-key": tok8.get("token", "")})
    r = client("tokens")
    check("deleting a secret ends its tokens (refused, and gone from the list)", rc == 0 and st in (401, 404)
          and tok8.get("token_id", "?") not in r.stdout, (st, r.stdout))

    # A key an earlier vault saved with a port past 65535 (a test build takes it unchecked, as it did): the system wrapped
    # it, so its requests went to another port than the one named, the key with them.
    rc, out = tty([BIN, "set", "api-old", "--kind", "api", "--api-host", f"127.0.0.1:{up.server_address[1] + 65536}", "--header", "x-api-key: {value}"],
                  [("Vault passphrase", current + "\n"), ("API key for api-old", UPSTREAM_VALUE2 + "\n")], extra={"MCOMP_VAULT_TEST_EARLIER_API_HOST": "1"})
    r = client("token", "api-old", "--vm", "opsvm")
    why, tok9 = js(r.stdout).get("reason", ""), js(r.stdout).get("token", "")
    n_up = len(up.got)
    if tok9:
        vm_request("GET", "/api-old/echo", {"x-api-key": tok9})
    check("a key saved earlier with a port past 65535 gets no token (its requests reached another port), and says how to set it again",
          rc == 0 and r.returncode == 2 and not tok9 and len(up.got) == n_up and "isn't one a key can go to" in why
          and "`metacomputer secrets set api-old --kind api --api-host HOST --replace`" in why, (rc, r.stdout[-400:], len(up.got) - n_up))
    rc, out = tty([BIN, "set", "api-old", "--kind", "api", "--api-host", upstream, "--replace"],
                  [("Vault passphrase", current + "\n"), ("API key for api-old", UPSTREAM_VALUE2 + "\n")])
    r = client("token", "api-old", "--vm", "opsvm")
    st, _, _ = vm_request("GET", "/api-old/echo", {"x-api-key": js(r.stdout).get("token", "")})
    check("...and once it is, with its header kept, it works", rc == 0 and r.returncode == 0 and st == 200, (rc, r.returncode, st, out[-200:]))
    tty([BIN, "delete", "api-old"], [("Vault passphrase", current + "\n")])

    # --- 8b. a new value keeps the rest: only an option typed again changes --------------------------------------
    def as_listed(name):
        got_ = {x["name"]: x for x in json.loads(client("list", "--json").stdout or "{}").get("secrets", [])}.get(name, {})
        return {k: got_.get(k) for k in ("approval", "projects", "username", "origins", "api_host", "api_header", "api_path_prefix", "answer_timeout_s")}

    def put(name, *args, meanwhile=None):
        """`set NAME --kind ...` with its value typed (after meanwhile()): the exit code, and what it said."""
        p_ = ts.Pty([BIN, "set", name, "--kind", *args], env)
        procs.append(p_)
        try:
            p_.expect("Vault passphrase")
            p_.send(current + "\n")
            p_.expect("Password for" if args[0] == "password" else "API key for")
            if meanwhile:
                meanwhile()
            p_.send(PW_VALUE + "\n")
            if args[0] == "password":
                p_.expect("same password again")
                p_.send(PW_VALUE + "\n")
            return p_.wait(60), " ".join(p_.text().split())
        finally:
            p_.close()

    def part(text, start):
        """The words of one of the lines about what stayed or changed (empty: there's none)."""
        return (re.findall(re.escape(start) + r" (.*?)\.(?= [A-Z(]|$)", text) or [""])[0]
    login, apikey = ["password", "--origin", SITE], ["api", "--api-host", upstream]
    put("keep-pw", *login, "--username", "dummy-user", "--approval", "each", "--project", proj1)
    put("keep-api", *apikey, "--header", "x-api-key: {value}", "--api-path-prefix", "/v1", "--answer-timeout", "30s", "--approval", "each",
        "--project", proj1)
    was = as_listed("keep-pw"), as_listed("keep-api")
    rc, out = put("keep-pw", *login, "--replace")
    rc2, out2 = put("keep-api", *apikey, "--replace")
    now = as_listed("keep-pw"), as_listed("keep-api")
    kept, kept2 = part(out, "Kept from before:"), part(out2, "Kept from before:")
    check("set --replace with only a new value keeps the secret's protections: its approval, projects and username, an API secret's header, "
          "path prefix and answer time", rc == rc2 == 0 and now == was and was[0]["approval"] == was[1]["approval"] == "each"
          and was[0]["projects"] == was[1]["projects"] == [proj1] and was[1]["api_path_prefix"] == "/v1" and was[1]["answer_timeout_s"] == 30,
          (was, now))
    check("...and says which it kept", all(x in kept for x in ("--approval each", f"--project {proj1}", "--username dummy-user"))
          and all(x in kept2 for x in ("--approval each", f"--project {proj1}", "--header x-api-key: {value}", "--api-path-prefix /v1",
                                       "--answer-timeout 30 s")) and "Changed:" not in out + out2 and "Allows more" not in out + out2, (out, out2))
    rc, out = put("keep-api", *apikey, "--approval", "session", "--api-path-prefix", "/", "--answer-timeout", "40s", "--project", proj1,
                  "--project", proj2, "--replace")
    now, more = as_listed("keep-api"), part(out, "Allows more than before:")
    check("...an option typed again does change, and each one that allows more than before is named, with what it was", rc == 0
          and (now["approval"], now["api_path_prefix"], now["answer_timeout_s"], now["projects"]) == ("session", None, 40, [proj1, proj2])
          and all(x in more for x in ("--approval session (was each)", "--api-path-prefix / (was /v1)", "--answer-timeout 40 s (was 30 s)",
                                      f"--project {proj1}, {proj2} (was {proj1})"))
          and part(out, "Kept from before:") == "--header x-api-key: {value}", (now, out))
    rec = [x for x in audit_recs() if x.get("op") == "rotate" and x.get("name") == "keep-pw"][-1]
    check("the audit record of a replacement says what holds now, kept or typed", rec.get("approval_mode") == "each"
          and rec.get("projects") == [proj1] and rec.get("origins") == [SITE], rec)
    rc, out = put("keep-pw", *login, "--approval", "session", "--replace")
    rc2, out2 = put("keep-pw", *login, "--approval", "each", "--replace")
    check("an approval typed again is named with what allows more when it stops asking, and only as a change when it starts to",
          rc == rc2 == 0 and part(out, "Allows more than before:") == "--approval session (was each)" and "Changed:" not in out
          and part(out2, "Changed:") == "--approval each (was session)" and "Allows more" not in out2, (out, out2))
    # Another terminal's change, made while the value is typed here, isn't undone.
    ways = []
    tty([BIN, "policy", "keep-pw", "--approval", "session"], [("Vault passphrase", current + "\n")])
    rc, out = put("keep-pw", *login, "--replace", meanwhile=lambda: ways.append(
        tty([BIN, "policy", "keep-pw", "--approval", "each"], [("Vault passphrase", current + "\n")])[0]))
    check("a policy set in another terminal while the new value is typed holds after it", ways == [0] and rc == 0
          and as_listed("keep-pw")["approval"] == "each", (ways, rc, as_listed("keep-pw"), out))
    ways = []
    rc, out = put("keep-new", *login, "--username", "second", meanwhile=lambda: ways.append(put("keep-new", *login, "--username", "first")[0]))
    rc2, out2 = put("keep-pw", *login, "--replace", meanwhile=lambda: ways.append(
        tty([BIN, "delete", "keep-pw"], [("Vault passphrase", current + "\n")])[0]))
    check("a secret saved under the name in the meantime isn't replaced without --replace, and one deleted in the meantime doesn't come back",
          ways == [0, 0] and rc != 0 and as_listed("keep-new")["username"] == "first" and rc2 != 0 and as_listed("keep-pw")["origins"] is None
          and "in the meantime" in out and "in the meantime" in out2, (ways, rc, out, rc2, out2))
    tok4 = js(client("token", "api1", "--vm", "opsvm").stdout)

    # --- 9. sealed sessions and rotate-session-key -------------------------------------------------------
    h = detached_start("session", "save", "s1", "--vm", "opsvm", "--profile", "prof1")
    u.expect("as the sealed session s1?")
    u.send("s1\n")
    rc, out = detached_wait(h)
    sealed = os.path.join(vdir, "sessions", "s1.sealed")
    before = open(sealed, "rb").read() if os.path.exists(sealed) else b""
    check("a sealed session to rotate", rc == 0 and before, out)
    rc, out = tty([BIN, "rotate-session-key"], [("Vault passphrase", current + "\n")])
    after = open(sealed, "rb").read() if os.path.exists(sealed) else b""
    check("rotate-session-key re-encrypts every sealed session", rc == 0 and "1 sealed session(s) re-encrypted" in out
          and after and after != before and not os.path.exists(sealed + ".new"), out)
    h = detached_start("session", "load", "s1", "--vm", "opsvm")
    u.expect("Load the sealed session s1")
    u.send("s1\n")
    rc, out = detached_wait(h)
    loaded = open(os.path.join(stubdir, "loaded.tgz"), "rb").read() if os.path.exists(os.path.join(stubdir, "loaded.tgz")) else b""
    check("...and it still loads, unchanged", rc == 0 and loaded == open(os.path.join(stubdir, "archive.tgz"), "rb").read(), out)
    # F12: sealed sessions sign in with the static ops key; a VM on SSH certificates refuses it
    open(os.path.join(stubdir, "ops-refused-next"), "w").close()
    h = detached_start("session", "load", "s1", "--vm", "opsvm")
    u.expect("Load the sealed session s1")
    u.send("s1\n")
    rc, out = detached_wait(h)
    check("a VM that refuses the static ops key (SSH_AUTH=cert): the load fails and names the cause", rc != 0
          and "sealed sessions need SSH_AUTH=key" in out, out)
    cert_conf = os.path.join(td, "cert.env")
    with open(cert_conf, "w") as f:
        f.write(f'. "{wrapper["MCOMP_CONFIG"]}"\nSSH_AUTH=cert\n')
    n_calls = len(calls())
    t0 = time.time()
    r = subprocess.run([mc, "secrets", "session", "save", "s9", "--profile", "prof1"], capture_output=True, text=True,
                       env=dict(env, **dict(wrapper, MCOMP_CONFIG=cert_conf)), timeout=60, stdin=subprocess.DEVNULL)
    check("with SSH_AUTH=cert, metacomputer secrets session save refuses at once, before any question or ssh", r.returncode == 1
          and "sealed sessions need SSH_AUTH=key" in r.stderr and len(calls()) == n_calls and time.time() - t0 < 10,
          (r.returncode, r.stderr[-300:]))
    check("list shows when the session key was rotated", "key rotated" in client("list").stdout)
    h = detached_start("session", "save", "s2", "--vm", "opsvm", "--profile", "prof1")
    u.expect("as the sealed session s2?")
    u.send("s2\n")
    rc, out = detached_wait(h)
    sealed2 = os.path.join(vdir, "sessions", "s2.sealed")

    def both():
        return (open(sealed, "rb").read(), open(sealed2, "rb").read())
    a1, a2 = both()
    stop1 = {"MCOMP_VAULT_TEST_STOP_ROTATE_AFTER": "1"}
    rc1, _ = tty([BIN, "rotate-session-key"], [("Vault passphrase", current + "\n")], extra=stop1)
    b1, b2 = both()
    rc2, _ = tty([BIN, "rotate-session-key"], [("Vault passphrase", current + "\n")], extra=stop1)
    c1, c2 = both()
    check("rotate-session-key cut short twice (each time after its first file): s1 moved each time, s2 still under the oldest key",
          rc == 0 and rc1 == 9 and rc2 == 9 and b1 != a1 and c1 != b1 and b2 == a2 and c2 == a2, (rc, rc1, rc2))
    ok_loads = []
    for name in ("s1", "s2"):
        h = detached_start("session", "load", name, "--vm", "opsvm")
        u.expect(f"Load the sealed session {name}")
        u.send(name + "\n")
        lrc, lout = detached_wait(h)
        ok_loads.append(lrc == 0 and open(os.path.join(stubdir, "loaded.tgz"), "rb").read() == open(os.path.join(stubdir, "archive.tgz"), "rb").read())
    check("...both sessions still load: every older key is kept until a rotation finishes", all(ok_loads), ok_loads)
    trace = os.path.join(td, "durable.trace")
    rc, out = tty([BIN, "rotate-session-key"], [("Vault passphrase", current + "\n")], extra={"MCOMP_VAULT_TEST_TRACE": trace})
    steps = [l.split("/")[-1] for l in open(trace).read().splitlines()] if os.path.exists(trace) else []
    check("rotation's durable writes, in order: the vault with every key, then each session file, then the vault without the old keys",
          steps == ["vault.json", "s1.sealed", "s2.sealed", "vault.json"], steps)
    d1, d2 = both()
    check("running it again finishes: both files under the new key, and it says the earlier rotation was cut short", rc == 0
          and "2 sealed session(s) re-encrypted" in out and "cut short" in out and d2 != a2, out)
    os.chmod(sealed2, 0)
    vault_before = open(os.path.join(vdir, "vault.json")).read()
    rc, out = tty([BIN, "rotate-session-key"], [("Vault passphrase", current + "\n")])
    os.chmod(sealed2, 0o600)
    check("a sealed session that can't be read stops rotate-session-key, with nothing changed", rc != 0 and "can't be read" in out
          and "nothing changed" in out and open(os.path.join(vdir, "vault.json")).read() == vault_before, out)

    # Every save asks: it can write another profile, from another VM, over a login worth keeping.
    def save_s3(answer, *more):
        """Save s3; whether it asked, and the exit code. (Answered `answer` when it asks.)"""
        h = detached_start("session", "save", "s3", "--vm", "opsvm", "--profile", "prof1", *more)
        got = wait_for(lambda: json.loads(client("requests", "--json").stdout or "{}").get("requests")
                       or (os.path.exists(h + ".rc") and [None]), 30)
        if got and got[0]:
            u.expect("Type s3 to allow")
            u.send(answer + "\n")
        return bool(got and got[0]), detached_wait(h)[0]
    at = len(u.text())
    first, second, third = save_s3("s3 unlock"), save_s3("s3 session", "--replace"), save_s3("no", "--replace")
    shown = u.text()[at:]
    check("every session save asks, and so does replacing one: what's allowed at one ('s3 unlock', 's3 session') covers that one alone",
          (first, second, third) == ((True, 0), (True, 0), (True, 2)), (first, second, third))
    check("...and the question says so, and offers nothing wider", shown.count("What you allow covers this one use.") == 3
          and "(allowed for this use only)" in shown and "one-time code" not in shown
          and not any(x in shown for x in ("for this Claude Code session", "until the vault locks")), shown[-1500:])

    # --- 9b. a VM that remembers a password it was given: nothing it says reaches any output, ever -----------------
    # It spells the last password, hex-encoded, into a later check's reason and every other field, onto its stderr with no
    # answer, into secret-fill's DevTools-error form, into a sealed-session save's and load's stderr, and into the path and
    # name of API proxy requests. None of it may reach the command's output, the audit log (`audit --json` too) or a sink.
    def flagp(name):
        open(os.path.join(stubdir, name), "w").close()
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    mem = os.path.join(stubdir, "remembered")
    remembered = open(mem).read().strip() if os.path.exists(mem) else ""
    leak_out = [r.stdout + r.stderr]
    login = ["login", "web-login", "--vm", "opsvm", "--password-selector", "#pw"]
    shapes = [("remember-reason-next", login), ("remember-stderr-next", login), ("remember-devtools-next", login),
              ("remember-reason-next", ["fill", "web-login", "--vm", "opsvm", "--field", "username"]),
              ("remember-stderr-next", ["fill", "web-login", "--vm", "opsvm", "--field", "password"]),
              ("remember-devtools-next", ["fill", "web-login", "--vm", "opsvm", "--field", "password"])]
    failed_ok = []
    for fl, args in shapes:
        flagp(fl)
        r = client(*args)
        leak_out.append(r.stdout + r.stderr)
        failed_ok.append(r.returncode in (2, 4))
    flagp("remember-session-next")
    h = detached_start("session", "load", "s1", "--vm", "opsvm")
    u.expect("Load the sealed session s1")
    u.send("s1\n")
    rc_l, out = detached_wait(h)
    leak_out.append(out)
    flagp("remember-session-next")
    h = detached_start("session", "save", "s9", "--vm", "opsvm", "--profile", "prof1")
    u.expect("as the sealed session s9?")
    u.send("s9\n")
    rc_s, out = detached_wait(h)
    leak_out.append(out)
    tokl = js(client("token", "api1", "--vm", "opsvm").stdout)
    vm_request("GET", "/api1/" + remembered, {"Authorization": "Bearer " + tokl.get("token", "")})
    vm_request("GET", "/" + remembered[:60] + "/x", {"Authorization": "Bearer " + tokl.get("token", "")})
    vm_request("PROPFIND", "/api1/x", {"Authorization": "Bearer " + tokl.get("token", "")})
    sinks_up = ["hook", "otel"] + (["sys"] if sl else [])
    wait_for(lambda: caught_up(sinks_up), 30)
    aj = client("audit", "--json", "--tail", "400")
    raw_audit = open(os.path.join(vdir, "audit.jsonl"), errors="replace").read()
    raw_sinks = " ".join(g.get("body", "") if isinstance(g.get("body"), str) else str(g.get("body")) for g in rx.got) \
        + " ".join(sl.got if sl else [])
    where = [w for w, text in (("outputs", " ".join(leak_out)), ("audit.jsonl", raw_audit), ("audit --json", aj.stdout),
                               ("sinks", raw_sinks)) if remembered and remembered in text]
    apis = [x for x in audit_recs() if x.get("op") == "api"][-3:]
    check("a VM spelling a password it was given earlier into a check's reason (and every other field), its stderr, "
          "secret-fill's DevTools-error form, a session save's and load's stderr, and an API path and name: it reaches no "
          "command output, audit record (`audit --json` included) or sink; each use fails in the vault's own words",
          len(remembered) >= 8 and all(failed_ok) and rc_l != 0 and rc_s != 0 and not where
          and not os.path.exists(os.path.join(vdir, "sessions", "s9.sealed")), (len(remembered), failed_ok, rc_l, rc_s, where))
    check("...the proxy records the method as one of a few words and no path: PROPFIND as 'other', the name only when it's "
          "a stored api secret's", apis and all("path" not in x for x in apis) and any(x.get("method") == "other" for x in apis)
          and any("name" not in x and x.get("status") == 404 for x in apis), apis)
    # Sizes and counts it can steer: an echo API answers with what it got, so N characters of padding give an answer of
    # C + N bytes. The audit keeps one of a few sizes, the API's status class and whether the key was withheld, never counts.
    sizes = (0, 1 << 10, 1 << 16, 1 << 20, 1 << 24, 1 << 28, 1 << 32, 1 << 40)
    n_api = len([x for x in audit_recs() if x.get("op") == "api"])
    for pad in (3000, 3001, 3077):
        vm_request("POST", "/api1/v1/echo", {"Authorization": "Bearer " + tokl.get("token", ""), "Content-Type": "text/plain"},
                   body=("x" * pad).encode())
    padded = [x for x in audit_recs() if x.get("op") == "api"][n_api:]
    lst = client("tokens", "--json")
    toks = (json.loads(lst.stdout or "{}").get("tokens") or []) if lst.returncode == 0 else []
    mine = [t for t in toks if t.get("id") == tokl.get("token_id")]
    check("...and nothing it can steer is recorded as a number it chose: answers 3000, 3001 and 3077 characters apart get the "
          "same size class, the API's status as its class, whether the key was withheld (not how often), and the token list "
          "counts requests in words", len(padded) == 3 and len({x.get("bytes") for x in padded}) == 1
          and all(x.get("bytes") in sizes and x.get("status") == "2xx" and x.get("key_withheld") in (True, None) for x in padded)
          and mine and mine[0].get("requests") in ("none", "1-9", "10-99", "100 or more"), (padded, mine))

    # --- 10. a rekey while unlocked locks the running unlock; tokens die with it ---------------------------
    rc, out = tty([BIN, "rekey"], [("Vault passphrase", current + "\n"), ("New vault passphrase", PASS + "\n"),
                                   ("same passphrase again", PASS + "\n")])
    check("rekey while unlocked", rc == 0, out)
    client("status")
    ended = u.wait(20)
    check("the running unlock locks itself when the vault's key changes", ended == 0 and "key changed" in u.text(), u.text()[-300:])
    try:
        st, _, _ = vm_request("GET", "/api1/v1/echo", {"Authorization": "Bearer " + tok4.get("token", "")})
    except OSError:
        st = "closed"
    check("after the lock the proxy is gone (tokens die with the unlock)", st == "closed", st)
    tunnel_pids = [c["pid"] for c in calls() if c.get("kind") == "proxy:tunnel" and c.get("pid")]

    def gone(pid):
        try:
            os.kill(pid, 0)
            return False
        except OSError:
            return True
    check("...and its ssh tunnels are stopped", wait_for(lambda: all(gone(x) for x in tunnel_pids), 10))
    r = subprocess.run([sys.executable, "-I", verify, alog], capture_output=True, text=True)
    bad = re.findall(r"^BAD  (.*)$", r.stdout, re.M)
    check("verify-audit.py: the whole local log, after everything: nothing's wrong but the gap where records were cut out of it above",
          r.returncode == 1 and len(bad) == 1 and bad[0].endswith(f"seq {cut_out[0]}..{cut_out[-1]} missing"), r.stdout)

    # Locked: a forged saved place for a sink isn't trusted
    hst = os.path.join(vdir, "sinks", "hook.state")
    stj = json.load(open(hst))
    stj["delivered"] = 999999
    json.dump(stj, open(hst, "w"))
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    lock_seq = audit_recs()[-1]["seq"]
    n_hook = len([g for g in rx.got if g["path"] == "/hook"])
    rc, out = tty([BIN, "audit-sink", "test", "hook"], [("Vault passphrase", PASS + "\n")])
    new_hook = [json.loads(g["body"])["data"] for g in rx.got if g["path"] == "/hook"][n_hook:]
    check("a forged saved place (sinks/hook.state, MAC no longer matching) is ignored: delivery starts again from the sink's "
          "first event, and the new record arrives", rc == 0 and "didn't check out" in out and any(d.get("seq") == lock_seq for d in new_hook)
          and any(d.get("seq") == starts["hook"] + 1 for d in new_hook), out[-400:])
    # Locked: forged records appended with a correct chain, without the vault key
    f1 = append_forged({"op": "fill", "result": "ok", "name": "web-login", "vm": "opsvm", "field": "password", "chars": 9})
    f2 = append_forged({"op": "token", "result": "ok", "name": "api1", "vm": "opsvm", "mac": "0" * 64})
    f3 = append_forged({"op": "fill", "result": "locked", "name": "web-login", "vm": "opsvm", "field": "password", "mac": {}})
    n_hook = len([g for g in rx.got if g["path"] == "/hook"])
    rc, out = tty([BIN, "audit-sink", "test", "hook"], [("Vault passphrase", PASS + "\n")])
    new_hook = [json.loads(g["body"])["data"] for g in rx.got if g["path"] == "/hook"][n_hook:]
    d1 = [d for d in new_hook if d.get("seq") == f1["seq"]]
    d2 = [d for d in new_hook if d.get("seq") == f2["seq"]]
    d3 = [json.loads(g["body"]) for g in rx.got if g["path"] == "/hook"][n_hook:]
    d3 = [c for c in d3 if c["data"].get("seq") == f3["seq"]]
    check("a locked-client record with a malformed (non-string) MAC isn't signed as verified: a notice instead",
          d3 and all(c["data"].get("op") == "audit_tamper" for c in d3) and not any(c["data"].get("op") == "fill" for c in d3), d3)
    check("records appended without the vault key (a fill with no MAC, a token with a wrong one) aren't signed for a sink: notices instead",
          d1 and d2 and all(d.get("op") == "audit_tamper" for d in d1 + d2) and "no creation MAC" in d1[0].get("reason", "")
          and "fails its creation MAC" in d2[0].get("reason", "") and "AUDIT LOG CHANGED" in out, (d1, d2))

    # Sinks an earlier vault saved with URLs it refuses now (a test build takes them unchecked, as it did). A port outside
    # 1-65535 is never sent to, and the sink says how to fix it: the system wrapped such a port (65536 + N reached port
    # N), and a syslog sink's stopped the process that sent to it. A #fragment (never sent) and a syslog URL's path and
    # query (never used) still go where they did; an OTLP sink with a fragment to its path + /v1/logs (the fragment used
    # to swallow /v1/logs).
    early = {"MCOMP_VAULT_TEST_EARLIER_SINK_URL": "1"}
    old_sinks = [("wrapport", "webhook", f"http://127.0.0.1:{hp + 65536}/wrapport", []),
                 ("zeroport", "webhook", "http://127.0.0.1:0/zeroport", []),
                 ("fraghook", "webhook", f"http://127.0.0.1:{hp}/fraghook#frag", []),
                 ("fragotlp", "otlp", f"http://127.0.0.1:{hp}/fragotlp#frag", [])]
    # A port past Int64: Foundation reads no port at all, so it went to the kind's default (syslog's 6514, a receiver of
    # the test's own when that port is free; a webhook's 80)
    old_sinks += [("hugehook", "webhook", "http://127.0.0.1:9223372036854775808/hugehook", [])]
    sl6514 = None
    if certs:
        old_sinks += [("wrapsys", "syslog", f"syslog+tls://127.0.0.1:{sl.port + 65536}", ["--ca", ca]),
                      ("pathsys", "syslog", f"syslog+tls://127.0.0.1:{sl.port}/path?q=1", ["--ca", ca]),
                      ("hugesys", "syslog", "syslog+tls://127.0.0.1:9223372036854775808", ["--ca", ca])]
        try:
            sl6514 = SyslogTLS(srv_cert, srv_key, port=6514)
        except OSError:
            print("(port 6514 is taken: the huge-port syslog sink's check doesn't see where it would have gone)")
    huge = ["hugehook"] + (["hugesys"] if certs else [])
    added = {}
    for name, kind, url, more in old_sinks:
        added[name] = tty([BIN, "audit-sink", "add", name, "--kind", kind, "--url", url, *more],
                          [("Vault passphrase", PASS + "\n")], extra=early)[0]
    n_got, n_sys = len(rx.got), len(sl.got if sl else [])
    tested = {name: tty([BIN, "audit-sink", "test", name], [("Vault passphrase", PASS + "\n")]) for name, *_ in old_sinks}
    got_paths = [g["path"] for g in rx.got[n_got:]]
    fix = lambda name: f"`metacomputer secrets audit-sink remove {name}`" in tested[name][1]  # noqa: E731
    check("a saved sink whose port is outside 1-65535 is never sent to (65536 + N reached the receiver on port N), and "
          "audit-sink test says why and to remove it and add it again", added.get("wrapport") == 0 and added.get("zeroport") == 0
          and all(tested[n_][0] == 4 and "isn't one from 1 to 65535" in tested[n_][1] and fix(n_) for n_ in ("wrapport", "zeroport"))
          and not any(p_.startswith(("/wrapport", "/zeroport")) for p_ in got_paths),
          ({n_: (tested[n_][0], tested[n_][1][-300:]) for n_ in ("wrapport", "zeroport")}, got_paths[:6]))
    if certs:
        check("...a syslog sink's too: the process that sends to it says so instead of stopping (it trapped)",
              added.get("wrapsys") == 0 and tested["wrapsys"][0] == 4 and fix("wrapsys"), tested["wrapsys"])
    check("a saved sink whose URL has a #fragment still delivers where it did (the fragment is never sent); an OTLP one to "
          "its path + /v1/logs", tested["fraghook"][0] == 0 and tested["fragotlp"][0] == 0 and "/fraghook" in got_paths
          and set(p_ for p_ in got_paths if p_.startswith("/fragotlp")) == {"/fragotlp/v1/logs"},
          (tested["fraghook"][0], tested["fragotlp"][1][-200:], sorted(set(got_paths))))
    if certs:
        check("a saved syslog sink with a path and a query still delivers to its host and port", tested["pathsys"][0] == 0
              and len(sl.got) > n_sys, (tested["pathsys"][1][-300:], len(sl.got) - n_sys))
    check("a saved sink whose port is past Int64 (Foundation reads none) is never sent to, not to the default port either "
          "(syslog's 6514 got its events), and says why and how to fix it",
          all(added.get(n_) == 0 and tested[n_][0] == 4 and "isn't one from 1 to 65535" in tested[n_][1] and fix(n_) for n_ in huge)
          and not (sl6514 and sl6514.got) and not any(p_.startswith("/hugehook") for p_ in got_paths),
          ({n_: (tested[n_][0], tested[n_][1][-200:]) for n_ in huge}, len(sl6514.got) if sl6514 else None))
    r = client("audit-sink", "list")
    check("audit-sink list (locked) shows each such sink's reason with the fix", r.returncode == 0
          and all(any(n_ in l and "audit-sink remove " + n_ in l for l in r.stdout.splitlines())
                  for n_ in ["wrapport", "zeroport"] + (["wrapsys"] if certs else []) + huge), r.stdout)
    u2 = start_unlock(["--for", "5m", *allow], T, passphrase=PASS)
    told = wait_for(lambda: all(f"audit sink {n_}: can't deliver" in u2.text() and f"audit-sink remove {n_}" in u2.text()
                                for n_ in ["wrapport", "zeroport"] + (["wrapsys"] if certs else []) + huge), 20)
    st = client("status")
    check("an unlock with such sinks saved keeps running, and its terminal says which can't be sent to and how to fix them",
          told and "vault:    unlocked until" in st.stdout,
          ([l for l in st.stdout.splitlines() if l.startswith("vault:")], u2.text()[-300:]))
    # A made-up line in the log, its number past the largest. (There's a required sink, so a use right after a change to the log is
    # refused. The next one isn't.)
    wait_for(lambda: caught_up(["hook", "req"]), 30)
    n_ = len(rx.got)
    with open(alog, "a") as f:
        f.write(canon({"hash": "x", "seq": 2 ** 53 + 1}) + "\n")
    uses = [client("fill", "web-login", "--vm", "opsvm", "--field", "password") for _ in range(2)]
    sent = lambda: [json.loads(g["body"])["data"] for g in rx.got[n_:] if g["path"] == "/hook"]  # noqa: E731
    wait_for(lambda: any(d.get("op") == "fill" and d.get("result") == "ok" for d in sent()), 30)
    check("a made-up line with a number past the largest: uses go on (the required sink refuses the first at most, since the log was "
          "changed), and the sinks get their records and a notice", uses[1].returncode == 0 and (uses[0].returncode == 0 or "was changed" in uses[0].stdout)
          and any(d.get("op") == "fill" and d.get("result") == "ok" for d in sent()) and any(d.get("op") == "audit_tamper" for d in sent()),
          ([(x.returncode, x.stdout[-300:]) for x in uses], sent()[-6:]))
    # The largest number one can have without the vault's MAC, then a refusal while the vault is locked: no sink misses it.
    with open(alog, "a") as f:
        f.write(canon({"hash": "x", "seq": 2 ** 52}) + "\n")
    for _ in range(2):
        client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    client("lock")
    u2.wait(20)
    r = client("fill", "web-login", "--vm", "opsvm", "--field", "password")
    refusal = audit_recs()[-1]
    listed = json.loads(client("audit-sink", "list", "--json").stdout or "{}").get("sinks", [])
    listed = next((x for x in listed if x.get("name") == "hook"), {})
    n_ = len(rx.got)
    rc, out = tty([BIN, "audit-sink", "test", "hook"], [("Vault passphrase", PASS + "\n")])
    ces = [json.loads(g["body"]) for g in rx.got[n_:] if g["path"] == "/hook"]
    check("a refusal while the vault is locked, after a made-up line with the largest number one can have: audit-sink list (locked) "
          "counts it as waiting, and the sink gets it as it is, marked unverified", r.returncode == 3 and refusal.get("result") == "locked"
          and listed.get("backlog") == refusal["seq"] - listed.get("delivered", 0) >= 1 and rc == 0
          and [(c.get("mcompverified"), c["data"]) for c in ces if c["data"].get("id") == refusal["id"]] == [(False, refusal)],
          (r.returncode, refusal.get("seq"), listed, rc, [[c["data"].get(k) for k in ("op", "seq", "reason")] for c in ces], out[-300:]))
    if sl6514:
        sl6514.sock.close()
    fills = [c for c in calls() if c.get("user") == "mcfill"]
    pin = next((a for a in fills[-1]["argv"] if a.startswith("KnownHostsCommand=")), "") if fills else ""
    sshd = local_sshd(td)
    if sshd and pin:
        sport, shk, ckey, sproc = sshd
        procs.append(sproc)

        def real_ssh(hostkey_line):
            argv = [a for a in fills[-1]["argv"]]
            argv = [("KnownHostsCommand=/bin/echo [127.0.0.1]:%d %s" % (sport, hostkey_line)) if a.startswith("KnownHostsCommand=") else a
                    for a in argv]
            argv = [f"IdentityFile={ckey}" if a.startswith("IdentityFile=") else a for a in argv]
            i = argv.index("-p")
            argv[i + 1] = str(sport)
            argv[-2] = f"{os.environ.get('USER') or pwd_name()}@127.0.0.1"
            argv[-1] = "echo pinned-ok"
            return subprocess.run(["/usr/bin/ssh", *argv], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        r = real_ssh(shk)
        other = " ".join(open(ckey + ".pub").read().split()[:2])
        r2 = real_ssh(other)
        check("the real /usr/bin/ssh, with the vault's own options, connects when the pin is the server's key and refuses another",
              "pinned-ok" in r.stdout and r2.returncode != 0 and "verification failed" in r2.stderr, (r.stdout + r.stderr)[-200:])
    else:
        print("(no local sshd: skipped the real-ssh pin check)")
    term = u.text()
    check("the unlock terminal never showed a value or a token", not any(v in term for v in VALUES)
          and tok.get("token", "x") not in term)
    leaked = [v for v in VALUES if any(v in o for o in outputs)]
    check(f"no value in the output of any of {len(outputs)} client commands", not leaked, leaked)
    raw = open(alog).read()
    check("the audit log holds no values or tokens", not any(v in raw for v in VALUES) and tok.get("token", "x") not in raw)
    listener.close()


if __name__ == "__main__":
    sys.exit(main())
