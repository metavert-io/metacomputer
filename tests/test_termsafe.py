#!/usr/bin/env python3
"""Text from the VM and from web pages on its way to a terminal (lib/termsafe.py and the
commands that print such text: `inspect`, `browser`, `web`, `record moments`). No VM.

    python3 tests/test_termsafe.py
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import types

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
import termsafe  # noqa: E402

INSPECT = os.path.join(LAB, "guests", "ubuntu", "guest_inspect.py")
RECORDING = os.path.join(LAB, "lib", "recording.py")
HOSTILE = "evil\x1b]52;c;SGk=\x07\x1b[2J\r\x9b31m‮⁦\x7f"
FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def raw_controls(text):
    """Characters that must never reach a terminal unescaped."""
    return [c for c in text if c not in "\n\t" and termsafe.UNSAFE.match(c)]


def main():
    e = termsafe.escape_for_terminal
    t = e("a\tb\nc\x1b]52;c;SGk=\x07\r‮⁦\x9b\x7f")
    check("control characters, C1, DEL and bidi controls are escaped; tab and newline kept",
          t == "a\tb\nc\\x1b]52;c;SGk=\\x07\\x0d\\u202e\\u2066\\x9b\\x7f", repr(t))
    check("bytes that aren't UTF-8 are shown as \\xNN", e(b"ok \xff\xfe \xc3\xa9") == "ok \\xff\\xfe é", repr(e(b"ok \xff\xfe \xc3\xa9")))
    check("surrogate-escaped bytes too", e("x\udcff") == "x\\xff", repr(e("x\udcff")))
    check("plain text, accents and emoji pass unchanged", e("café ☃ \U0001F600 ok") == "café ☃ \U0001F600 ok")
    hidden = "".join(chr(0xE0000 + ord(c)) for c in "hi")
    check("characters that draw nothing and can spell out hidden text are shown (tags, soft hyphens, invisible operators)",
          e(f"a{hidden}b\xadc\u2063d\ufeff") == "a\\U000e0068\\U000e0069b\\xadc\\u2063d\\ufeff", ascii(e(f"a{hidden}b\xadc")))
    kept = "\u2764\ufe0f \U0001F468\u200d\U0001F469 \u0645\u06cc\u200c\u062e"
    check("what emoji and some languages are written with passes unchanged", e(kept) == kept, ascii(e(kept)))
    import vm_shell
    check("vm_shell uses the same helper", vm_shell.clean is termsafe.escape_for_terminal)

    # inspect: every field the VM controls
    snap = {
        "collected_at": "2026-11-18T00:00:00+0000", "note": "note" + HOSTILE,
        "system": {"hostname": "host" + HOSTILE, "uptime_s": 100, "load": [0.1, 0.2, 0.3],
                   "memory_mib": {"available": 1, "total": 2}, "disk_gib": {"free": 1, "total": 2},
                   "desktop_session": True, "recording": False,
                   "default_browser": {"xfce": "firefox" + HOSTILE, "links": "firefox"}, "virtual_input_pairs": 0},
        "windows": [{"class": "Firefox" + HOSTILE, "active": True, "window_id": 1, "pid": 2, "width": 3, "height": 4,
                     "x": 0, "y": 0, "title": "title" + HOSTILE}],
        "processes": {"count": 1, "apps": [{"has_window": True, "pid": 2, "cpu_pct": 1, "rss_mib": 1, "age_s": 5,
                                            "command": "cmd" + HOSTILE, "processes": 1}]},
        "ports": [{"proto": "tcp", "local": "127.0.0.1:1", "process": [{"name": "srv" + HOSTILE, "pid": 3}]}],
        "files": {"minutes": 60, "recent_total": 1, "recent": [{"age_s": 1, "bytes": 1, "path": "/f" + HOSTILE,
                                                                "downloading": False}],
                  "downloads": [{"age_s": 1, "bytes": 1, "name": "d" + HOSTILE}]},
        "browser": {"installed": ["firefox"], "running": [{"browser": "chrome", "pid": 4, "profile": "p" + HOSTILE,
                                                           "driver_owned": True, "page_tools": True,
                                                           "windows": ["w" + HOSTILE]}],
                    "named_profiles": [{"name": "n" + HOSTILE, "bytes": 1 << 20, "in_use": True}],
                    "firefox_profiles": [{"name": "f" + HOSTILE, "bytes": 1 << 20, "in_use": False}],
                    "downloading": ["/x" + HOSTILE]},
    }
    r = subprocess.run([sys.executable, INSPECT, "--render"], input=json.dumps(snap), capture_output=True, text=True)
    check("inspect: titles, commands, names and paths from the VM reach the terminal escaped", r.returncode == 0
          and raw_controls(r.stdout) == [] and "\\x1b]52;c;SGk=\\x07" in r.stdout and "\\u202e" in r.stdout
          and r.stdout.count("\\x1b]52") >= 10, (r.returncode, r.stderr, raw_controls(r.stdout)[:5]))
    r = subprocess.run([sys.executable, INSPECT, "--render-profiles"], input=json.dumps(snap), capture_output=True, text=True)
    check("browser (profiles): names escaped, kept Firefox profiles' too", r.returncode == 0
          and raw_controls(r.stdout) == [] and r.stdout.count("\\x1b]52") >= 2, (r.stdout, r.stderr))
    r = subprocess.run([sys.executable, INSPECT, "--render-profiles"], input=json.dumps({"browser": {"named_profiles": []}}),
                       capture_output=True, text=True)
    check("browser (profiles): none", r.returncode == 0 and "no driver-owned Chrome profiles" in r.stdout, r.stdout)
    r = subprocess.run([sys.executable, INSPECT, "--render"], input=json.dumps({"windows": [{"class": 5}]}),
                       capture_output=True, text=True)
    check("inspect: a snapshot of the wrong shape is a fixed message, exit 1, no traceback", r.returncode == 1
          and "expected shape" in r.stderr and "Traceback" not in r.stderr, r.stderr)

    # A key a site made is masked in inspect's answer on the Mac, so the VM's program leaves no piece of one at its cut.
    guests = []
    for path in (INSPECT, os.path.join(LAB, "guests", "macos", "guest_inspect.py")):
        spec = importlib.util.spec_from_file_location("guest_inspect", path)
        guests.append(importlib.util.module_from_spec(spec))
        keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
        try:
            spec.loader.exec_module(guests[-1])
        finally:
            sys.dont_write_bytecode = keep
    guest, mac = guests
    word, fill = "Zq9Xw2Lp7Mn4Bv8Cr3Ty", "run " * 47       # (a word its own masking leaves: the 200 end inside it)
    check("inspect: a command line cut at 200 characters ends before the word it's cut in; a shorter one is whole",
          guest.command_line(fill + word + " more") == fill + "…" and guest.command_line(fill + word[:12]) == fill + word[:12],
          (guest.command_line(fill + word + " more"), guest.command_line(fill + word[:12])))

    # A secret in a command line, however its program takes it (\0 between the arguments, as /proc has them; or one text,
    # as a program that writes its own title has, or a shell's -c). All made up.
    shown = {}
    for line in ("mysql\0--password\0hunter2", "mysql\0--password\0hunter2 two\0db", "x\0--db-password\0-hunter2", "x\0--password=hunter2 two",
                 "x\0--password\0--api-key\0hunter2", "x\0-passphrase\0hunter2", "x\0--secret-key\0hunter2", "curl\0-u\0bob:hunter2",
                 "curl\0-u\0bob:hunter2 two\0u", "curl\0-ubob:hunter2", "curl\0--proxy-user\0bob:hunter2", "curl\0--user=bob:hunter2",
                 "curl\0-H\0Authorization: Bearer hunter2", "curl\0-H\0authorization: hunter2", "curl\0-H\0Authorization: Odd hunter2",
                 "curl\0-H\0Proxy-Authorization: Basic hunter2", "curl\0-H\0Cookie: a=b; s=hunter2", "curl\0-H\0X-Api-Key: hunter2",
                 "git\0clone\0https://bob:hunter2@example.com/x", "git\0clone\0https://hunter2@example.com/x",
                 "curl\0-d\0{\"password\": \"hunter2 two\"}", "TOKEN=hunter2", "TOKEN=\"\"hunter2"):
        shown[line] = guest.command_line(line)
        text = line.replace("\0", " ")
        if "hunter2 two" not in line:
            shown[text] = guest.command_line(text)
            shown["sh -c"] = shown.get("sh -c", "") + guest.command_line("sh\0-c\0" + text)
    check("inspect: a password, a token or a key in a command line is masked, also after a space, in `-u NAME:...`, a header "
          "or an address", not any("hunter2" in v or "two" in v for v in shown.values()),
          {k: v for k, v in shown.items() if "hunter2" in v or "two" in v})
    check("...and the rest of the line stays: the program, its options, the account's name",
          shown["curl\0-u\0bob:hunter2 two\0u"] == "curl -u bob:<masked> u" and shown["mysql\0--password\0hunter2 two\0db"]
          == "mysql --password <masked> db" and shown["curl\0-H\0Authorization: Bearer hunter2"]
          == "curl -H Authorization: Bearer <masked>", shown)
    # A value goes on after a quote or a space in it: as an argument, and in one text with its quotes or without them.
    longer = {}
    for args in (("curl", "-H", 'Authorization: Digest username="bob", realm="x", response="hunter2"'), ("curl", "-H", 'Cookie: a="x"; s=hunter2'),
                 ("curl", "-H", "X-Api-Key: hunter2 two"), ("curl", "-H", 'Authorization: "a b" hunter2'), ("curl", "--user=bob:hunter2 two"),
                 ("curl", "-ubob:hunter2 two"), ("curl", "-u", "bob:hunter2 two"), ("curl", "-u", 'bob:a" hunter2'), ("x", "--password=a 'b' hunter2"),
                 ("x", "TOKEN=a 'b' hunter2 two"), ("curl", "-d", '{"password": "a\\"b hunter2", "n": 1}')):
        text = " ".join(args)
        for line in ("\0".join(args), text, shlex.join(args), "sh\0-c\0" + shlex.join(args), "sh -c " + shlex.quote(shlex.join(args))):
            longer[line] = guest.command_line(line)
    for text in ('curl -u "bob:hunter2 two"', "sh -c 'curl -u \"bob:a hunter2\"'", 'sh -c "curl -u \\"bob:a hunter2\\" x"', "curl -u 'bob':'a hunter2'",
                 "curl -u bob:'a hunter2'", 'curl -u "bob:a hunter2', 'x --password "a hunter2', "x --password='a'\"b hunter2\"", 'x TOKEN="a\\" hunter2" y',
                 "curl -H 'X-Api-Key: a'\\'' hunter2' u", "curl '-H'Cookie:'a hunter2'", "x 'token='a' hunter2'",
                 'x "--password" "a hunter2" y', 'curl "-u" "bob:a hunter2" y', "x --password ''\"'\"'a hunter2'"):
        longer[text], longer["sh -c", text] = guest.command_line(text), guest.command_line("sh\0-c\0" + text)
    check("inspect: ...all of it, where a quote or a space is in it", not any("hunter2" in v or "two" in v for v in longer.values()),
          {k: v for k, v in longer.items() if "hunter2" in v or "two" in v})
    check("...and what's after the quote that closes it stays", guest.command_line("sh -c 'curl -u \"bob:a b\" u' v") == "sh -c 'curl -u \"bob:<masked> u' v"
          and guest.command_line("curl -H 'Cookie: a=b; c' u") == "curl -H 'Cookie: <masked> u"
          and guest.command_line('x --password "a b" db') == "x --password <masked> db",
          [guest.command_line(t) for t in ("sh -c 'curl -u \"bob:a b\" u' v", "curl -H 'Cookie: a=b; c' u", 'x --password "a b" db')])
    # The macOS guest's program has a command line as one text (ps), and masks the same there.
    texts = [k for k in [*shown, *longer] if isinstance(k, str) and "\0" not in k and k != "sh -c"]
    apps = {t: mac.mask(t) for t in texts}
    check("inspect: a macOS computer's masks the same", len(texts) > 60 and all(apps[t][:150] == guest.command_line(t)[:150] for t in texts)
          and not any("hunter2" in v or "two" in v for v in apps.values()), {t: v for t, v in apps.items() if v != guest.command_line(t)})
    plain = ("ssh -p 22 -u https://example.com/a", "firefox --profile /home/u/x --author me", "python3 -m http.server 8000",
             "chrome --password-store=basic --type=renderer", "vim notes: a b")
    check("...a command line without one is as it was", all(guest.command_line(p.replace(" ", "\0")) == p == guest.command_line(p) == mac.mask(p)
                                                          for p in plain), [guest.command_line(p) for p in plain])

    # A process can write anything over its command line: only white space, say, where its program's file can't be read.
    files = {"/proc/uptime": "100.0 50.0", "/proc/7/stat": "7 (x) S 1 " + "0 " * 30, "/proc/7/cmdline": "\t\n\0"}
    real_os, real_read = guest.os, guest.read
    guest.os = types.SimpleNamespace(getuid=os.getuid, sysconf=os.sysconf, listdir=lambda _p: ["7", "self"], stat=lambda _p: os.stat(LAB),
                                     readlink=lambda p: os.readlink(os.path.join(LAB, "not-there")))
    guest.read = lambda path, default="": files.get(path, default)
    try:
        rows = guest._proc_rows()[0]
    except IndexError as e:
        rows = repr(e)
    finally:
        guest.os, guest.read = real_os, real_read
    check("inspect: a process whose command line is white space only is a row like the others", isinstance(rows, dict)
          and rows[7]["name"] == "x" and rows[7]["exe"] == "", rows)

    # web: the report, progress messages and errors
    import browser_tools
    td = tempfile.mkdtemp(prefix="mcomp-termsafe-")
    page = {"title": "Page" + HOSTILE, "links": ["click" + HOSTILE]}

    def fake(a):
        with open(os.path.join(td, "report.md"), "w", newline="") as f:
            f.write(f"# Report\n\ntitle: {page['title']}\nlink: {page['links'][0]}\n")
        return {"folder": td, "page": page}

    def failing(a):
        raise browser_tools.Fail("the page said " + HOSTILE)

    old = browser_tools.cmd_a11y
    try:
        browser_tools.cmd_a11y = fake
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = browser_tools.main(["a11y", "https://example.com/"])
        check("web: the report printed to the terminal is escaped; report.md keeps the page's text", rc == 0
              and raw_controls(out.getvalue()) == [] and "\\x1b]52;c;SGk=\\x07" in out.getvalue()
              and HOSTILE in open(os.path.join(td, "report.md"), newline="").read(), (rc, out.getvalue()[:300]))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = browser_tools.main(["a11y", "https://example.com/", "--json"])
        check("web --json stays exact (and JSON escapes control characters itself)", rc == 0
              and json.loads(out.getvalue())["page"] == page and "\x1b" not in out.getvalue(), out.getvalue()[:300])
        browser_tools.cmd_a11y = failing
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = browser_tools.main(["a11y", "https://example.com/"])
        check("web: an error carrying the page's words is escaped", rc == 1 and raw_controls(err.getvalue()) == []
              and "\\x1b]52" in err.getvalue(), err.getvalue())
    finally:
        browser_tools.cmd_a11y = old

    # record moments: a description file can come from the VM
    side = os.path.join(td, "clip.json")
    with open(side, "w") as f:
        json.dump({"moments": [{"t": 1.5, "tool": "click" + HOSTILE, "what": "w" + HOSTILE}]}, f)
    r = subprocess.run([sys.executable, RECORDING, "moments", side], capture_output=True, text=True)
    check("record moments: the description's words escaped", r.returncode == 0 and raw_controls(r.stdout) == []
          and "\\x1b]52" in r.stdout, (r.stdout, r.stderr))
    shutil.rmtree(td, ignore_errors=True)
    stream_checks()
    message_checks()
    cli_checks()

    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


def stream_checks():
    # termsafe.py as a filter (the shell's way to show the VM's stderr): escaped, line by line, capped
    data = ("ok line\n" + HOSTILE + "\n" + "z" * 5000 + "\n").encode() * 3
    r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "termsafe.py"), "--max", "2000"], input=data,
                       capture_output=True, timeout=30)
    out = r.stdout.decode()
    check("termsafe.py filter: escapes as it goes, and past --max says the rest was left out (and reads it all)",
          r.returncode == 0 and raw_controls(out) == [] and "\\x1b]52" in out and "the rest was left out" in out
          and len(out) < 4000, (r.returncode, len(out)))


def message_checks():
    """term_safe escapes only what goes to a terminal, and inside $(...) nothing does: what a message quotes from the VM
    goes through esc_lines or esc_text there."""
    held = {}
    files = subprocess.run(["git", "ls-files", "*.sh", "bin/metacomputer"], cwd=LAB, capture_output=True, text=True).stdout.split()
    for rel in files:
        with open(os.path.join(LAB, rel), encoding="utf-8") as f:
            held.update({f"{rel}:{n}": line.strip() for n, line in enumerate(f, 1)
                         if re.search(r"\$\((?:[^()]|\([^()]*\))*\|\s*term_safe\s*\)", line)})
    check("no message quotes the VM's words through term_safe in $(...), where it passes them on as they are",
          len(files) > 20 and not held, held or files)


def on_pty(argv, env, timeout=60, marker=None):
    """Run argv with stdout and stderr on a terminal; everything it printed. With marker: also the seconds after
    the start at which the marker text first appeared and at which the output ended."""
    import pty
    m, s = pty.openpty()
    t0 = time.time()
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=s, stderr=s, env=env, close_fds=True)
    os.close(s)
    got = b""
    seen = None
    while True:
        try:
            chunk = os.read(m, 65536)
        except OSError:
            break
        if not chunk:
            break
        got += chunk
        if marker and seen is None and marker.encode() in got:
            seen = time.time() - t0
    ended = time.time() - t0
    p.wait(timeout)
    os.close(m)
    if marker:
        return p.returncode, got.decode("utf-8", "replace"), seen, ended
    return p.returncode, got.decode("utf-8", "replace")


FAKE_SSH = r'''#!/bin/sh
printf 'ssh says \033]52;c;SGk=\007\033[2J\n' >&2
case "$*" in
  *guest-status*) printf '%s\n' '{"ready": true, "resolution": "1920x1080\u001b]52;c;SGk=\u0007", "driver_version": "0.53\u001b[2J", "active_window_title": "t", "loadavg": {"\u001b]0;pwned\u0007": 1, "‮": 2}, "mem_available_mb": {"\u001b[5m": 1}, "disk_free_gb": 1'"$(printf '%0400d' 0)"', "uptime_s": 5}' ;;
  *desktop-record*)
    if [ "${FAKE_REC:-}" = slow ]; then    # a recorder that keeps talking: its words must stream, not pile up
      printf 'recording stream:y \033[2J\n'; sleep 3; printf 'still going\n'; exit "${FAKE_REC_RC:-0}"
    fi
    printf 'recording stream:x \033]52;c;SGk=\007\033[2J\n' ;;
  *python3*) cat >/dev/null; printf '{"note": "n\\u001b]52;c;SGk=\\u0007 \342\200\256"}\n' ;;
  *input-reset*) printf '0\033[2J\n' ;;
  *restart-desktop*) printf 'helper:z \033]52;c;SGk=\007\033[2J %s\n' "${FAKE_KEY:-}"; exit 1 ;;
  *) exit 0 ;;
esac
'''


def cli_checks():
    # bin/metacomputer on a terminal: what the VM writes to SSH's stderr or stdout arrives escaped
    td = tempfile.mkdtemp(prefix="mcomp-termsafe-cli-")
    try:
        bindir = os.path.join(td, "bin")
        os.makedirs(bindir)
        with open(os.path.join(bindir, "ssh"), "w") as f:
            f.write(FAKE_SSH)
        with open(os.path.join(bindir, "lume"), "w") as f:
            f.write("#!/bin/sh\ncase \"$1\" in get) echo '{\"status\": \"running\"}' ;; "
                    "ls) echo '[{\"name\": \"fake-termsafe-vm\", \"status\": \"running\"}]' ;; esac\n")
        for n in ("ssh", "lume"):
            os.chmod(os.path.join(bindir, n), 0o755)
        cfg = os.path.join(td, "test.env")
        with open(cfg, "w") as f:
            f.write(f'VM_NAME=fake-termsafe-vm\nLUME="{bindir}/lume"\nSSH_DIR="{td}/ssh"\nSSH_PORT=1\n'
                    f'RUN_DIR="{td}/run"\nLOG_DIR="{td}/logs"\nACTION_LOG=off\n'
                    # record start below reads what the VM's recorder answers, which only guest mode does. (Its folder
                    # goes here too: config/defaults.env sets every setting, so one in the environment doesn't count.)
                    f'RECORD_TO=guest\nRECORD_DIR="{td}/rec"\n')
        env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""), MCOMP_CONFIG=cfg,
                   MCOMP_EVENTS_DIR=os.path.join(td, "events"))
        cli = os.path.join(LAB, "bin", "metacomputer")
        rc, out = on_pty([cli, "record", "status"], env)
        check("record status on a terminal: the recorder's words and SSH's stderr are escaped",
              rc == 0 and "\x1b]52" not in out and "\x1b[2J" not in out and out.count("\\x1b]52") >= 2, (rc, out[-300:]))
        rc, out = on_pty([cli, "inspect", "--json"], env)
        check("inspect --json on a terminal: the VM's JSON written again as ASCII-only JSON; stderr escaped",
              rc == 0 and "\x1b" not in out and "‮" not in out and "\\u001b]52" in out and "\\u202e" in out
              and "\\x1b]52" in out, (rc, out[-300:]))
        rc, out = on_pty([cli, "input-reset"], env)
        check("input-reset takes only a count from the VM: an answer with escapes is refused, and none of it reaches "
              "the terminal", rc == 1 and "\x1b" not in out and "wasn't a count" in out, (rc, out[-200:]))
        r = subprocess.run([cli, "input-reset", "--check"], env=env, capture_output=True, text=True, timeout=60)
        check("…nor a pipe (--check too)", r.returncode == 1 and "\x1b" not in r.stdout + r.stderr, repr(r.stdout + r.stderr))
        rc, out = on_pty([cli, "desktop-restart"], env)
        piped = subprocess.run([cli, "desktop-restart"], env=env, capture_output=True, text=True, timeout=60)
        check("desktop-restart that fails: the VM's reason is said escaped, on a terminal and in a pipe", all(
            rc == 1 and "didn't restart its desktop session: ssh says \\x1b]52" in out and "helper:z \\x1b]52" in out
            and "\x1b]" not in out and "\x1b[2J" not in out for rc, out in ((rc, out), (piped.returncode, piped.stderr))),
              (rc, out[-300:], piped.returncode, piped.stderr[-300:]))
        key = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8"           # (made up)
        r = subprocess.run([cli, "desktop-restart"], env=dict(env, FAKE_KEY=key), capture_output=True, text=True, timeout=60)
        check("...a secret in it is masked", r.returncode == 1 and "helper:z" in r.stderr and key not in r.stdout + r.stderr,
              (r.stdout + r.stderr).replace(key, "<THE KEY>")[-300:])
        # The list of recordings: names and descriptions synced from the VM are the VM's words.
        os.makedirs(os.path.join(td, "rec"), exist_ok=True)
        for name, task in (("demo", f"the task {key}"), (key, "another")):
            with open(os.path.join(td, "rec", name + ".mp4"), "w") as f:
                f.write("x")
            with open(os.path.join(td, "rec", name + ".json"), "w") as f:
                json.dump({"task": task, "result": "passed"}, f)
        r = subprocess.run([cli, "recordings", "2"], env=env, capture_output=True, text=True, timeout=60)
        check("`recordings`: a secret in a recording's name or its description is masked, the rest is as it was", r.returncode == 0
              and os.path.join(td, "rec", "demo.mp4") + "  the task " in r.stdout and "another [passed]" in r.stdout
              and key not in r.stdout + r.stderr, (r.returncode, (r.stdout + r.stderr).replace(key, "<THE KEY>")[-600:]))
        rc, out = on_pty([cli, "record", "start", "clip1"], env)
        check("record start on a terminal: the recorder's answer is escaped", "\x1b]52" not in out and "\x1b[2J" not in out
              and "\\x1b]52" in out and "recording the guest desktop" in out, (rc, out[-300:]))
        state = os.path.join(td, "run", "manual-recording")
        with contextlib.suppress(FileNotFoundError):
            os.remove(state)
        renv = dict(env, FAKE_REC="slow")
        rc, out, seen, ended = on_pty([cli, "record", "start", "clip2"], renv, marker="recording stream:y")
        with contextlib.suppress(FileNotFoundError):
            os.remove(state)
        check("record start streams the recorder's words, escaped, as they come (not held until it ends)",
              seen is not None and ended - seen > 2 and "\x1b[2J" not in out and "\\x1b[2J" in out and rc == 0,
              (seen, ended, rc, out[-200:]))
        rc, out = on_pty([cli, "record", "start", "clip3"], dict(renv, FAKE_REC_RC="1"))
        check("…and the recorder's own exit status still decides (a failed start says so)",
              rc != 0 and "could not start recording" in out, (rc, out[-200:]))
        # status: a gateway that looks alive, so the guest's own report is read and shown
        # (its command line names this VM's gw.json, as the real gateway's does: netgw_pid checks that)
        gw = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "-config", f"{td}/run/gw.json"])
        try:
            os.makedirs(os.path.join(td, "run"), exist_ok=True)
            with open(os.path.join(td, "run", "netgw.pid"), "w") as f:
                f.write(str(gw.pid))
            with open(cfg, "a") as f:
                f.write("MCP_HUB=off\n")
            rc, out = on_pty([cli, "status"], env, timeout=120)
        finally:
            gw.kill()
            gw.wait()
        check("status on a terminal: the guest's own report (resolution, driver version) is escaped",
              "\x1b]52" not in out and "\x1b[2J" not in out and "resolution 1920x1080\\x1b]52" in out
              and "0.53\\x1b[2J" in out, out[-500:])
        check("…and a load average or memory figure that isn't numbers shows as '?', its keys never raw",
              "\x1b]0;pwned" not in out and "\x1b[5m" not in out and "‮" not in out and "load ?," in out
              and "? MB free" in out, out[-300:])
        check("…and a 401-digit disk figure is '?' too, not a crash", "? GB disk free" in out
              and "Traceback" not in out, out[-300:])
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
