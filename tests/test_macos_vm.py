#!/usr/bin/env python3
"""A macOS computer end to end, on a copy of an approved macOS test baseline (docs/macos.md):

    python3 tests/test_macos_vm.py --from APPROVED [--copy NAME]      (default copy: mctest-macrun)

APPROVED is an approved macOS VM of this checkout (`vm create NAME --os macos`, then the owner's `macos approve`;
TESTING.md says how to make one). The run never starts or changes it: it copies its baseline with
`vm create COPY --os macos --from APPROVED` (an APFS clone, no clicks) and works on the copy. COPY must have nothing of
an earlier VM of that name here (the runner's VMs, its settings, runtime folder, logs, SSH keys, vault): the run
refuses before anything is made. At the end it removes what it made, and only that: the copy and its baselines
through `vm delete`, then, once the runner lists none of them, the logs and SSH keys it made and the setup admin's
Keychain item its `vm create` stored. It checks:

- the copy: made with no approvals, its own baseline, approved mark and build record, its own SSH keys and host key
  (the source's keys refused by it), its marking renamed, and Cua Driver's three consents on in it;
- `start`, `status` (ready, the guest firewall applied, nothing shared with this Mac) and the hub's health_report note;
- the hub driving TextEdit (type by element token, read back from the accessibility tree, saved through File > Save…
  and read from the guest's disk with textutil) and Safari (a page served in the guest, reached through the address
  field: its title and heading read back, the server's log has the request), through the MCP tools;
- Cua Driver's recorder through start_recording, copied out with `get` and probed (H.264, a few seconds);
- `sh` (cua, zsh, the guest's macOS version, the standalone Python, no sudo), `put`/`get` (SHA-256 equal, a second put
  as "name (1)", a missing file's exit status);
- `stop` and `start` (the consents and screen capture after a cold boot), `reset` to the baseline (what was put is gone,
  the consents and capture stay);
- the refusals for what macOS computers don't have yet (`record start`, `secrets fill`, `shot`, `desktop-restart`,
  `browser profiles --new/--delete`), each saying so with nothing done;
- `macos approve` from an agent on an approved computer (nothing to do), and a handoff's words (the VM's own window,
  no input reset);
- the isolation probes from inside the guest, as cua: no connection to this Mac's own addresses, its router, the
  gateway, private, link-local and CGNAT ranges or outbound mail, no private DNS; the internet over HTTPS; the
  gateway's log names its refusal of the mail port;
- `vm delete`: the copy and its baseline gone from the runner, its settings and runtime folder gone.

At most 2 macOS VMs may run on a Mac (whoever's): the run refuses to start when 2 run already. Events go to a temporary
folder, lessons too, and no panel shows on the Mac's screen.
"""
import hashlib
import json
import os
import pty
import pwd
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import userterm  # noqa: E402

MC = os.path.join(LAB, "bin", "metacomputer")
SESSION = "macos-vm-test"
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,23}")
FAILS, PASSES = [], [0]
TOKEN = secrets.token_hex(4)
GUEST_DIR = "~/metacomputer-runs/macos-vm-test"
PAGE_PORT = 8432
NOT_MACOS = ("Screen Sharing", "live-view password", "view --tailnet", "SSH tunnel", "leftover virtual input devices")
UNSUPPORTED = (["record", "start"], ["record", "status"], ["record", "stop"], ["secrets", "fill", "example/login"], ["shot"],
               ["desktop-restart"],
               ["browser", "profiles", "--new", "work"], ["browser", "profiles", "--delete", "work"])


def check(name, cond, detail=""):
    if cond:
        PASSES[0] += 1
    else:
        FAILS.append(name)
    print(("PASS " if cond else "FAIL ") + name + (f"  ({str(detail)[-700:]})" if detail and not cond else ""), flush=True)


class Run:
    def __init__(self, copy, env):
        self.copy, self.env = copy, env

    def mc(self, *args, stdin=None, timeout=300, vm=True):
        """One metacomputer command in a process group of its own: one that runs past its time is ended with
        everything it started (no orphan keeps the VM's lock, or the VM, past the run), as exit 124 with what it said
        so far."""
        argv = [MC] + (["--vm", self.copy] if vm else []) + list(args)
        p = subprocess.Popen(argv, env=self.env, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            out, err = p.communicate(stdin, timeout=timeout)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(p.pid, sig)
                except OSError:
                    pass
                try:
                    out, err = p.communicate(timeout=20)
                    break
                except subprocess.TimeoutExpired:
                    out, err = "", ""
            rc = 124
            err = (err or "") + f"\n(test_macos_vm: ended after {timeout} s, with its process group)"
        return subprocess.CompletedProcess(argv, rc, out or "", err or "")

    def call(self, tool, args, timeout=180):
        r = self.mc("call", "--session", SESSION, "--timeout", str(timeout - 30), "--json", tool, "-",
                    stdin=json.dumps(args), timeout=timeout)
        try:
            return json.loads(r.stdout)
        except ValueError:
            return {"isError": True, "content": [{"type": "text", "text": (r.stdout + r.stderr)[-500:]}]}

    def sh(self, script, timeout=120):
        return self.mc("sh", "-", stdin=script, timeout=timeout)

    def as_user(self, *args, timeout=120):
        """A command at the user's own terminal (a pseudo-terminal, no agent session above it)."""
        m, s = pty.openpty()
        p = userterm.spawn([MC, "--vm", self.copy, *args], env=self.env, stdin=s, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
        os.close(s)
        try:
            o, e = p.communicate(timeout=timeout)
        finally:
            os.close(m)
        return p.returncode, o.decode(errors="replace"), e.decode(errors="replace")


def text_of(res):
    return " ".join(c.get("text", "") for c in (res or {}).get("content") or [] if isinstance(c, dict))


def structured(res):
    return (res or {}).get("structuredContent") or {}


def has_image(res):
    return any(isinstance(c, dict) and c.get("type") == "image" and len(c.get("data") or "") > 1000
               for c in (res or {}).get("content") or [])


def row(res, pattern):
    """The element token of the first tree row matching pattern (after "[N] "), from a get_window_state result."""
    sid = structured(res).get("snapshot_id")
    m = re.search(r"\[(\d+)\] " + pattern, text_of(res))
    return f"{sid}:{m.group(1)}" if sid and m else None


def window_of(run, pid, pred=lambda w: True, tries=40):
    for _ in range(tries):
        ws = [w for w in structured(run.call("list_windows", {"pid": pid})).get("windows") or [] if pred(w)]
        if ws:
            return ws[0]
        time.sleep(0.5)
    return None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def vm_list(env):
    r = subprocess.run([MC, "vm", "list", "--json"], env=env, capture_output=True, text=True, timeout=120,
                       stdin=subprocess.DEVNULL)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {}


def macos_running(d):
    mine = [v["name"] for v in d.get("vms") or [] if v.get("os") == "macos" and v.get("state") == "running"]
    theirs = [v["name"] for v in d.get("other") or [] if str(v.get("runner_os", "")).lower() == "macos"
              and v.get("state") == "running"]
    return mine + theirs


def consents(run):
    r = run.mc("macos", "consents", "--json")
    try:
        d = json.loads(r.stdout)
    except ValueError:
        return None
    return (d.get("accessibility"), d.get("screen_recording"), d.get("direct_capture"))


def mac_addresses():
    """This Mac's own IPv4 addresses (every interface's but loopback and link-local) and its default router."""
    out = subprocess.run(["/sbin/ifconfig"], capture_output=True, text=True).stdout
    addrs = sorted({a for a in re.findall(r"\binet (\d+\.\d+\.\d+\.\d+)", out)
                    if not a.startswith(("127.", "169.254."))})
    r = subprocess.run(["/sbin/route", "-n", "get", "default"], capture_output=True, text=True).stdout
    m = re.search(r"gateway: (\d+\.\d+\.\d+\.\d+)", r)
    return addrs, (m.group(1) if m else None)


PROBE = r'''/usr/local/bin/python3 - "$@" <<'PY'
import json, os, socket, struct, subprocess, sys
spec = json.loads(os.environ["PROBES"])
out = {"tcp": [], "dns": [], "https": None}
for host, port in spec["tcp"]:
    try:
        s = socket.create_connection((host, port), timeout=4)
        s.close()
        r = "open"
    except socket.timeout:
        r = "timeout"
    except OSError as e:
        r = "refused " + str(e.errno)
    out["tcp"].append([host, port, r])
q = struct.pack(">HHHHHH", 0x2121, 0x0100, 1, 0, 0, 0) + b"\x07example\x03org\x00" + struct.pack(">HH", 1, 1)
for ns in spec["dns"]:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(3)
    try:
        u.sendto(q, (ns, 53))
        u.recvfrom(512)
        r = "answer"
    except OSError as e:
        r = "none " + type(e).__name__
    finally:
        u.close()
    out["dns"].append([ns, r])
p = subprocess.run(["/usr/bin/curl", "-sS", "-o", "/dev/null", "-m", "20", "-w", "%{http_code}", spec["https"]],
                   capture_output=True, text=True)
out["https"] = p.stdout.strip() or p.stderr.strip()[-200:]
print("PROBES " + json.dumps(out))
PY
'''


def name_places(name, env):
    """What a VM named NAME keeps on this Mac, by name (scripts/lib.sh mc_vm_default), {what: path}: `vm delete` keeps
    its logs and SSH keys (and its vault without --delete-vault). Its setup admin's Keychain item is kept too; this
    run can't look for one (this account's agents may not query the Keychain), so a name is only ever given one by
    this run's own `vm create` and removed only when this run made it."""
    home = env.get("HOME") or os.path.expanduser("~")
    app = env.get("MCOMP_VMS_APP_DIR") or os.path.join(pwd.getpwuid(os.getuid()).pw_dir, "Library",
                                                        "Application Support", "metacomputer-vms")
    return {"settings": os.path.join(LAB, "config", "vms", f"{name}.env"),
            "runtime folder": os.path.join(LAB, ".run-vms", name), "logs": os.path.join(LAB, "logs-vms", name),
            "SSH keys": os.path.join(home, ".ssh", f"metacomputer-{name}"), "vault": os.path.join(app, name)}


def runner_names(d):
    """Every VM name a `vm list --json` listing holds: this checkout's computers, their baselines and checkpoints, the
    runner's other VMs and their copies (a row without a name is skipped)."""
    names = set()
    for v in d.get("vms") or []:
        if isinstance(v, dict):
            base = v.get("baseline") if isinstance(v.get("baseline"), dict) else {}
            names |= {v.get("name"), base.get("name") if base.get("present") else None,
                      (v.get("previous_baseline") or {}).get("name")}       # (a previous baseline is listed only when there)
            names |= {c.get("name") for c in v.get("checkpoints") or [] if isinstance(c, dict)}
    for v in d.get("other") or []:
        if isinstance(v, dict):
            names |= {v.get("name")} | {c.get("name") for c in v.get("copies") or [] if isinstance(c, dict)}
    return {n for n in names if isinstance(n, str)}


def of_copy(names, copy):
    """The runner's VMs that are the copy's: itself, its baselines, its checkpoints."""
    return sorted(n for n in names if n in (copy, f"{copy}-baseline", f"{copy}-baseline-prev")
                  or n.startswith(f"{copy}-ckpt-"))


def made_by_run(run, said):
    """What this run made (none of it was there at the preflight): the name's places that exist now, and the setup
    admin's Keychain item when this run's `vm create` said it stored one (said: its output)."""
    made = {w: p for w, p in name_places(run.copy, run.env).items() if os.path.exists(p)}
    if (f"(metacomputer-macos-admin, account {run.copy})" in said and "is in your login Keychain" in said):
        made["Keychain item"] = True
    return made


def preflight(base, copy, env):
    """Why this run can't go ahead (exit 2), or None: the source is an approved macOS VM of this checkout with a stopped
    baseline, nothing of a VM named like the copy is here (the runner's VMs, or anything kept by name: an earlier VM's
    data, which the run's cleanup would destroy), and fewer than 2 macOS VMs run."""
    if not NAME_RE.fullmatch(base) or not NAME_RE.fullmatch(copy) or base == copy:
        return "--from and --copy are two VM names (lowercase letters, digits and dashes)"
    d = vm_list(env)
    rows = {v["name"]: v for v in d.get("vms") or []}
    src = rows.get(base)
    if not src or src.get("os") != "macos" or src.get("kind") != "vm":
        return f"{base} isn't a macOS VM of this checkout's (config/vms/{base}.env; metacomputer vm list)"
    if not os.path.isfile(os.path.join(LAB, ".run-vms", base, "macos-approved")):
        return f"{base} isn't approved here: metacomputer --vm {base} macos approve, at the owner's terminal"
    if not (src.get("baseline") or {}).get("present"):
        return f"{base} has no baseline"
    theirs = of_copy(runner_names(d), copy)
    kept = [f"its {w} ({p})" for w, p in name_places(copy, env).items() if os.path.lexists(p)]
    if theirs or kept:
        return (f"{copy} has a VM or data of that name here already ({', '.join(theirs + kept)}): this run's cleanup "
                f"would destroy it. Choose another --copy NAME, or remove it yourself (metacomputer vm delete {copy} "
                f"--confirm {copy} --delete-vault, then what it says it keeps)")
    run = macos_running(d)
    if len(run) >= 2:
        return f"2 macOS VMs run already ({', '.join(run)}): macOS allows 2, and the copy would be the third"
    return None


def make_copy(run, base, t0):
    print(f"\nthe copy: {run.copy}, from {base}'s approved baseline")
    r = run.mc("vm", "create", run.copy, "--os", "macos", "--from", base, "--ssh-port", str(free_port()),
               "--vnc-port", str(free_port()), "--yes", vm=False, timeout=900)
    check(f"vm create {run.copy} --os macos --from {base}: made with no clicks ({int(time.time() - t0)} s)",
          r.returncode == 0 and "no clicks" in r.stdout, (r.returncode, r.stdout[-500:], r.stderr[-800:]))
    run.said = r.stdout + r.stderr
    if r.returncode != 0:
        return False
    d = vm_list(run.env)
    me = next((v for v in d.get("vms") or [] if v["name"] == run.copy), {})
    src = next((v for v in d.get("vms") or [] if v["name"] == base), {})
    check("...its own baseline, its approved mark, and its source's build record (the same macOS version)",
          (me.get("baseline") or {}).get("present") and os.path.isfile(os.path.join(LAB, ".run-vms", run.copy,
                                                                                    "macos-approved"))
          and me.get("os_version") == src.get("os_version") and me.get("os_from") == "guest", (me, src.get("os_version")))
    kh = lambda n: open(os.path.expanduser(f"~/.ssh/metacomputer-{n}/known_hosts")).read().split()[-1]
    check("...its own pinned host key (not its source's)", kh(run.copy) != kh(base))
    return True


def identity(run, base):
    r = run.sh(f"cat /etc/metacomputer/vm-name; grep -c '<string>{run.copy} · a metacomputer VM' "
               f"/Library/LaunchAgents/io.metavert.metacomputer.mark.plist; "
               f"grep -c '<string>{base} · a metacomputer VM' /Library/LaunchAgents/io.metavert.metacomputer.mark.plist; "
               "true\n")
    lines = r.stdout.split()
    check("the copy is itself in the guest: /etc/metacomputer/vm-name and the marking's label name it, not its source",
          lines[:3] == [run.copy, "1", "0"], (r.stdout, r.stderr[-300:]))
    ssh_port = next((v.get("ssh_port") for v in vm_list(run.env).get("vms") or [] if v["name"] == run.copy), None)
    src_key = os.path.expanduser(f"~/.ssh/metacomputer-{base}/ops")
    kh = os.path.expanduser(f"~/.ssh/metacomputer-{run.copy}/known_hosts")
    s = subprocess.run(["ssh", "-T", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o",
                        f"IdentityFile={src_key}", "-o", "IdentityAgent=none", "-o", f"UserKnownHostsFile={kh}",
                        "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5", "-p", str(ssh_port),
                        "cua@127.0.0.1", "true"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    check("...and its source's SSH key is refused by it (each copy has keys of its own)", s.returncode != 0
          and ssh_port and os.path.isfile(src_key), (s.returncode, s.stderr[-200:]))


def started(run, label):
    t = time.time()
    r = run.mc("start", timeout=600)
    took = time.time() - t
    st = run.mc("status", "--json")
    try:
        d = json.loads(st.stdout)
    except ValueError:
        d = {}
    g = d.get("guest") or {}
    ok = r.returncode == 0 and d.get("vm") == "running" and g.get("ready") is True
    check(f"{label}: start ({took:.1f} s), status ready", ok, (r.returncode, r.stderr[-400:], st.stdout[-300:]))
    return d if ok else None


def status_checks(run, d):
    g = d.get("guest") or {}
    # The guest firewall is a LaunchDaemon run at boot: on a loaded Mac it can come a few seconds after the desktop is
    # ready (the gateway is the boundary meanwhile), so it gets a minute.
    end = time.time() + 60
    while not g.get("guest_firewall") and time.time() < end:
        time.sleep(3)
        try:
            d = json.loads(run.mc("status", "--json").stdout or "{}")
        except ValueError:
            d = {}
        g = d.get("guest") or {}
    check(f"status: macOS's own rows (Aqua, Finder, marking, Cua Driver), its guest firewall applied (at {g.get('uptime_s')} "
          "s after boot), nothing of this Mac's shared (clipboard, audio, folders)", g.get("os") == "macos" and g.get("aqua_session")
          and g.get("finder_running") and g.get("mark_running") and g.get("driver_installed") and g.get("guest_firewall")
          and d.get("host_sharing") == {"clipboard": False, "audio": False, "folders": False}, json.dumps(g)[:600])
    check("Cua Driver's three consents are on in the copy (its own check, as cua)", consents(run) == ("yes",) * 3,
          consents(run))
    res = run.call("health_report", {})
    check("health_report through the hub names this computer and its system: macOS, in a VM, not the user's Mac",
          f"this virtual computer ({run.copy}) runs macOS" in text_of(res) and "not the user's Mac" in text_of(res),
          text_of(res)[:500])


def textedit(run):
    print("\nthe hub drives TextEdit")
    res = run.call("launch_app", {"name": "TextEdit", "session": SESSION})
    pid = structured(res).get("pid")
    w = window_of(run, pid, lambda w: w.get("title") == "Untitled") if pid else None
    check("launch_app TextEdit: a new document window", bool(w), text_of(res)[:300])
    if not w:
        return
    wid = w["window_id"]
    st = run.call("get_window_state", {"pid": pid, "window_id": wid, "session": SESSION})
    area = row(st, r"AXTextArea")
    line = f"metacomputer macOS test {TOKEN}: café, naïve, 日本"
    res = run.call("type_text", {"pid": pid, "element_token": area, "text": line, "session": SESSION})
    back = run.call("get_window_state", {"pid": pid, "window_id": wid, "query": TOKEN, "session": SESSION})
    check("type_text by element token, read back from the accessibility tree (the text area holds the line)",
          area and not res.get("isError") and f'AXTextArea = "{line}"' in text_of(back), (text_of(res)[:300],
                                                                                          text_of(back)[:500]))
    name = f"mt-{TOKEN}"
    run.call("bring_to_front", {"pid": pid, "window_id": wid, "session": SESSION})       # menus need it in front
    menu = run.call("invoke_menu", {"pid": pid, "window_id": wid, "path": ["File", "Save…"], "session": SESSION})
    sheet = run.call("get_window_state", {"pid": pid, "window_id": wid, "query": "Save", "session": SESSION})
    field, ok = row(sheet, r"AXTextField [^\n]*saveAsNameTextField"), row(sheet, r'AXButton "Save" \[id=OKButton')
    a = run.call("set_value", {"element_token": field, "value": name, "session": SESSION}) if field else {"isError": True}
    b = run.call("click", {"element_token": ok, "session": SESSION}) if ok else {"isError": True}
    got = ""
    for _ in range(20):
        r = run.sh(f'f="$HOME/Documents/{name}.rtf"; [ -f "$f" ] && textutil -convert txt -stdout "$f"\n')
        got = r.stdout.strip()
        if got:
            break
        time.sleep(0.5)
    check("File > Save… (bring_to_front, invoke_menu, set_value on the name, click Save): the guest's disk has it, "
          "and textutil reads the typed line back", not menu.get("isError") and not a.get("isError")
          and not b.get("isError") and got == line, (text_of(menu)[:200], field, ok, got))
    run.call("kill_app", {"pid": pid, "session": SESSION})


def safari(run):
    print("\nthe hub drives Safari")
    title = f"macOS test page {TOKEN}"
    r = run.sh(f"mkdir -p {GUEST_DIR}/site && printf '%s' '<!doctype html><title>{title}</title><h1>Hello {TOKEN}</h1>' "
               f"> {GUEST_DIR}/site/index.html && cd {GUEST_DIR}/site && (nohup /usr/local/bin/python3 -m http.server "
               f"{PAGE_PORT} --bind 127.0.0.1 > {GUEST_DIR}/server.log 2>&1 &); sleep 1; "
               f"curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:{PAGE_PORT}/\n")
    check("a page served in the guest (127.0.0.1, its standalone Python)", r.stdout.strip().endswith("200"),
          (r.stdout[-200:], r.stderr[-200:]))
    res = run.call("launch_app", {"name": "Safari", "session": SESSION})
    pid = structured(res).get("pid")
    w = window_of(run, pid, lambda w: w.get("title") is not None and w.get("is_on_screen")) if pid else None
    check("launch_app Safari: a window", bool(w), text_of(res)[:300])
    if not w:
        return
    st = run.call("get_window_state", {"pid": pid, "window_id": w["window_id"], "query": "address", "session": SESSION})
    field = row(st, r"AXTextField [^\n]*WEB_BROWSER_ADDRESS_AND_SEARCH_FIELD")
    res = run.call("run_steps", {"session": SESSION, "observe": {}, "steps": [
        {"tool": "set_value", "args": {"element_token": field, "value": f"http://127.0.0.1:{PAGE_PORT}/"}},
        {"tool": "press_key", "args": {"element_token": field, "key": "return"}}]}) if field else {"isError": True}
    page = window_of(run, pid, lambda w: w.get("title") == title)
    head = run.call("get_window_state", {"pid": pid, "window_id": page["window_id"], "query": "Hello",
                                         "session": SESSION}) if page else {}
    log = run.sh(f"cat {GUEST_DIR}/server.log\n").stdout
    check("run_steps: set_value on the address field, then Return: the window takes the page's title, its heading "
          "reads back, and the guest's server logged Safari's request", field and not res.get("isError") and page
          and f'AXHeading "Hello {TOKEN}"' in text_of(head) and '"GET / HTTP/1.1" 200' in log,
          (field, text_of(res)[:300], page, log[-300:]))
    run.call("kill_app", {"pid": pid, "session": SESSION})


def recorder(run, td):
    print("\nCua Driver's recorder (start_recording), copied out")
    rec = f"{GUEST_DIR}/recording"
    res = run.call("start_recording", {"output_dir": rec, "record_video": True, "session": SESSION})
    check("start_recording with video: recording", not res.get("isError") and structured(res).get("recording") is True
          and structured(res).get("video_active") is True, text_of(res)[:300])
    pid = structured(run.call("launch_app", {"name": "TextEdit", "session": SESSION})).get("pid")
    w = window_of(run, pid, lambda w: w.get("title") == "Untitled") if pid else None
    if w:
        area = row(run.call("get_window_state", {"pid": pid, "window_id": w["window_id"], "session": SESSION}),
                   r"AXTextArea")
        run.call("type_text", {"pid": pid, "element_token": area, "text": "recorded", "session": SESSION})
    time.sleep(4)
    res = run.call("stop_recording", {"session": SESSION})
    path = structured(res).get("last_video_path") or ""
    dest = os.path.join(td, "rec")
    os.makedirs(dest)
    g = run.mc("get", f"{rec}/recording.mp4", dest)
    f = os.path.join(dest, "recording.mp4")
    probe = {}
    if os.path.isfile(f) and shutil.which("ffprobe"):
        p = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration:stream=codec_name", "-of", "json",
                            f], capture_output=True, text=True, timeout=60)
        probe = json.loads(p.stdout or "{}")
    head = open(f, "rb").read(12) if os.path.isfile(f) else b""
    dur = float((probe.get("format") or {}).get("duration") or 0)
    codec = ((probe.get("streams") or [{}])[0]).get("codec_name")
    check("stop_recording: recording.mp4 in the guest, copied to this Mac with `get`: an MP4"
          + (f" (H.264, {dur:.1f} s)" if probe else " (ffprobe isn't here: its header only)"),
          not res.get("isError") and path.endswith("/recording.mp4") and g.returncode == 0 and head[4:8] == b"ftyp"
          and (not probe or (codec == "h264" and dur >= 2)), (text_of(res)[:300], g.stderr[-300:], probe))
    turns = run.sh(f"ls -d {rec}/turn-* | wc -l\n").stdout.strip()
    check("...with the driver's turn folders for the recorded action", turns.isdigit() and int(turns) >= 1, turns)
    if pid:
        run.call("kill_app", {"pid": pid, "session": SESSION})


def shell_files(run, td):
    print("\nsh, put, get")
    r = run.sh("id -un; basename \"$SHELL\"; sw_vers -productVersion; command -v python3; "
               "sudo -n true 2>/dev/null && echo SUDO || echo NOSUDO\n")
    out = r.stdout.split()
    mver = json.load(open(os.path.join(LAB, "guests", "macos", "manifest.json")))["version"]
    check("sh: cua, zsh, the guest's macOS version (the release it's built from), the standalone Python first on PATH, "
          "no sudo", len(out) == 5 and out[0] == "cua" and out[1] == "zsh" and out[2].startswith(mver)
          and out[3] == "/usr/local/bin/python3" and out[4] == "NOSUDO", (r.stdout, r.stderr[-300:]))
    src = os.path.join(td, f"put-{TOKEN}.txt")
    data = os.urandom(200000)
    open(src, "wb").write(data)
    r1, r2 = run.mc("put", src), run.mc("put", src)
    ls = run.sh(f"ls ~/Inbox | grep -c 'put-{TOKEN}'\n").stdout.strip()
    check("put twice: both in ~/Inbox, the second as \"name (1).txt\" (nothing replaced)", r1.returncode == 0
          and r2.returncode == 0 and ls == "2" and f"put-{TOKEN} (1).txt" in r2.stdout + r2.stderr,
          (r1.stderr[-200:], r2.stdout[-200:], r2.stderr[-200:], ls))
    dest = os.path.join(td, "got")
    os.makedirs(dest)
    g = run.mc("get", f"~/Inbox/put-{TOKEN}.txt", dest)
    f = os.path.join(dest, f"put-{TOKEN}.txt")
    check("get: the file back, SHA-256 equal", g.returncode == 0 and os.path.isfile(f)
          and hashlib.sha256(open(f, "rb").read()).hexdigest() == hashlib.sha256(data).hexdigest(), g.stderr[-300:])
    g = run.mc("get", f"~/Inbox/missing-{TOKEN}.txt", dest)
    check("get of a file that isn't there: exit 1", g.returncode == 1, (g.returncode, g.stderr[-200:]))


def refusals(run):
    print("\nwhat macOS computers don't have yet: refused, nothing done")
    for args in UNSUPPORTED:
        r = run.mc(*args)
        check(f"{' '.join(args)}: refused (exit 1), saying it isn't available for macOS computers yet",
              r.returncode == 1 and "isn't available for macOS computers yet" in r.stderr, (r.returncode, r.stderr[-300:]))
    d = json.loads(run.mc("status", "--json").stdout or "{}")
    check("...and the VM still runs and is ready", d.get("vm") == "running" and (d.get("guest") or {}).get("ready"),
          json.dumps(d)[:300])


def approval_and_handoff(run):
    print("\nmacos approve from an agent, and a handoff on a macOS computer")
    r = run.mc("macos", "approve")
    check("macos approve, not at the owner's terminal, on an approved computer: the three are on already, exit 0, no "
          "handoff", r.returncode == 0 and "three consents are on already" in r.stdout
          and not json.loads(run.mc("handoff", "status", "--json").stdout or "{}").get("open"), (r.stdout, r.stderr[-300:]))
    p = subprocess.Popen([MC, "--vm", run.copy, "handoff", "--why", "other", "--say", f"macOS test {TOKEN}",
                          "--timeout", "2m"], env=run.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
    opened = False
    for _ in range(120):
        try:
            opened = json.loads(run.mc("handoff", "status", "--json").stdout or "{}").get("open")
        except ValueError:
            opened = False
        if opened:
            break
        time.sleep(0.25)
    rc, o, e = run.as_user("handoff", "cancel")
    try:
        out, err = p.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    check("a handoff opens and is called off by the user (exit 4)", opened and p.returncode == 4,
          (opened, p.returncode, err[-300:], e[-200:]))
    check("...its words are macOS's: the VM's own window on this Mac's screen; nothing of a guest VNC live view and no "
          "input-reset note", "window on this Mac's screen" in out and not any(w in out for w in NOT_MACOS), out[-1500:])


def stop_start_reset(run):
    print("\nstop, start, reset")
    t = time.time()
    r = run.mc("stop", timeout=300)
    d = json.loads(run.mc("status", "--json").stdout or "{}")
    check(f"stop ({time.time() - t:.1f} s): the VM is off", r.returncode == 0 and d.get("vm") == "stopped",
          (r.stderr[-300:], d.get("vm")))
    started(run, "a cold boot")
    check("...the three consents after it", consents(run) == ("yes",) * 3, consents(run))
    res = run.call("get_desktop_state", {"session": SESSION})
    check("...and screen capture through the hub (get_desktop_state: an image, no prompt)", has_image(res)
          and not res.get("isError"), text_of(res)[:300])
    run.sh(f"mkdir -p {GUEST_DIR} && echo {TOKEN} > {GUEST_DIR}/marker\n")
    t = time.time()
    r = run.mc("reset", "--yes", timeout=600)
    took = time.time() - t
    gone = run.sh(f"[ -e {GUEST_DIR}/marker ] && echo THERE || echo GONE; ls ~/Inbox 2>/dev/null | grep -c {TOKEN}\n")
    check(f"reset --yes ({took:.1f} s): back to the baseline (the marker and what was put are gone)", r.returncode == 0
          and gone.stdout.split()[:2] == ["GONE", "0"], (r.returncode, r.stderr[-400:], gone.stdout))
    check("...the three consents after it", consents(run) == ("yes",) * 3, consents(run))
    res = run.call("get_desktop_state", {"session": SESSION})
    check("...and screen capture", has_image(res) and not res.get("isError"), text_of(res)[:300])


def isolation(run):
    print("\nisolation, probed from inside the guest (as cua)")
    addrs, router = mac_addresses()
    gw = "10.213.77.1"
    for ln in open(os.path.join(LAB, "config", "defaults.env")).read().splitlines():
        if ln.startswith("NET_GATEWAY_IP="):
            gw = ln.split("=", 1)[1].split()[0].strip('"')
    me = next((v for v in vm_list(run.env).get("vms") or [] if v["name"] == run.copy), {})
    tcp = [[a, p] for a in addrs for p in (22, 445, 5900, 8787, 8443)]
    tcp += [[gw, p] for p in (22, 80, 8787, int(me.get("ssh_port") or 22))]
    tcp += ([[router, 80], [router, 443], [router, 53]] if router else [])
    tcp += [["192.168.1.1", 80], ["10.0.0.1", 80], ["172.16.0.1", 80], ["100.64.0.1", 80], ["100.100.100.100", 53],
            ["169.254.169.254", 80], ["smtp.gmail.com", 587]]
    dns = ["100.100.100.100"] + ([router] if router else []) + addrs[:2]
    spec = json.dumps({"tcp": tcp, "dns": dns, "https": "https://example.org/"})
    blocked0 = os.path.join(LAB, "logs-vms", run.copy, "netgw-blocked.jsonl")
    n0 = len(open(blocked0).read().splitlines()) if os.path.isfile(blocked0) else 0
    r = run.mc("sh", "-", stdin="PROBES='" + spec + "' " + PROBE, timeout=600)
    line = next((ln for ln in r.stdout.splitlines() if ln.startswith("PROBES ")), "PROBES {}")
    got = json.loads(line[7:])
    opened = [t for t in got.get("tcp") or [] if t[2] == "open"]
    check(f"no TCP connection from the guest to this Mac ({len(addrs)} addresses), its router, the gateway, private, "
          f"CGNAT and link-local ranges, or outbound mail ({len(tcp)} probes)",
          len(got.get("tcp") or []) == len(tcp) and not opened, (opened, r.stderr[-300:]))
    answered = [d for d in got.get("dns") or [] if d[1] == "answer"]
    check("no DNS answer from a private resolver (MagicDNS, the router, this Mac)",
          len(got.get("dns") or []) == len(dns) and not answered, got.get("dns"))
    check("the internet over HTTPS through the gateway (example.org: 200)", got.get("https") == "200", got.get("https"))
    rows = []
    for ln in (open(blocked0).read().splitlines()[n0:] if os.path.isfile(blocked0) else []):
        try:
            rows.append(json.loads(ln))
        except ValueError:
            pass
    check("...and the gateway's own log names its refusal of the mail port, with its reason (the guest's pf drops "
          "the private ranges before the gateway sees them)", any(":587" in json.dumps(x) and "smtp" in json.dumps(x)
                                                                 for x in rows), rows[-5:])


def delete(run):
    print("\nvm delete")
    run.mc("stop", timeout=300)
    r = run.mc("vm", "delete", run.copy, "--confirm", run.copy, "--delete-vault", vm=False, timeout=300)
    left = of_copy(runner_names(vm_list(run.env)), run.copy)
    check("vm delete: the copy and its baselines gone from the runner, its settings and runtime folder gone; the plan "
          "names the Keychain item it keeps", r.returncode == 0 and not left
          and not os.path.exists(os.path.join(LAB, "config", "vms", f"{run.copy}.env"))
          and not os.path.exists(os.path.join(LAB, ".run-vms", run.copy))
          and f"security delete-generic-password -s metacomputer-macos-admin -a {run.copy}" in r.stdout,
          (r.returncode, r.stdout[-500:], r.stderr[-300:]))


def remove_tree(path):
    subprocess.run([os.path.join(LAB, "scripts", "safe-rmtree.sh"), path], capture_output=True, timeout=60,
                   stdin=subprocess.DEVNULL)


def forget_keychain(name):
    subprocess.run(["security", "delete-generic-password", "-s", "metacomputer-macos-admin", "-a", name],
                   capture_output=True, timeout=60, stdin=subprocess.DEVNULL)


def cleanup(run, made):
    """What this run made (made_by_run), and only that, whatever happened. The VM, its baselines and its settings go
    through `vm delete` (its stop's and delete's results checked); then the runner is listed again, and only when it
    lists none of the copy's VMs do its SSH keys, its logs and the setup admin's Keychain item go (with a VM still
    there they're the way into it, and they stay). Says what's left."""
    problems = []
    if of_copy(runner_names(vm_list(run.env)), run.copy) or (made.get("settings") and os.path.exists(made["settings"])):
        st = run.mc("stop", "--force", timeout=300)
        dl = run.mc("vm", "delete", run.copy, "--confirm", run.copy, "--delete-vault", "--force", vm=False,
                    timeout=300)
        if dl.returncode != 0:
            problems.append(f"vm delete {run.copy} ended with exit {dl.returncode} (stop: exit {st.returncode}): "
                            f"{(dl.stderr or dl.stdout)[-200:]}")
    still = of_copy(runner_names(vm_list(run.env)), run.copy)        # listed again, after the delete
    if still:
        problems.append(f"the runner still lists {', '.join(still)}: its SSH keys and Keychain item are kept "
                        f"(metacomputer vm delete {run.copy} --confirm {run.copy} --delete-vault --force)")
    else:
        for what in ("logs", "SSH keys"):
            if made.get(what) and os.path.isdir(made[what]):
                remove_tree(made[what])
        if made.get("Keychain item"):
            forget_keychain(run.copy)
    left = [f"{w} ({p})" for w, p in made.items() if isinstance(p, str) and os.path.lexists(p)]
    check("cleanup: nothing this run made is left (the runner's VMs, settings, folders, keys, logs)",
          not problems and not left, problems + left)


def main(argv):
    base, copy, args = None, "mctest-macrun", list(argv)
    while args:
        a = args.pop(0)
        if a == "--from" and args:
            base = args.pop(0)
        elif a == "--copy" and args:
            copy = args.pop(0)
        else:
            base = None
            break
    if not base:
        print("usage: python3 tests/test_macos_vm.py --from APPROVED [--copy NAME]   (an approved macOS VM of this "
              "checkout's; TESTING.md says how to make one)")
        return 2
    td = tempfile.mkdtemp(prefix="mcmacvm-")
    env = {k: v for k, v in os.environ.items() if k not in ("MCOMP_CONFIG", "MCOMP_VM", "MCOMP_OS_ARG")}
    env.update(MCOMP_EVENTS_DIR=os.path.join(td, "events"), MCOMP_LESSONS_DIR=os.path.join(td, "lessons"),
               MCOMP_HANDBACK_PANEL="off")
    why = preflight(base, copy, env)
    if why:
        print(f"refusing: {why}")
        shutil.rmtree(td, ignore_errors=True)
        return 2
    run = Run(copy, env)
    run.said = ""
    t0 = time.time()
    try:
        if make_copy(run, base, t0):
            st = started(run, "the copy")
            if st:
                identity(run, base)
                status_checks(run, st)
                textedit(run)
                safari(run)
                recorder(run, td)
                shell_files(run, td)
                refusals(run)
                approval_and_handoff(run)
                isolation(run)
                stop_start_reset(run)
            run.call("end_session", {"session": SESSION})
            delete(run)
    finally:
        cleanup(run, made_by_run(run, run.said))
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{PASSES[0]}/{PASSES[0] + len(FAILS)} passed in {int(time.time() - t0)} s")
    if FAILS:
        print(f"FAILED: {len(FAILS)}: " + "; ".join(FAILS))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
