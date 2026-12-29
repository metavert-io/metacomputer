#!/usr/bin/env python3
"""Signed action log (optional; ACTION_LOG=on, off by default).

Every connection to Cua Driver in the VM goes through `metacomputer mcp`
(the hub, which carries the agents' bridge, `metacomputer call` and scripts;
`web`; the tests). With the log on, that command runs mcp_relay.py, which
writes one JSON Lines file per connection under logs/actions/YYYY-MM-DD/: a
start record (who connected, from which project), then every tool call exactly
as it was sent to the VM (through the hub, with the client that made it), its
result summary and timing, and the calls the hub refused.
`metacomputer sh` (vm_shell.py) writes one file per run in the same form: a
`vm_shell` call (the script's SHA-256 and size, cwd, timeout) and its result
(exit code, and each output stream's size and SHA-256), unless SHELL_LOG=off.

- Each record carries the hash of the one before it ("prev") and its own
  ("hash" = SHA-256 of the record without "hash"), so editing, inserting or
  removing a record breaks the chain from that point on.
- Every 20 records, every 60 seconds with new records, and when the session
  ends, a checkpoint record signs the head of the chain with an SSH key
  (`ssh-keygen -Y sign`, namespace metacomputer-action-log). A checkpoint
  always signs the record right before it, and the final one is the file's
  last record; a checkpoint anywhere else (copied or replayed) fails
  verification. Records after the last checkpoint are reported as unsigned;
  a file without a final checkpoint ended abnormally or was cut short.
- A connection's log is finished however its relay ends (killed, too): a process of its own, the follower, waits for that
  and then adds what's missing (follow): a result for each call still without one, the end (cut_off) and the final
  checkpoint. It also sends the events of a log's records to a sink that takes them (docs/events.md, `actions`): while there
  is one, a command's own log has a follower too, so no command waits for a sink.
- Typed text, values and scripts are replaced by their length unless
  ACTION_LOG_TEXT=keep, and what a recording is told to hide (redact_values), with any text that names it, always is (redact).
  Results are kept only as a keyed fingerprint (HMAC-SHA256 under a per-install secret beside the
  signing key, so short values in them can't be recovered by trying candidates) and sizes, all taken after card
  details (lib/cardmask.py) and keys a site made (lib/secretmask.py, its stateless form) are masked.

What it proves: that a file matches what the holder of the signing key
signed. It can't stop someone who has that key (anyone with your login on this
Mac, by default) from rewriting a log and signing it again; keep the key in
ssh-agent backed by hardware (ACTION_LOG_KEY=path/to/key.pub) to prevent that.

  actionlog.py list [--days N]
  actionlog.py show [FILE|latest] [--json]
  actionlog.py verify [FILE...|--all] [--key PUB]
  actionlog.py event KIND < JSON   one record in a file of its own (metadata only; used by
                                   `metacomputer secrets` for fills and sealed sessions)
"""
import collections
import copy
import hashlib
import hmac
import io
import itertools
import json
import os
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

NAMESPACE = "metacomputer-action-log"
SIGNER = "metacomputer"
FORMAT = 1
ZERO = "0" * 64
# A call's arguments that hold typed text, a value, a script or a secret, by the driver's own list of its tools (a step's
# check has value_contains): recorded as their size unless ACTION_LOG_TEXT=keep.
TEXT_KEYS = {"text", "value", "value_equals", "value_contains", "prompt_text", "script", "password", "secret", "token"}
# What a recording is told to hide: the driver promises to hold it in memory only, so it's never recorded, keep or not.
MEMORY_KEYS = {"redact_values"}
# The tools whose main argument is one of those, by every name the driver takes: a step written short ({"type_text": ...})
# has it where the arguments go.
TYPING_TOOLS = {"type_text", "type_text_chars", "type", "set_value", "set", "browser_type", "browser_select",
                "browser_dialog", "clipboard_write", "run_script"}
# Arguments that hold others. A string there (JSON sent as text, or words) can't be told apart field by field.
HOLDER_KEYS = {"steps", "actions", "args", "arguments", "expect", "wait_for", "element"}
EVERY_N, EVERY_S = 20, 60
# A signer that doesn't answer (an agent or hardware key waiting for a touch or a
# passphrase) is stopped after this long, and that counts as a failed signature.
SIGN_TIMEOUT_S = float(os.environ.get("MCOMP_SIGN_TIMEOUT_S") or 10)

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import termsafe  # noqa: E402
import wholeline  # noqa: E402
import wirelimits  # noqa: E402
try:
    import cardmask  # noqa: E402  (card details never reach the log: SECURITY.md, "Paying for things")
    import secretmask  # noqa: E402  (nor keys a site makes: SECURITY.md, "Keys a site makes (capture)")
except Exception:  # without them, records that could hold a card's details or a key aren't written in full
    cardmask = secretmask = None
DROPPED = "the connection to the VM closed before this call finished"
WITHHELD = "metacomputer couldn't check this record for card details and secrets, so its content isn't kept"
# While the hub holds a key a site made, or a window shows one (its record: secretmask.open_shields), the relay, which
# sees the connection before the hub and can't know what the hub holds, keeps none of the VM's free text: an error's
# words and a result's text (ACTION_LOG_TEXT=keep) are this fixed sentence instead.
HELD_TEXT = "not kept: the hub held a secret a site made (SECURITY.md, Keys a site makes)"


def _card_hints():
    """The masks for this connection's VM: the open purchases read fresh for every record (a purchase that opened a
    moment ago counts at once), and every one this relay has read before, for its life (cardmask.StickyHints)."""
    try:
        return cardmask.hints_for(os.environ)
    except Exception:
        return [{"exp": True, "cvc_len": 3}, {"cvc_len": 4}]


def _secret_strong():
    """Whether a capture shield is open on this connection's computer, or the hub holds a value (the hub's record in its
    RUN_DIR): every long random string is masked then, and the VM's free text isn't kept (HELD_TEXT)."""
    try:
        return secretmask.open_shields(os.environ.get("MCOMP_RUN_DIR") or "")
    except Exception:
        return True


_RULE_SITES = {}            # vault folder -> a CaptureState that only reads its capture-sites.json (cached by mtime)
_RULE_LOCK = threading.Lock()


def _rules():
    """The capture rules' sites (secretmask.EVERY_SITE when the file can't be read: every site counts)."""
    vd = cardmask.vault_dir_for(os.environ)
    with _RULE_LOCK:
        st = _RULE_SITES.get(vd)
        if st is None:
            st = _RULE_SITES[vd] = secretmask.CaptureState("", None, vd)
        return st.rule_sites()


# The tools a read of one window answers (as the hub's lib/hubguards/site_secrets.py ONE_WINDOW_READS).
ONE_WINDOW_READS = ("get_window_state", "verify_state", "get_browser_state", "page", "zoom")
MAX_WINDOW_SITES = 512      # windows whose site the relay remembers (oldest out first), as the hub does


def _rule_site_read(msg, tool, args=None, sites=None, seq=None):
    """Whether a result is a read of a capture rule's site (the vault's capture-sites.json): masked as strongly as the
    hub masks it, and its free text not kept, from the first read (the relay sees it before the hub does). sites: the
    relay's own window id -> (its site, None when a whole read showed none; the number of the call that said so), from
    the reads it saw: a filtered or diff read, a verify_state or a batch of a window last seen on a rule's site counts,
    and so does one of a window whose site the relay never saw while any rule exists (fail-closed: until a read of it
    shows its site, or a whole read shows none), any result whose call names no window, and any whose call aims at a
    window it can't place (_unresolved_target), while any rule exists (or the rules file can't be read). The windows a
    result concerns are every one its call names (its window_id, a nested target's) and every one the result says it
    read (its window_id, its observation's): a read of one window is held when any of them is. Whether it's held is
    judged on what the relay knew before this reply; then a well-formed reply to a call newer than the one that last
    set a window's site updates it, when the call and its result name that one window alone. A result whose call the
    relay has no record of (args None: pushed out, or a reply that came before its call was noted) is held and changes
    nothing. A check that fails counts as one."""
    try:
        if not isinstance(args, dict):
            return True
        res = msg.get("result") if isinstance(msg, dict) else None
        res = res if isinstance(res, dict) else None
        site = secretmask.site_of(res, tool) if res is not None else None
        one = tool in ONE_WINDOW_READS
        wid, _pid = secretmask.window_of(args, res if one else None)
        rules = _rules()
        # (every tab a bind read lists counts, as the hub's strength does; a list longer than it reads fails closed)
        held = (bool(site and site in rules) or any(s in rules for s in secretmask.tab_sites(res, tool))
                or bool(rules and secretmask.tabs_unread(res, tool)))
        from hubguards.site_secrets import FROM_NO_WINDOW, named_windows, tab_snapshot
        wins = {w for w in named_windows(None, tool, args, res) | {wid} if w is not None}
        # (a target the relay can't put a window to: an element token, a pid, an app or a name, or a browser tab's
        # snapshot, which may be any tab's)
        unres = _unresolved_target(args) or tab_snapshot(tool, args) or tool in FROM_NO_WINDOW
        if not held and rules and sites is not None:
            held = (not wins            # (a result its call names no window for: the clipboard, a script, any page's)
                    or unres
                    or any(w not in sites or (sites[w][0] and sites[w][0] in rules) for w in wins))
        # Only a well-formed reply says what a window shows (no method, a result or an error, never both: as the hub's
        # hubguards.answer_ok), and only one to a call newer than the one that last said it; any other leaves what the
        # relay knows as it was.
        reply = (isinstance(msg, dict) and msg.get("method") is None and ("result" in msg) != ("error" in msg)
                 and ("result" not in msg or isinstance(msg["result"], dict)))
        if (sites is not None and reply and one and wid is not None and wins == {wid} and res is not None
                and not res.get("isError") and not unres):
            old = sites.get(wid)
            n = seq if isinstance(seq, int) else 0
            if old is None or old[1] <= n:
                if site:
                    sites[wid] = (site, n)
                elif tool == "get_window_state" and secretmask.read_problem(args, res) is None:
                    sites[wid] = (None, n)
            if wid in sites:
                sites.move_to_end(wid)
            while len(sites) > MAX_WINDOW_SITES:
                sites.popitem(last=False)
        return held
    except Exception:
        return True


def _unresolved_target(args):
    """Whether a call or any of its steps (their wait_for, expect, observe) aims at a window the relay can't place: by
    an element token (wherever it stands: its read's window may be another than a window_id beside it), or by a pid,
    an app or a window's name with no window_id beside it. The hub can place them (its snapshots and window list)."""
    from hubguards.targets import steps_of, window_keys
    objs = [args]
    objs += [a for _t, a in steps_of(args) if isinstance(a, dict)]
    for st in args.get("steps") or [] if isinstance(args.get("steps"), list) else []:
        for k in ("wait_for", "expect"):
            v = st.get(k) if isinstance(st, dict) else None
            objs += [c for c in (v if isinstance(v, list) else [v]) if isinstance(c, dict)]
    if isinstance(args.get("observe"), dict):
        objs.append(args["observe"])
    for o in objs:
        o = window_keys(o)
        if o.get("element_token") not in (None, ""):
            return True
        wid = o.get("window_id")
        if isinstance(wid, int) and not isinstance(wid, bool):
            continue
        if any(o.get(k) not in (None, "") for k in ("pid", "app", "window")):
            return True
    return False


def mask_record(rec):
    """A record with card details and secrets a site made masked (every key and value, the call's arguments, a
    result's text and an error's message alike) before it's written, the hash chain computed over that; one that can't
    be checked keeps only its type, id, tool and timing."""
    try:
        if cardmask is None or secretmask is None:
            raise RuntimeError("no masker")
        cardmask.mask_value(rec, _card_hints())
        # Known formats and labelled values here; every long random string only in a result (below), before its
        # fingerprint is taken, so the record's own fingerprints and hashes stay.
        secretmask.mask_value(rec)
        return rec
    except Exception:
        kept = {k: rec[k] for k in ("type", "id", "tool", "ms", "t", "ts") if k in rec}
        kept["withheld"] = WITHHELD
        return kept


def settings():
    """Resolved by bin/metacomputer (which sources the config) and passed in the environment."""
    ssh_dir = os.environ.get("MCOMP_SSH_DIR") or os.path.expanduser("~/.ssh/metacomputer")
    return {
        "on": os.environ.get("MCOMP_ACTION_LOG", "off") == "on",
        "keep_text": os.environ.get("MCOMP_ACTION_LOG_TEXT", "redact") == "keep",
        "dir": os.environ.get("MCOMP_ACTION_LOG_DIR") or os.path.join(os.environ.get("MCOMP_LOG_DIR") or os.path.join(LAB, "logs"), "actions"),
        "key": os.environ.get("MCOMP_ACTION_LOG_KEY") or os.path.join(ssh_dir, "action-log"),
    }


# JSON text can hold half of a character (a lone surrogate, "\ud83d"), UTF-8 can't: it stays the escape it was, in what's
# hashed and in the file alike.
LONE = "backslashreplace"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", LONE)


def record_hash(rec):
    return hashlib.sha256(canonical({k: v for k, v in rec.items() if k != "hash"})).hexdigest()


def _record(line):
    """The record in one line (bytes) of a log; ValueError when it holds none: not UTF-8, not JSON, not an object, or
    nested deeper than what the relay records (wirelimits.MAX_JSON_DEPTH: what reads a record goes through it level by
    level)."""
    rec = wirelimits.loads(line.decode("utf-8"), max_nodes=len(line) + 1)       # (however many values it holds)
    if not isinstance(rec, dict):
        raise ValueError("not a record")
    return rec


def pub_path(key):
    return key if key.endswith(".pub") else key + ".pub"


def ensure_key(key):
    """Create the default signing key on first use (a .pub path means a key you manage, e.g. in ssh-agent)."""
    if key.endswith(".pub") or os.path.exists(key):
        return
    os.makedirs(os.path.dirname(key), mode=0o700, exist_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", NAMESPACE, "-f", key],
                   check=True, capture_output=True)


def fingerprint(pub):
    r = subprocess.run(["ssh-keygen", "-l", "-f", pub], capture_output=True, text=True)
    return (r.stdout.split() or ["", "?"])[1]


def key_line(pub):
    """The one public key in the file at pub, as its type and base64 (bytes, without the words after them); None when the
    file can't be read or holds anything else but blank lines and # comments. (A certificate isn't a key to verify with.)"""
    try:
        with open(pub, "rb") as f:
            rows = [w for w in map(bytes.split, f.read().splitlines()) if w and not w[0].startswith(b"#")]
    except OSError:
        return None
    return b" ".join(rows[0][:2]) if len(rows) == 1 and b"-cert-" not in rows[0][0] else None


def key_problem(pub):
    """Why there's no public key to verify with at pub (None: there is one)."""
    if not os.path.exists(pub):
        return f"no public key at {pub}"
    line = key_line(pub)
    if line is None or subprocess.run(["ssh-keygen", "-l", "-f", "-"], input=line, capture_output=True).returncode:
        return f"couldn't read one public key, on a line of its own, from {pub}"
    return None


def checkpoint_message(name, seq, head, final):
    return f"{NAMESPACE}\nfile={name}\nseq={seq}\nhead={head}\nfinal={'true' if final else 'false'}\n".encode("utf-8", LONE)


def _size(v):
    """What a record keeps instead of a value: its length (a list's or an object's, how many it holds)."""
    if isinstance(v, (dict, list)):
        return {"redacted": True, "count": len(v)}
    return {"redacted": True, "chars": len(v if isinstance(v, str) else json.dumps(v))}


def _is_size(v):
    """v is a size recorded instead of a value already (metacomputer sh's script), and holds nothing else."""
    return (isinstance(v, dict) and v.get("redacted") is True and len(v) > 1
            and all(type(n) is int for k, n in v.items() if k != "redacted") and set(v) <= {"redacted", "count", "chars"})


def redact(v, keep=False, key=None):
    """A call's arguments as they're recorded: what's typed (TEXT_KEYS) as its size only, whatever it was sent as, unless
    keep; what a recording is told to hide (MEMORY_KEYS) always, and so is any text that names it (a script, JSON sent as
    text), which may hold it. key: the argument v is the value of, or an item of; a string with none, or where other
    arguments go, may hold any of them, so it counts as what's typed."""
    if v is None or _is_size(v):
        return v
    if key in MEMORY_KEYS or key in TEXT_KEYS and not keep:
        return _size(v)
    if isinstance(v, dict):
        return {k: redact(x, keep, k) for k, x in v.items()}
    if isinstance(v, list):
        return [redact(x, keep, key) for x in v]
    if isinstance(v, str) and any(k in v for k in MEMORY_KEYS):
        return _size(v)
    if not keep and (key in TYPING_TOOLS or isinstance(v, str) and (key is None or key in HOLDER_KEYS)):
        return _size(v)
    return v


def result_mac_key(key):
    """A per-install secret beside the action log's signing key (0600, made on first use): results are fingerprinted with
    an HMAC under it, so a short value in a result (a card's security code, a postal code) can't be found from the log
    by trying every candidate, as an unkeyed hash would allow."""
    path = (os.path.join(os.path.dirname(key), "action-log.results-hmac") if key.endswith(".pub") else key + ".results-hmac")
    try:
        with open(path, "rb") as f:
            k = f.read(64).strip()
        if len(k) >= 32:
            return k
    except FileNotFoundError:
        pass
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    k = os.urandom(32).hex().encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    return k


def summarize_result(res, keep_text, mac_key=None):
    """A result's summary, from the result as masked (card details hidden): its error flag, a keyed fingerprint (HMAC-SHA256
    under mac_key; none without one), image count, text size and, with keep_text, its text."""
    if not isinstance(res, dict):
        return {"kind": type(res).__name__}
    images = sum(1 for c in res.get("content") or [] if isinstance(c, dict) and c.get("type") == "image")
    texts = [c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict) and c.get("type") == "text"]
    out = {"error": bool(res.get("isError")), "images": images, "text_chars": sum(len(t) for t in texts)}
    if mac_key:
        out["hmac"] = hmac.new(mac_key, canonical(res), hashlib.sha256).hexdigest()
    if keep_text and texts:
        out["text"] = "\n".join(texts)[:400]
    return out


def _unanswered(calls, rec, at=None):
    """Keep calls (id: the call's id, its tool, when it was made) to those without a result, now that rec is in the log."""
    if rec["type"] == "call":
        calls[json.dumps(rec["id"])] = (rec["id"], rec.get("tool"), at)
    elif rec["type"] == "result":
        calls.pop(json.dumps(rec["id"]), None)


def _new_file(base, stem):
    """A file no other log has, made now: STEM.jsonl under base, or STEM_2.jsonl, STEM_3.jsonl, ... when there's one of that
    name (this process's own from the same second, or anyone's when the clock was set back). Its descriptor, opened to
    append, and its name. (A name with _2 is after the one without it however names are sorted: _order, or as text.)"""
    for n in itertools.count(1):
        name = f"{stem}{f'_{n}' if n > 1 else ''}.jsonl"
        try:
            return os.open(os.path.join(base, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600), name
        except FileExistsError:
            pass


class _File(io.FileIO):
    """A log's file, open to append. A record goes in whole or not at all (OSError): after a part of one, which is what a
    full disk takes, the rest of the log would read as changed."""
    cut = None                  # where such a part starts, when it couldn't be taken back yet

    def write(self, text):
        if self.cut is not None:
            os.ftruncate(self.fileno(), self.cut)
            self.cut = None
        size = os.fstat(self.fileno()).st_size
        try:
            wholeline.append(self.fileno(), text.encode("utf-8", LONE))
        except OSError:
            if os.fstat(self.fileno()).st_size != size:
                self.cut = size
            raise


class ActionLog:
    """One session's log file. Thread-safe; every method is a no-op after a failure to sign."""

    def __init__(self, session, cfg=None, followed=False):
        """followed: a process of its own finishes the log if this one ends without closing it (_start_follower). A log
        whose events a sink takes has one whatever followed says: it sends them, so a command that's over in a moment
        never waits for a sink."""
        cfg = cfg or settings()
        self.keep_text = cfg["keep_text"]
        ensure_key(cfg["key"])
        now = time.localtime()                  # (looked at once: the folder's day and the name's time are one moment)
        day = time.strftime("%Y-%m-%d", now)
        os.makedirs(os.path.join(cfg["dir"], day), mode=0o700, exist_ok=True)
        fd, name = _new_file(cfg["dir"], f"{day}/{time.strftime('%H%M%S', now)}-{session.get('bridge_pid', os.getpid())}")
        self._begin(fd, os.path.join(cfg["dir"], name), name, cfg["key"])
        self.followed = followed
        if followed or _actions_sink():
            self.follower, self.tell = _start_follower(self.path, self.key)
            if self.tell is None:
                self.listener, self.events = _record_events()
        self.started = {}
        self.state_lock = threading.Lock()             # started, call_args, window_sites: the relay's two threads
        self.call_args = collections.OrderedDict()     # call id -> (its arguments, its number), until its result
        self._call_seq = 0
        self.window_sites = collections.OrderedDict()  # window id -> (its site or None, the call that said so)
        self._append({"type": "start", "format": FORMAT, "file": self.name, "session": session,
                      "signing_key": fingerprint(pub_path(self.key)),
                      "text": "kept" if self.keep_text else "redacted"})
        self._timer = threading.Thread(target=self._tick, daemon=True)
        self._timer.start()

    def _begin(self, fd, path, name, key, head=ZERO, seq=0, listener=None):
        """Write to fd (path's, opened to append) from record seq on (head: the hash of the one before it)."""
        self.path, self.name, self.key = path, name, key
        self.f = _File(fd, "a")
        self.lock = threading.Lock()
        self.head, self.seq, self.unsigned, self.last_sign = head, seq, 0, time.time()
        self.closed, self.sign_error = False, None
        self.unanswered = {}        # the calls it holds without a result (_unanswered)
        self.listener = listener    # called with (record, path) after each write
        self.events = None          # the events module, when this process sends its records' events (_record_events)
        self.follower = self.tell = None        # the process that finishes the log after this one, the pipe to it

    # --- writing ------------------------------------------------------------
    def _announce(self, rec):
        """The follower hears of each record before it's written, and again of the one before it (it may have heard of others
        since, which the disk had no room for): it signs a log only when it ends with one of the last two it heard of. Never
        waits for it."""
        said = f"{rec['seq'] - 1} {rec['prev']}\n" if rec["seq"] else ""
        try:
            os.write(self.tell, f"{said}{rec['seq']} {rec['hash']}\n".encode())     # (whole or not at all: under PIPE_BUF)
        except BlockingIOError:
            pass                    # it's far behind; the next record's hash covers this one
        except OSError:
            self._hang_up()         # it's gone: only this process finishes the log now, and sends its events
            self.listener, self.events = _record_events()

    def has_follower(self):
        """Whether another process will finish the log once this one is gone: False when it couldn't be started, was
        killed, or this log has none."""
        return self.follower is not None and self.follower.poll() is None

    def _hang_up(self):
        fd, self.tell = self.tell, None
        if fd is not None:
            os.close(fd)

    def _append(self, rec):
        rec = {"seq": self.seq, "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **rec, "prev": self.head}
        rec["hash"] = record_hash(rec)
        if self.tell is not None:
            self._announce(rec)
        self.f.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.head, self.seq = rec["hash"], self.seq + 1
        _unanswered(self.unanswered, rec, time.time())
        if self.listener:
            self.listener(rec, self.path)
        return rec

    def _sign(self, final=False):
        if self.unsigned == 0 and not final:
            return
        covers = self.seq - 1
        msg = checkpoint_message(self.name, covers, self.head, final)
        try:   # run() kills and reaps a signer that times out
            r = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", self.key, "-n", NAMESPACE],
                               input=msg, capture_output=True, timeout=SIGN_TIMEOUT_S)
            err = None if r.returncode == 0 else (
                (r.stderr or b"").decode(errors="replace").strip()[:200] or "ssh-keygen failed")
        except subprocess.TimeoutExpired:
            err = f"ssh-keygen didn't finish within {SIGN_TIMEOUT_S:g} s"
        except OSError as e:
            err = f"couldn't run ssh-keygen ({e.strerror or e})"
        if err:
            self.sign_error = err   # sticky: sign_now() and close() report it from then on
            self._append({"type": "sign_failed", "covers_seq": covers, "error": self.sign_error})
            return
        self._append({"type": "checkpoint", "covers_seq": covers, "head": self.head,
                      "final": final, "sig": r.stdout.decode()})
        self.unsigned, self.last_sign = 0, time.time()

    def _add(self, rec):
        rec = mask_record(rec)
        with self.lock:
            if self.closed:
                return
            self._append(rec)
            self.unsigned += 1
            if self.unsigned >= EVERY_N:
                self._sign()

    def _tick(self):
        while not self.closed:
            time.sleep(5)
            with self.lock:
                if not self.closed and self.unsigned and time.time() - self.last_sign >= EVERY_S:
                    try:
                        self._sign()
                    except OSError:                     # (the disk is full: the log is as it was, and signed later)
                        self.last_sign = time.time()

    def call(self, call_id, tool, args, client=None):
        """client: the hub's note on whose call it is (kind, pid, agent pid, project, driver session)."""
        with self.state_lock:
            self.started[call_id] = time.time()
            self._call_seq += 1
            self.call_args[call_id] = (args, self._call_seq)   # (its window and order, for the result: _rule_site_read)
            while len(self.call_args) > 4096:
                self.call_args.popitem(last=False)
        rec = {"type": "call", "id": call_id, "tool": tool, "args": redact(args, self.keep_text)}
        if client:
            rec["client"] = client
        self._add(rec)

    def result(self, call_id, tool, msg, own=False):
        """own: the message is the relay's own words (a connection that closed, an answer too complex), never the
        VM's."""
        with self.state_lock:
            t0 = self.started.pop(call_id, None)
            args, seq = self.call_args.pop(call_id, None) or (None, None)
        rec = {"type": "result", "id": call_id, "tool": tool,
               "ms": int((time.time() - t0) * 1000) if t0 else None}
        # Masked first: what's cut short, fingerprinted or kept is the masked result, never the raw one.
        try:
            if cardmask is None or secretmask is None:
                raise RuntimeError("no masker")
            held = _secret_strong()
            with self.state_lock:               # (the window's site remembered whatever else holds it)
                held = _rule_site_read(msg, tool, args, self.window_sites, seq) or held
            msg = copy.deepcopy(msg)
            cardmask.mask_value(msg, _card_hints())
            secretmask.mask_value(msg, strong=held)
        except Exception:
            rec["withheld"] = WITHHELD
            self._add(rec)
            return
        if "error" in msg:
            # (masked again once cut short, whatever the text mode: an error's message is kept as text, except while
            # the hub holds a key a site made: then the relay's own words only)
            text = str((msg.get("error") or {}).get("message", ""))
            if held and not own:
                rec["rpc_error"], rec["rpc_error_chars"] = HELD_TEXT, len(text)
            else:
                rec["rpc_error"] = cardmask.mask_text(text[:300], _card_hints())
                rec["rpc_error"] = secretmask.mask_text(rec["rpc_error"], strong=True)
        else:
            try:
                mk = result_mac_key(self.key)
            except OSError:
                mk = None
            rec["result"] = summarize_result(msg.get("result"), self.keep_text, mk)
            if held and "text" in rec["result"]:
                rec["result"]["text"] = HELD_TEXT
        self._add(rec)

    def refused(self, tool, args, reason, client=None):
        rec = {"type": "refused", "tool": tool, "args": redact(args, self.keep_text), "reason": reason[:300]}
        if client:
            rec["client"] = client
        self._add(rec)

    def event(self, kind, **fields):
        self._add({"type": kind, **fields})

    def sign_now(self):
        """Sign the chain so far; True while every signature has worked."""
        with self.lock:
            if not self.closed:
                self._sign()
            return self.sign_error is None

    def _end(self, **how):
        """A result (DROPPED) for each call without one, the end record and the final signature."""
        for i, tool, at in list(self.unanswered.values()):
            self._append({"type": "result", "id": i, "tool": tool, "ms": int((time.time() - at) * 1000) if at else None,
                          "rpc_error": DROPPED})
        self._append({"type": "end", **how})
        self._sign(final=True)

    def close(self):
        """End the log, whatever another thread is about to record: each call in it gets a result here when it has none,
        and nothing is added after the end."""
        with self.lock:
            if self.closed:
                return
            self._end()
            self.closed = True
            self.f.close()
            self._hang_up()
        if self.events is not None:             # (what isn't sent yet waits on disk: a command goes on at once)
            self.events.flush_async(3.0 if self.followed else 0)


# --- the follower: finishes a log whose writer is gone ----------------------------------------------------------------
FOLLOWER_FLUSH_S = 10       # its events' time to be recorded, once the log is finished (nothing waits for it)


def _start_follower(path, key):
    """The process that finishes the log at path once this one is gone (follow), in a session of its own: what ends this
    process's group never reaches it. It starts with the signals that ask a process to end blocked, and so it runs what
    it runs: a Mac that shuts down sends them to its writer too, and it ends right after that. Returns it and this end of
    the pipe its records are announced on, which closes with this process however it ends (no other gets it), or (None,
    None) when it couldn't be started."""
    r, w = os.pipe()
    was = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGTERM, signal.SIGHUP, signal.SIGINT))
    try:
        p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "_follow", path, key], stdin=r,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        os.set_blocking(w, False)
        return p, w
    except OSError:
        os.close(w)
        return None, None
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, was)
        os.close(r)


def _actions_sink():
    """Whether a sink takes the opt-in `actions` family now, by a look at its file alone: events.py takes a command that's
    over in a moment too long to load, and _record_events, in the follower, asks it for each record. Only an ordinary file of
    this user's is read, as events.py does, and nothing is waited for: a pipe there may never end."""
    folder, fd = os.environ.get("MCOMP_EVENTS_DIR") or os.path.expanduser("~/.config/metacomputer"), None
    try:
        fd = os.open(os.path.join(folder, "events.json"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return False
        with open(fd, encoding="utf-8", closefd=False) as f:
            entries = json.load(f)["sinks"].values()
        fams = [s.get("families") for s in entries if isinstance(s, dict)]      # (an entry may be anything: a hand edit)
        return any(isinstance(x, list) and "actions" in x for x in fams)
    except Exception:                   # (none, or a file events.py can't read either)
        return False
    finally:
        if fd is not None:
            os.close(fd)


def _record_events():
    """What sends one event for a record (tool, hashes; never arguments or typed text) when a sink takes the opt-in
    `actions` family then, one added while the log is open too, and the events module; (None, None) without it."""
    try:
        import events                   # the optional event stream (docs/events.md)
        cwd = os.getcwd()
    except Exception:                   # never let it stop the log
        return None, None

    def tell(rec, path):
        try:
            if not events.wants(events.config_for_reading(), "actions"):
                return
            e = events.action_record_event(rec, path)
            events.emit_async(e["family"], e["type"], e["message"], e["severity"], None, e["data"], project=cwd,
                              origin="bridge", exempt=True)      # every tool call: the family limit doesn't apply
        except Exception:
            pass
    return tell, events


def follow(path, key, source=0):
    """The follower's life. source brings each record's number and hash, right before its writer writes it, and ends when
    the writer is gone. Meanwhile, with a sink for them, it sends an event for each record it finds in the file. Then it
    finishes the log, unless its writer did, and ends once the last events are sent, or can't be for now."""
    tell, events = _record_events()
    heads, said, at, got = collections.deque(maxlen=2), b"", 0, -1
    with open(os.open(path, os.O_RDWR | os.O_APPEND), "r+b") as f:     # (its writer's, whatever is at its path later)
        while True:
            behind = tell is not None and heads and got < heads[-1][0]      # (announced: written in a moment)
            data = None
            if select.select([source], [], [], 0.05 if behind else None)[0]:
                data = os.read(source, 1 << 16)
                *whole, said = (said + data).split(b"\n")
                heads.extend((int(n), h.decode()) for n, h in (x.split() for x in whole[-2:]))
            if tell is not None:                    # an event for each record written since
                f.seek(at)                          # (after the last whole one: its writer takes part of one back)
                *whole, _part = f.read().split(b"\n")
                at += sum(len(x) + 1 for x in whole)
                try:
                    for rec in map(_record, whole):
                        got += 1                    # (its number: a record a line, from 0)
                        tell(rec, path)
                except ValueError:                  # (not its writer's: someone changed the file)
                    tell = None
            if data == b"":
                break
        try:
            return 0 if finish_log(f, path, key, heads, tell) else 1
        finally:
            if events is not None:
                events.flush_async(FOLLOWER_FLUSH_S, send=True)     # (a computer elsewhere has no watcher to send them)


def finish_log(f, path, key, heads, listener=None):
    """End the log at path (f: open to read and append) for its writer, which is gone: a result (DROPPED) for each call
    without one, the end record (cut_off; unwritten: the last record announced isn't there, or not whole) and the final
    checkpoint; only that one when the writer was cut off while it signed the end. True once the log has it. heads: the
    (number, hash) of the last two records its writer announced. Only what the writer said it wrote is signed: a log whose
    chain is broken, that ends with neither, or with bytes after the last one, was changed since (or the last
    announcements never came), and is left as it is."""
    first = before = last = None
    left, size, torn, head = {}, 0, False, (-1, ZERO)       # the calls without a result; the length of its whole records
    f.seek(0)
    for line in f:
        torn = not line.endswith(b"\n")
        if torn:
            break
        try:
            r = _record(line)
            if (r["seq"], r["prev"]) != (head[0] + 1, head[1]) or r["hash"] != record_hash(r):
                return False
            _unanswered(left, r)
        except (ValueError, KeyError):              # (not its writer's)
            return False
        size, head = size + len(line), (r["seq"], r["hash"])
        first, before, last = first or r, last, r
    if head not in heads or torn and head == heads[-1]:     # (half a record is its writer's only if one more was announced)
        return False
    if before and before["type"] == "end":
        return last["type"] == "checkpoint"         # (its writer closed it: signed, or its signer failed)
    if torn:
        f.truncate(size)
    log = ActionLog.__new__(ActionLog)
    log._begin(os.dup(f.fileno()), path, first["file"], key, head[1], head[0] + 1, listener)
    log.unanswered = left
    if last["type"] == "end":
        log._sign(final=True)
    else:
        log._end(cut_off=True, **({"unwritten": True} if head != heads[-1] else {}))
    log.f.close()
    return log.sign_error is None


# --- reading ------------------------------------------------------------------
def files(base, days=None):
    out = []
    if not os.path.isdir(base):
        return out
    cutoff = time.strftime("%Y-%m-%d", time.localtime(time.time() - days * 86400)) if days else ""
    for day in sorted(os.listdir(base)):
        if day < cutoff or not os.path.isdir(os.path.join(base, day)):
            continue
        for f in sorted(os.listdir(os.path.join(base, day)), key=_order):
            if f.endswith(".jsonl"):
                out.append(os.path.join(base, day, f))
    return out


def _order(name):
    """Files are TIME-PID.jsonl, and TIME-PID_2.jsonl, ... (_new_file): order by time, then by the PID as a number, so a
    5-digit PID started in the same second as a 4-digit one sorts after it, then by that last number."""
    stem = name[:-6] if name.endswith(".jsonl") else name
    t, _, pid = stem.partition("-")
    m = re.fullmatch(r"([0-9]+)(?:_([0-9]+))?", pid)
    return (t, 0, int(m[1]), int(m[2] or 1), name) if m else (t, 1, 0, 0, name)


def load(path, strict=False):
    """Its records, and the numbers of its lines that aren't one (strict: a line that isn't text is an error instead,
    UnicodeDecodeError)."""
    recs, bad = [], []
    with open(path, "rb") as f:
        for i, line in enumerate(f, 1):
            try:
                recs.append(_record(line))
            except ValueError as e:
                if strict and isinstance(e, UnicodeDecodeError):
                    raise
                bad.append(i)
    return recs, bad


def _part(rec, key):
    """An object in a record, by its key ({} when it isn't one: someone changed it)."""
    v = rec.get(key)
    return v if isinstance(v, dict) else {}


def _say(line):
    """Print one line about a log. What's in a log can be the VM's own words (an error's text): escaped, and never a
    line of their own."""
    print(termsafe.escape_for_terminal(line).replace("\n", "\\n"))


def verify_sig(pub, message, sig):
    with tempfile.TemporaryDirectory() as td:
        allowed = os.path.join(td, "allowed")
        with open(allowed, "wb") as f:
            f.write(f'{SIGNER} namespaces="{NAMESPACE}" '.encode() + (key_line(pub) or b"") + b"\n")
        sigf = os.path.join(td, "sig")
        with open(sigf, "w", encoding="utf-8", errors=LONE) as f:
            f.write(str(sig))
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", SIGNER, "-n", NAMESPACE, "-s", sigf],
                           input=message, capture_output=True)
        return r.returncode == 0


def verify_file(path, base, pub):
    """Returns a dict: ok (no tampering found), problems, signed_through, unsigned, final, calls."""
    recs, bad = load(path)
    # Signatures name the file as it was written (its start record's), so a copy
    # (e.g. in a task folder) still verifies; the chain ties the name to the rest.
    start = recs[0] if recs and recs[0].get("type") == "start" else {}
    name = start.get("file") or os.path.relpath(path, base)
    problems = [f"line {n}: not a record" for n in bad]
    prev, signed_through, final, calls = ZERO, -1, False, 0
    for i, r in enumerate(recs):
        seq = r.get("seq")
        if seq != i:
            problems.append(f"record {i}: sequence number {seq} (records missing or reordered)")
        if r.get("prev") != prev:
            problems.append(f"record {i}: chain broken (doesn't follow the record before it)")
        if r.get("hash") != record_hash(r):
            problems.append(f"record {i}: contents changed after it was written")
        if r.get("type") == "call":
            calls += 1
        if r.get("type") == "checkpoint":
            cs = r.get("covers_seq")
            covered = recs[cs] if isinstance(cs, int) and 0 <= cs < i else None
            msg = checkpoint_message(name, cs, r.get("head"), bool(r.get("final")))
            # A checkpoint signs the record right before it, as the writer always has: a copy of
            # an older checkpoint (say the final one, appended after forged records) names a record
            # further back and fails here, though its signature would still verify.
            if cs != i - 1 or r.get("head") != r.get("prev"):
                problems.append(f"record {i}: checkpoint doesn't sign the record right before it "
                                f"(covers {cs}; a copied or moved checkpoint)")
            elif covered is None or covered.get("hash") != r.get("head"):
                problems.append(f"record {i}: checkpoint doesn't match record {cs}")
            elif not verify_sig(pub, msg, r.get("sig", "")):
                problems.append(f"record {i}: signature doesn't verify with {os.path.basename(pub)}")
            elif r.get("final") and i != len(recs) - 1:
                # The final checkpoint ends the file: the writer closes it right after.
                problems.append(f"record {i}: records after the final checkpoint (added after the log was closed)")
            else:
                signed_through = cs
                final = final or bool(r.get("final"))
        prev = r.get("hash")
    last_cp = max((i for i, r in enumerate(recs) if r.get("type") == "checkpoint"), default=-1)
    unsigned = len(recs) - 1 - last_cp if recs else 0
    end = next((r for r in recs[-2:] if final and r.get("type") == "end"), {})
    return {"file": name, "ok": not problems, "problems": problems, "records": len(recs), "calls": calls,
            "signed_through": signed_through, "unsigned": unsigned, "final": final,
            "cut_off": bool(end.get("cut_off")), "unwritten": bool(end.get("unwritten")),
            "project": _part(start, "session").get("cwd"), "signing_key": start.get("signing_key")}


# The hub's own records (lib/hubguards/replay.py, through the relay: notifications/metacomputer/record): an uncertain
# outcome, and a call refused (or noted) as its replay. Their kinds, and the fields kept: names, numbers and fixed words,
# never text from the call or the VM.
HUB_RECORDS = ("uncertain_outcome", "replay_refused")
HUB_RECORD_SOURCES = ("driver", "error", "deadline", "dropped", "cancelled", "client_gone", "answer_too_complex",
                      "withheld", "restart", "repeat")


def hub_record(params):
    """(kind, fields) for a record the hub sent of its own, else None: the kind one of HUB_RECORDS, and only tool (a
    tool's name), window_id and step (numbers), steps (at most 16 numbers), source (HUB_RECORD_SOURCES) and mode (on or
    note)."""
    p = params if isinstance(params, dict) else {}
    kind = p.get("kind")
    if kind not in HUB_RECORDS:
        return None

    def num(v):
        return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 1 << 53
    fields = {}
    tool = p.get("tool")
    if isinstance(tool, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", tool):
        fields["tool"] = tool
    for k in ("window_id", "step"):
        if num(p.get(k)):
            fields[k] = p[k]
    if isinstance(p.get("steps"), list):
        fields["steps"] = [v for v in p["steps"][:16] if num(v)]
    if p.get("source") in HUB_RECORD_SOURCES:
        fields["source"] = p["source"]
    if p.get("mode") in ("on", "note"):
        fields["mode"] = p["mode"]
    return kind, fields


# What `event` keeps from its input: the result `mcomp-vault fill|session` prints, which
# never holds a value. Anything else is dropped.
EVENT_KEYS = ("ok", "name", "vm", "field", "profile", "origin", "chars", "bytes", "route", "reason", "token_id", "api_host", "expires_in_s",
              "status", "fingerprint", "looks_like", "site", "dests", "rule", "source", "handle",   # (these: secrets capture)
              "found_by", "window_id", "what",   # (secrets release; a refusal outside the hub: capture_gate check)
              "request_id")                      # (the approval it went by: the vault's audit record has the same one)


def record_event(kind, data, cfg=None):
    """One event in a signed file of its own; returns the file's path (None when the log is off)."""
    return record_events(kind, [data], cfg)


def record_events(kind, items, cfg=None):
    """What one command did, an event each, in one signed file. Returns its path (None: the log is off, or nothing to
    record)."""
    cfg = cfg or settings()
    if not cfg["on"] or not items:
        return None
    log = ActionLog({"bridge_pid": os.getpid(), "cwd": os.getcwd(), "via": kind,
                     "vm": os.environ.get("MCOMP_VM_NAME", "")}, cfg)
    for data in items:
        fields = {}
        for k in EVENT_KEYS:
            v = data.get(k) if isinstance(data, dict) else None
            if isinstance(v, (bool, int)) or (isinstance(v, str) and len(v) <= 300):
                fields[k] = v
        log.event(kind, **fields)
    log.close()
    return log.path


def _fmt_args(a):
    s = json.dumps(a, ensure_ascii=False, separators=(",", ":"))
    return s if len(s) <= 110 else s[:107] + "..."


def strict_args(cmd, rest):
    """What `metacomputer actions list|show|verify` is given, for main() to use as it's returned (never REST again, where
    --key=PUB isn't --key PUB): anything a form wouldn't use (an option it doesn't have, a second value, a word beyond its
    arguments) is a usage error before anything is read (lib/strictargs.py)."""
    import strictargs
    ap = strictargs.Parser(prog=f"metacomputer actions {cmd}")
    if cmd == "_follow":            # internal: a connection's relay starts it (_start_follower)
        ap.add_argument("log")
        ap.add_argument("key")
    elif cmd == "event":            # internal: `metacomputer secrets`
        ap.add_argument("kind")
    elif cmd == "list":
        ap.add_argument("--days", type=int, default=7)
    elif cmd == "show":
        ap.add_argument("target", nargs="?", default="latest")
        ap.add_argument("--json", action="store_true")
    else:
        ap.add_argument("targets", nargs="*")
        ap.add_argument("--all", action="store_true")
        ap.add_argument("--key")
    a = ap.parse_args(rest)
    if cmd == "verify" and a.all and a.targets:      # --all checked every file and left the named ones unread
        ap.error("--all or FILE..., not both")
    if cmd == "verify" and a.key is not None and not os.path.basename(a.key):       # (pub_path would name it .pub)
        ap.error("--key needs a public key's file")
    return a


def main(argv):
    cfg = settings()
    base = cfg["dir"]
    cmd = argv[0] if argv else "list"
    if cmd in ("list", "show", "verify", "event", "_follow"):
        a = strict_args(cmd, argv[1:])
        if sys.stdout:
            sys.stdout.reconfigure(errors=LONE)
    if cmd == "_follow":
        return follow(a.log, a.key)
    if cmd == "list":
        fs = files(base, a.days)
        if not fs:
            print(f"no action logs in the last {a.days} days ({base})"
                  + ("" if cfg["on"] else "; the log is off: set ACTION_LOG=on in config/local.env"))
            return 0
        for p in fs:
            recs, _ = load(p)
            start = recs[0] if recs else {}
            calls = sum(1 for r in recs if r.get("type") == "call")
            errs = sum(1 for r in recs if r.get("type") == "result" and (r.get("rpc_error") or _part(r, "result").get("error")))
            refused = sum(1 for r in recs if r.get("type") == "refused")
            ended = any(r.get("type") == "end" for r in recs)
            _say(f"{os.path.relpath(p, base):32} {calls:4} calls {errs:3} errors {refused:2} refused  "
                 f"{'ended ' if ended else 'open  '} {_part(start, 'session').get('cwd', '')}")
        return 0
    if cmd == "show":
        fs = files(base)
        path = (fs[-1] if fs else None) if a.target == "latest" else (
            a.target if os.path.exists(a.target) else os.path.join(base, a.target))
        if not path or not os.path.exists(path):
            print("no such action log", file=sys.stderr)
            return 1
        recs, _ = load(path)
        if a.json:
            print(json.dumps(recs, indent=1, ensure_ascii=False))
            return 0
        for r in recs:
            t, at, res = r.get("type"), f"{str(r.get('seq')):>5} {str(r.get('ts'))[11:19]}", _part(r, "result")
            if t == "call":
                _say(f"{at} -> {r.get('tool')} {_fmt_args(r.get('args'))}")
            elif t == "result" and r.get("tool") == "vm_shell":   # metacomputer sh (lib/vm_shell.py)
                state = f"exit {res.get('exit_code')}" if res.get("status") == "exited" else str(res.get("status"))
                sizes = ", ".join(f"{k} {_part(res, k).get('bytes', 0)} B" for k in ("stdout", "stderr") if k in res)
                _say(f"{at} <- vm_shell {state} ({r.get('ms')} ms" + (f"; {sizes})" if sizes else ")"))
            elif t == "result":
                state = f"rpc error: {r['rpc_error']}" if r.get("rpc_error") else ("ERROR" if res.get("error") else "ok")
                _say(f"{at} <- {r.get('tool')} {state} ({r.get('ms')} ms, {res.get('images', 0)} img)")
            elif t == "refused":
                _say(f"{at} xx {r.get('tool')} refused: {str(r.get('reason', ''))[:90]}")
            elif t == "checkpoint":
                _say(f"{at} == signed through record {r.get('covers_seq')}" + (" (final)" if r.get("final") else ""))
            else:
                extra = {k: v for k, v in r.items() if k not in ("seq", "ts", "type", "prev", "hash")}
                _say(f"{at} {t} {_fmt_args(extra) if extra else ''}")
        return 0
    if cmd == "verify":
        pub = pub_path(cfg["key"] if a.key is None else a.key)
        why = key_problem(pub)
        if why:
            print(f"{why} (pass --key PUB)", file=sys.stderr)
            return 2
        paths = files(base) if a.all or not a.targets else [
            t if os.path.exists(t) else os.path.join(base, t) for t in a.targets]
        if not a.targets and not a.all:
            paths = paths[-1:]
        if not paths:
            print("no action logs to verify")
            return 0
        bad, failed = 0, []
        for p in paths:
            v = verify_file(p, base, pub)
            if not v["ok"]:
                bad += 1
                failed.append(v["file"])
                _say(f"TAMPERED  {v['file']}")
                for pr in v["problems"][:10]:
                    _say(f"          {pr}")
            else:
                notes = []
                if v["unsigned"]:
                    notes.append(f"{v['unsigned']} record(s) after the last signature")
                if not v["final"]:
                    notes.append("no final signature (session still open, crashed, or cut short)")
                _say(f"{'OK' if not notes else 'OK*':9} {v['file']}  {v['calls']} calls, signed through record "
                     f"{v['signed_through']}" + (f"; {'; '.join(notes)}" if notes else "")
                     + (f" (its connection was cut off{' during a record, which is not in it' if v['unwritten'] else ''}; "
                        "finished right after)" if v["cut_off"] else ""))
        if bad:
            try:   # the optional event stream (docs/events.md); never changes the result
                sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
                import events
                events.emit("security", "actions_verify_failed",
                            f"metacomputer actions verify: {bad} of {len(paths)} action log(s) failed verification",
                            "error", "Keep copies of the files and run metacomputer actions verify --all to see what changed",
                            {"failed": bad, "checked": len(paths), "files": failed[:10]}, project=events.caller_project())
            except Exception:
                pass
        return 1 if bad else 0
    if cmd == "event":
        if not a.kind.replace("_", "").isalpha() or len(a.kind) > 40:
            print("usage: actionlog.py event KIND < JSON", file=sys.stderr)
            return 2
        try:
            data = json.loads(sys.stdin.read() or "{}")
        except ValueError:
            data = {}
        record_event(a.kind, data, cfg)
        return 0
    print(f"metacomputer actions: unknown command {cmd[:40]!r}; usage: metacomputer actions list [--days N] | "
          "show [FILE|latest] [--json] | verify [FILE...|--all] [--key PUB]   (metacomputer actions --help)",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
