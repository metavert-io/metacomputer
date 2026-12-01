"""The hub's own element tokens and snapshot ids, one set per driver runtime (SECURITY.md "The hub and its guards").

Cua Driver 0.53.0 numbers its snapshots from s00000001 in every process, so after the hub reconnects, the token a
client kept ("s00000001:12") would name a row of whatever the new driver read first. The hub therefore hands out its
own snapshot ids, one per (runtime, driver snapshot id): same shape ("s" and 8 hex digits, so the tools' schemas
still hold), numbered from a random base far above the driver's counter and never reused while the hub runs. A token
is <snapshot id>:<row>, so only the snapshot id is translated. On the way out (tag_ids) only named fields are
rewritten (snapshot_id, since, element_token, anywhere in the structured result, `data` included) and, in the text,
only the exact lines the driver writes (TEXT_FORMS); never the JSON-RPC envelope or any other string. An answer that
names more than TAG_MAX_IDS snapshots is refused whole rather than passed on half translated. Ids anywhere else (a
driver line quoted inside another string, a list of invalidated snapshots) stay the driver's: unknown to the hub, so
refused if a client sends one back. On the way in
(untag_ids) the same fields are translated back, and one from another runtime, or one the hub never handed out, is
refused (element_token_stale) before any guard looks at the call; in run_script's script only whole ids the hub
issued for the current runtime are translated, and every other string is left as it is (an id that isn't the
driver's is simply unknown to it). Clients only see the hub's ids; the guards, traces and the driver only the
driver's."""
import re

import hub_notes
import wirelimits
from hubguards import Refusal

SID_FULL = re.compile(r"s[0-9a-f]{8}")
TOKEN_FULL = re.compile(r"(s[0-9a-f]{8}):([0-9]{1,9})")
SID_WORD = re.compile(r"(?<![A-Za-z0-9_$])s[0-9a-f]{8}(?![A-Za-z0-9_$])")
SID_FIELDS = ("snapshot_id", "since")                 # fields that hold a snapshot id; element_token holds a token
TEXT_FORMS = (                                        # the driver's own lines, and the JSON copy of its fields
    # a line of the driver's own ("window_id=… snapshot_id=s…"): from a real line start, no quote or backslash before
    # it, so the same words inside a JSON copy (an escaped string) are left as they are, as in the structured copy
    re.compile(r"^([^\n\"\\]*?(?<![A-Za-z0-9_])snapshot_id=)(s[0-9a-f]{8})(?![0-9a-f])", re.M),
    re.compile(r"^(element_token for row \[N\] = )(s[0-9a-f]{8})(:N \(row \[[0-9]{1,9}\] is \")(s[0-9a-f]{8})(:[0-9]{1,9}\"\))",
               re.M),
    re.compile(r'("(?:snapshot_id|since)"\s*:\s*")(s[0-9a-f]{8})(")'),
    re.compile(r'("element_token"\s*:\s*")(s[0-9a-f]{8})(:[0-9]{1,9}")'),
)
TAG_MAX_IDS = 4096           # distinct snapshot ids one answer may name (a read names one; a batch a few)
SID_MAP_MAX = 20000          # the hub's ids it remembers (the oldest go: a token that old is refused, read again)
TAG_TOO_MANY = (
    "The metacomputer bridge couldn't pass this answer on: it names more than %d snapshots, and the hub hands out its "
    "own snapshot ids (one per driver runtime), so it would have to translate them all. The call itself ran. Read what "
    "you need with a narrower read (a query, or one window).")
TOKEN_STALE = (
    "Refused by the metacomputer bridge: an element token or snapshot id in this call isn't one the current driver "
    "handed out (the driver restarted since it was read, after an input reset or a reconnect, or it was never read "
    "through this hub). Nothing was sent. Read the window again (get_window_state) and use a token from that read.")
TOKEN_STALE_SC = {"code": "element_token_stale", "effect": "refused", "hint": "get_window_state, then use its tokens"}


class RuntimeIds:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: sid_lock, sid_base, sid_next, sid_out,
    sid_in (kept for the hub's life: an id is never reused while it runs)."""

    def _hub_sid(self, gen, dsid, pinned=()):
        """The hub's id for the driver's snapshot dsid of runtime gen (made on first sight), or None when there's no room
        for a new one without forgetting one in pinned (the hub ids the answer being built uses). Under sid_lock. The
        two maps hold the same pairs and lose their oldest together, so an id the hub hands out always translates back."""
        key = (gen, dsid)
        hsid = self.sid_out.get(key)
        if hsid is not None:
            return hsid
        while len(self.sid_in) >= SID_MAP_MAX:
            old = next(iter(self.sid_in))
            if old in pinned:
                return None
            okey = self.sid_in.pop(old)          # the oldest goes: a token that old is refused (read again)
            self.sid_out.pop(okey, None)
        self.sid_next += 1
        hsid = "s%08x" % ((self.sid_base + self.sid_next) & 0xffffffff)
        self.sid_out[key], self.sid_in[hsid] = hsid, key
        return hsid
    def tag_ids(self, out, gen):
        """An answer from the driver of runtime gen: its snapshot ids as the hub's own, in place, only where the driver
        puts them: the named fields (SID_FIELDS, element_token) anywhere in structuredContent, `data` included unless
        it's bytes, and the driver's exact text lines (TEXT_FORMS) in its text items. The envelope (id, method), errors
        and every other string are never touched. Every id is translated, or, past TAG_MAX_IDS, the answer is replaced
        by a clean refusal; never a mixture."""
        res = out.get("result") if isinstance(out, dict) else None
        if not isinstance(res, dict) or gen is None:
            return out
        ids, over = set(), [False]

        def note(dsid):
            if dsid not in ids:
                if len(ids) >= TAG_MAX_IDS:
                    over[0] = True
                else:
                    ids.add(dsid)

        def fields(v, fn, depth=0):
            """fn(dsid) -> replacement, for each named field (depth bounded by the wire limits already)."""
            if depth > wirelimits.MAX_JSON_DEPTH or over[0]:
                return v
            if isinstance(v, dict):
                for k, x in v.items():
                    if k in SID_FIELDS and isinstance(x, str) and SID_FULL.fullmatch(x):
                        v[k] = fn(x)
                    elif k == "element_token" and isinstance(x, str) and TOKEN_FULL.fullmatch(x):
                        m = TOKEN_FULL.fullmatch(x)
                        v[k] = f"{fn(m.group(1))}:{m.group(2)}"
                    elif isinstance(x, (dict, list)):
                        fields(x, fn, depth + 1)
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, (dict, list)):
                        fields(x, fn, depth + 1)
            return v

        texts = [c for c in (res.get("content") if isinstance(res.get("content"), list) else [])
                 if isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str)]

        def lines(text, fn):
            for rx in TEXT_FORMS:
                text = rx.sub(lambda m: "".join(fn(g) if SID_FULL.fullmatch(g or "") else (g or "")
                                                for g in m.groups()), text)
            return text
        sc = res.get("structuredContent")
        if isinstance(sc, (dict, list)):
            fields(sc, lambda d: note(d) or d)
        for c in texts:
            if over[0]:
                break
            lines(c["text"], lambda d: note(d) or d)
        if over[0]:
            out["result"] = {"content": [{"type": "text", "text": TAG_TOO_MANY % TAG_MAX_IDS}], "isError": True,
                             "structuredContent": {hub_notes.NOTE_KEY: TAG_TOO_MANY % TAG_MAX_IDS,
                                                   "code": "snapshot_ids_too_many", "effect": "ran"}}
            self.note(f"an answer named more than {TAG_MAX_IDS} snapshots; replaced by a refusal",
                      kind="too many snapshot ids")
            return out
        if not ids:
            return out
        with self.sid_lock:
            # Every mapping this answer uses is pinned while the others are made: the ones it already has move to the
            # newest end, so making room never forgets one of them; when it can't, the answer is refused whole.
            table, pinned = {}, set()
            for d in ids:
                h = self.sid_out.get((gen, d))
                if h is not None:
                    self.sid_in.move_to_end(h)
                    self.sid_out.move_to_end((gen, d))
                    table[d] = h
                    pinned.add(h)
            for d in ids:
                if d not in table:
                    h = self._hub_sid(gen, d, pinned)
                    if h is None:
                        over[0] = True
                        break
                    table[d], _ = h, pinned.add(h)
        if over[0]:
            out["result"] = {"content": [{"type": "text", "text": TAG_TOO_MANY % TAG_MAX_IDS}], "isError": True,
                             "structuredContent": {hub_notes.NOTE_KEY: TAG_TOO_MANY % TAG_MAX_IDS,
                                                   "code": "snapshot_ids_too_many", "effect": "ran"}}
            self.note("an answer's snapshot ids couldn't all be translated; replaced by a refusal",
                      kind="too many snapshot ids")
            return out
        if isinstance(sc, (dict, list)):
            fields(sc, table.__getitem__)
        for c in texts:
            c["text"] = lines(c["text"], lambda d: table.get(d, d))
        return out
    def untag_ids(self, name, args):
        """A call's element tokens and snapshot ids, the hub's, back to the current runtime's own, in place: the named
        fields anywhere in the arguments (element_token in nested targets and run_steps steps, snapshot_id, since).
        One that isn't the current runtime's, or that the hub never handed out, makes the call refused
        (element_token_stale). In run_script's script only whole ids the hub issued for the current runtime are
        translated; every other string is left alone. Returns (ok, uses_ids)."""
        state = {"ok": True, "used": False}
        gen = self.up_gen

        def back(hsid):
            with self.sid_lock:
                e = self.sid_in.get(hsid)
            if not e or e[0] != gen:
                state["ok"] = False
                return hsid
            state["used"] = True
            return e[1]

        def issued(m):
            with self.sid_lock:
                e = self.sid_in.get(m.group(0))
            if e and e[0] == gen:
                state["used"] = True
                return e[1]
            return m.group(0)

        def walk(v, depth=0):
            if depth > wirelimits.MAX_JSON_DEPTH:
                state["ok"] = False
                return v
            if isinstance(v, dict):
                for k, x in list(v.items()):
                    if k == "element_token" and isinstance(x, str) and x:
                        m = TOKEN_FULL.fullmatch(x)
                        if not m:
                            state["ok"] = False
                        else:
                            v[k] = f"{back(m.group(1))}:{m.group(2)}"
                    elif k in SID_FIELDS and isinstance(x, str) and SID_FULL.fullmatch(x):
                        v[k] = back(x)
                    elif k == "script" and name == "run_script" and isinstance(x, str):
                        v[k] = SID_WORD.sub(issued, x)
                    elif isinstance(x, (dict, list)):
                        walk(x, depth + 1)
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, (dict, list)):
                        walk(x, depth + 1)
            return v
        walk(args)
        return state["ok"], state["used"]


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def untag(hub, call):
    """CALL: the hub's snapshot ids back to this runtime's own; any other refuses the call."""
    name, args = call.name, call.args
    # The hub's element tokens and snapshot ids back to the driver's, for this runtime only: before any guard.
    ok, uses_ids = hub.untag_ids(name, args)
    call.uses_ids = uses_ids
    if not ok:
        return Refusal(TOKEN_STALE, TOKEN_STALE_SC)
    return None


def stale(hub, call):
    """SEND_READ: a read whose ids were checked against an earlier runtime is refused."""
    if hub.up_gen != call.gen0 and call.uses_ids:
        return Refusal(TOKEN_STALE, TOKEN_STALE_SC)
    return None


def tag(hub, a):
    """ANSWER, last: the driver's snapshot ids in the copy that goes, as the hub's own."""
    pend, out = a.pend, a.out
    hub.tag_ids(out, pend.get("gen"))   # the hub's runtime-specific ids, never the driver's (same length)
    return None
