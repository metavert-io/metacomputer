"""The hub's guards as a pipeline (lib/mcp_hub.py runs it; SECURITY.md "The hub and its guards").

The hub keeps the transport, its clients, the driver sessions and the dispatch. At a few fixed points of the dispatch it
runs the steps registry.py lists for that point, in that order, each a callable step(hub, ctx); the hub's own steps are
in those lists too (HubStep, a method of the hub's), so the whole order is in one place, and tests/test_hubguards.py
fails when it changes.

    CALL       every tools/call, before it's sent: the owner's sitting, the call as the driver reads it, a bounded
               session that ended, a status connection, the connection, the hub's snapshot ids, one controller, the
               driver session
    ACTING     acting calls only (a tool not in READ_ONLY), after CALL: the guards that read where the input goes, and
               the replay of an uncertain outcome
    EVERY      every call, after ACTING: what a screenshot or a read needs before it goes
    SEND       acting calls, right before the send: under the dispatch lock (owners.acting: a handoff that opened
               meanwhile refuses the call) and the hub's send gate, in the same critical section as the send
    SEND_READ  reads, right before the send, under the send gate
    MESSAGE    every message from the driver, before anything else sees it (the hub's own reads, the guards, traces,
               notes, events and every client): the card masks first, the secret masks second
    RESULT     a call's answer, as the hub learns from it, under the settle lock (also for a call whose client is gone;
               each step on its own: one that raises doesn't keep the later ones from running, run_each)
    ANSWER     a call's answer on its way to its client: held for a retry, the masks' notes, the hub's own ids
    TEXT       the hub's own text that carries the VM's words (the relay's closing reason): masked as results are

There's no point per step of a run_steps batch: each guard walks a batch's steps itself, in turn (the coordinate guard
over all of them, then the bot check, then the Chrome guard), as it always has, so which refusal a batch gets stays the
same. The model of which window a step runs in is shared code (targets.py), read by every guard that needs it.

At CALL, ACTING, EVERY, SEND and SEND_READ a step returns None to go on, a Refusal (the call is answered with it and
nothing is sent), or DONE (it answered the call itself). It may change the call's arguments in place (what the driver
gets) and add a note (Call.notes: they go in front of the answer, in the order they were added). At MESSAGE and ANSWER a
step returns DONE to end the message there (dropped, or held); at RESULT, TEXT and the others it returns None. A step
that raises takes the call with it: the hub answers it with an error and sends nothing, as before (a guard fails
closed). At RESULT a step that raises is logged (its name and the exception's type) and the next one runs; a check
there (hidden page text, the bot check, the virtual-device route: fails_closed) has its own failure step, which says
on the answer that it wasn't checked (or, for the devices, counts them as used), and when that fails too the answer is
withheld (Result.withhold). Each guard is one module here: its part of the hub (a class the Hub is made of:
registry.PARTS), the steps it plugs in, its constants and its words. Adding one: its module, and its line at each point
it plugs into.

Works under any python3 (macOS's 3.9 included)."""
import hashlib
import os
import re
import time

import owners

MCOMP_CLI = os.path.join(owners.LAB, "bin", "metacomputer")   # the command the hub runs
CLI = owners.cli()                                            # how the hub's words name it


def clean(s, n=60):
    """Text from the VM (window titles, app names) for a message: no control characters, short."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]", "", str(s or ""))[:n]


TITLE_KEEP = 4096                   # a window title's first characters are what its digests cover
TITLE_MARKS = "*●• \t"              # a document's modified marker at either end of a title (and the space beside it)
TITLE_MARK_WORDS = re.compile(r"\(modified\)|\[modified\]", re.I)   # anywhere in a title, any case
TITLE_MARK_TAIL = re.compile(r" - modified\Z", re.I)


def unmarked(title):
    """A window title without its markers: a document's modified marker (a leading or trailing *, ● or •, "(modified)"
    or "[modified]" anywhere, a trailing " - modified") and a page's leading count of new items ("(3) ", "(99+) ");
    runs of white space as one space. Plain string steps, no backtracking: the title is the VM's."""
    s = title[:TITLE_KEEP].lstrip()
    if s.startswith("("):
        end = s.find(")", 1, 12)
        n = s[1:end].rstrip("+") if end > 1 else ""
        if n and all("0" <= c <= "9" for c in n):   # ASCII digits only
            s = s[end + 1:]
    # Matched on the title itself (case-insensitively), never on a lowered copy: lowering can change a string's length
    # ("İ" is two characters lowered), and indices taken from the copy would cut the title in the wrong place.
    s = TITLE_MARK_WORDS.sub(" ", s).strip(TITLE_MARKS)
    m = TITLE_MARK_TAIL.search(s)
    if m:
        s = s[:m.start()].strip(TITLE_MARKS)
    return " ".join(s.split())


def title_digests(title):
    """A window title as the guards keep it (the key guard compares them): a digest of it and one of it unmarked,
    never the text. (None, None) when there's no title."""
    if not isinstance(title, str):
        return (None, None)
    t = title[:TITLE_KEEP]
    return (hashlib.blake2b(t.encode("utf-8", "replace"), digest_size=8).digest(),
            hashlib.blake2b(unmarked(t).encode("utf-8", "replace"), digest_size=8).digest())


class Refusal:
    """A step's answer to a call that isn't passed on: its text, and the structured fields beside it (the text goes in
    both). log: the action log hears of it too (the hub's refusals); without, only the client does. after: run once the
    client has its answer (an event)."""

    def __init__(self, text, structured=None, log=True, after=None):
        self.text, self.structured, self.log, self.after = text, structured, log, after


DONE = object()     # a step that answered the call itself (or ended the message): nothing more runs

# The answer that goes when the hub's checks of a result couldn't run or say so (Result.withhold): none of the VM's
# words.
WITHHELD = ("metacomputer hub: the hub couldn't check this result, so it isn't passed on (nothing of it is shown). "
            "The call itself was sent and may have acted: read the window again to see where things stand.")
# The answer that goes when the driver connection a call went out on was replaced (a reconnect) before its answer
# came: none of the VM's words (mcp_hub stale_reply).
STALE = ("metacomputer hub: the connection to the virtual computer was replaced while this call ran, so its answer was "
         "withheld (nothing of it is shown). The call itself was sent and may have acted: read the window again to see "
         "where things stand.")
# The answer that goes when the driver's answer to a call was malformed (answer_ok): none of the VM's words.
MALFORMED = ("metacomputer hub: the virtual computer's answer to this call was malformed (not one result or one error, as "
             "an object, or its structured part isn't one), so the hub passed none of it on. The call itself was sent and "
             "may have acted: read the window again to see where things stand.")


def answer_ok(msg):
    """The driver's answer to a request (a message with an id and no method) holds one result or one error (JSON-RPC), an
    object (every MCP result is one), and no params; a result's structured part, when it has one, is an object too (MCP):
    the hub's steps and its own requests read it as one. One that doesn't is passed on to no one: its call's client gets
    MALFORMED (withheld_answer), the hub's own request a failure (malformed_error), and the action log says that it was
    (mcp_relay)."""
    body = msg.get("result", msg.get("error"))
    return (("result" in msg) != ("error" in msg) and isinstance(body, dict) and "params" not in msg
            and isinstance(body.get("structuredContent"), (dict, type(None))))


def withheld_answer(rid, text=WITHHELD):
    """The answer that goes to a client when its call's result is withheld or was malformed: made fresh, the call's
    id (the client's own) and the hub's words as an error result; nothing of the driver's message (its result, an
    error beside it, any other field)."""
    return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": text}], "isError": True}}


def malformed_error(mid):
    """What the hub's own request gets for a malformed answer: a failure in the hub's words."""
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": "the virtual computer's answer was "
                                                                               "malformed"}}


class Call:
    """A tools/call as the pipeline carries it. args is the dict the driver gets (steps change it in place); notes go
    in front of its answer, joined by "; ", in the order steps added them."""

    def __init__(self, client, msg, retried=False):
        self.client, self.msg, self.retried = client, msg, retried
        self.t0 = time.time()        # when it arrived (a window list read before it is older than the call)
        self.params = self.name = self.args = None
        self.retry_msg = None        # the call as the client sent it, for one retry (the hub's permissions retry)
        self.acting = False          # a tool not in READ_ONLY (set once the call is normalised)
        self.gen0 = None             # the driver runtime the guards checked it against
        self.uses_ids = False        # it names the hub's snapshot ids (element tokens)
        self.sess = None             # the driver session it runs in
        self.notes = []
        self.pre = None              # called with the request's id right before it's sent (a screenshot's layout)
        self.hidden_text = None      # what the hidden-text check takes out of the answer again
        self.replay = None           # its covered acts (replay.gate): marked when its outcome is uncertain
        self.replay_marker = None    # its restart marker (replay.inflight), removed when it ends
        self.step_origin = None      # human pacing's: for each batch step sent, the caller's step it came from

    def note(self, text):
        if text:
            self.notes.append(text)

    def joined_notes(self):
        return "; ".join(self.notes) if self.notes else None


class Message:
    """A message from the driver at MESSAGE: msg may be replaced (an answer whose check failed becomes an error); what
    the masks found, for their notes at ANSWER."""

    def __init__(self, msg):
        self.msg = msg
        self.method, self.mid = msg.get("method"), msg.get("id")
        self.card_n = 0                          # card details hidden
        # secrets as handles; a window newly showing one; screenshots taken out
        self.sec_n, self.sec_new, self.shots = 0, False, 0
        self.rec_stopped = False                 # the driver's recording stopped for a secret


class Result:
    """A call's answer at RESULT: its pending request, the message, the result (a dict), the layout asked for at its
    screenshot. sc, its structured part, is read once, when a step first asks for it (after the bounded driver's
    step, as before)."""

    def __init__(self, pend, msg, res, rec):
        self.pend, self.msg, self.res, self.rec = pend, msg, res, rec
        self.tool, self.client = pend.get("tool"), pend["client"]
        self.sess, self.args = pend.get("session"), pend.get("args") or {}
        self._sc = None
        # The bot check's look at a window read before any step reshaped it (human_checks.look): (kind, checked,
        # matches), and the check's widget rows in a whole tree (botcheck.widget_rows).
        self.bot_scan = None
        self.bot_rows = None
        self.layout = None           # the window layout the coordinate guard kept from this answer (keep_layout)
        # The checks (their steps' names) whose decision is on the answer and in the hub's state: one that raises after
        # that (its log line, its event) is logged, and its failure step doesn't run (run_each).
        self.decided = set()
        self.withheld = False        # withhold() ran: the client gets a fresh answer in the hub's words only

    @property
    def orphan(self):
        """Its client has gone (read each time: a client can go while the answer is being looked at)."""
        return bool(self.pend.get("orphan"))

    @property
    def sc(self):
        if self._sc is None:
            res = self.res
            self._sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
        return self._sc

    def withhold(self):
        """The answer's words out and the hub's own in, as an error (WITHHELD): a check that has to pass, or say that it
        didn't, could do neither. The answer that goes is made fresh (withheld_answer): nothing of the driver's
        message beside its result goes either."""
        withhold(self.res)
        self.withheld = True


def withhold(res):
    """A result (a dict, in place) emptied of the VM's words: only the hub's WITHHELD note, as an error."""
    res.clear()
    res.update({"content": [{"type": "text", "text": WITHHELD}], "isError": True})


class Answer:
    """A call's answer at ANSWER, on its way to its client: msg as the driver sent it (masked), out the copy that goes
    (its id the client's), m the MESSAGE point's findings."""

    def __init__(self, pend, msg, m):
        self.pend, self.msg, self.m = pend, msg, m
        self.out = dict(msg)
        self.out["id"] = pend["id"]


class Text:
    """The hub's own text with the VM's words in it, at TEXT: each step masks text in place."""

    def __init__(self, text):
        self.text = text


class HubStep:
    """A step of the hub's own (lib/mcp_hub.py: its method step_<name>), listed among the guards so the whole order of a
    point is in the registry."""

    def __init__(self, name):
        self.name = name

    def __call__(self, hub, ctx):
        return getattr(hub, "step_" + self.name)(ctx)

    def __repr__(self):
        return f"hub.{self.name}"


def run(steps, hub, ctx):
    """The steps of one point, in order, until one returns something (a Refusal or DONE): that, else None."""
    for step in steps:
        out = step(hub, ctx)
        if out is not None:
            return out
    return None


def fails_closed(on_failure):
    """A RESULT step that is a check: on_failure(hub, r) runs in its place when it raises (run_each), and says on the
    answer that it wasn't checked. A check that has put its decision on the answer adds its name to r.decided before
    anything else it does (a log line, an event): a failure after that is only logged, so the answer never carries both
    the check's word and a note saying it wasn't checked."""
    def mark(step):
        step.on_failure = on_failure
        return step
    return mark


def run_each(steps, hub, r):
    """RESULT: every step, each on its own. One that raises is logged by its name and the exception's type only (never
    its text, which can hold the VM's words), and the next one runs. A check's own failure step (fails_closed) runs in
    its place, unless the check had made its decision (r.decided); when that raises too, the answer is withheld
    (Result.withhold)."""
    for step in steps:
        try:
            step(hub, r)
        except Exception as e:
            decided = name_of(step) in r.decided
            hub.note(f"{name_of(step)} failed ({type(e).__name__})" + (" after its check was made" if decided else "")
                     + "; the steps after it still run", kind="result step failed")
            failed = getattr(step, "on_failure", None)
            if failed is None or decided:
                continue
            try:
                failed(hub, r)
            except Exception as e2:
                hub.note(f"{name_of(step)}: saying it wasn't checked failed too ({type(e2).__name__}): the answer is "
                         "withheld", kind="result step failed")
                r.withhold()


def name_of(step):
    """A step's name in the registry's terms ("coordinate.check", "hub.normalise"), for the order test and the docs."""
    if isinstance(step, HubStep):
        return repr(step)
    mod = getattr(step, "__module__", "") or ""
    return mod.rsplit(".", 1)[-1] + "." + getattr(step, "__name__", "?")
