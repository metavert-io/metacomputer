"""The hub's pipeline: at each point, its steps in the order they run (lib/hubguards/__init__.py says what each point
is and what a step may do). An explicit list, so a new guard, or one moved, is a reviewed line; tests/test_hubguards.py
fails when the order changes. The hub's own steps (hub.NAME: lib/mcp_hub.py's step_NAME) are listed too."""
from hubguards import HubStep as hub

# Every tools/call, before it's sent. The first refusal ends it: nothing is sent.
CALL = (
    hub("sitting"),             # the owner's sitting (a guest's approval at their terminal): no call reaches the computer
    hub("normalise"),           # the call as the driver reads it (lib/batch_steps.py): every guard reads that
    hub("bounded_ended"),       # a bounded session that ended: reconnect
    hub("status_reads"),        # a status connection only reads
    hub("connect"),             # the driver connection (the runtime the guards check the call against)
    hub("untag"),               # the hub's snapshot ids back to this runtime's own; any other is refused
    hub("claim"),               # one controller: checked and claimed as one step under the owners lock
    hub("session"),             # the driver session it runs in
)

# Acting calls only, after CALL.
ACTING = (
    hub("bounded_launch"),      # bounded mode: an app launched by its path (its note first)
    hub("coordinate"),          # the coordinate guard: pixels aimed from a screenshot whose windows changed
    hub("bot_check"),           # a window that showed a human check
    hub("chrome_guard"),        # the Chrome guard: foreground input, set_value and run_script refused, the input reset
    hub("foreground_only"),     # a computer without background input
    hub("pacing"),              # human pacing, after every guard: only delays and pointer moves
    hub("trace"),               # the call as it goes, into a trace being recorded
    hub("acted"),               # an acting call passed: a window list read before it may be stale
)

# Every call, after ACTING.
EVERY = (
    hub("secret_screens"),      # no screenshot or recording of a window showing a secret
    hub("layout"),              # a screenshot's window layout, asked for right before it goes
    hub("hidden_text"),         # a read asks for its element list too
)

# Acting calls, under the dispatch lock (a handoff opened meanwhile refuses) and the send gate, right before the send.
SEND = (
    hub("claim_again"),         # one controller, again: the guards above can wait
    hub("before_send"),         # an input reset since the devices were used: a fresh driver first, or refused
)

# Reads, under the send gate, right before the send.
SEND_READ = (
    hub("stale_ids"),           # a reconnect since the call's ids were checked: refused
)

# Every message from the driver, before anything else sees it.
MESSAGE = (
    hub("card_mask"),           # card details first (a message the check can't finish isn't passed on)
    hub("secret_mask"),         # then keys a site makes, as handles (likewise); a recording stops
)

# A call's answer, as the hub learns from it (under the settle lock; also when its client has gone).
RESULT = (
    hub("bounded_result"),      # bounded mode's refusals and the session's end
    hub("learn"),               # apps, windows and whose element tokens a read handed out
    hub("mpx"),                 # the driver's virtual-device route was used
    hub("sessions"),            # recordings and browsers the driver holds
    hub("layout_notes"),        # a screenshot's layout, for the coordinate guard
    hub("hidden_marks"),        # hidden page text marked (the VM's own words, before the hub's notes)
    hub("bot_marks"),           # a human check on screen: the note, the mark
    hub("trace_result"),        # the read, into a trace being recorded
    hub("call_note"),           # the notes the guards put on the call, in front
    hub("approvals"),           # the owner's approvals of a guest (the driver's own refusal codes)
    hub("health"),              # health_report's note
)

# A call's answer on its way to its client (not when its client has gone).
ANSWER = (
    hub("retry"),               # a read the driver's permission gate refused: called once more instead
    hub("card_note"),           # the card masks' note
    hub("secret_notes"),        # the secret masks' notes (a screenshot taken out, the recording stopped, the handles)
    hub("tag_ids"),             # the driver's snapshot ids as the hub's own
)

# The hub's own text with the VM's words in it (the relay's closing reason).
TEXT = (
    hub("card_text"),
    hub("secret_text"),
)

POINTS = ("CALL", "ACTING", "EVERY", "SEND", "SEND_READ", "MESSAGE", "RESULT", "ANSWER", "TEXT")
