"""The hub's pipeline: at each point, its steps in the order they run (lib/hubguards/__init__.py says what each point
is and what a step may do), and the guards' parts the hub is made of. An explicit list, so a new guard, or one moved,
is a reviewed line; tests/test_hubguards.py fails when the order changes. The hub's own steps (hub.NAME:
lib/mcp_hub.py's step_NAME) are listed too, so each point's whole order is here."""
from hubguards import HubStep as hub
from hubguards import (bounded, capture_requests, cards, chrome_guard, controller, coordinate, devices,
                       hidden_marks, human_checks, human_pacing, key_guard, replay, runtime_ids, site_secrets, targets,
                       tracing)

# The guards' parts of the hub (lib/mcp_hub.py: class Hub(*PARTS)): their methods, self being the hub.
PARTS = (
    targets.Targets,
    controller.Controller,
    runtime_ids.RuntimeIds,
    bounded.Bounded,
    coordinate.Coordinate,
    key_guard.KeyGuard,
    human_checks.HumanChecks,
    chrome_guard.ChromeGuard,
    devices.Devices,
    human_pacing.Pacing,
    tracing.Tracing,
    hidden_marks.HiddenMarks,
    cards.Cards,
    site_secrets.SiteSecrets,
    capture_requests.CaptureRequests,
    replay.Replay,
)

# Every tools/call, before it's sent. The first refusal ends it: nothing is sent.
CALL = (
    controller.sitting,             # the owner's sitting (a guest's approval at their terminal): no call reaches it
    hub("normalise"),               # the call as the driver reads it (lib/batch_steps.py): every guard reads that
    bounded.ended,                  # a bounded session that ended: reconnect
    controller.status_reads,        # a status connection only reads
    hub("connect"),                 # the driver connection (the runtime the guards check the call against)
    runtime_ids.untag,              # the hub's snapshot ids back to this runtime's own; any other is refused
    controller.one_controller,      # one controller: checked and claimed as one step under the owners lock
    hub("session"),                 # the driver session it runs in
)

# Acting calls only, after CALL.
ACTING = (
    bounded.launch,                 # bounded mode: an app launched by its path (its note first)
    # The replay guard first of the guards a read of the window satisfies: a read ends its mark, the coordinate guard's
    # stale layout, the key guard's changed window and (a whole read) the bot check, so only the first refusal is ever
    # seen, and its words (check whether the earlier call took effect) are the ones the others' read would lose.
    replay.gate,                    # the same call again after an uncertain outcome, with no read of its window since
    coordinate.check,               # the coordinate guard: pixels aimed from a screenshot whose windows changed
    key_guard.check,                # the key guard: keys to the focus of a window that changed since its read
    human_checks.gate,              # a window that showed a human check
    chrome_guard.check,             # the Chrome guard: foreground input, set_value and run_script refused, input reset
    devices.foreground,             # a computer without background input
    human_pacing.pace_call,         # human pacing, after every guard: only delays and pointer moves
    tracing.record_call,            # the call as it goes, into a trace being recorded
    key_guard.acted,                # an acting call passed: counted, with the window it only sends keys to
    coordinate.acted,               # an acting call passed: a window list read before it may be stale
)

# Every call, after ACTING.
EVERY = (
    site_secrets.screens,           # no screenshot or recording of a window showing a secret
    coordinate.ask_layout,          # a screenshot's window layout, asked for right before it goes
    key_guard.ask_record,           # a window read's window list (the screenshot's, when there is one)
    hidden_marks.prepare,           # a read asks for its element list too
)

# Acting calls, under the dispatch lock (a handoff opened meanwhile refuses) and the send gate, right before the send.
SEND = (
    controller.sitting,             # the owner's sitting, again: one can begin while the guards run
    controller.one_controller_again,   # one controller, again: the guards above can wait
    devices.renew,                  # an input reset since the devices were used: a fresh driver first, or refused
    replay.inflight,                # a covered call's marker, for a hub that starts while it's in flight (last: it's sent)
)

# Reads, under the send gate, right before the send.
SEND_READ = (
    controller.sitting,             # the owner's sitting, again
    runtime_ids.stale,              # a reconnect since the call's ids were checked: refused
)

# Every message from the driver, before anything else sees it.
MESSAGE = (
    cards.mask,                     # card details first (a message the check can't finish isn't passed on)
    site_secrets.mask,              # then keys a site makes, as handles (likewise); a recording stops
)

# A call's answer, as the hub learns from it (under the settle lock; also when its client has gone).
RESULT = (
    human_checks.look,              # the bot check's look at a window read as the VM sent it, before a step reshapes it
    bounded.result,                 # bounded mode's refusals and the session's end
    targets.learn,                  # apps, windows and whose element tokens a read handed out
    chrome_guard.devices_used,      # the driver's virtual-device route was used
    hub("sessions"),                # recordings and browsers the driver holds
    coordinate.keep_layout,         # a screenshot's layout, for the coordinate guard
    key_guard.keep_record,          # a window read's state, for the key guard (a batch observation's list asked now)
    hidden_marks.mark,              # hidden page text marked (the VM's own words, before the hub's notes)
    human_checks.mark,              # a human check on screen: the note, the mark
    replay.settle,                  # reads mark their windows read; an uncertain outcome is marked, with its note
    tracing.record_result,          # the read, into a trace being recorded
    hub("call_note"),               # the notes the guards put on the call, in front
    hub("approvals"),               # the owner's approvals of a guest (the driver's own refusal codes)
    hub("health"),                  # health_report's note
)

# A call's answer on its way to its client (not when its client has gone).
ANSWER = (
    hub("retry"),                   # a read the driver's permission gate refused: called once more instead
    cards.note,                     # the card masks' note
    site_secrets.notes,             # the secret masks' notes (a screenshot out, the recording stopped, the handles)
    runtime_ids.tag,                # the driver's snapshot ids as the hub's own
)

# The hub's own text with the VM's words in it (the relay's closing reason).
TEXT = (
    cards.mask_text,
    site_secrets.mask_text,
)

POINTS = ("CALL", "ACTING", "EVERY", "SEND", "SEND_READ", "MESSAGE", "RESULT", "ANSWER", "TEXT")
