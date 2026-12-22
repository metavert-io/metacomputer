"""How long each part of ending a driver connection, and the hub, may take: every such wait in one place.

An outer wait that ends with a kill must outlast every inner wait it covers, or the kill cuts the inner work short
(an action log left unsigned, a process group left running). RELATIONS says which outer wait covers which inner
ones; tests/test_secret_capture.py fix27_checks holds each outer wait above the sum of its inner ones plus
BUDGET_MARGIN_S, so a later change to one number can't make them disagree. These are bounds, not delays: each wait
ends as soon as what it waits for is done, so a normal stop is quick (the relay's signature: 5-8 ms on a Mac).

Read by lib/mcp_hub.py (the hub), lib/mcp_relay.py (the action log's relay), lib/actionlog.py (its signatures) and
lib/owners.py (the dispatch lock). Works under any python3."""

BUDGET_MARGIN_S = 1.0

# The hub (lib/mcp_hub.py).
HUB_STOP_S = 40.0               # `hub stop`: after SIGTERM, the hub's time to shut down before SIGKILL (stop_hub)
HUB_ACCEPT_TICK_S = 0.5         # its accept loop looks for a stop this often
SHUTDOWN_WRITE_WAIT_S = 1.0     # shutdown: a write under way gets this long; a stuck one's connection is just ended
HUB_SHUTDOWN_EVENTS_S = 2.0     # shutdown: its events' last flush
TRANSPORT_GRACE_S = 30.0        # after SIGTERM to a connection's process group, its time to exit before SIGKILL
TRANSPORT_REAP_S = 5.0          # after that SIGKILL, the wait to reap the group's leader
WRITE_TIMEOUT_S = 30            # a message the driver (hub) or the VM (relay) doesn't take in this long ends the line;
                                # in no kill's budget: the relay's write gives up on a stop, shutdown's doesn't wait it
RELAY_FINISH_S = 25.0           # a connection the hub is done with: its own time to finish once its input closes,
                                # before SIGTERM (_end_connection)

# Waits the action log's relay (lib/mcp_relay.py) may be in when it's told to stop (SIGTERM or SIGHUP).
SIGN_TIMEOUT_S = 10.0           # one signature (ssh-keygen -Y sign; a hardware key may wait for a touch)
DISPATCH_WAIT_S = 10.0          # the dispatch lock, before an acting call goes (lib/owners.py: a handoff being opened)
RELAY_STEP_S = max(SIGN_TIMEOUT_S, DISPATCH_WAIT_S)    # the step under way when the signal comes: one or the other
# Then, told to stop, it ends its driver and finishes; it makes no periodic signature from then on, only the last.
RELAY_POLL_S = 0.2              # its step while it waits for its driver
RELAY_DRIVER_TERM_S = 1.0       # its driver's time after terminate, before kill
RELAY_DRIVER_KILL_S = 0.5       # after kill, before the relay goes on without it
RELAY_JOIN_S = 0.5              # its reader thread's join
EVENTS_FLUSH_S = 2.0            # its events' last flush

# (outer wait's name, its seconds, ((inner wait's name, seconds), ...)): each outer wait must exceed the sum of its
# inner ones by BUDGET_MARGIN_S.
RELATIONS = (
    ("TRANSPORT_GRACE_S", TRANSPORT_GRACE_S, (
        # SIGTERM to the relay's group, SIGKILL after the grace: in it the relay ends the step under way, stops its
        # driver, joins its reader, makes its last signature and flushes its events.
        ("RELAY_STEP_S", RELAY_STEP_S), ("RELAY_POLL_S", RELAY_POLL_S), ("RELAY_DRIVER_TERM_S", RELAY_DRIVER_TERM_S),
        ("RELAY_POLL_S", RELAY_POLL_S), ("RELAY_DRIVER_KILL_S", RELAY_DRIVER_KILL_S), ("RELAY_JOIN_S", RELAY_JOIN_S),
        ("SIGN_TIMEOUT_S", SIGN_TIMEOUT_S), ("EVENTS_FLUSH_S", EVENTS_FLUSH_S))),
    ("HUB_STOP_S", HUB_STOP_S, (
        # `hub stop`: SIGTERM to the hub, SIGKILL after HUB_STOP_S. The hub sees the stop at its accept loop's next
        # tick; shutdown gives a write under way its short wait, then ends every connection at once (each in its
        # grace, then the reap) and flushes its events.
        ("HUB_ACCEPT_TICK_S", HUB_ACCEPT_TICK_S), ("SHUTDOWN_WRITE_WAIT_S", SHUTDOWN_WRITE_WAIT_S),
        ("TRANSPORT_GRACE_S", TRANSPORT_GRACE_S), ("TRANSPORT_REAP_S", TRANSPORT_REAP_S),
        ("HUB_SHUTDOWN_EVENTS_S", HUB_SHUTDOWN_EVENTS_S))),
    ("RELAY_FINISH_S", RELAY_FINISH_S, (
        # a connection the hub is done with finishes by itself before any signal (its driver ends with its input):
        # the step under way, the relay's join, its last signature, its events.
        ("RELAY_STEP_S", RELAY_STEP_S), ("RELAY_JOIN_S", RELAY_JOIN_S), ("SIGN_TIMEOUT_S", SIGN_TIMEOUT_S),
        ("EVENTS_FLUSH_S", EVENTS_FLUSH_S))),
)


def shortfalls(relations=RELATIONS, margin=BUDGET_MARGIN_S):
    """[(outer name, its seconds, the inner sum plus the margin)] for each outer wait that doesn't cover its inner
    ones: empty when every budget holds."""
    out = []
    for name, outer, inner in relations:
        need = round(sum(s for _n, s in inner) + margin, 3)
        if outer < need:
            out.append((name, outer, need))
    return out
