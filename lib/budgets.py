"""How long each part of ending a driver connection, and the hub, may take: every such wait in one place.

An outer wait that ends with a kill must outlast every inner wait it covers, or the kill cuts the inner work short
(an action log left unsigned, a process group left running). RELATIONS says which outer wait covers which inner
ones; tests/test_secret_capture.py fix27_checks holds each outer wait above the sum of its inner ones plus
BUDGET_MARGIN_S, so a later change to one number can't make them disagree. STOP_PATH (below) names every call on the
way from a stop to the exit that can wait, and what bounds it; fix28_checks fails on one it doesn't name. These are
bounds, not delays: each wait ends as soon as what it waits for is done, so a normal stop is quick (the relay's
signature: 5-8 ms on a Mac).

Read by lib/mcp_hub.py (the hub), lib/mcp_relay.py (the action log's relay), lib/actionlog.py (its signatures),
lib/owners.py (the dispatch lock, the sitting's check) and the tests. Works under any python3."""

BUDGET_MARGIN_S = 1.0

# The hub (lib/mcp_hub.py).
HUB_STOP_S = 40.0               # `hub stop`: after SIGTERM, the hub's time to shut down before SIGKILL (stop_hub)
HUB_ACCEPT_TICK_S = 0.5         # its accept loop looks for a stop this often (and the idle keeper for its own stops)
SHUTDOWN_WRITE_WAIT_S = 1.0     # shutdown: a write under way gets this long; a stuck one's connection is just ended
HUB_SHUTDOWN_EVENTS_S = 2.0     # shutdown: its events' last flush, all of it (events.flush_async's limit)
TRANSPORT_GRACE_S = 30.0        # after SIGTERM to a connection's process group, its time to exit before SIGKILL
TRANSPORT_REAP_S = 5.0          # after that SIGKILL, the wait to reap the group's leader
WRITE_TIMEOUT_S = 30            # a message the driver (hub) or the VM (relay) doesn't take in this long ends the line;
                                # in no kill's budget: the relay's write gives up on a stop, shutdown's doesn't wait it
RELAY_FINISH_S = 25.0           # a connection the hub is done with: its own time to finish once its input closes,
                                # before SIGTERM (_end_connection)

# Waits the action log's relay (lib/mcp_relay.py) may be in when it's told to stop (SIGTERM or SIGHUP).
SIGN_TIMEOUT_S = 10.0           # one signature (ssh-keygen -Y sign; a hardware key may wait for a touch)
DISPATCH_WAIT_S = 10.0          # the dispatch lock, before an acting call goes (lib/owners.py: a handoff being opened)
PROC_CHECK_S = 5.0              # the owner's sitting check: `ps` for its process's start (owners.proc_lstart)
RELAY_STEP_S = max(SIGN_TIMEOUT_S, DISPATCH_WAIT_S, PROC_CHECK_S)   # the step under way when a stop comes: one of them
# Then, told to stop, it ends its driver and finishes; it makes no periodic signature from then on, only the last.
RELAY_POLL_S = 0.2              # its step while it waits for its driver
RELAY_DRIVER_TERM_S = 1.0       # its driver's time after terminate, before kill
RELAY_DRIVER_KILL_S = 0.5       # after kill, before the relay goes on without it
RELAY_JOIN_S = 0.5              # its reader thread's join
EVENTS_FLUSH_S = 2.0            # its events' last flush, all of it (events.flush_async's limit)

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

# The stop path: every call that can wait between a stop (a TERM or HUP; the end of the relay's input; `hub stop`)
# and the exit, in the relay's main thread and its reader thread, the action log, the events' last flush, the owners'
# checks, the hub's accept loop, its shutdown and a connection's end. How each is bounded once the stop is noted:
#   woken    returns as soon as a stop is noted (it watches a wake pipe, or the flags, as it waits)
#   skipped  not reached once a stop is noted
#   bounded  ends within the budget named, which RELATIONS covers
#   off      not on the stop path: nothing on it waits for this
#   no wait  doesn't wait (a signal sent, a close, a small file read or write, CPU only)
# Each call is spelled as the code calls it, by file and function (nested ones as outer.inner). fix28_checks scans
# those functions and fails on a call that can wait which isn't named here, and on an entry the code no longer has.
_R, _A, _E, _O, _H = "lib/mcp_relay.py:", "lib/actionlog.py:", "lib/events.py:", "lib/owners.py:", "lib/mcp_hub.py:"
STOP_PATH = (
    # the relay's main thread: its loop, then the teardown; the step under way when a stop comes is RELAY_STEP_S
    (_R + "main", "subprocess.Popen", "no wait", "starts the driver, before the handlers are set"),
    (_R + "main", "os.close", "no wait", "the dead pipe's read end, at start"),
    (_R + "main", "inp.readline", "woken", "the wake pipe"),
    (_R + "main", "log.event", "bounded", "RELAY_STEP_S: the log's lock, a signature under way; none starts after"),
    (_R + "main", "log.refused", "bounded", "RELAY_STEP_S: as log.event"),
    (_R + "main", "log.call", "bounded", "RELAY_STEP_S: as log.event; ending is checked right after"),
    (_R + "main", "log.result", "bounded", "RELAY_STEP_S: as log.event"),
    (_R + "main", "owners.open_sitting", "bounded", "RELAY_STEP_S: its ps (PROC_CHECK_S); ending is checked after"),
    (_R + "main", "owners.open_handoff", "no wait", "reads the handoff's record"),
    (_R + "main", "owners.acting", "skipped", "RELAY_STEP_S if under way (DISPATCH_WAIT_S); not entered once ending"),
    (_R + "main", "with owners.acting()", "skipped", "as owners.acting"),
    (_R + "main", "with plock", "no wait", "held only around the pending table's updates"),
    (_R + "main", "to_vm", "woken", "to_vm"),
    (_R + "main", "to_client", "woken", "to_client"),
    (_R + "main", "refuse", "woken", "to_client"),
    (_R + "main", "not_sent", "bounded", "RELAY_STEP_S: its record"),
    (_R + "main", "proc.stdin.close", "no wait", "closes a pipe"),
    (_R + "main", "proc.terminate", "no wait", "a signal"),
    (_R + "main", "proc.kill", "no wait", "a signal"),
    (_R + "main", "proc.wait", "bounded", "RELAY_POLL_S, RELAY_DRIVER_TERM_S, RELAY_DRIVER_KILL_S after a stop; at the "
     "input's end, the driver's own end, then the hub's RELAY_FINISH_S and SIGTERM"),
    (_R + "main", "t.join", "bounded", "RELAY_JOIN_S"),
    (_R + "main", "finish", "bounded", "SIGN_TIMEOUT_S, EVENTS_FLUSH_S: once, here only"),
    (_R + "main.wake", "os.write", "no wait", "a non-blocking pipe"),
    (_R + "main.to_vm", "select.select", "woken", "the wake pipe; else WRITE_TIMEOUT_S, before any stop"),
    (_R + "main.to_vm", "os.write", "no wait", "non-blocking; after the handler ran, `up` is a dead pipe"),
    (_R + "main.to_vm", "wake", "no wait", "main.wake"),
    (_R + "main.to_vm", "proc.kill", "no wait", "a signal"),
    (_R + "main.to_client", "olock.acquire", "woken", "a stop looked at every 0.05 s; else WRITE_TIMEOUT_S"),
    (_R + "main.to_client", "select.select", "woken", "the halt pipe; else WRITE_TIMEOUT_S"),
    (_R + "main.to_client", "os.write", "no wait", "non-blocking (a terminal or a file, when run by hand: plain)"),
    (_R + "main.refuse", "to_client", "woken", "to_client"),
    (_R + "main.finish", "with plock", "no wait", "the reader holds it only around its updates"),
    (_R + "main.finish", "log.result", "bounded", "RELAY_STEP_S: the log's lock; no periodic signature (finishing)"),
    (_R + "main.finish", "log.close", "bounded", "SIGN_TIMEOUT_S: the last signature"),
    (_R + "main.finish", "events.flush_async", "bounded", "EVENTS_FLUSH_S: its limit"),
    (_R + "main.not_sent", "with plock", "no wait", "as main.finish"),
    (_R + "main.not_sent", "log.result", "bounded", "RELAY_STEP_S: as main.finish"),
    (_R + "main.on_signal", "os.dup2", "no wait", "points `up` at the dead pipe"),
    (_R + "main.on_signal", "wake", "no wait", "main.wake"),
    # the relay's reader thread (the VM's side): the main thread waits for it only RELAY_JOIN_S
    (_R + "main.downstream", "proc.stdout.readline", "bounded", "RELAY_JOIN_S: the driver ended by the teardown"),
    (_R + "main.downstream", "with plock", "no wait", "held only around its updates"),
    (_R + "main.downstream", "log.event", "bounded", "RELAY_JOIN_S"),
    (_R + "main.downstream", "log.result", "bounded", "RELAY_JOIN_S"),
    (_R + "main.downstream", "to_client", "woken", "to_client"),
    (_R + "main.downstream", "vm_ended", "no wait", "main.vm_ended"),
    (_R + "main.vm_ended", "proc.kill", "no wait", "a signal"),
    (_R + "main.vm_ended", "to_client", "skipped", "after a signal; else woken (to_client)"),
    (_R + "main.vm_ended", "wake", "no wait", "main.wake"),
    (_R + "LineReader.readline", "select.select", "woken", "the wake pipe"),
    (_R + "LineReader.readline", "os.read", "no wait", "only once select says it's readable"),
    # the action log (lib/actionlog.py)
    (_A + "ActionLog._add", "with self.lock", "bounded", "RELAY_STEP_S: a signature under way"),
    (_A + "ActionLog._add", "self._sign", "skipped", "periodic: not once the log is finishing"),
    (_A + "ActionLog._sign", "subprocess.run", "bounded", "SIGN_TIMEOUT_S"),
    (_A + "ActionLog.close", "with self.lock", "bounded", "RELAY_STEP_S: a signature under way"),
    (_A + "ActionLog.close", "self._sign", "bounded", "SIGN_TIMEOUT_S: the last signature"),
    (_A + "ActionLog.close", "self.f.close", "no wait", "a file"),
    (_A + "ActionLog._tick", "time.sleep", "off", "its own thread (daemon); nothing waits for it"),
    (_A + "ActionLog._tick", "with self.lock", "off", "as time.sleep"),
    (_A + "ActionLog._tick", "self._sign", "skipped", "not once the log is finishing"),
    # the events' last flush (lib/events.py)
    (_E + "flush_async", "time.sleep", "bounded", "its limit (EVENTS_FLUSH_S, HUB_SHUTDOWN_EVENTS_S)"),
    (_E + "flush_async", "_record_item", "bounded", "EVENTS_FLUSH_S, HUB_SHUTDOWN_EVENTS_S: its limit; the event "
     "log's lock only for what's left of it"),
    (_E + "_record_item", "emit_built", "bounded", "EVENTS_FLUSH_S, HUB_SHUTDOWN_EVENTS_S: what's left (lock_wait)"),
    (_E + "emit_built", "config_guard", "skipped", "with a lock_wait (the stop paths)"),
    (_E + "emit_built", "global_lock", "bounded", "EVENTS_FLUSH_S, HUB_SHUTDOWN_EVENTS_S: its lock_wait (10 s "
     "without one: not on the stop paths)"),
    (_E + "emit_built", "with lk", "bounded", "EVENTS_FLUSH_S, HUB_SHUTDOWN_EVENTS_S: as global_lock"),
    # the owners' checks (lib/owners.py)
    (_O + "acting", "dispatch", "bounded", "DISPATCH_WAIT_S"),
    (_O + "acting", "with dispatch(shared=True, timeout=timeout)", "bounded", "DISPATCH_WAIT_S"),
    (_O + "acting", "open_handoff", "no wait", "reads the handoff's record"),
    (_O + "dispatch", "flockwait.take", "bounded", "DISPATCH_WAIT_S: its timeout"),
    (_O + "dispatch", "os.close", "no wait", "releases the lock"),
    (_O + "open_sitting", "with open(p, encoding='utf-8')", "no wait", "a small file"),
    (_O + "open_sitting", "f.read", "no wait", "at most 4 KB"),
    (_O + "open_sitting", "proc_lstart", "bounded", "PROC_CHECK_S"),
    (_O + "proc_lstart", "subprocess.run", "bounded", "PROC_CHECK_S: its timeout"),
    # the hub: its accept loop (the main thread), shutdown, a connection's end
    (_H + "Server.run", "fcntl.flock", "no wait", "at start: LOCK_NB (another hub for this VM: refused)"),
    (_H + "Server.run", "with self.hub.log_lock", "no wait", "at start: hub.log's rotation"),
    (_H + "Server.run", "cardmask.process_start", "no wait", "at start"),
    (_H + "Server.run", "os.write", "no wait", "at start: hub.pid"),
    (_H + "Server.run", "os.close", "no wait", "at start: another hub runs"),
    (_H + "Server.run", "self.hub.note", "no wait", "hub.log"),
    (_H + "Server.run", "s.accept", "bounded", "HUB_ACCEPT_TICK_S: then the loop looks at stopping; nothing else waits"),
    (_H + "Server.run", "conn.close", "no wait", "a socket"),
    (_H + "Server.run", "self.close", "bounded", "Server.close"),
    (_H + "Server.close", "self.hub.note", "no wait", "hub.log"),
    (_H + "Server.close", "self.lsock.close", "no wait", "a socket"),
    (_H + "Server.close", "c.close", "no wait", "shuts a client's socket"),
    (_H + "Server.close", "self.hub.shutdown", "bounded", "Hub.shutdown"),
    (_H + "Server.close", "with self._stop_lock", "no wait", "held only around a gated stop's decision"),
    (_H + "Server.close", "hold.close", "no wait", "releases the dispatch lock"),
    (_H + "Server.close", "os.close", "no wait", "hub.pid"),
    (_H + "Server._idle_keeper", "time.sleep", "off", "its own thread (daemon); it doesn't look once stopping"),
    (_H + "Server._idle_keeper", "self.hub.idle_for", "off", "as time.sleep (a recording's state from the driver)"),
    (_H + "Server._idle_keeper", "self._gated_stop", "off", "as time.sleep (the dispatch lock)"),
    (_H + "Server._idle_keeper", "self.hub.note", "off", "as time.sleep"),
    (_H + "Server._gated_stop", "owners.acting", "off", "only the idle keeper calls it"),
    (_H + "Server._gated_stop", "hold.close", "off", "as owners.acting"),
    (_H + "Server._gated_stop", "self.hub.note", "off", "as owners.acting"),
    (_H + "Server._gated_stop", "self.hub.idle_for", "off", "as owners.acting"),
    (_H + "Server._gated_stop", "with self._stop_lock", "off", "as owners.acting"),
    (_H + "Hub.shutdown", "self.capture.close", "no wait", "the capture's lock: CPU only, a message's masking"),
    (_H + "Hub.shutdown", "self._close_input", "bounded", "SHUTDOWN_WRITE_WAIT_S"),
    (_H + "Hub.shutdown", "self.note", "no wait", "hub.log"),
    (_H + "Hub.shutdown", "t.join", "bounded", "TRANSPORT_GRACE_S, TRANSPORT_REAP_S: every connection at once"),
    (_H + "Hub.shutdown", "self.flush_notes", "no wait", "hub.log"),
    (_H + "Hub.shutdown", "with self.lease_lock", "no wait", "held only around the lease table's updates"),
    (_H + "Hub.shutdown", "owners.drop_claim", "no wait", "removes a file"),
    (_H + "Hub.shutdown", "events.flush_async", "bounded", "HUB_SHUTDOWN_EVENTS_S: its limit"),
    (_H + "Hub._end_transport", "with lock", "bounded", "TRANSPORT_GRACE_S, TRANSPORT_REAP_S: another end of the same "
     "connection, begun no later"),
    (_H + "Hub._end_transport", "self._signal_group", "no wait", "a signal"),
    (_H + "Hub._end_transport", "_wait_exit_unreaped", "bounded", "TRANSPORT_GRACE_S"),
    (_H + "Hub._end_transport", "proc.wait", "bounded", "TRANSPORT_REAP_S"),
    (_H + "Hub._close_input", "lock.acquire", "bounded", "SHUTDOWN_WRITE_WAIT_S at shutdown; else a write's own "
     "WRITE_TIMEOUT_S (a connection's end, its own thread)"),
    (_H + "Hub._close_input", "proc.stdin.close", "no wait", "closes a pipe"),
    (_H + "Hub._end_connection.run", "self._close_input", "bounded", "WRITE_TIMEOUT_S: a write under way's deadline"),
    (_H + "Hub._end_connection.run", "_wait_exit_unreaped", "bounded", "RELAY_FINISH_S"),
    (_H + "Hub._end_connection.run", "self._end_transport", "bounded", "TRANSPORT_GRACE_S, TRANSPORT_REAP_S"),
    (_H + "_wait_exit_unreaped", "os.waitid", "no wait", "WNOHANG: looked at within its timeout"),
    (_H + "_wait_exit_unreaped", "time.sleep", "bounded", "its timeout"),
    (_H + "_wait_exit_unreaped", "kq.control", "bounded", "its timeout"),
    (_H + "_wait_exit_unreaped", "kq.close", "no wait", "a kqueue"),
)
STOP_HOW = ("woken", "skipped", "bounded", "off", "no wait")


def shortfalls(relations=RELATIONS, margin=BUDGET_MARGIN_S):
    """[(outer name, its seconds, the inner sum plus the margin)] for each outer wait that doesn't cover its inner
    ones: empty when every budget holds."""
    out = []
    for name, outer, inner in relations:
        need = round(sum(s for _n, s in inner) + margin, 3)
        if outer < need:
            out.append((name, outer, need))
    return out
