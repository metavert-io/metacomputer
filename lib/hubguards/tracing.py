"""Traces (`metacomputer trace`; lib/traces.py records them): an acting call as it goes to the driver, after every
guard and pacing, with the app of its window, and the reads it needs, into a trace being recorded. Not a guard: it
decides nothing and never raises."""
import json

from hubguards.targets import TOKEN_RE, _int, window_keys

class Tracing:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: tracer."""

    def trace_call(self, name, args, sess):
        """An acting call, as it goes to the driver (after every guard), into the trace being recorded, if any; the app
        of its window so the export keeps only browser steps. Never raises."""
        try:
            if not self.tracer.wants(sess):
                return
            v = window_keys(args) if isinstance(args, dict) else {}
            pid, wid = v.get("pid"), v.get("window_id")
            pid = pid if _int(pid) else self.window_pid.get(wid) if _int(wid) else None
            app = self.app_of.get(pid, "") if pid is not None else (v.get("app") if isinstance(v.get("app"), str) else "")
            tok = args.get("element_token") if isinstance(args, dict) else None
            if not app and isinstance(tok, str):         # a call by element token alone: the app of the read it came from
                m = TOKEN_RE.match(tok)
                snap = self.snapshots.get(m.group(1)) if m else None
                if snap:
                    app = snap[2] or self.app_of.get(snap[0], "")
            self.tracer.call(name, json.loads(json.dumps(args)), sess, app)
        except Exception as e:
            self.note(f"trace skipped a call: {type(e).__name__}", kind="trace failed")
    def trace_result(self, tool, res, sess, args=None):
        try:
            if self.tracer.wants(sess):
                self.tracer.result(tool, res, sess, args)
        except Exception as e:
            self.note(f"trace skipped a result: {type(e).__name__}", kind="trace failed")


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def record_call(hub, call):
    """ACTING, after every guard and pacing: the call as it goes, into a trace being recorded."""
    hub.trace_call(call.name, call.args, call.sess)
    return None


def record_result(hub, r):
    """RESULT: the read, into a trace being recorded."""
    if not r.orphan:
        hub.trace_result(r.tool, r.res, r.sess, r.args)
    return None
