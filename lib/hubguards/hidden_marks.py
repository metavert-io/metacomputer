"""Hidden page text (HIDDEN_TEXT; SECURITY.md "Hidden page text"; lib/hidden_text.py finds it).

Before a window read goes, the driver is asked for its element list too (their frames show hidden rows); when its answer
comes, text a person likely can't see, or that addresses AI agents, is marked for the client (a note in front, a tag
on each row, a structured field under the hub's own name) and the element list is taken out again. It labels, never
removes, blocks or follows; when the check fails the result says so. The event (security.hidden_text) carries counts
and the site's host only."""
import hidden_text
import hub_notes
from hubguards import clean, fails_closed, name_of

class HiddenMarks:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: hidden_on, hidden_events (the events'
    limiter)."""

    def hidden_text_prepare(self, name, args):
        """Before a window read goes up: the driver is asked for its element list too (their frames show hidden
        rows), and mark_hidden_text takes it out again. A window of an app known to hold no web page is left alone."""
        pid = args.get("pid")
        app = self.app_of.get(pid, "") if isinstance(pid, int) and not isinstance(pid, bool) else ""
        if not app and isinstance(args.get("app"), str):
            app = args["app"]
        return hidden_text.prepare(name, args, app)
    def mark_hidden_text(self, r):
        """Text in a result (r, the RESULT point's context) that a person likely can't see, or that addresses AI agents,
        is marked for the client: a note in front, a tag on each row, a structured field. Nothing is removed or
        followed. The event carries counts and the site's host only, at most once per host per 5 minutes and 10 in 10
        minutes. Once the answer carries the check's word (its marks, nothing found, or the failure note), the check is
        decided (r.decided): its log line and event failing after that don't add the failure note."""
        pend, res = r.pend, r.res
        try:
            summary = hidden_text.apply(pend.get("tool"), res, pend.get("hidden_text"))
        except Exception as e:                       # never pass a page on as checked when the check failed
            hidden_text.restore(pend.get("tool"), res, pend.get("hidden_text"))
            hub_notes.add(res, hidden_text.FAILED_NOTE, front=True)
            r.decided.add(name_of(mark))
            self.note(f"hidden-text check failed: {type(e).__name__}", kind="hidden text failed")
            return
        r.decided.add(name_of(mark))
        if not summary:
            return
        self.note(f"marked page text in a {clean(summary['tool'], 40)} result: {summary['hidden']} hidden, "
                  f"{summary['instruction_like']} instruction-like" + ("" if summary["complete"] else
                                                                      " (checked in part)"), kind="hidden text")
        if (summary["hidden"] or summary["instruction_like"]) and self.hidden_events.allow(summary["host"]):
            message, severity, data = hidden_text.event_of(summary)
            self.event(pend.get("client"), "security", "hidden_text", message, severity, data=data,
                       debounce=summary["host"] or "unknown")


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def prepare(hub, call):
    """EVERY, last: a window read asks for its element list too."""
    call.hidden_text = hub.hidden_text_prepare(call.name, call.args) if hub.hidden_on else None
    return None


def mark_failed(hub, r):
    """mark's failure step (run_each), when the check raised before its decision was on the answer: what prepare()
    added comes out, and the answer says the check failed, as when the check itself fails inside (mark_hidden_text):
    never passed on as checked."""
    hidden_text.restore(r.tool, r.res, r.pend.get("hidden_text"))
    hub_notes.add(r.res, hidden_text.FAILED_NOTE, front=True)


@fails_closed(mark_failed)
def mark(hub, r):
    """RESULT: hidden page text marked (the VM's own words, before the hub's notes)."""
    if hub.hidden_on and not r.orphan:
        hub.mark_hidden_text(r)                 # the VM's own words only: before the hub adds its notes
    return None
