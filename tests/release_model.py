"""A release's rules against a plain model (tests/test_secret_capture.py runs 300 sequences of it).

secretmask.CaptureState keeps what each display saw in tables it changes as reads come in. This model keeps only each
display's log of what was shown on it, and works out from that log, after every step, which windows are on display, which
values are held, what every window's display still waits for and which captured values are still looked for. Random reads,
batches, tab calls, lists, releases, captures and pages that move on go to both; a difference is given with the steps that
led to it. No VM, no hub. More of them, in tests/:

    python3 -c 'import release_model as m; print(m.differences(first=300, many=20000))'"""
import json
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
import secretmask  # noqa: E402

TTL = 300
PIDS = {5: 50, 6: 60, 7: 70}            # each window, with its browser's pid
KEY = "-----BEGIN " + "PRIVATE KEY-----\nMIIEdummyKeyMaterial" + "ForTestsOnly12\nAbCdEf0123456789\n-----END PRIVATE KEY-----"
PHRASE = 'my "quoted" pass phrase\nfor tests'
# Values the detectors find: two with one form each, and one secret as it is, JSON-escaped, on one line and with tabs.
FOUND = {"A": "AK" + "IA" + "TESTDUMMYKEY0001", "G": "gh" + "p_" + "DummyTokenForTests0123456789abcdefABCD",
         "K": KEY, "K escaped": json.dumps(KEY)[1:-1], "K on one line": KEY.replace("\n", " "),
         "K with tabs": KEY.replace("\n", "\t")}
# ...and one they don't, four ways: only a --from capture makes the hub look for it.
Q_ESCAPED = json.dumps(PHRASE)[1:-1]
VALUES = {**FOUND, "Q": PHRASE, "Q escaped": Q_ESCAPED, "Q on one line": PHRASE.replace("\n", " "),
          "Q escaped twice": json.dumps(Q_ESCAPED)[1:-1]}
FORMS = {n: frozenset(secretmask.forms(v)) for n, v in VALUES.items()}
MORE = {n: frozenset(secretmask.forms(v, known=True)) for n, v in VALUES.items()}
# The ones each can show as, as every window's display looks for it (K on one line, but never that one as K), and as a
# captured or a released value is looked for; and the same secret (they share a form).
SHOWN_AS = {n: {m for m, v in VALUES.items() if v in FORMS[n]} for n in VALUES}
KNOWN_AS = {n: {m for m, v in VALUES.items() if v in MORE[n]} for n in VALUES}
SAME = {n: {m for m in VALUES if MORE[n] & MORE[m]} for n in VALUES}


class Model:
    """What should be so, by the values' names. every: every window's display, None while it's off."""

    def __init__(self, cap):
        self.cap, self.now, self.turn = cap, 0.0, 0
        self.released = []              # (window, value, turn)
        self.taken = []                 # what --from captures took that the hub still looks for (still_taken)
        self.handles = {}               # value -> its handle, the most recently seen last
        self.windows = {}               # window -> [(value, whether a read of that window alone showed it)]
        self.every = None               # {"log": [(value, the browsers whose tabs showed it, reads needed)], "clean": windows}
        self.listed_ever, self.shield, self.clear = set(), None, set()

    def time(self, now):
        self.now = now
        for n, h in list(self.handles.items()):
            if (h["seen"] + TTL if h["taken"] else min(h["seen"] + TTL, h["made"] + secretmask.MAX_LIFE_S)) <= now:
                del self.handles[n]
        if self.shield and self.shield[2] <= now:
            self.shield = None

    def is_released(self, window, n):
        when = [t for w, x, t in self.released if w == window and n in KNOWN_AS[x]]
        # (what no detector finds, a --begin shield holds again only in the form it was released in)
        known = n in FOUND or any(w == window and x == n for w, x, _t in self.released)
        if when and known and self.shield and self.shield[0] in (None, window) and self.shield[1] > max(when):
            self.released = [r for r in self.released if not (r[0] == window and n in SAME[r[1]] and r[2] < self.shield[1])]
            return False
        return bool(when)

    def still_taken(self):
        """The captured values something still needs found: a handle holds one, a display saw it in some form, or it was
        released in some window (it holds as before in any other)."""
        saw = {y for log in self.windows.values() for y, _own in log} | {y for y, _b, _r in (self.every or {"log": ()})["log"]}
        return [n for n in self.taken if n in self.handles or saw & KNOWN_AS[n] or any(x == n for _w, x, _t in self.released)]

    def hold(self, n, home, site):
        """A new handle for n, in place of one of the site its window showed before."""
        if n not in self.taken:
            found = [x for x, y in self.handles.items() if not y["taken"]]
            for x in found[:max(0, len(found) - self.cap + 1)]:
                del self.handles[x]
        self.handles.pop(n, None)
        self.handles[n] = {"window": home, "none": home is None, "made": self.now, "seen": self.now,
                           "taken": n in self.taken, "site": site}

    def show(self, names, home, windows, own, every=None, site=None):
        """names shown by a message about home (None: about no one window), which puts windows on display, and every
        window when every gives (its browsers, whether reads are needed). The ones that count: not released there, and
        known: the detectors find it, a handle holds it, a --from capture took it in some form, or every window's display
        saw it. (self.clear: those shown as they are, since nothing knows them.)"""
        self.taken = self.still_taken()
        seen = [x for x, _b, _r in self.every["log"]] if self.every else []
        freed = [x for w, x, _t in self.released if w == home]
        of = {n: [x for x in self.taken if n in KNOWN_AS[x]] for n in names}
        masked = {n for n in names if n in FOUND or n in self.handles or of[n] or any(n in SHOWN_AS[x] for x in seen)
                  or any(n in KNOWN_AS[x] for x in freed)}
        self.clear = set(names) - masked
        shielded = self.shield and self.shield[0] in (None, home)
        counted = [n for n in names if n in masked and not self.is_released(home, n)]

        def moved(n):                   # (its window shows another site now)
            h = self.handles[n]
            return home is not None and h["window"] == home and site and h["site"] and h["site"] != site
        for n in counted:
            held = n                    # (the value whose handle stands for it)
            if n not in FOUND and n not in self.handles and n not in self.taken:
                if of[n]:               # (another form of a captured value: that value's handle, if it has one)
                    held = next((x for x in of[n] if x in self.handles), None)
                elif (any(n in SHOWN_AS[x] for x in seen) and not (shielded and n in seen)
                        or any(n in KNOWN_AS[x] for x in freed) and n not in freed):
                    held = None         # (known only by what every window's display saw, or as another form of one released)
            if held is None:
                continue
            if held not in self.handles or moved(held):
                self.hold(held, home, site)
                continue
            h = self.handles[held] = self.handles.pop(held)
            if held == n and home is not None and ((site and not h["site"]) or h["window"] is None):
                h["window"], h["site"] = home, h["site"] or site
            h["seen"], h["none"] = self.now, h["none"] or home is None
        if counted:
            for w in windows:
                self.windows.setdefault(w, []).extend((n, own) for n in counted)
            if every:
                self.every = self.every or {"log": []}
                self.every["log"] += [(n, frozenset(every[0]), every[1]) for n in counted]
                self.every["clean"] = set()
        return counted

    def read(self, window, names, whole, site):
        counted = self.show(names, window, [window], True, site=site)
        if whole and not counted:
            self.windows.pop(window, None)
        if self.every:
            if any(n in SHOWN_AS[x] for n in counted for x, _b, _r in self.every["log"]):
                self.every["clean"].discard(window)
            elif whole:
                self.every["clean"].add(window)

    def listed(self, ids, pids):
        for w in [w for w in self.windows if w in self.listed_ever - ids]:
            del self.windows[w]
        self.listed_ever |= ids
        if self.every is None:
            return

        def now(b):                     # (what the list says of a browser: a pid, None, or one known by its window)
            alive = set(pids.values()) if pids else None
            if not isinstance(b, tuple):
                return {b} if b is None or alive is None else {b} & alive
            _w, window, said = b
            if alive is None:
                return {b} if window in ids else {said}
            got = ({pids[window]} if window in ids else set()) | ({said} & alive)
            return got or ({None} if said is None else set())
        log = self.every["log"] = [(n, frozenset().union(*map(now, bs)), r) for n, bs, r in self.every["log"]]
        self.every["clean"] &= ids
        if not any(bs for _n, bs, _r in log) and (not any(r for _n, _b, r in log) or ids <= self.every["clean"]):
            self.every = None

    def release(self, n=None):
        self.turn += 1
        going = list(self.handles) if n is None else [n]

        def places(x):
            return {self.handles[x]["window"]} | ({None} if self.handles[x]["none"] else set())
        for x in going:                 # (the same secret's other handle, read in the same place, goes too)
            going += [y for y in self.handles if y not in going and y in SAME[x] and self.handles[y]["window"] in places(x)]
        self.released += [(w, x, self.turn) for x in going for w in places(x)]
        for x in going:
            home = self.handles.pop(x)["window"]
            for w, log in list(self.windows.items()):
                self.windows[w] = [(y, own) for y, own in log if y not in KNOWN_AS[x] or (own and w != home)]
                if not self.windows[w]:
                    del self.windows[w]
            if self.every:
                self.every["log"] = [e for e in self.every["log"] if e[0] not in KNOWN_AS[x]]
                if not any(bs or r for _n, bs, r in self.every["log"]):
                    self.every = None
        if n is None:
            self.windows, self.every = {}, None

    def captured(self, n):
        self.released = [r for r in self.released if n not in SAME[r[1]]]

    def register(self, n, window):
        self.captured(n)
        self.taken += [n] * (n not in self.taken)
        h = self.handles.pop(n, None) or {"window": window, "none": False, "made": self.now, "site": None}
        self.handles[n] = {**h, "seen": self.now, "taken": True}
        self.windows.setdefault(window, []).append((n, True))

    def moved(self, window, site):
        for n in [n for n, h in self.handles.items() if h["window"] == window and h["site"] not in (None, site)]:
            del self.handles[n]

    def begin(self, window, seconds):
        self.turn += 1
        self.shield = (window, self.turn, self.now + seconds)


OPS = {"read": 3, "whole": 5, "batch": 3, "tab": 2, "bind": 3, "list": 5, "release": 6, "all": .3, "register": .7,
       "captured": .4, "begin": .6, "end": .4, "time": 2, "moves": .7}


def sequence(seed, steps=40):
    """One random sequence on both: None, or (what differs, the steps so far)."""
    r = random.Random(seed)
    now, trail = [0.0], []
    st = secretmask.CaptureState("t", None, None, ttl=TTL, clock=lambda: now[0])
    named = {secretmask._digest(st._salt, v): n for n, v in VALUES.items()}
    m = Model(secretmask.MAX_HANDLES)
    for _ in range(steps):
        op = r.choices(list(OPS), list(OPS.values()))[0]
        names, w = [n for n in VALUES if r.random() < .3], r.choice(list(PIDS))
        msg = {"result": {"content": [{"type": "text", "text": " ; ".join(f"key {VALUES[n]}" for n in names) or "nothing"}]}}
        before, ended = set(st.displays), None
        site = r.choice([f"https://w{w}.example.com"] * 4 + ["https://other.example.com"])
        if op in ("read", "whole"):
            site = site if r.random() < .4 else None
            trail.append(f"{op} of window {w} {names}" + (f" at {site}" if site else ""))
            st.mask_message(msg, w, 1, site, whole=op == "whole")
            m.read(w, names, op == "whole", site)
            if site:                    # (as the hub does once the message is masked)
                st.saw_site(w, site)
                m.moved(w, site)
        elif op == "batch":
            shows = {x for x in PIDS if r.random() < .4}
            tabs = {r.choice([50, 60, 70, None])} if r.random() < .3 else None
            trail.append(f"batch naming {sorted(shows)}, browsers {tabs} {names}")
            st.mask_message(msg, None, 1, None, shows=shows, tab_pids=tabs)
            m.show(names, None, shows, False, (tabs or (), True))
        elif op == "tab":
            tabs = {x for x in PIDS.values() if r.random() < .5} or {None}
            trail.append(f"tab call, browsers {tabs} {names}")
            st.mask_message(msg, None, 1, None, tab_pids=tabs, tab_only=True)
            m.show(names, None, (), False, (tabs, False))
        elif op == "bind":
            b = r.choice([PIDS[w], PIDS[w], ("w", w, None), ("w", w, r.choice([50, 60, 70])), ("w", 9, r.choice([None, 50]))])
            trail.append(f"tabs of window {w}, browser {b} {names}")
            st.mask_message(msg, w, 1, None, bind_pids={b})
            m.show(names, w, [w], True, ({b}, False))
        elif op == "list":
            ids = {x for x in PIDS if r.random() < .75} or {5}
            pids = {x: PIDS[x] for x in ids} if r.random() < .8 else None
            trail.append(f"list of {sorted(ids)}" + ("" if pids else ", no pids"))
            st.windows_listed(ids, pids=pids)
            m.listed(ids, pids)
        elif op in ("release", "all"):
            n = None if op == "all" or not m.handles else r.choice(list(m.handles))
            trail.append(f"release {n or '--all'}")
            _gone, ended, _why = st.release(None if n is None else next(h.hid for h in st.handles.values() if h.value == VALUES[n]))
            m.release(n)
        elif op == "register":
            n = r.choice(list(VALUES))
            trail.append(f"--from capture of {n} in window {w}")
            st.register(VALUES[n], w, 1, None, "a value from the field")
            m.register(n, w)
        elif op == "captured":
            n = r.choice(list(VALUES))
            trail.append(f"{n} captured by its handle")
            st.mark_captured("hzzzzzz", "app/KEY", VALUES[n])
            m.captured(n)
        elif op == "begin":
            w = r.choice([w, w, None])
            trail.append(f"--begin on {w or 'every window'}")
            st.begin(w, None, 60)
            m.begin(w, 60)
        elif op == "end":
            trail.append("--end")
            st.end()
            m.shield = None
        elif op == "moves":
            trail.append(f"window {w} shows {site}")
            st.saw_site(w, site)
            m.moved(w, site)
        else:
            now[0] += r.choice([5, 61, TTL + 1])
            trail.append(f"{now[0]:.0f} s")
            st.sweep()
            m.time(now[0])
        if op in ("read", "whole", "batch", "tab", "bind"):
            shown = {n for n in names if VALUES[n] in msg["result"]["content"][0]["text"]}
            if shown != m.clear:
                return f"shown: {sorted(shown)}, not {sorted(m.clear)}", trail
        want = {"on display": set(m.windows) | ({None} if m.every else set()),
                "handles": {n: (h["window"], h["site"], h["taken"]) for n, h in m.handles.items()},
                "captured values it looks for": set(m.still_taken()),
                "what each window's display saw": {x: {n: any(own for y, own in log if y == n) for n, _o in log}
                                                   for x, log in m.windows.items()}}
        got = {"on display": set(st.displays), "handles": {named[secretmask._digest(st._salt, h.value)]:
                                                           (h.window, h.site, bool(h.sticky)) for h in st.handles.values()},
               "captured values it looks for": {named[dg] for dg, x in st.taken.items() if st._still_taken(dg, x["of"])},
               "what each window's display saw": {x: {named[dg]: own for dg, own in d["saw"].items()}
                                                  for x, d in st.displays.items() if x is not None}}
        if ended is not None:
            want["what the release ended"] = before - want["on display"]
            got["what the release ended"] = {None if x == "every window" else x for x in ended}
        d = st.displays.get(None)
        if d is not None and m.every:
            log = m.every["log"]
            want["every window's display"] = ({n for n, _b, _r in log}, set().union(*(bs for _n, bs, _r in log)),
                                              any(x for _n, _b, x in log), m.every["clean"], False)
            got["every window's display"] = ({named[dg] for dg in d["vals"]}, d["browsers"], d["reads"], d["clean"], d["full"])
            want["what it looks for"] = {secretmask._digest(st._salt, f) for n, _b, _r in log for f in FORMS[n]}
            got["what it looks for"] = d["index"][1]
        for k in want:
            if got.get(k) != want[k]:
                return f"{k}: {got.get(k)}, not {want[k]}", trail
    return None


def differences(first=0, many=300, steps=40):
    """Each sequence that differs, in words: its seed, what differs and its last steps. The most handles kept is small in
    half of them, so some are pushed out."""
    out, most = [], secretmask.MAX_HANDLES
    try:
        for seed in range(first, first + many):
            secretmask.MAX_HANDLES = (most, most, 2, 1)[seed % 4]
            x = sequence(seed, steps)
            if x:
                out.append(f"seed {seed}: {x[0]}; after " + "; ".join(x[1][-12:]))
    finally:
        secretmask.MAX_HANDLES = most
    return out
