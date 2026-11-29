"""The browsers' security floor: what no browser's manifest may weaken.

A browser's folder (browsers/<name>/) has reviewers of its own (CODEOWNERS), so its manifest is a contributor's input.
The hub's guards and bounded mode read their browsers from the manifests, so this file, which is the framework's and
never a browser's folder's, says the least each browser's manifest must give them. lib/browserkit/manifests.py check()
refuses a manifest that gives less, and the tables shared code reads are made only from manifests that pass, so the
hub doesn't start with one that doesn't (lib/mcp_hub.py imports them).

For each browser it names:
    guards     the hub's guards its windows must get: a manifest may add to them, never drop one
    pacing     whether human pacing must apply to its windows
    apps       its windows' app-name patterns, exactly (every guest OS's, as a set): for a browser with guards or pacing,
               an unrelated or narrower pattern would take its windows out of them, a wider one would put other apps'
               windows under them (and under traces' browsers); pinned for every browser, since a manifest may add
               guards or pacing
    label      its name, exactly: the guard's messages, which agents read and trust, name a guarded browser by it
    page       whether it may take page and hybrid modes (Cua Driver's browser tools)
    optional   whether the VM may be built without it, exactly: bounded mode lists an optional browser only when
               BROWSERS names it
    bounded    the only entries bounded mode may list for it ((names, launch path, executables), any guest OS): a
               manifest names one of these or none, so it can never grant bounded mode another executable to launch

Every registered browser needs its entry here: a browser this file doesn't name is refused (and so the hub doesn't
start), whatever its manifest says. Its own folder can't be what says which windows are its own: guards declared there
over an app-name pattern its windows don't have would guard nothing. So a new browser is a line here too, which this
file's reviewers decide, never the folder's. Works under any python3 (macOS's 3.9 included)."""

GUARD = ("foreground_input", "set_value_refused", "run_script_refused", "input_reset")

FLOOR = {
    "firefox": {"guards": (), "pacing": True, "apps": ("firefox",), "label": "Firefox", "page": False, "optional": False,
                "bounded": ((("firefox", "firefox-esr", "mozilla firefox"), "/usr/lib/firefox/firefox",
                             ("/usr/lib/firefox/firefox-bin",)),)},
    "chrome": {"guards": GUARD, "pacing": True, "apps": ("chrom(e|ium)",), "label": "Chrome", "page": True,
               "optional": True,
               "bounded": ((("google-chrome", "google-chrome-stable", "chrome", "google chrome", "chromium"),
                            "/opt/google/chrome/google-chrome", ("/opt/google/chrome/chrome",)),)},
    "webkit": {"guards": (), "pacing": False, "apps": ("epiphany",), "label": "GNOME Web", "page": False,
               "optional": True, "bounded": ()},
    # Safari (a macOS computer's own browser; plan item 16, proposed for review): human pacing as Firefox's (its
    # sign-ins are a person's), no Chrome guard (macOS's input is no virtual device it could ignore, and set_value on
    # its fields worked in the spike), no page mode (the driver's page tools are Chromium's), no bounded entry
    # (bounded mode isn't offered on macOS computers); the driver names its windows' app "Safari".
    "safari": {"guards": (), "pacing": True, "apps": ("safari",), "label": "Safari", "page": False, "optional": True,
               "bounded": ()},
}



def of(name):
    """The floor for a browser, or None when this file doesn't name it (such a browser is refused)."""
    return FLOOR.get(name)


def required():
    """The browsers whose floor gives their windows a guard or pacing: each must stay registered."""
    return tuple(n for n, f in FLOOR.items() if f["guards"] or f["pacing"])
