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
               an unrelated or narrower pattern would take its windows out of them, and a wider one would change which
               other windows get them; None: not pinned (neither guards nor pacing depend on it)
    label      its name in the guard's messages, exactly (a browser with guards)
    page       whether it may take page and hybrid modes (Cua Driver's browser tools)
    optional   whether the VM may be built without it, exactly: bounded mode lists an optional browser only when
               BROWSERS names it
    bounded    the only entries bounded mode may list for it ((names, launch path, executables), any guest OS): a
               manifest names one of these or none, so it can never grant bounded mode another executable to launch

A browser it doesn't name gets DEFAULT, the strictest: the Chrome guard's four parts and pacing, human mode only, and
no bounded-mode entry. Its windows are handled as carefully as Chrome's until a reviewer of this file gives it less (a
line here); nothing in its own folder can. That's the safe direction for a browser nobody here has measured: the guard
only ever moves its input to the foreground and refuses set_value and run_script, which costs speed, never safety.
Works under any python3 (macOS's 3.9 included)."""

GUARD = ("foreground_input", "set_value_refused", "run_script_refused", "input_reset")

FLOOR = {
    "firefox": {"guards": (), "pacing": True, "apps": ("firefox",), "label": None, "page": False, "optional": False,
                "bounded": ((("firefox", "firefox-esr", "mozilla firefox"), "/usr/lib/firefox/firefox",
                             ("/usr/lib/firefox/firefox-bin",)),)},
    "chrome": {"guards": GUARD, "pacing": True, "apps": ("chrom(e|ium)",), "label": "Chrome", "page": True,
               "optional": True,
               "bounded": ((("google-chrome", "google-chrome-stable", "chrome", "google chrome", "chromium"),
                            "/opt/google/chrome/google-chrome", ("/opt/google/chrome/chrome",)),)},
    "webkit": {"guards": (), "pacing": False, "apps": None, "label": None, "page": False, "optional": True,
               "bounded": ()},
}

DEFAULT = {"guards": GUARD, "pacing": True, "apps": None, "label": None, "page": False, "optional": None,
           "bounded": ()}


def of(name):
    """The floor for a browser: its own entry, or DEFAULT."""
    return FLOOR.get(name, DEFAULT)


def required():
    """The browsers whose floor gives their windows a guard or pacing: each must stay registered."""
    return tuple(n for n, f in FLOOR.items() if f["guards"] or f["pacing"])
