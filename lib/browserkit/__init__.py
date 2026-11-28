"""metacomputer's browser framework: what shared code knows about the browsers it drives in the VM, read from their folders
(browsers/<name>/; browsers/README.md) so no shared program names one.

    registry.py      the browsers, an explicit list: each is a folder browsers/<name>/ (its manifest, its code for
                     `metacomputer web`, its page); loads a browser's code
    manifests.py     its manifest (browsers/<name>/manifest.json): its modes, the guards its windows get, its profiles,
                     how it's launched and known in each guest OS, what `metacomputer web` does with it, its quirks; and
                     the tables made from all of them (the hub's patterns, bounded mode's apps, learn's apps, `web`'s
                     choices)
    floor.py         the security floor: the least each browser's manifest must give the hub's guards and bounded mode
                     (the guards, pacing, its pinned app names and label, page mode, its only bounded-mode entries),
                     and the strictest handling for a browser it doesn't name; the framework's, never a folder's
    browsers.sh      the browsers' words as bash reads them (bin/metacomputer's `browser` command): made by
                     scripts/gen-browsers.py

The rest of the framework is where it was: the hub's guards (lib/mcp_hub.py: the Chrome guard and human pacing read their
browsers' patterns from here, never decide by a name), `metacomputer web` (lib/browser_tools.py: the shared steps, and the
commands, which call each browser's browser.py), bounded mode (lib/driver_profiles.py), traces (lib/traces.py) and learn
(lib/learn_mine.py). Works under any python3 (macOS's 3.9 included)."""
