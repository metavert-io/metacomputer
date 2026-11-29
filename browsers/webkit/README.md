# GNOME Web

metacomputer's code and data for GNOME Web (WebKitGTK, Safari's engine family) in the VM: optional (add `webkit` to
`BROWSERS`), for `metacomputer web responsive --browser webkit`'s screenshots at window widths. Its page content isn't in
the accessibility tree the driver reads (WebKitGTK 6 on GTK 4), so `web a11y` doesn't take it and an agent works there
from screenshots. Its page for people is the skill's
[BROWSER.md](../../skills/metacomputer/BROWSER.md#choose-a-browser-and-a-mode); every browser is listed in
[docs/browsers.md](../../docs/browsers.md), and [browsers/README.md](../README.md) says what a folder holds.

| File | What it is |
|---|---|
| `manifest.json` | no mode of its own and no pacing (as before: neither the hub's guards nor pacing named it); in the Ubuntu guest its app name (`epiphany`), its launch_app name and its window's title (`Web`); `web responsive` only; no bounded-mode entry and no learn words (it had none) |
| `browser.py` | its part of `metacomputer web`: a new window (refused with what to do when the VM hasn't GNOME Web), a window screenshot, closed again afterwards. Its windows open and close the way Firefox's do (they shared that code), so it waits past the same titles, and its messages call its windows Firefox windows, as they did before it had a folder: a later fix, never a refactor's |

Its tests: `tests/test_browsers.py` (its folder, manifest and browser.py).
