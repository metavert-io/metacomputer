# Firefox

metacomputer's code and data for Firefox, the VM's own browser: driven like a person through its accessibility tree
(human mode), with kept profiles for sign-ins (`metacomputer browser profiles --new`). Its page for people is the skill's
[DESKTOP.md](../../skills/metacomputer/DESKTOP.md#firefox) (and [BROWSER.md](../../skills/metacomputer/BROWSER.md));
every browser is listed in [docs/browsers.md](../../docs/browsers.md), and [browsers/README.md](../README.md) says what a
folder holds.

| File | What it is |
|---|---|
| `manifest.json` | human mode only (the driver has no page route for it); human pacing; its profiles (its own, and kept ones under `~/.local/state/metacomputer/firefox-profiles`, named on its command line by `--profile` or `-profile`); in the Ubuntu guest its app name (`firefox`), its launch_app name, bounded mode's entry and its window titles; learn's words for it; the `web` commands it takes part in (`web page`'s default) |
| `browser.py` | its part of `metacomputer web`: a new window of the VM's Firefox (`launch_app --new-window`), waited for until its page has a title, read through the accessibility tree (this window's frame of the tree every Firefox window's read returns), closed again afterwards (only the windows this run opened, and not while the user has the computer); `web a11y`'s findings there |

Its tests: `tests/test_hub.py` (pacing), `tests/test_browsers.py` (its folder, manifest and browser.py),
`tests/test_handoff.py` (its windows stay open while the user has the computer), `tests/test_page_guest.py` (the page
helper's WebDriver BiDi side) and, with a VM, `tests/test_c_browser.py`.
