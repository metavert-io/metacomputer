# Chrome

metacomputer's code and data for Google Chrome in the VM: optional (`BROWSERS`, `./install.sh --no-chrome`), driven like
a person when it's started with `launch_app`, or through Cua Driver's browser tools (page and hybrid modes) on a profile
the driver owns. Its page for people is [docs/chrome-investigation.md](../../docs/chrome-investigation.md) (and the
skill's [BROWSER.md](../../skills/metacomputer/BROWSER.md)); every browser is listed in
[docs/browsers.md](../../docs/browsers.md), and [browsers/README.md](../README.md) says what a folder holds.

| File | What it is |
|---|---|
| `manifest.json` | its modes (human, page, hybrid); `guards`: its windows get the Chrome guard (input in the foreground, set_value and run_script refused, the driver's leftover devices removed before keyboard input: lib/mcp_hub.py); human pacing; its profiles (the driver's `isolated_new` and `isolated_named`, never `existing_profile`, kept under `~/.local/state/cua-driver/browser-profiles`, named on its command line by `--user-data-dir`); in the Ubuntu guest its app names (`chrom(e\|ium)`, which the guard and pacing match), bounded mode's entry and its window titles; learn's words for it; the `web` commands it takes part in, and those it's the default --browser of |
| `browser.py` | its part of `metacomputer web`: a Chrome of the driver's own on a throwaway profile (`browser_prepare`), each run in a driver session of its own name; its page through the driver's page snapshot and DOM; its viewport's screenshot; `web a11y`'s findings there |

Its tests: `tests/test_hub.py` (the Chrome guard, for every kind of client, and pacing), `tests/test_browsers.py` (its
folder, manifest and browser.py), `tests/test_reset_sync.py` (a session name per run), `tests/test_page_guest.py` (the
page helper's DevTools side) and, with a VM, `tests/test_chrome_guard.py` and `tests/test_f_chrome.py`.
