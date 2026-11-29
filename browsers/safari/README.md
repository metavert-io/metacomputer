# Safari

Apple's Safari, the browser a macOS computer (guests/macos/) comes with: driven in human mode through macOS
accessibility, with element tokens (set_value on the address field, then Return; type_text by token), its windows
paced like Firefox's (BROWSER_PACING). Its manifest is [manifest.json](manifest.json); the floor entry it needs is the
framework's (lib/browserkit/floor.py), reviewed there.

Not here yet:
- page and hybrid modes: Cua Driver's page tools are Chromium's;
- `metacomputer web` commands: its window steps (open, screenshot, close) would need the macOS guest's own (no wmctrl),
  and its page engine (safaridriver, WebDriver classic) a third engine in lib/page_guest.py;
- bounded mode: not offered on macOS computers yet;
- profiles of ours: it keeps the guest account's own.

Its tests: `python3 tests/test_browsers.py` (the manifest, the floor, the lint).
