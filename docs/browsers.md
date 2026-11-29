# Browsers

<!-- Made from browsers/<name>/manifest.json by scripts/gen-browsers.py: don't edit by hand (its --check, run by tests/test_browsers.py, fails a copy that isn't current). -->

The browsers metacomputer drives in the VM. Each is a folder of its own, `browsers/<name>/` ([browsers/README.md](../browsers/README.md)), listed in `lib/browserkit/registry.py`; its name is the word `BROWSERS` (config/defaults.env) and `metacomputer web --browser` know it by. How an agent chooses one and a mode: [skills/metacomputer/BROWSER.md](../skills/metacomputer/BROWSER.md).

- **Modes**: human (its window, like a person), page (Cua Driver's browser tools on a profile the driver owns), hybrid (both).
- **Guards**: every window gets the hub's guards for every window (one controller, the coordinate guard, hidden text, bot checks, card masking); a browser whose manifest says so gets the Chrome guard (input in the foreground; set_value and run_script refused; input reset) too. The security floor (lib/browserkit/floor.py) says the least each browser's manifest must give (its guards, pacing, its pinned app names, page mode, its only bounded-mode entries); a browser it doesn't name is refused.
- **Profiles**: default (its own, as a person's browser keeps it), kept (one of ours per site, `metacomputer browser profiles --new`), isolated_new and isolated_named (the driver's, for page mode). Never the user's own (existing_profile).
- **Optional**: the VM may be built without it (`BROWSERS`).

| Browser | Name | What it is in the VM | Modes | Guards | Human pacing | Profiles | Optional | `metacomputer web` | Docs | Code |
|---|---|---|---|---|---|---|---|---|---|---|
| `firefox` | Firefox | Mozilla's Firefox, the VM's own browser: human mode through its accessibility tree, with kept profiles for sign-ins; metacomputer web page drives a Firefox of its own through WebDriver BiDi | human | every window's | yes | default, kept | no | compare, responsive, devices, a11y, gpu, debug, read, page (default) | [skills/metacomputer/DESKTOP.md](../skills/metacomputer/DESKTOP.md#firefox) | [browsers/firefox/](../browsers/firefox/) |
| `chrome` | Chrome | Google Chrome, optional (BROWSERS; ./install.sh --no-chrome): human mode from launch_app, and page and hybrid modes through Cua Driver's browser tools on a profile the driver owns | human, page, hybrid | the Chrome guard | yes | default, isolated_new, isolated_named | yes | compare, responsive (default), devices, a11y (default), open-untrusted, gpu (default), debug (default), read (default), page | [docs/chrome-investigation.md](chrome-investigation.md) | [browsers/chrome/](../browsers/chrome/) |
| `webkit` | GNOME Web | GNOME Web (WebKitGTK, Safari's engine family), optional (add webkit to BROWSERS): screenshots at window widths for metacomputer web responsive --browser webkit | none (only \`metacomputer web\`) | every window's | no | default | yes | responsive | [skills/metacomputer/BROWSER.md](../skills/metacomputer/BROWSER.md#choose-a-browser-and-a-mode) | [browsers/webkit/](../browsers/webkit/) |
| `safari` | Safari | Apple's Safari, a macOS computer's own browser: human mode through macOS accessibility (element tokens), with the Mac's own profile; no page tools | human | every window's | yes | default | yes | - | [skills/metacomputer/MACOS-DESKTOP.md](../skills/metacomputer/MACOS-DESKTOP.md#safari) | [browsers/safari/](../browsers/safari/) |

## Quirks

- **Firefox:** page fields ignore background typing and set_value: typing goes in the foreground, without an element token (skills/metacomputer/DESKTOP.md)
- **Firefox:** the driver has no page route for it (get_browser_state refuses with browser_route_unavailable): page and hybrid modes are Chrome's
- **Firefox:** a read of one of its windows returns every one of its windows' trees, one frame each
- **Chrome:** ignores input through the driver's virtual devices, and while one of the driver's device pairs exists it ignores all keyboard input, foreground keys too: the Chrome guard
- **Chrome:** page and hybrid modes launch it with the driver's DevTools route, which sites can see: account pages go through human mode
- **Chrome:** page mode only on a profile the driver owns (isolated_new, thrown away with the session, or isolated_named, kept): never the user's own (existing_profile)
- **Chrome:** WebGL in the VM only through SwiftShader, which it no longer falls back to by itself (lib/page_guest.py passes the flag)
- **GNOME Web:** its page content isn't in the accessibility tree the driver reads (WebKitGTK 6 on GTK 4: only its own buttons are), so web a11y doesn't take it, and an agent works there from screenshots and pixel clicks
- **GNOME Web:** it's WebKit, not Safari
- **GNOME Web:** its windows open and close the way Firefox's do, and web's messages call them Firefox windows, as they did before it had a folder
- **Safari:** its menus are disabled while it's in the background: bring_to_front first, then invoke_menu
- **Safari:** driven by element tokens: set_value on the address field, then Return (the spike's route); typing with a token works
- **Safari:** the driver's page tools are Chromium's only (browser_prepare refuses it): human mode only, and no metacomputer web command yet
