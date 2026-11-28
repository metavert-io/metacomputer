# Browsers

Each browser metacomputer drives in the VM is a folder here. A pull request for one browser should change that folder and
little else: shared code never names a browser (a test fails when it does: tests/test_browsers.py), and each folder has
its own reviewers (`.github/CODEOWNERS`).

The list of browsers, their modes, the guards their windows get and where their docs are:
[docs/browsers.md](../docs/browsers.md) (made from the manifests). How an agent uses them:
[skills/metacomputer/BROWSER.md](../skills/metacomputer/BROWSER.md).

## What a browser's folder holds

```
browsers/<name>/
  manifest.json        its words and data (lib/browserkit/manifests.py says each field): label, about, docs, owners,
                       words (other names it goes by); optional (the VM may be built without it: BROWSERS); modes (human,
                       page, hybrid); agent_default (`metacomputer browser default` may pick it); guards (the Chrome
                       guard's four parts, all or none); pacing (human pacing for its windows); profiles (the kinds it's
                       used with, never existing_profile; the folder ours or the driver's live in; how its command line
                       names one); guest (per guest OS: the pattern the driver's app names for its windows match, its
                       launch_app name, its bounded-mode entry, its window titles); learn (how `metacomputer learn`
                       counts its windows); web (the `metacomputer web` commands it takes part in, and those it's the
                       default --browser of); quirks
  browser.py           optional: its part of `metacomputer web` where it differs from another browser's (see The
                       interface)
  README.md            its page for contributors: what's where, its tests
```

The framework is `lib/browserkit/` (the registry, the manifests and the tables made from them, and `browsers.sh`, what
bash reads) and the shared programs that read it: the hub's guards (`lib/mcp_hub.py`: the Chrome guard and human pacing
take their windows' patterns and their messages' names from the manifests), `metacomputer web` (`lib/browser_tools.py`:
the shared steps and the commands, which call each browser's browser.py), bounded mode's apps (`lib/driver_profiles.py`),
traces (`lib/traces.py`), learn's apps (`lib/learn_mine.py`) and `metacomputer browser` (bin/metacomputer).

## Adding a browser

1. Its folder, as above. Start from the closest one: a browser driven like a person through its window is Firefox's
   shape (`firefox`); one with the driver's page tools is Chrome's (`chrome`); one `web` only photographs is GNOME Web's
   (`webkit`).
2. One line in `lib/browserkit/registry.py` (`BROWSERS`: its order is the order of the tables, listings and choices made
   from the manifests, nothing else).
3. Only if it needs less than the strictest handling: its entry in the security floor, `lib/browserkit/floor.py` (see
   below), which the framework's reviewers decide, never the folder's.
4. `python3 scripts/gen-browsers.py`: docs/browsers.md, lib/browserkit/browsers.sh (what bash reads),
   `metacomputer help`'s line for `browser` and CODEOWNERS follow from the manifests.
5. A line in the CHANGELOG.

## The security floor

A browser's folder has reviewers of its own, so its manifest can't be what the hub's guards rest on. The floor
(`lib/browserkit/floor.py`, the framework's) says, for each browser it names, the least its manifest must give: the
guards its windows get (a manifest may add to them, never drop one), whether human pacing applies, its windows' app-name
patterns and its name in the guard's messages, pinned exactly, whether it may take page and hybrid modes, whether the VM
may be built without it, and the only bounded-mode entries it may name (so a manifest can never grant bounded mode an
executable to launch). A manifest that gives less fails its check, and the hub doesn't start.

A browser the floor doesn't name gets the strictest handling: the Chrome guard's four parts and pacing, human mode only,
no bounded-mode entry. Its windows are handled as carefully as Chrome's (input in the foreground, set_value and
run_script refused): slower, never less safe. Anything less is a line in the floor.

Inside the VM, a browser is installed by the guest OS's package (guests/<os>/: its build and payload install what
`BROWSERS` names, with the browsers' policies), and lib/page_guest.py, lib/guest_profiles.py and the guest's inspect
program (guests/<os>/guest_inspect.py), which run in the VM as one file each, know the engines, processes and profile
folders there; tests/test_browsers.py checks their tables against the manifests.

The checks: `python3 tests/test_browsers.py` (every folder's shape, the manifests and the tables made from them, each
browser.py bringing what its manifest's web commands need, the generated files being current, the guest-side files'
tables agreeing with the manifests, and no browser named in shared code), then the browser's own tests (its README says
which).

A manifest's values reach the hub's patterns, bounded mode's manifest, generated shell, `metacomputer web`'s choices,
CODEOWNERS and the docs, so each is held to a whitelist of its own (`lib/browserkit/manifests.py` check: an app-name
pattern of letters, digits, - and spaces grouped with ( | ), an absolute path, a command-line option, one line of
printable text...) and written quoted or escaped where it lands (`lib/gensafe.py`). The tables are made only from
manifests that pass, so a manifest that fails stops the hub from starting rather than leaving a window unguarded, and
`scripts/gen-browsers.py` refuses it, naming the browser and the field (tests/hostile_manifests.py tries each with what
would break out of it).

## The interface

`lib/browser_tools.py` finds a browser's behaviour by what its `browser.py` brings, never by its name, and passes itself
as `T` and its Driver as `d` (the hub's client, with the shared steps: `open_window`, `wait_title`, `close_windows`,
`window_png`, `frame`, `wait_new_window`, `windows`, `bind`, `call`):

- `start(T, d, url, width=1920, session=None)`: its window at url (none: a blank one), sized to width; session is the
  command's name for a driver session (`web-compare`), for a browser that runs in one. Returns the window (a dict with
  `pid` and `window_id`).
- `shot(T, d, w, path)`: a PNG of its page at path (`web responsive`).
- `close(T, d, w)`: close what start opened (a browser whose window ends with its driver session closes nothing).
- `page(T, d, w)`: what's on its page: `{"title", "items": [{"role", "name", "ref"}], "text"}` (`web compare`, `a11y`,
  `open-untrusted`); and `title(w, page)`, `TITLE_WORDS` and `READS`, how `web compare` reports it.
- `a11y(T, page)`: `web a11y`'s findings in what page() read.

Which commands a browser needs which of these for: `responsive`, start, shot and close; `compare`, those and page, title,
TITLE_WORDS and READS; `a11y`, start, page, a11y and close; `open-untrusted` (a page-mode browser), start, page and shot.
The commands that start a browser of their own in the VM (`gpu`, `debug`, `read`, `responsive --device`, `page`) need
none of these: lib/page_guest.py drives that browser there.

Everything the guards decide stays shared and unchanged: the hub's guards (the manifests say only which windows each
applies to and what its messages call them), the handoff gate (the shared `close_windows` checks for a handoff before it
closes anything), the vault, hidden-text and card masking, the network isolation rules and the secrets flow.
