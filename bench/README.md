# metacomputer benchmark

A fixed set of 20 desktop tasks. Each one runs in a fresh headless Claude Code
session on a test VM, and a check reads the VM's real state afterwards to score
it. The point is to compare like with like: keep the model, the harness, the
tasks and the budgets the same, change one thing, and see what moves. That
thing could be the skill, the shell channel, a bridge feature, the screen size
or the driver.

The method follows Microsoft's Hybrid Computer Use study
([HCU](https://github.com/microsoft/Hybrid-Computer-Use)), which compared
desktop interfaces this way.

## What it measures

For each task:
- **pass** (every check met) and a **partial score** from 0 to 1 (the checks
  are weighted);
- **cost** in USD, **turns**, **minutes**, and input and output **tokens** (input counts the prompt tokens read
  from and written to the provider's cache too, for every agent that reports them);
- **the tool-call mix:**
  - screenshots: images returned by any tool;
  - tree reads: `get_window_state`, `verify_state`, `get_browser_state`;
  - actions, by route:
    - accessibility (an element token, a role and name, a menu path, `set_value`);
    - pixel (x, y);
    - keyboard;
    - app (`launch_app` and the like);
    - page (Chrome's `browser_*` tools);
  - `run_steps` batches;
  - shell use (`metacomputer ssh` or `metacomputer sh` from Bash);
  - other `metacomputer` commands, wherever the shell line runs them: after `cd ... &&` or `env ...`, in a
    pipeline, under `sh -c`, by a quoted path or a variable holding it (`M=.../metacomputer; $M call ...`);
- **refused and rejected calls:**
  - calls the bridge or driver refused;
  - Bash calls the permissions denied;
  - calls rejected for invalid arguments;
  - other tool errors, with the first few error texts kept for a look.

Checks never trust what the agent says. They read the VM's real state:
- the saved files (Mousepad text, `.odt`, `.docx`, `.ods` and `.csv`, read
  with Python's `zipfile` and XML parsers, not LibreOffice);
- what the browser really sent to the fixture web server, which logs every
  request, its form fields, referrer and user agent;
- app settings (`gsettings`);
- the calculator's display, copied with `xdotool` and `xclip` after the session.

## Before you run it

- **Use a test VM, never one you work in.** Each task resets the VM to its
  baseline first. The runner refuses to start without `MCOMP_CONFIG`, the test
  VM's settings file. Unless you pass `--allow-main-vm`, it also refuses the VMs
  you use:
  - your main VM: the one your own `config/local.env` names, whichever computer
    is the default, and the one named `metacomputer`;
  - your default computer, and an operating system's (`metacomputer default`).

  When it can't tell which VMs those are (settings it can't read, say), it
  refuses every VM and says why.
- **Make sure nobody else is using that VM** (`metacomputer who`). The runner
  checks before every task and stops if another session is active.
- **The VM is checked again before every reset**, by the same rules. The runner
  also sets `MCOMP_EXPECT_VM` to the VM it found, so every
  `metacomputer` command it starts refuses if the settings later name another VM.
  `metacomputer learn bench` also passes what you confirmed (`BENCH_EXPECT_VM`,
  `BENCH_EXPECT_BASELINE`, `BENCH_EXPECT_CONFIG_SHA`), and any change to them stops
  the run before a reset.
- **Unknown costs count.** A session that ends without reporting its cost (killed
  at its timeout, crashed) is counted at its whole budget against the cap
  (`cost_unknown` in its record). Each task's budget is reserved in `run.json`
  (`reservations`, each with its own id) before its session starts, and only the
  record of that attempt (which names the id) settles it: a reservation left by a
  runner that died stays and is charged on every later resume, and a later retry
  of the same task never settles it, including one migrated from a run before
  reservation ids. `--budget` and `--cap` must be positive amounts.
- **A reset checks what it replaces.** The runner also sets `MCOMP_EXPECT_BASELINE`
  and `MCOMP_EXPECT_CONFIG_SHA`, and `metacomputer reset` compares them, and the VM
  name, with the values it is about to use, in its own process and again right
  before the copy.
- **Keep the VM's optional hardening as you mean to measure it.** A test VM's
  settings often turn on `ACTION_LOG`, which puts a relay between the bridge and
  the driver. For a baseline of the defaults, point `MCOMP_CONFIG` at a small
  file that sources the test VM's settings and sets `ACTION_LOG=off` (it's
  host-side only). `run.json` records what was on (`vm_options`).
- **Calc:** VMs built since 2026-11-18 have Calc, and the Calc tasks use it directly
  (`calc: system`). On an older VM without it, setup for the five Calc tasks does three things (`guest/calc-overlay.sh`,
  about 5 s, all removed by the next reset):
  - it builds a user-level copy of LibreOffice with Calc added, from
    `libreoffice-calc` packages that match the VM's LibreOffice version (cached
    in `results/bench/cache/lodeb/`, or downloaded by the VM);
  - it adds menu entries for the copy;
  - it starts the copy with no window. The driver launches apps by name with the
    system's PATH, so `libreoffice --calc FILE` runs the system LibreOffice,
    which has no Calc. LibreOffice hands every launch to the instance already
    running for the same profile, so with the copy running, Calc opens.

  The agent sees an ordinary Calc window. One difference remains: the
  `launch_app` result names a launcher process that exits, and the window
  belongs to the copy's process. Each result records `calc: system` or
  `calc: overlay`. Compare runs only when both have the same value.
- **Disk:** a run keeps little. Per task there's a gzipped transcript with images
  removed and long texts clipped (tens of KB), plus `result.json`. Nothing is
  recorded.

## Running it

```bash
export MCOMP_CONFIG=/path/to/test-vm.env        # the test VM's settings
bench/bench.py list [--set lessons|all]         # the tasks (the standard set by default)
bench/bench.py run --tasks ff-form --run-id try-1          # one task
bench/bench.py run --run-id baseline-2026-11-17            # all 20
bench/bench.py run --tasks lessons --run-id lx-1           # the lessons set (below)
bench/bench.py report baseline-2026-11-17                  # rewrite summary.md
bench/bench.py compare baseline-2026-11-17 shell-forbid-1  # A vs B, per task and in total
bench/bench.py check ff-form [--setup]          # run a task's setup and/or check alone, no model
bench/bench.py remetric baseline-2026-11-17     # recompute metrics from the saved transcripts
bench/bench.py export lx-1 > bench/runs/lx-1.json          # a run's public summary (no paths or costs)
```

`--tasks` takes task ids and set names, mixed (`--tasks ff-form,lessons`).

`run` stops the VM at the end unless you pass `--keep-running`.

You can stop a run at any time, with Ctrl-C, `kill` or by closing the terminal.
It ends the agent's session first, with the programs that session started (its
process group), puts back what the agent's launcher changed in your settings (for
Codex, the trust it saved for the run's folder), and then stops the VM. A
`metacomputer` command under way, such as a reset, is waited for, and the run says
so: Ctrl-C doesn't reach that command. The task it was in stays counted at its
budget, and the same `--run-id` goes on from there. A session that ends by itself,
or at its time limit, is cleaned up the same way before its task is checked.

A task whose VM didn't start or whose setup failed is retried once, then
recorded as an infrastructure failure. A session that ends on an API error
(a usage or rate limit, at no cost) is recorded the same way, and the run stops
there, since every later task would fail the same way.

Running the same `--run-id` again resumes the run:
- it skips the tasks already done;
- it retries the ones that failed for infrastructure reasons;
- it counts what the run has already spent against the cap.

The summary shows the latest attempt of each task and lists the retries.

Results go to `results/bench/<run-id>/`, or to `$BENCH_RESULTS/<run-id>/`. A run id is one folder's name
(no `/` in it):
- `run.json`: the switches, the git sha, the model and the Claude Code version;
- `results.jsonl`: one line per task;
- `summary.md`;
- per task `<task>/result.json` and `<task>/transcript.jsonl.gz`. Each event in
  the transcript carries `t`, its arrival time in seconds, so the time spent
  waiting on VM tools shows.

## Switches

Change one at a time. Each switch is a flag or an environment variable, and
every result records them all, with the metacomputer git sha, the driver
version and the model.

| Flag | Variable | Default | What it changes |
| --- | --- | --- | --- |
| `--model` | `BENCH_MODEL` | `claude-opus-5-5` | The model |
| `--skill DIR` | `BENCH_SKILL` | this checkout's `skills/metacomputer` | The skill the session gets (copied in as a project skill; its hash is recorded) |
| `--shell allow\|forbid` | `BENCH_SHELL` | `allow` | `forbid` denies `metacomputer ssh` and `metacomputer sh` through the session's permissions and asks in the prompt to work through the desktop, to compare runs with and without the shell channel (`metacomputer sh`) |
| `--coord-guard on\|off` | `BENCH_COORD_GUARD` | `off` | Passed to the bridge as `MCOMP_COORD_GUARD`, which overrides the VM config's `COORD_GUARD`: the hub's coordinate guard (pixel input refused when the windows changed since its screenshot). `run.json` records whether this checkout has it (`coord_guard_in_bridge`) |
| `--key-guard on\|note\|off` | `BENCH_KEY_GUARD` | `off` | Passed to the bridge as `MCOMP_KEY_GUARD`, which overrides the VM config's `KEY_GUARD`: the hub's key guard (focus-based keys checked against the session's last read of their window; `note` sends them with a note, `on` refuses). `off` by default, as runs before it had none; `run.json` records it and whether this checkout reads it (`key_guard_in_bridge`), and the report shows it (a run from before the switch shows `off (not recorded)`) |
| `--hub on\|off` | `BENCH_HUB` | the VM config's `MCP_HUB` | Passed as `MCOMP_MCP_HUB`: `on`, sessions reach the VM through the shared hub; `off`, each bridge has its own connection (the same guards) |
| `--screen WxH` | `BENCH_SCREEN` | the VM's own (1920x1080) | Set with `xrandr` after each reset, e.g. `1280x800` or `1600x900`; the result records what the VM reports |
| `--effort` | `BENCH_EFFORT` | the model's default | Claude Code's effort level |
| `--budget USD` | `BENCH_BUDGET` | `3` | Per-task cap (`--max-budget-usd`); a task file can set `budget_usd` |
| `--cap USD` | `BENCH_CAP` | `60` | The whole run's cap: a task doesn't start if its budget could take the total over |
| `--reset each\|none` | `BENCH_RESET` | `each` | Reset the VM to its baseline before every task |
| `--lessons on\|off` | `BENCH_LESSONS` | `off` | `on`: the sessions' MCP instructions carry the lessons approved with `metacomputer learn` (from `MCOMP_LESSONS_DIR`, else the default store), passed as `MCOMP_LESSONS`; `run.json` records how many and a hash of the exact text (`lessons_count`, `lessons_hash`). `metacomputer learn bench` runs off, then on, and compares them (docs/learn.md) |
| `--agent claude\|codex\|gemini\|hermes\|openclaw` | `BENCH_AGENT` | `claude` | `codex`: each task runs in `codex exec` with the work folder's project config (the skill in `.agents/skills`, metacomputer's rules in `.codex/rules`), the MCP server set up as an install sets it up, Codex's default sandbox, and its default model unless `--model` names a GPT model. `--budget`, `--cap` and `--effort` don't apply: Codex reports tokens, not a cost, so a Codex run counts nothing against `--cap` (each task keeps its timeout) and its reports show cost as n/a. Codex reads your own `~/.codex/AGENTS.md` too, and saves the work folder's trust into your `config.toml` when a session starts; the benchmark puts that file back as it was when that's the only change. Runs: [the standard set](runs/codex-std-2026-11-21.json) 20/20, [the lessons set](runs/codex-lessons-2026-11-21.json) 8/8, [the six browser tasks](runs/codex-browser-2026-11-21.json) 6/6 (docs/codex.md compares them with Claude Code's). `gemini`, `hermes`, `openclaw`: each session in a throwaway HOME of its own ("Isolated sessions" below; docs/gemini.md, docs/hermes.md and docs/openclaw.md, "A benchmark run", give each agent's command line and what it may do without asking; `openclaw agent exec` reports a summary of the calls, not each one); each agent's own default model unless `--model` names one; tokens, not a cost, as for Codex. No runs of those yet: they need your own model keys. |
| `--pass-env NAME[,NAME...]` | `BENCH_PASS_ENV` | none | `gemini`, `hermes`, `openclaw`: the only variables of yours their sessions get, a model key say, by name (a value is refused). Set them for that command only, from your secrets manager, so the key is never typed or saved |

On screen size: the VM's display device offers many modes (from 1280x800 up to
4096x2160), and `xrandr` switches between them while the VM runs. The desktop
and the driver follow without a restart, so there's no need to rebuild the VM
(`VM_DISPLAY` only sets the starting size at build time).

### How a session is set up

Every session gets the same harness, so only the switches differ:
- `claude -p` runs with `env -u CLAUDECODE`, in a folder outside any
  repository (a fresh private folder from `mkdtemp` in your own temporary folder,
  removed afterwards; `claude` is the absolute path found on PATH before the
  shim folder for `metacomputer` goes in front), with `--setting-sources
  project`. Your user settings, plugins, hooks, global CLAUDE.md and user
  skills are left out, and the only skill is the one under test.
- The `metacomputer` MCP server (`mcp-lazy`) points at the test VM.
- Allowed tools: `Skill`, `Read`, `Glob`, `Grep`, `ToolSearch`, the
  `metacomputer` MCP tools, and Bash for the `metacomputer` command only.
- Limits: `--max-turns` (60 by default), `--max-budget-usd` and a wall-clock
  timeout (the task's `timeout_s`; the process group is stopped when it runs out).

The skill text names the installed launcher (`~/.local/bin/metacomputer`).
The copy given to the session names a launcher in the work folder instead,
which runs this checkout's `bin/metacomputer`, so a branch is tested with its
own CLI. `metacomputer` and `mcomp` on the session's PATH and the MCP server
are that launcher too, for every agent, and it's the only metacomputer
command the session's approvals allow (the checkout's `bin/metacomputer` by
its own path isn't one).

### Isolated sessions

Gemini CLI, Hermes Agent and OpenClaw sessions each run in a throwaway HOME,
made for that session (`mkdtemp`: private, a new name each time) and deleted
afterwards through `lib/safedelete.py`, whether the session ends, times out
or fails:
- **None of your agent configuration:** the agent's settings, profiles,
  sign-ins and keys are in your HOME, which the session doesn't have; its own
  config in the throwaway HOME holds only the run's metacomputer server (and,
  for OpenClaw, its own state folder and config file, named by
  `OPENCLAW_STATE_DIR` and `OPENCLAW_CONFIG_PATH`; for Hermes Agent, its own
  `HERMES_HOME`, so two runs at once never share one).
- **None of your environment** beyond what a program needs to run (`PATH`,
  `LANG`, `TERM`, `TMPDIR`, `USER`, `LOGNAME`, `SHELL`), metacomputer's own
  settings for the test VM (`MCOMP_CONFIG` and the guards that hold a session
  to that VM), and the variables named with `--pass-env`.
- **Approval for metacomputer only, as far as each agent can scope it:**
  Gemini CLI, a policy file that allows metacomputer's tools and its command
  and nothing else (what Gemini CLI would ask about is refused headless);
  OpenClaw, the minimal tool profile plus metacomputer's tools, with `exec`
  limited to an allowlist holding only metacomputer's command; Hermes Agent,
  which has no allowlist for its terminal, the terminal, skills and
  metacomputer toolsets only, approvals manual and its dangerous commands
  refused. None runs with a yolo or approve-everything mode.
- **Hermes Agent: what manual approvals still allow.** Hermes asks only
  before commands it rates dangerous; with approvals manual, every other
  terminal command still runs without asking, as you, on this Mac. That's a
  limit of Hermes Agent, not something the benchmark can close: run it with a
  test VM's settings only (it refuses the main VM), and on a Mac whose files
  you'd let such a command read.
- **Hermes Agent: nothing loaded from outside its home.** Hermes loads its
  installation's own `.env` (the folder `hermes --version` calls its install
  directory) and the administrator-managed `/etc/hermes` (`.env`,
  `config.yaml`) into every run, whatever its home. While any of them is
  there (or can't be looked at), the run stops before it starts, naming the
  file: move it away for the run, or use a Hermes Agent installed without
  one.
- metacomputer itself, the system under test, keeps your HOME (its settings,
  SSH keys and vault are there): the server's entry says so, and the
  session's `metacomputer` and `mcomp` commands are launchers in the work
  folder that do the same, first on its PATH; the skill copy names the first.
- **The `--pass-env` variables are the agent's only.** metacomputer's own
  commands that the benchmark runs (`reset` and `start`, whose VM runner,
  gateway and hub keep running afterwards, and the rest) get your
  environment without them, and the session's launchers (its `metacomputer`
  and `mcomp` commands and its MCP server, whichever the agent, Claude Code
  and Codex included) drop them, so no process of metacomputer's holds your
  key. The agent itself still gets them.

A throwaway HOME is not a sandbox: a command an agent may run still runs as
you. That's why what each agent may do without asking is kept to
metacomputer.

Every prompt starts with the same line:

> Use your virtual computer (the metacomputer) for this. Leave the virtual
> computer running when you finish; no recording is needed.

## The tasks

`route` is where we expect the best route to be:
- `ax`: the accessibility tree;
- `shell`: a shell;
- `visual`: only a screenshot can answer;
- `mixed`: a combination.

| Task | App | Route | What it tests | Its check |
| --- | --- | --- | --- | --- |
| calc-arith | GNOME Calculator | ax | 4817 × 263 − 1094 with the calculator's buttons, left on the display | The display (copied with xdotool and xclip) reads 1265777 |
| mousepad-edit | Mousepad | ax | Change one line, add a last line, save | The file: the line changed, the line added, everything else unchanged |
| mousepad-new | Mousepad | ax | A new document saved into a new folder | The file has exactly the three lines |
| mousepad-prefs | Mousepad | ax | Preferences: line numbers on, tab width 4 | `gsettings` values |
| writer-format | Writer | ax | A Heading 1 and a paragraph with one bold word, saved as .odt | `content.xml`: the outline level, the text, which runs are bold |
| writer-docx | Writer | ax | Replace all, then save a copy as .docx | `word/document.xml`: four "Northwind" and no "ACME" |
| calc-formula | Calc | ax | Row formulas and a SUM, saved as .ods | Each cell's value and that it's a formula |
| calc-sort | Calc | ax | Sort by a date column with the header kept | Row order, and every row's cells still together |
| calc-chart | Calc | mixed | Insert a column chart | An embedded chart object of class bar that uses the Visitors column |
| calc-csv | Calc | ax | Export a sheet as CSV | The CSV's header and rows |
| multi-calc-writer | Calc + Writer | mixed | A SUM in Calc, then the total written into a new Writer document | The .odt's text has the sentence and 5486.45 |
| thunar-organize | Thunar | ax | New folder, move three files into it, rename one | The file tree |
| thunar-copy | Thunar | ax | Copy a folder elsewhere, delete another | The file tree, with contents |
| ff-form | Firefox | ax | A sign-up form: text, email, a select and a checkbox | The server log of the POST, and its user agent |
| ff-read | Firefox | ax | Read a value from a table, enter it on another page | The submitted total |
| ff-canvas-code | Firefox | visual | A code drawn on a canvas only, typed into a box | The submitted code |
| ff-pick-color | Firefox | visual | Click the green one of three unlabeled tiles | Which tile the browser requested |
| chrome-nav | Chrome | ax | Follow links to a product page and press Reserve | The reserve request, its referrer chain and Chrome's user agent |
| chrome-form | Chrome | ax | A shipping form: a select, radio buttons and a checkbox | The server log of the POST |
| data-transform | (any) | shell | Per-category totals from a 240-row CSV | The output CSV: header, categories, totals, order |

All fixture data is invented: names, shops, figures and `example.com` addresses.
The web pages are served from inside the VM on `127.0.0.1:8000` by
`guest/server.py`, so no task needs the internet. The server and its log live in
`~/.cache/bench-srv` in the VM, away from the task folders in `~/bench`.

## The lessons set

The 20 tasks above rarely bring up what `metacomputer learn`'s lessons are about:
the first `learn bench` comparison found almost none of those stumbles with or
without lessons (docs/learn.md). `bench/tasks-lessons/` holds eight tasks built so
they come up in ordinary desktop work. Run them with `--tasks lessons`, or measure
lessons on them with `metacomputer learn bench --tasks lessons`.

How they were chosen:
- **From real evidence.** The patterns are the failure classes `learn report`
  found in recorded sessions (pixel actions without a screenshot frame were the
  largest class, then elements not found, failed checks, `foreground_unavailable`,
  elements with no extents and stale windows), the built-in lessons that answer
  them (`lib/learn.py`), and the app quirks in the skill's DESKTOP.md.
- **Fair, ordinary work.** No task needs a lesson to pass: each one can be done
  by following the skill, which both sides of a comparison have, and by checking
  the outcome. The prompts read like a user's request and never mention the quirk.
- **Scored the same way.** Each check reads the VM's real state (`guest/checklib.py`),
  and `tests/test_bench_checks.py` runs every check on its starting state (it must
  fail) and on a made-up correct outcome (it must pass), with no VM.

Each task file names the patterns it targets (`targets`: failure classes from
`lib/learn_mine.py`, plus `churn`, `repeat` and `acted_without_check`), the built-in
lessons that answer them (`lessons`) and where the pattern was seen (`evidence`).
Reports run learn's own classifier over every task's transcript and count those
patterns (below, "Comparing runs").

| Task | App | What the user asks | What it targets | Where the pattern was seen |
| --- | --- | --- | --- | --- |
| ff-seat-map | Firefox | Pick seats 3B and 5D on a seat map drawn on a canvas, add the passenger's name, confirm | `no_frame`, `repeat`, `churn` | The largest failure class in `learn report`: pixel clicks after a tree-only read, where pixel work alternates with reads (DESKTOP.md, Pixels) |
| calc-cross-sheet | Calc | Totals on a Summary sheet as formulas over three other sheets | `no_frame`, `no_extents`, `not_found`, `repeat` | Recorded Calc sessions: a sheet tab clicked by name dropped the frame the Name Box clicks after it needed; cells have no extents (DESKTOP.md, Calc) |
| calc-chart-size | Calc | A column chart of monthly rainfall, 16 cm by 9 cm | `menu_path`, `churn`, `no_frame`, `foreground_unavailable`, `focus_not_restored` | Recorded sessions: "Format › Position and Size..." isn't there while a chart is in edit mode, and one session spent 25 calls on routes to that dialog (DESKTOP.md, Charts) |
| calc-save-xlsx | Calc | Save a copy in Excel format for a colleague | `no_extents`, `foreground_unavailable`, `stale_window`, `acted_without_check` | The Save dialog's file-type list has no positions; dialogs that close leave stale window ids; a name ending in .xlsx doesn't change the format (DESKTOP.md, Calc and File dialogs) |
| ff-renew-loans | Firefox | Renew the two books by one author; the page's buttons say "Extend" | `not_found`, `check_failed`, `repeat` | Elements not found and failed checks in `learn report`, most from names and wording guessed before reading (DESKTOP.md, Checks) |
| ff-article-links | Firefox | Two facts from a long article, both of them link text | `check_failed`, `not_found` | Paragraph text shows inline links as a placeholder, so a check on a sentence fails (a recorded session's did; DESKTOP.md, Firefox) |
| mousepad-replace | Mousepad | Two find-and-replace passes, then save | `menu_foreground`, `stale_window`, `repeat` | An `invoke_menu` that opens a Mousepad dialog leaves it not answering; menus that publish items only when open (DESKTOP.md, Other apps) |
| calc-arrows | Calc | Route labels joined by a plain `->` | none: a control | Calc's AutoCorrect turns a typed `->` into an arrow character (seen in a recorded session, and checked on the test VM). It's not in DESKTOP.md and no built-in lesson answers it, so lessons shouldn't move this task; a lesson of your own (`learn add`) could |

The web pages are new fixtures (`site/seats.html`, `site/library/`, `site/wiki/`),
and the server takes `/book` and `/extend` too. The multi-sheet workbook is a flat
ODS file (`files/sheets/regions.fods`), readable XML, converted at setup like the CSVs.

## Adding a task

Add `bench/tasks/<id>.toml`:

```toml
id = "mousepad-new"
title = "Mousepad: new file, three lines, Save As"
apps = ["mousepad"]
route = "ax"                 # ax | shell | visual | mixed
requires = []                # ["calc"] for LibreOffice Calc
files = ["notes"]            # from bench/fixtures/files/, copied into ~/bench/ in the VM
serve = false                # true: serve bench/fixtures/site on 127.0.0.1:8000
timeout_s = 600              # optional; budget_usd and max_turns too
setup = """                  # optional bash, run in the VM after the files are copied
to_odf ods ~/bench/x.csv ~/bench/sheets     # helper: convert with a separate LibreOffice profile
"""
prompt = """
In Mousepad, create a new document ...
"""
check = """                  # Python run in the VM after the session; checklib is imported
t = read("~/bench/out/packing-list.txt")
C.add("file saved", 0.3, t is not None)
C.add("exactly the three lines", 0.7, ...)
"""
```

Each check adds weighted items with `C.add(name, weight, ok, detail)`. The task
passes when every item is met; its partial score is the weighted share met.
`guest/checklib.py` has the readers:
- files and numbers: `read`, `num`;
- the server log: `requests_log`, `field`;
- ODF: `odt_blocks`, `bold_runs` (what shows in bold, span overrides included; tested by `tests/test_bench_checks.py`), `ods_rows` (a sheet by index or name), `ods_sheet_names`, `cell`, `cval`, `ods_charts`, `ods_chart_frames` (each chart with its frame's size in cm), `length_cm`;
- other files: `docx_text`, `csv_rows`, `xlsx_rows`, `zip_names`;
- the desktop: `gsetting`, `windows`, `copy_from_window`.

It reaches the VM only after the session has ended, through `lib/check.py` (the runner `metacomputer task verify`
uses too): one `metacomputer ssh ops` call, in a fresh private folder made for the check under `python3 -I`.

Try a new check without a model: `bench/bench.py check <id> --setup`, then make
the expected change in the VM by hand (`metacomputer view`), then run
`bench/bench.py check <id>` again.

## Comparing runs

`compare A B` names what changed between the two runs (switches and git sha),
then gives:
- a table per task: pass, partial score, cost, turns, minutes, screenshots,
  tree reads, shell calls, refused and invalid calls, and the targeted count;
- totals over the tasks both runs have;
- the failure patterns: `metacomputer learn`'s classifier (`lib/learn_mine.py`)
  run over each task's saved transcript, counting failed driver calls by class
  (`no_frame`, `not_found`, `check_failed`, ...), `churn` (three or more routes
  tried after a failure, switched without looking), `repeat` (times a failure
  class came back within the session) and `acted_without_check` (an unverified
  result acted on without a check). For each pattern: how many tasks target it,
  and the count in each run. "Targeted" sums each task's own targets, which is
  the number a lesson aimed at those patterns should lower. When B's sessions got
  lessons, it names them.

`summary.md` lists the same patterns for one run.

A single run of each task is noisy. For a decision, run the same switch two or
three times and compare the totals.

## Costs

Each task is capped at $3 by default, and the run at $60.

**Recorded runs.** Every run cited here, in the README, the CHANGELOG and
docs/learn.md has a summary in [runs/](runs/): for each task, whether it passed,
its invalid-argument calls and its turns, with the run's date, model, Cua Driver
version, metacomputer commit and switches. They're made from each run's
`run.json` and `results.jsonl` (the latest attempt of each task) and leave out
paths, costs and transcripts. The costs, times and other counts below come from
the same runs' own records, which stay on the Mac that ran them. A commit that
isn't on main names the merge that brought its work there, and a run made with
uncommitted changes says so.

The first baseline (2026-11-17, Opus 5.5, Cua Driver 0.52.1, the default skill)
passed all 20 tasks:
- it cost $11.95 in all, from $0.20 to $1.31 per task, $0.60 on average;
- a session took 20 s to 2.3 min, 0.9 min on average;
- with about 25 s per task for the reset and setup, a full run takes about 25
  to 35 minutes (the runs below took 24 to 36).

Per task: [runs/baseline-2026-11-17.json](runs/baseline-2026-11-17.json). Because every
task passed, later changes will show up mostly in cost, turns, time and the
tool-call mix. Make tasks harder (or add some) when you need pass rates to
separate two variants.

The hub and the coordinate guard (2026-11-18, Cua Driver 0.52.1, a test VM with
native Calc, `ACTION_LOG=off`, the same skill, budget $2 a task; metacomputer
b8c4328 and 432008d, merged as c7378d8) changed nothing measurable
([runs/hub-baseline-2026-11-18.json](runs/hub-baseline-2026-11-18.json),
[runs/hub-on-2026-11-18.json](runs/hub-on-2026-11-18.json)):

| Run | Passed | Cost | Mean turns | Mean minutes | Screenshots | Refused |
| --- | --- | --- | --- | --- | --- | --- |
| `hub-baseline-2026-11-18`: `--hub off --coord-guard off` | 20/20 | $11.80 | 20.1 | 0.9 | 25 | 0 |
| `hub-on-2026-11-18`: `--hub on --coord-guard on` | 20/20 | $11.83 | 20.2 | 0.9 | 25 | 0 |

One hub served all 20 sessions and reconnected after each task's reset, and the
coordinate guard refused nothing: in these tasks no window changed between a
screenshot and the pixels aimed from it. Per-task differences are within one
run's noise.

The tightened skill (2026-11-18, Cua Driver 0.52.1, the same switches as `hub-on`)
was measured in two runs. The first full run, `skill-v2-2026-11-18` (commit
7d78038), passed 19 of 20 with 1 invalid-argument call (`hub-on` had 14);
thunar-copy failed. After a change to the skill's notes (GTK dialogs, Thunar,
`sh --file`), the three tasks that change touched (thunar-copy, thunar-organize,
data-transform) ran again as `skill-v2b-2026-11-18` (commit 773e1b3) and passed
with none. Both commits' work was merged as b9b9685. With those three results in
place of the first run's, the 20 tasks passed with 0 invalid-argument calls and
18.0 turns on average (20.2 for `hub-on`), $10.38 against $11.83. That combines
two runs, which is weaker evidence than one full run of the final skill
([runs/skill-v2-2026-11-18.json](runs/skill-v2-2026-11-18.json),
[runs/skill-v2b-2026-11-18.json](runs/skill-v2b-2026-11-18.json)).

Cua Driver 0.53.0 (2026-11-18, a test VM built with it at commit 1a1578d plus
uncommitted changes, merged as 88b6c5f; the same switches as `hub-on`, the skill
from main at the time) also passed all 20
([runs/driver-053-2026-11-18.json](runs/driver-053-2026-11-18.json)):

| Run | Passed | Cost | Mean turns | Mean minutes | Screenshots | Refused | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `hub-on-2026-11-18` (driver 0.52.1) | 20/20 | $11.83 | 20.2 | 0.9 | 25 | 0 | 14 |
| `driver-053-2026-11-18` (driver 0.53.0) | 20/20 | $11.49 | 19.1 | 1.0 | 39 | 0 | 9 |

The driver's own time fell from 1.18 to 1.00 s per tool call. Sessions ran a
little longer because the model's own time rose, not the VM's. The extra
screenshots come from the skill: main's skill had gained a section on pixels
since `hub-on` (screenshot-only reads before pixel clicks), so this comparison
is not of the driver alone.

Lessons from `metacomputer learn` (2026-11-18, a test VM with 0.53.0, budget $1.50
a task, `learn bench` with two approved built-in lessons, `no-frame` and `check-text`;
commit 3a55a77 plus the uncommitted `learn` work, merged as d58f9c2;
[runs/learn-2026-11-18-without.json](runs/learn-2026-11-18-without.json),
[runs/learn-2026-11-18-with.json](runs/learn-2026-11-18-with.json)):

| Run | Passed | Cost | Mean turns | Mean minutes | Screenshots | Invalid | Other errors |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `learn-2026-11-18-without` (`--lessons off`) | 19/20 | $9.67 | 17.1 | 0.86 | 30 | 0 | 12 |
| `learn-2026-11-18-with` (`--lessons on`) | 19/20 | $9.81 | 16.6 | 0.86 | 29 | 0 | 9 |

The same task (writer-format) failed at the same check in both. The two
lessons' patterns didn't come up without them either, so the differences are
noise; see docs/learn.md.

Lessons on [the lessons set](#the-lessons-set) (2026-11-18, the same test VM,
`learn bench --tasks lessons`, the default switches; three built-in lessons approved
in a throwaway store: `no-frame`, `repeat-class` and `not-found`, the three
proposals with the most sessions behind them in `learn report`; commit 1cceb9b,
rebased as 266d57e;
[runs/learn-lessons-2026-11-18-without.json](runs/learn-lessons-2026-11-18-without.json),
[runs/learn-lessons-2026-11-18-with.json](runs/learn-lessons-2026-11-18-with.json)):

| Run | Passed | Invalid | Mean turns | Mean minutes | Targeted patterns | Failed driver calls | `no_frame` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `learn-lessons-2026-11-18-without` | 8/8 | 1 | 19.0 | 1.07 | 3 | 7 | 3 |
| `learn-lessons-2026-11-18-with` | 8/8 | 0 | 18.4 | 0.92 | 2 | 3 | 0 |

Every task passed both ways, so passes can't tell the two apart. Without lessons,
the set did bring up stumbles the standard tasks hadn't: three pixel actions
without a screenshot frame (one in calc-chart-size, two in calc-save-xlsx), the
chart's menu path not found in edit mode, an element not found and one with no
extents. With the lessons, the no-frame failures didn't happen and failed driver
calls fell from 7 to 3, but two stale-token errors appeared in mousepad-replace,
and every count is small: one run of each, with differences of the size one run's
noise makes. **This run shows no measurable effect;** the direction of the
no-frame count is worth a repeat, not a conclusion. The control task didn't meet
its quirk either way: both sessions wrote the routes as formulas
(`=A2&" -> "&B2`), which AutoCorrect leaves alone.

A session's claims go with that session: Claude Code is recognized however it's
installed, including the native installer's `~/.local/share/claude/versions/X.Y.Z`
(before 2026-11-18 that one wasn't, so a run started from inside Claude Code could
stop with "another controller is using …" after a task that used `metacomputer sh`).
If a run stops on another controller anyway, `metacomputer who` names it; run the
same `--run-id` again once it's idle.
