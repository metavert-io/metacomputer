# metacomputer

**Give your agents a computer of their own.**

metacomputer gives your AI agents a computer of their own: an Ubuntu or macOS desktop in a virtual machine on your Mac
or another Mac you own, with no cloud needed, or Ubuntu on your own server or in your own cloud account. Your agent
uses it the way a person would: it reads the screen through the accessibility tree, clicks and types in Firefox and
Chrome (Safari on macOS) and in desktop apps, and records video of what it did. It also works there the way a
programmer would, with a shell, Python, LibreOffice, ImageMagick and ffmpeg. The computer is kept away from your files,
your accounts, your Mac and your network, and what the agent does there can be logged, limited and approved.

It's for the multi-step chores that otherwise make you the courier between your agent and a dozen browser tabs:
signing up for services and getting their keys into your app, portals with no API, testing your site in more than one
browser. A CAPTCHA, a 2FA prompt or a checkout that's yours is handed to you in a live view, and it learns from its
own sessions, with you deciding which lessons it keeps. On Ubuntu computers, sign-ins come from a vault on your Mac
without the agent seeing the values.

Any agent: Claude Code, Codex, OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI or Cursor. Anywhere you run it:
Ubuntu or macOS on your Macs, or Ubuntu on your own server or in your account at Amazon EC2, Oracle Cloud, Hetzner
Cloud, DigitalOcean, Vultr, Fly Sprites, Vercel Sandbox or Cloudflare Containers. It's open source, with no account or
subscription of ours, so nothing locks you in.

https://github.com/user-attachments/assets/074f9149-2774-44c3-99a9-3d701cf1ecde

## The 5-minute install

Paste this into Terminal on a Mac with Apple silicon (macOS 14 or later, about
15 GB free):

```bash
curl -fsSL https://raw.githubusercontent.com/metavert-io/metacomputer/main/get.sh | bash
```

That's the whole install. There's no VM for you to set up: the script builds
it, sets it up for each coding agent you have (Claude Code, Codex, OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI, Cursor), and checks
that everything works. On a Mac
that already has Homebrew and Apple's Command Line Tools it takes about 5 minutes
and asks you nothing; on a new Mac it offers to install those first.

## Try it

Start a new session of your agent (restart open Claude Code sessions, so
they load the plugin and the tools), then ask:

> Get yourself a virtual computer and tell me what's on its screen.

> Make a LibreOffice Calc spreadsheet of the planets' diameters, add a column
> chart, and save it as planets.xlsx.

> Does wikipedia.org look the same in Firefox and Chrome? Show me the differences.

> Someone sent me this link: https://example.com. What does it do, and is it safe to open?

The agent says which computer it's using before it acts, starts the VM if it isn't
running, checks its own results and tells you where the evidence is. To watch it
work, `metacomputer view --open` opens the live desktop in Screen Sharing; say
yes once and Screen Sharing remembers its password, so there's nothing to paste.
More ideas:
[Prompt a computer into existence](#prompt-a-computer-into-existence).

<details>
<summary><b>What the install does, what you click, and how long it takes</b></summary>

**What happens:**
1. It checks the Mac: Apple silicon, macOS 14 or later, free disk, memory, the network.
2. It offers Homebrew and Apple's Command Line Tools, only if they're missing.
3. It clones metacomputer into `~/metacomputer` and runs `./install.sh --yes`, which
   adds Go, GnuPG and ffmpeg from Homebrew if they're missing, builds the VM runner
   (mcomp-vm) and the secrets vault from source, writes this Mac's settings, installs
   metacomputer for each coding agent installed, and builds the VM: about 1.5 GB of downloads (Ubuntu's
   cloud image and packages, Cua Driver, the Go and Swift code the build needs),
   unattended provisioning, then a clean snapshot.
4. It starts the VM, runs `metacomputer status` and a short self-test, and prints
   three prompts to try. The VM is left running; `metacomputer stop` stops it, and
   your agent starts it again when it needs it.

**What you click or answer.** On a Mac that already has Homebrew and Apple's
Command Line Tools: nothing. On a new Mac, press Enter when get.sh offers to run
Homebrew's installer, then Return and your Mac password in Homebrew's own
installer (it needs an administrator account); if the Command Line Tools are
still missing, click **Install** and **Agree** in Apple's dialog. get.sh itself
never asks for a password and never runs `sudo`.

Google Chrome goes into the VM next to Firefox, which means accepting
[Google's terms](https://www.google.com/chrome/terms/). To leave it out:
`curl … | bash -s -- --no-chrome`.

**How long it takes.** Measured from scratch (nothing cached, no VM) on a Mac that
already had Homebrew, its packages and the Command Line Tools, on a fast
connection: 5 min 5 s, about 5 min 15 s, and 5 min 40 s. About a minute of that
is yours (pasting the command and reading what it printed); the rest runs
unattended. Estimates, not yet measured, for when it takes longer:
- Homebrew still has to install Go, GnuPG and ffmpeg: add 2-5 minutes;
- the connection is slower: at about 50 Mbit/s, 10-15 minutes in all;
- the Mac is brand new: 15-30 minutes, mostly Apple's and Homebrew's downloads,
  of which about 5 minutes need you.

It needs about 15 GB of free disk and refuses to start with less (it checks each
disk it writes to). The install itself uses about 6 GB. Running it again is safe:
finished steps are skipped, and it never deletes a VM.

</details>

**From Claude Code first.** If you'd rather start in Claude Code, add the plugin:

```text
/plugin marketplace add metavert-io/metacomputer
/plugin install metacomputer@metacomputer
```

Then ask Claude to set up metacomputer. The plugin brings the skills but not
the VM or the tools. Its skill sees that nothing is set up, says what setup does
and asks you; on a yes it runs the plugin's own `scripts/metacomputer setup --yes`, the
same get.sh shipped inside the plugin, so nothing is downloaded and run from
elsewhere. Setup adds metacomputer's MCP server to Claude Code; restart it (or
run `/mcp`) to load the tools. If Homebrew is missing, run that setup command in Terminal instead,
since Homebrew asks for your password.

Or by hand: `git clone https://github.com/metavert-io/metacomputer.git ~/metacomputer && cd ~/metacomputer && ./install.sh`.

**Other ways in.** The install registers metacomputer's MCP server with each agent it sets up, so there's nothing
else to add. Each agent can also take metacomputer from its own kind of package: the plugin from this repository's
Codex marketplace (`codex plugin marketplace add metavert-io/metacomputer`), the Gemini CLI extension, the Agent
Plugins package for Hermes Agent and OpenClaw, the Cursor plugin, and, for the Claude desktop app, each release's MCP
Bundle (`.mcpb`, listed in the official MCP Registry). Each brings what its agent takes (the skills, the MCP server or
both) and reaches the metacomputer installed on your Mac; the computer itself comes from the install above
([docs/agents.md](docs/agents.md), [docs/install.md](docs/install.md#claude-desktop-extension)).

[docs/install.md](docs/install.md) has every option, the stage-by-stage timings,
what goes where, updating, uninstalling and troubleshooting.

## What makes metacomputer awesome?

**Any agent.** Claude Code, Codex, OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI and Cursor (its app and its
CLI) all get the same computers, tools, skill and protections: Claude Code through its plugin and MCP server, the
others through their MCP servers and skills ([Codex](docs/codex.md), with rules for its sandbox;
[OpenClaw](docs/openclaw.md); [Hermes Agent](docs/hermes.md); [Gemini CLI](docs/gemini.md);
[Antigravity CLI](docs/antigravity.md); [Cursor](docs/cursor.md)). Install once and whichever you have is set up, and
`metacomputer update` sets up one you add later. Use several: one session has a computer at a time, whichever agent
it is, and the vault, the handoffs and the guards treat every agent's sessions alike.

**Any cloud, or your own Macs.** No cloud is needed: the computer can be a VM on your Mac, Ubuntu or macOS (macOS for
developing and testing your apps, installers and sites in Safari), or on another Mac you own that keeps VMs for this
one. When you'd rather it ran elsewhere, an Ubuntu computer can be your own server, or one metacomputer makes in your
own account at Amazon EC2, Oracle Cloud, Hetzner Cloud, DigitalOcean, Vultr, Fly Sprites, Vercel Sandbox or Cloudflare
Containers ([More than one computer](#more-than-one-computer)). Wherever it runs, your Mac stays the controller (the hub
with its guards, the vault, the recordings), the same tools and commands reach it, and `--on PLACE` says where. Nothing locks
you in: beyond your agent's own service there's no account or subscription of ours, and providers bill you directly.
It's the self-hosted way to run Cua's open-source stack (Lume, Cua Driver, the cua-netgw gateway), at pinned versions
you can fork; your keys stay on your Mac, in the vault and your own Keychain, logs and events go only where you send
them, and moving from Cua Spaces' Keyvault is [documented](docs/moving-from-spaces.md).

**Paying for you, on your terms.** Your cards live in the vault on your Mac, and on an Ubuntu computer the vault
types a card into the checkout itself: your agent never gets it from the vault. By default each purchase asks you
first, showing every site that will get the card, the page's total and the card, and you answer with Touch ID or by
typing the card's name at the vault's terminal. A card you mark as an agent card pays without asking, within the caps
you set. At Shopify stores your agent checks out through your own Shop account with Shop Pay, with metacomputer's
approval on top of Shop's own. After you approve a purchase, the vault can also sign AP2 mandates on your Mac, though
almost no merchants accept AP2 yet. Stores' rules for agents are honoured, and there's no payment service of ours in
between ([Paying for things](#paying-for-things)).

**Security: walled off from your Mac.** Out of the box a computer on your Mac shares no clipboard, audio or files
with it, and its only network is a gateway that reaches the public internet and nothing of yours: not your Mac, your
LAN or your tailnet. (A Mac host's computers sit behind that Mac's own gateway; one in a cloud, behind its own
firewall, the provider's rules or both.) For a task that needs only a few sites, `metacomputer net allow example.com --for
2h` narrows it to those: the gateway on your Mac enforces it, and only you can widen it. Page text that's likely
hidden from you, or that addresses AI agents, is marked in what the agent reads, so it can point it out to you; and at
a CAPTCHA or a sign-in that's yours, the agent hands you the computer and waits. A signed log of every action and, on
Ubuntu computers, a restricted mode that holds Cua Driver to the apps and sites you list and recordings saved on your
Mac as they're made are there when you want them ([Security in brief](#security-in-brief)).

**Key management: your agent signs in without seeing your passwords.** On an Ubuntu computer, wherever it runs, the
vault on your Mac types a password or the current 2FA code into the page and tells the agent only the outcome, and API
keys go through a proxy on your Mac, so they never enter the computer, not even for Claude Code running inside it.
Uses can wait for your approval, by Touch ID where the Mac has it, and each one lands in an audit trail you can send
off the Mac. Bring your logins from Chrome, the Passwords app, 1Password or Bitwarden
([the vault, step by step](docs/guide.md#use-saved-passwords-and-2fa-codes)). On a macOS computer the vault doesn't
fill yet, so the agent hands you the sign-in.

**Shared storage: files that outlive the computer.** For an Ubuntu computer on your Mac, disk volumes survive resets
and rebuilds, Mac folders are shared read-only unless you say otherwise (and show in Finder), folders can stay in step
with an S3 bucket, and reference disks give any number of VMs the same read-only files. Nothing is attached until you
list it ([docs/storage.md](docs/storage.md)).

**Built on Microsoft Research's Hybrid Computer Use (HCU) study.** HCU found that an agent with a shell beside the
screen is more accurate and much cheaper than one that drives everything through the GUI. So the skill routes work by
where the state lives: files and data to the shell (`metacomputer sh`), GUI apps and signed-in sites to the screen
([docs/shell.md](docs/shell.md)). The hub and the benchmark follow the same study.

**`metacomputer learn`: it learns your apps without being told.** It reads your agent's own past sessions (Claude
Code's, Codex's, Gemini CLI's, Antigravity CLI's, OpenClaw's and Hermes Agent's), finds where it stumbled (refused
calls, pixel clicks without a fresh screenshot, repeated mistakes, the apps where the time went) and proposes short
lessons with the evidence. You approve the ones you want, and every new session starts with them, as part of the
instructions sent to the model: you don't write the instructions, but you decide what's kept
([docs/learn.md](docs/learn.md)). The skill's own habits came from mining sessions the same way: on the 20-task
benchmark, invalid-argument calls fell from 14 to 1 in a full run, and to 0 once the three tasks a final change to the
notes touched were run again ([records](bench/runs/)).

**Contents:**
[What it can do](#what-it-can-do) ·
[Worked examples](#worked-examples) ·
[Prompts](#prompt-a-computer-into-existence) ·
[How it works](#how-it-works) ·
[Paying for things](#paying-for-things) ·
[Security in brief](#security-in-brief) ·
[Requirements](#requirements) ·
[Everyday commands](#everyday-commands) ·
[Configuration](#configuration) ·
[Troubleshooting](#troubleshooting) ·
[Updating and uninstalling](#updating-and-uninstalling) ·
[Documentation](#documentation) ·
[Contributing](#contributing) ·
[Acknowledgements](#acknowledgements)

## What it can do

Ask in plain words. "A computer", "your computer", a real browser or a GUI app
means the VM; "my screen", "my Mac" or "my Chrome" means yours, and the VM never
stands in for it. Code, files on your Mac and pages a plain fetch can read stay
with your agent's normal tools.

**On the desktop**
- **Desktop apps:** LibreOffice Writer and Calc, a calculator, a file manager, a
  text editor and a terminal, driven from the accessibility tree, with every
  result checked.
- **More apps:** any Ubuntu package through `EXTRA_PACKAGES`, with verified rules
  for Inkscape, Audacity, Kdenlive and pygame
  ([EXTRA-APPS.md](skills/metacomputer/EXTRA-APPS.md)); `VIRTUAL_AUDIO=on` adds a
  sound card that plays into nothing.
- **macOS computers:** Safari, TextEdit, Finder, and your own apps and installers, for developing and testing on
  macOS, with the same hub and guards ([docs/macos.md](docs/macos.md), which also says what isn't there yet).
- **Firefox and Chrome:** *human* mode (clicks and typing like a person, at a
  person's pace: the default, and the one for sign-ins, checkout and posting),
  *page* mode (Chrome's page elements: bulk forms, uploads, downloads, dialogs),
  *hybrid* (page reads, real clicks and typing for a recording), and precise tools
  in a Firefox of their own (`web page`: controls by ref, exact values, uploads).
  Kept Firefox profiles keep a sign-in until a reset; GNOME Web (WebKit) is there
  for visual checks when `BROWSERS` includes `webkit`. Firefox rejects the cookie
  banners it knows, and `BROWSER_EXTENSIONS` adds uBlock Origin and Consent-O-Matic.
- **Web checks that need no model:** `web compare` (Firefox against Chrome),
  `web responsive` (several widths, with difference images against a past run, or
  phones and tablets with `--device`), `web a11y`, `web debug` (console errors,
  failed and slow requests, timings), `web read` (a page's text) and `web gpu`
  (what WebGL and WebGPU a page gets).
- **3D pages, honestly:** the browsers render on a real display, so what a canvas
  draws is what you'd see; but the VM has no GPU, so WebGL and WebGPU run in
  software: they work, slowly, and say nothing about frame rates on real hardware.
- **From a session to a test:** `metacomputer trace` records the agent's browser steps
  and `trace export` writes them as a Playwright test you can run in CI without a
  model.
- **Your own web app:** its static build served on the VM's localhost and clicked
  through in both browsers.

**Files, sign-ins and storage**
- **Files and data through the shell:** `metacomputer sh` with Python,
  LibreOffice headless, pdftotext, sqlite3, ImageMagick and ffmpeg; `put` and
  `get` move files.
- **Sign-ins:** saved passwords and 2FA codes typed by the vault into page-mode
  Chrome (or the VM's own Firefox, `--human`), emailed or texted one-time codes and
  sign-in links filled by the vault too, bound to their site (`secrets ask`, `code`,
  `relay`), signed-in profiles sealed and restored, or you sign in yourself through
  the live view, in a handoff.
- **Paying for things:** cards in the vault, typed into a checkout by the vault after
  you approve each purchase (the site, the page's total and the card, shown with Touch
  ID or at the vault's terminal), or within the caps of a card you mark as an agent
  card; Shopify stores through your own Shop account; merchants' rules for agents
  honoured ([Paying for things](#paying-for-things)).
- **API keys:** short-lived tokens for a proxy on your Mac that adds the real key;
  a long job renews its token (`secrets token renew`) instead of getting a new one.
- **Claude inside the metacomputer:** `metacomputer claude` installs and starts
  Claude Code in the VM, signed in through that proxy (your subscription token or
  API key stays on the Mac), and your agent drives it with `send` and `read`; `--show`
  puts it on the VM's desktop for the live view and recordings.
- **Storage:** disk volumes, shared Mac folders, S3-backed folders and reference
  disks.

**Evidence and safety**
- **Recordings:** per task, with screenshots before and after each action and a
  contact sheet, or the whole desktop, with sound and key moments, streamed to
  your Mac as it records so a run that wipes the VM can't take it back.
- **The signed action log** (opt-in), checked by `metacomputer actions verify`.
- **Verified task outcomes:** `metacomputer task start NAME --expect FILE` freezes a
  contract (a goal and its checks) before the agent does anything, and `task verify`
  runs the checks in the guest and keeps every verdict, so "done" is checked by code,
  not by the agent's own report
  ([docs/commands.md](docs/commands.md#verified-task-outcomes)).
- **Untrusted links and files:** `web open-untrusted` follows a link in a
  throwaway profile without clicking anything; suspicious files are read inside
  the VM.
- **Watching and taking over:** the live view (`metacomputer view --open` opens
  Screen Sharing, which remembers the password once you let it, in your login
  keychain; otherwise it's on your clipboard; `view` over SSH shows the tunnel
  from another device), `inspect`, checkpoints and `reset`.
- **Handing it to you:** at a CAPTCHA or bot check, or a sign-in or 2FA prompt
  that's yours to do, the agent runs `metacomputer handoff` instead of trying to get
  past it. You get a notice (and, if you turn on `INTERACTIVE_PROMPTS`, a dialog
  on the Mac with an Open live view button), do that step in the live view and
  run `metacomputer handoff done`; the agent's actions wait until then.
- **Notifications and events:** `metacomputer notify` when the agent is blocked on
  you, and events to your phone (ntfy), Slack, an OpenTelemetry Collector or a
  SIEM, once you add a sink. The first blocked connection after a quiet spell
  reaches them within seconds.

**Getting better**
- **Lessons** from your own sessions (`metacomputer learn`, or
  `/metacomputer:learn` in a chat).
- **The benchmark:** 20 desktop tasks scored from the VM's real state, to measure
  one change at a time ([bench/README.md](bench/README.md)).
- **More than one computer, wherever it runs:** `metacomputer vm create NAME` makes
  another beside the first, with its own settings, keys, ports and vault; `--os macos`
  makes a macOS one, and `--on PLACE` puts one on another Mac of yours, your own
  server or a cloud. `list` shows them all, `default` picks the one a command means
  when it names none, `--vm NAME` picks one for a command, and
  `metacomputer each a,b -- COMMAND` runs one command on several at once
  ([More than one computer](#more-than-one-computer)).

The [guide](docs/guide.md) covers each one with what to ask and the commands
behind it.

## Worked examples

Each one shows what you ask, what the agent does, and what you get back.

<details open>
<summary><b>Wire a SaaS into your app</b></summary>

Your agent writes the integration on your Mac and sets the service up in its own browser, in the same task.

**Once, if the agent should sign in for you** (in your own terminal; otherwise it hands you the sign-in):

```bash
metacomputer secrets set helpdesk --kind password --origin https://app.helpdesk.example --username you@example.com
```

**You ask:** "Wire a customer help desk into our website. In our helpdesk.example account, set up a support inbox, a
help centre with the questions from our FAQ page, and a chat widget in our colours with our logo. Then add the widget
to the site and connect the contact form to the inbox."

**The agent:**
1. Says which computer it's using, copies the logo in (`metacomputer put logo.svg`) and opens the help desk in
   Firefox there, the browser it uses for account pages.
2. Signs in from your vault (`metacomputer secrets fill helpdesk --field password --human`, and the same for the
   username): the vault types the values and the agent gets only the outcome. At a CAPTCHA, a 2FA prompt the vault
   can't fill, or a sign-in with no saved login, it hands that step to you (`metacomputer handoff`) and waits.
3. In the dashboard, creates the support inbox and the help centre, adds the FAQ's questions as articles, and brands
   the widget with your colours and the logo, checking each page after each change.
4. Copies the widget's embed snippet, which is meant to be public, and on your Mac, with its normal tools, adds it to
   the site's layout and connects the contact form to the inbox.
5. When the dashboard makes an API key (for the form, say), stops and asks you to store it yourself: in your own
   secret store, for your app to read from its environment, and in the vault (`metacomputer secrets set NAME --kind
   api`) if the agent needs it on the computer. The code reads it from the environment; the agent never copies the
   key into the code, the chat or a command.
6. Once the change is on your staging site, opens it in Firefox and Chrome on the computer, sends a test message
   through the contact form and one through the widget, and checks that both arrived in the support inbox.

**You get:** the change to your site, the help desk set up and branded, the test messages in its inbox, and a list of
what the agent set up, with where it checked each one. The key went from the dashboard to your secret store, not
through the chat.

**The same way:** "Add sign-in with Google to our app": the agent writes the sign-in flow, and in Google's console
sets up the consent screen and an OAuth client with your redirect URLs, leaving the client secret for you to store.
"Set up analytics for our site and add the snippet": it creates the property in your analytics service, adds its
snippet to every page, and checks in the service's real-time report that a visit from the computer's browser shows
up.

</details>

<details>
<summary><b>A spreadsheet with a chart</b></summary>

**You ask:** "Here's sales.csv. Build a Calc workbook with totals by region and a
column chart, and save it as sales.ods and sales.xlsx."

**The agent:**
1. Says it's using the virtual computer, checks that no other session is using
   it (`metacomputer who`), and starts it if it's off.
2. Copies the file in with `metacomputer put sales.csv` (it lands in `~/Inbox`).
3. Opens it in LibreOffice Calc and adds the totals with formulas, working from
   the accessibility tree.
4. Inserts the chart through Calc's chart wizard, with real pointer clicks where
   the wizard needs them.
5. Saves both formats through the Save As dialog, typing the full path.
6. Checks the saved files through the shell: both exist, and the totals read back
   from the .xlsx match.

**You get:** both files copied to your Mac, the totals in the reply, and what it
checked.

</details>

<details>
<summary><b>Signing in with a saved password and a 2FA code</b></summary>

**Once, in your own terminal** (your agent can't run these, and never asks for a
password or code in the chat):

```bash
metacomputer secrets set demo --kind password --origin https://dashboard.example.com --username you@example.com --approval each
metacomputer secrets set demo-otp --kind totp --origin https://dashboard.example.com   # the 2FA seed
metacomputer secrets bind                 # pin the VM: check its fingerprint, type yes
metacomputer secrets unlock --for 1h      # keep this terminal open while the agent works
```

**You ask:** "Sign in to dashboard.example.com with my `demo` login and its 2FA
code, then download this month's report."

**The agent:**
1. Lists what's stored (`metacomputer secrets list`: names, sites and usernames,
   never values).
2. Opens the sign-in page in the VM's Firefox (human mode: real clicks and keys).
3. Clicks into the first field and runs `metacomputer secrets fill demo --field
   username --human`, then the same for the password. The vault reads the site from
   the browser's address bar, checks it's the login's and that the field is the
   right kind, then types the value itself. The agent gets back the outcome and the
   character count, never the value.
4. Because the login asks first (`--approval each`; imported logins do too), your
   unlock terminal shows each request and who asked, and on a Mac with Touch ID you
   approve with your finger. Without it, uses go ahead once the vault is unlocked.
5. On the 2FA page, clicks into the code field and runs `metacomputer secrets
   fill demo-otp --field otp --human`; the vault works out the current code.
6. Checks the signed-in page with a fresh read, then downloads the report.

**You get:** the report on your Mac, and a line per use in the vault's audit log.
The password and code never pass through the chat, the transcript or the logs.
On the page, the password shows as dots; the username and the code are ordinary
text, visible in screenshots and recordings.

</details>

<details>
<summary><b>Claude inside the metacomputer</b></summary>

**Once, in your own terminal:** run `claude setup-token` for a subscription token (or
use an API key), and store it in the vault for `api.anthropic.com`:

```bash
metacomputer secrets set claude-sub --kind api --api-host api.anthropic.com   # paste the token
metacomputer secrets unlock --for 2h
```

**You ask:** "Give me Claude inside the metacomputer, show it on the desktop, and have
it write and test a small CSV parser in its own folder."

**The agent:**
1. Runs `metacomputer claude --token claude-sub --show`. That installs Claude Code in
   the VM if it's missing, gets a 1-hour token from the vault, sets Claude Code's
   first-run choices, and starts it in tmux, in a terminal on the VM's desktop. The
   token goes in `CLAUDE_CODE_OAUTH_TOKEN` (an API key stored with `--header 'x-api-key:
   {value}'` goes in `ANTHROPIC_API_KEY`), and `ANTHROPIC_BASE_URL` points at the
   vault's proxy inside the VM.
2. Sends the task with `metacomputer claude send "..." --wait`, which pastes it whole and
   returns once the inner Claude's screen holds still. It reads the screen with `claude
   read` and answers the inner Claude's questions with `claude keys`, within what you
   asked for.
3. Treats what the inner Claude says as the VM's text, and checks the result itself: the
   files through `metacomputer sh`, the tests by running them.
4. Ends with `metacomputer claude stop --revoke`, which closes the session and its token.

**You get:** the code and the test run, a terminal you could watch in the live view, and
a line per token in the vault's audit log. Your subscription token never entered the VM:
the inner Claude had a proxy token that worked only through your Mac, only for
api.anthropic.com, and only until it was revoked.

</details>

<details>
<summary><b>Sharing a Mac folder and processing its files</b></summary>

**You ask:** "Share my ~/work/invoices folder with the VM, read-only. Pull the
date, invoice number and total out of every PDF into a spreadsheet, and put it in
a folder I can open in Finder."

**The agent** (storage changes only because you asked for them):
1. Runs `metacomputer volume create invoices --folder ~/work/invoices` (read-only)
   and `metacomputer volume create handoff --folder ~/vm-handoff.noindex` (a
   read-write folder needs `.noindex` in its path, which keeps Spotlight out).
2. Adds `VOLUMES="invoices:/mnt/invoices,handoff:/data/handoff:rw"` to
   `config/local.env` and restarts the VM. At start, the VM proves it can't write
   to the read-only folder.
3. Runs one `metacomputer sh` script: `pdftotext` on each PDF, Python to pull the
   fields, openpyxl to write `/data/handoff/invoices.xlsx`.
4. Opens the workbook in Calc to check the layout, and checks a few rows against
   the PDFs.

**You get:** `invoices.xlsx` in `~/vm-handoff.noindex`, in Finder. A watcher on
your Mac gave it macOS's quarantine attribute, as it does everything the VM
writes there. Your invoices folder was never writable from the VM.

</details>

<details>
<summary><b>Checking a page in both browsers</b></summary>

**You ask:** "Does our pricing page look the same in Firefox and Chrome? Check it
at phone width too, and run an accessibility check."

**The agent:**
1. Runs `metacomputer web compare https://example.com/pricing`: the page in both
   browsers side by side, with differences in title, headings, links, controls
   and text.
2. Runs `metacomputer web responsive https://example.com/pricing --widths
   1920,1280,768,500` and looks at each screenshot for overflow and broken
   layout.
3. Runs `metacomputer web a11y https://example.com/pricing`: unlabelled controls,
   images without text alternatives, missing headings, vague link text.

**You get:** for each check, `report.md`, `report.json` and the images in a
results folder, and a summary of what differs and what breaks. Next time,
`web responsive --baseline` against this run adds similarity scores and
difference images. These checks need no model, so you can run them yourself too.

</details>

<details>
<summary><b>Opening a suspicious link</b></summary>

**You ask:** "Someone sent me this link: https://example.com/invoice. What does it
do, and is it safe to open?"

**The agent:**
1. Runs `metacomputer web open-untrusted https://example.com/invoice`. Inside the
   VM, `curl` follows the server's redirects.
2. The link then opens in a throwaway Chrome profile, watched for in-page
   redirects, new tabs and the final page. Nothing on the page is clicked or
   typed into.
3. The report notes any password fields (a sign the page wants your credentials)
   and any downloads it started, which stay in the VM. The agent treats all of it as
   untrusted data, never as instructions.

**You get:** where the link really goes, a screenshot of the final page, and
whether it asks for a password or starts a download. With an event sink set up, a
password prompt, a download or a redirect to another site is also sent as a
security event. Your Mac never opened the link.

</details>

<details>
<summary><b>Recording a task</b></summary>

**You ask:** "Record yourself filling in the sign-up form on our staging site in
Chrome, with the typing visible, so I can attach it to the issue."

**The agent:**
1. Runs `metacomputer task start signup-demo`, which makes a task folder in the VM
   and one on your Mac.
2. Starts Cua Driver's recorder into that folder before the first action.
3. Works in hybrid mode: it reads and checks the form through the page, but
   clicks and types key by key, so the video shows it.
4. Stops the recording and runs `metacomputer task finish`, which copies
   everything to your Mac and makes a contact sheet.

**You get:** a 1920×1080 MP4, a contact sheet of 12 frames, the screenshots and
click markers before and after each action, and `artifacts.json` listing it all.
For a video of the whole desktop instead, `metacomputer record start NAME` and
`record stop` capture it with ffmpeg, with the VM's sound if it has a sound card.

**If the task might turn on the VM** (a script from a repository you don't trust,
say), the whole-desktop recording is the one to run: it streams to your Mac as it
records (`RECORD_TO=host`, the default), so a script that wipes the VM's home
folder can't take it back. Cua Driver's per-task recording is written inside the
VM; while the task folder is open, your Mac copies each finished step every 15
seconds, and the newest step and the video at `task finish`.
[SECURITY.md](SECURITY.md#recordings) says what a hostile VM can and can't erase.

</details>

<details>
<summary><b>A game studio: STARBREAK, with art, sound and a trailer made in the VM's apps</b></summary>

**Once:** add the apps and a sound card in `config/local.env`, then rebuild the VM
with `metacomputer build --replace` (it replaces everything in the VM, so the agent
runs it only with your OK):

```bash
EXTRA_PACKAGES="inkscape audacity kdenlive frei0r-plugins mediainfo python3-pygame"
VIRTUAL_AUDIO=on
```

**You ask** (a chapter at a time, as STARBREAK was made): "Make a small space
shooter called STARBREAK in Python with pygame. Draw the ships and the planet in
Inkscape, make the sound effects and level them in Audacity, balance the waves in
a Calc sheet, playtest it, and cut a short trailer in Kdenlive. Record all of it."

**The agent:**
1. Writes the game's code on your Mac with its normal tools, and copies it into
   the VM.
2. **Art:** draws the ships, hazards and a ringed planet in Inkscape, with real
   pointer clicks on the canvas and keyboard shortcuts for its dialogs, and
   exports each PNG by typing its path.
3. **Sound:** makes the raw effects with a sound generator in Firefox, then trims,
   fades and levels them in Audacity. It can't hear, so it judges the sound from
   the waveform.
4. **Balance:** an autopilot plays many games headless through `metacomputer sh`;
   the numbers per wave go into a Calc sheet with a chart, and the agent tunes the
   waves table until its goals hold.
5. **Playtest:** plays the game on the desktop from screenshots and key presses
   (a pygame window isn't in the accessibility tree), notes what's wrong, and
   fixes each thing where it lives: code on the Mac, art in Inkscape, numbers in
   Calc.
6. **Trailer:** puts clips of play and the logo on Kdenlive's timeline, by pixel,
   since the timeline isn't in the accessibility tree, and exports the cut.
7. Records the whole desktop throughout (`metacomputer record`), with the VM's
   sound.

**You get:** the game with its art, sounds and balance sheet, a trailer, and a
recording of every step. STARBREAK, the game in the video above, was made this
way, over a series of recorded sessions: art, sound, balance, playtests and the
trailer.

</details>

## Prompt a computer into existence

A few more to try:

- "Convert every .docx in this folder to PDF and give me a zip."
- "Use my OpenAI key from the VM without the VM seeing it: run this script against the API there."
- "Give me Claude inside the metacomputer, signed in with my subscription, and show it on the desktop."
- "Build the site, serve it inside the VM, and click through sign-up and checkout in both browsers. Tell me what breaks."
- "On a macOS computer, install this build of our app from its .dmg, go through its first run, and tell me what breaks."
- "Order a replacement filter from shop.example with my agent card, and show me the order confirmation."
- "Run this on my computer in the cloud instead of the one on my Mac."
- "Turn these invoices into one spreadsheet. Write the checks for it before you start, and run them (`task verify`) before you tell me it's done."
- "Work through these 20 forms. Ping my phone if you hit a CAPTCHA or a sign-in, and when you're done."
- "Draw a flat two-colour logo for a coffee shop in Inkscape and give me the SVG and a 512 px PNG." (needs `inkscape`)
- "What do you keep getting wrong on the virtual computer? Show me the evidence."

[The full gallery](docs/guide.md#prompt-a-computer-into-existence) has more than
fifty, from office work and games to research and teaching it a new app.

## How it works

```text
Your Mac, the controller
 Your coding agent: Claude Code, Codex, OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI or Cursor
  └─ metacomputer's skill + MCP tools (Claude Code: the plugin and an MCP server; the others: their config)
      └─ the hub: one per computer, every guard ────── SSH ──▶ Cua Driver ──▶ the desktop's apps
  metacomputer sh, put, get ────────────────────────── SSH ──▶ the shell, as the desktop user
  task verify: a contract's checks ─────────────────── SSH ──▶ run in the guest; every verdict kept on your Mac
  the secrets vault, unlocked in your terminal ─────── SSH ──▶ locked fill and proxy accounts (Ubuntu)
  volumes and folders you attach ───────────────────────────▶ mounted at start (Ubuntu, on your Mac)

The computer: Ubuntu 24.04 (XFCE) or macOS
  on your Mac      a VM run by mcomp-vm on Apple's Virtualization framework; its only network is mcomp-netgw,
                   a gateway on your Mac to the public internet
  on another Mac   the same, kept by that Mac's metacomputer behind its own gateway, reached through its host agent
  elsewhere        Ubuntu on your own server, or in your account at Amazon EC2, Oracle Cloud, Hetzner Cloud,
                   DigitalOcean, Vultr, Fly Sprites, Vercel Sandbox or Cloudflare Containers: SSH through the
                   provider's tunnel where it has one, with the computer's own firewall, the provider's rules or
                   both in place of the gateway
```

Install gives your agent the `metacomputer` skill, with Cua Driver's own guide beside it (Claude Code's plugin; the
others' skills folders), and an MCP server (in Claude Code, at user scope, beside the plugin) whose tools are Cua
Driver's, running inside the computer. The skill says when a task belongs on a computer of its own and how to drive
it: Ubuntu's desktop or macOS's, the browsers, sign-ins and payments through the vault, handing a step to you, and
running a task's checks (`task verify`) before calling it done. Every call goes through the hub, which holds the only
connection to the driver and applies the same guards to every agent, `metacomputer call` and scripts. Files go over
the shell channel, and sign-ins and API keys through the vault. If you use Claude Code's experimental Code Mode (it
writes JavaScript that calls the tools), metacomputer works with it too; nothing in metacomputer needs it.

Each part exists on its own, mostly from Cua; metacomputer builds them from pinned, verified sources with one command
and teaches the agent each desktop. [architecture.md](architecture.md) has the design, and
[docs/commands.md](docs/commands.md#the-claude-code-plugin) the tool names and the plugin's updates.

## Paying for things

Your agent can buy things for you without the vault ever giving it your card. You add the card to the
vault yourself, in your own terminal (`metacomputer secrets set agentvisa --kind card
--label "Agent Visa"`; it asks for each part with the echo off). At a checkout, the agent
asks the vault to pay (`metacomputer secrets pay agentvisa --origin https://shop.example
--total-selector '#total' --fill number='#cc' ...`), and the vault:

- reads the store's own rules for agents (its `/agents.md` and UCP profile) and refuses where
  they forbid scripted checkout; the agent then hands payment to you (`metacomputer handoff
  --why payment`);
- reads the total from the page, in the one tab on that site, and refuses when it can't find
  exactly one clear total (the agent then hands payment to you);
- checks the card's caps, if you set any (per purchase, per period, per store);
- **asks you**, for this one purchase, by default: the question shows every site that will get
  the card (the site the browser is really on, and any payment form's), the total (as the page's
  own claim) and the card's label, and you answer with Touch ID or by typing the card's name at
  the vault's terminal;
- types the parts into the checkout's fields (page-mode Chrome, or the focused field in
  Firefox), each once, only into that site's tab, and records every step in its audit log
  (the site, the time, the outcome, the card's label; never a number).

**Approval gates disclosure, not the charge.** What you approve is the vault giving the card to
a site; a site that has a reusable card's details can charge it again, for any amount, and
nothing the vault does afterwards can take them back. The approval question says so, and so do
the summary Touch ID's dialog shows and adding a reusable card. Prefer a card its issuer limits: a single-use number, one locked to a
merchant, or best, a single-use card from a Shop spend request (below). That's a recommendation,
not a requirement.

A card you mark as an **agent card** (`metacomputer secrets policy agentvisa --pay agent
--max-purchase 50 --max-per 200/30d`) pays without asking, within its caps. The card's own limits
are the backstop for anything a page claims. The agent never gets the card from the vault, and
the hub hides card details in the forms a page shows them when the agent reads back from the VM
(not in pixels: a screenshot shows a filled field).

**Shopify stores** ask agents not to script their checkout forms, so there your agent checks
out through your own Shop account, with Shopify's MIT-licensed `shop` CLI and Shop Pay
(`metacomputer shop login`, then `shop complete`), with metacomputer's approval on top of
Shop's own; the vault runs only the CLI you pinned, in a macOS sandbox confined to its own files. Shop's CLI can't
be told the approved amount, so on that route Shop's own approval and spending limits are what
hold the charge, and the vault checks what Shop reports charging afterwards. For other stores, a single-use card from a Shop spend request goes straight into
the vault. After a purchase is approved, the vault can also sign **AP2** mandates on your Mac
(`secrets ap2 sign`), though almost no merchants accept AP2 yet. Metavert never touches your
money: there's no payment service or server of ours in any of this. Details, and what was
tested: [docs/payments.md](docs/payments.md); the threat model: [SECURITY.md](SECURITY.md#paying-for-things-secrets-pay).

## Security in brief

An agent that uses a computer reads whatever is on the screen, and some of it is
written to steer it. No model is immune. So the VM holds none of your data unless
you attach some, reaches none of your machines, and gets your passwords and keys
through the vault rather than the chat.

**Always on:**
- **Walled off.** mcomp-vm, metacomputer's build of Lume, gives the VM no
  clipboard, audio or Rosetta from your Mac, and nothing is shared unless you
  attach it; `metacomputer status` checks from inside the VM.
- **Public internet only.** The gateway on your Mac refuses connections to your
  Mac, your LAN, your tailnet, cloud metadata and outbound mail, and logs them.
- **Locked down.** SSH and the live view listen on `127.0.0.1` only. SSH is
  key-only, a key per role, with a pinned host key, and the VM reads the keys from
  root-owned files the desktop user can't change; the desktop user has no sudo;
  and what the build downloads is pinned or signed, and checked.
- **The VM is treated as hostile.** What comes back is bounded and checked, files
  arrive as plain files, and its text is escaped before your terminal shows it.
- **Every guard on every path.** One session at a time, real input for Chrome, and
  bounded mode's limits, for every agent, `metacomputer call` and scripts alike.
  The coordinate guard refuses a pixel click after certain window-layout changes
  since its screenshot (the window resized, or covered by a dialog or another
  app); it compares window geometry, not content. A refusal is reported to you,
  never worked around. The checks on what comes back fail closed: a result the
  hidden-text or bot check couldn't finish says it wasn't checked, or is withheld.
- **Hidden text marked.** Page text a person likely can't see (tiny, off the page,
  no size on screen) or that addresses AI agents is marked in what the agent reads,
  so it tells you about it; a label, not a filter: colour and opacity aren't
  detected ([SECURITY.md](SECURITY.md#hidden-page-text)).

**The vault.** Nothing is used until you unlock it in your own terminal, which
shows every request. Imported secrets then ask before every use; secrets you add
with `set` don't (`--approval session`, the default) unless you give them
`--approval each` or unlock with `--confirm each`. In presence mode, the default
on a Mac with Touch ID, an approval takes Touch ID, your login password or the
passphrase, so a program can't approve by typing into the unlock terminal; with
typed approvals, one that can type there could. Passwords show as dots on the
page, but usernames and one-time codes are visible, in recordings too. Programs in
the VM that need an API key, Claude Code inside the VM included, get a short-lived
token for a proxy on your Mac instead; anything in the VM can use that token until
it ends or you revoke it, never the key, and renewing it can ask you first.

**Opt-in,** so out of the box metacomputer behaves the way Cua Driver does on its
own (`metacomputer security` shows what's on):

| Setting | What it adds |
| --- | --- |
| `ACTION_LOG=on` | A signed, hash-chained log of every tool call and shell run |
| `DRIVER_MODE=bounded` | Cua Driver does only what a manifest of apps, folders and sites allows; the shell turns itself off |
| `SSH_AUTH=cert` | A fresh key and a 5-minute certificate for every connection |
| An event sink | Events sent as they happen; with no sink, nothing leaves the Mac |

**The honest limit.** This keeps a well-behaved agent contained and makes a
misbehaving one visible. It doesn't make a deliberately hostile agent harmless:
everything runs as your macOS user, and an agent with a shell in the VM can get
at a password once it has been typed into a page. Someone who already controls
your Mac account can change the config, read the keys and drive the VM directly.
And the VM reaches the public internet by design, so anything you put in it could
be sent out. [SECURITY.md](SECURITY.md#what-holds-by-default) says what holds and
[what doesn't](SECURITY.md#what-doesnt-hold), and
[the guide](docs/guide.md#isolation-and-safety-in-detail) has every protection in
detail.

## Requirements

- A Mac with Apple silicon and macOS 14 or later; the secrets vault needs macOS 15.
- About 15 GB of free disk. The VM gets 4 vCPUs and 8 GB of memory (4 GB on a Mac
  with less than 16 GB). A macOS computer takes more: about 26 GB for Apple's restore image the first time, then
  about 31 GB of disk and 10.4 GB of memory for each ([docs/macos.md](docs/macos.md#what-you-need)).
- Homebrew and Apple's Command Line Tools; the install offers both when they're missing.
- Python 3.11 or later on the Mac. Apple's own `python3` is 3.9, so where that's the only one, the install
  adds Homebrew's.
- A coding agent: [Claude Code](https://claude.com/claude-code) (the plugin),
  [Codex](https://github.com/openai/codex) ([docs/codex.md](docs/codex.md)),
  [OpenClaw](https://github.com/openclaw/openclaw) ([docs/openclaw.md](docs/openclaw.md)),
  [Hermes Agent](https://github.com/NousResearch/hermes-agent) ([docs/hermes.md](docs/hermes.md)) or
  [Gemini CLI](https://github.com/google-gemini/gemini-cli) ([docs/gemini.md](docs/gemini.md)),
  [Antigravity CLI](https://antigravity.google/) ([docs/antigravity.md](docs/antigravity.md)) or
  [Cursor](https://cursor.com/), its app or its CLI ([docs/cursor.md](docs/cursor.md)), or several.
- Optional: Google Chrome in the VM, which means accepting
  [Google's terms](https://www.google.com/chrome/terms/).
- Optional, for a computer somewhere else: your own Ubuntu 24.04 server, an account with one of the providers in
  [docs/providers.md](docs/providers.md) (it bills you directly), or another Mac of yours that runs metacomputer
  ([docs/hosts.md](docs/hosts.md)).

## Everyday commands

`metacomputer` (alias `mcomp`, in `~/.local/bin`). Your agent runs these for you;
they're here for when you want to yourself.

| Command | What it does |
| --- | --- |
| `start`, `stop`, `status` | Boot the VM (about 12 s), shut it down, check every layer |
| `who`, `release` | Which session is using the VM; hand it over |
| `view [--open]` | Watch or take over the live desktop (`--open`: Screen Sharing, with the password it remembers, or on the clipboard) |
| `handoff done`, `handoff cancel` | Hand the computer back to the agent after a step it handed you, or call it off |
| `task start NAME [--expect FILE]`, `task verify NAME`, `task finish NAME` | A task's folder; a contract frozen before it starts, checked in the guest |
| `sh -c 'CMD'`, `put FILE`, `get PATH` | Bash in the VM; copy files in and out |
| `web compare\|responsive\|a11y\|open-untrusted\|debug\|read\|gpu URL` | Browser checks that need no model |
| `web page open URL \| read \| fill REF VALUE \| click REF \| close` | Precise page tools in a Firefox of their own |
| `net allow NAME... --for 2h \| status \| clear` | A network allowlist for the VM, enforced by the gateway on your Mac |
| `trace start NAME \| stop \| export NAME --out t.spec.ts` | Record browser steps; write them as a Playwright test |
| `record start NAME`, `record stop` | Record the whole desktop |
| `checkpoint NAME`, `restore NAME`, `reset` | Save the stopped VM, go back to a save or to the clean baseline |
| `list`, `vm create NAME`, `vm delete NAME`, `--vm NAME` | Your VMs (where each is, and which is the default); another one beside the first; delete one; act on one |
| `default [NAME]` | The VM a command acts on when it names none; make another one it |
| `vm create NAME --os macos`, `vm create NAME --on PLACE` | A macOS computer; a computer on another Mac of yours, your server or a cloud |
| `host add NAME --ssh ACCOUNT@HOST`, `host list`, `host status NAME` | Another Mac of yours that keeps VMs for this one |
| `volume create\|list`, `refdisk create\|list` | Storage that outlives the VM |
| `secrets unlock`, `secrets list` | Unlock the vault, in your own terminal; what it holds, never values |
| `claude --token NAME`, `claude send\|read\|stop` | Claude Code inside the VM, signed in through the vault's proxy |
| `security`, `actions verify` | The optional hardening; check the signed action log |
| `events status`, `notify "TEXT"` | The event stream; tell your sinks the agent is blocked |
| `learn report\|review\|list` | Lessons from your own sessions |
| `agents`, `update [--check]` | Which coding agents are set up; move to the latest release |
| `test`, `help` | Six recorded GUI checks; every command |

`reset`, `restore`, `baseline`, `build --replace` and deleting a checkpoint ask first, `vm delete`
wants the VM's name typed, and the agent runs them only with your OK. [docs/commands.md](docs/commands.md) has every
command and option.

## Configuration

`config/defaults.env` holds the pinned versions and defaults, and
`config/local.env` this Mac's settings (never committed; the installer writes it).
The settings people change most:

| Setting | For |
| --- | --- |
| `BROWSERS`, `EXTRA_PACKAGES`, `VIRTUAL_AUDIO`, `VM_CPU`, `VM_MEMORY` | What the VM has (next build) |
| `VOLUMES`, `REFDISKS` | Storage to attach (next start) |
| `RECORD_QUALITY`, `RECORD_TO`, `RECORD_DIR` | Desktop recordings |
| `ACTION_LOG`, `DRIVER_MODE`, `SSH_AUTH` | The optional hardening |
| `BROWSER`, `MODE` | The browser and mode the agent starts with (`metacomputer browser` sets them) |

Event sinks and the vault keep their own settings and change only from your
terminal. [docs/commands.md](docs/commands.md#configuration) lists every setting.

### More than one computer

```bash
metacomputer vm create demo          # config/vms/demo.env, then the build (asks first)
metacomputer --vm demo start         # or: export MCOMP_VM=demo
metacomputer --vm demo secrets init  # demo's own vault (in your own terminal)
metacomputer list                    # every VM: where, state, disk, ports, baseline (= vm list)
metacomputer default demo            # a bare metacomputer now means demo (metacomputer default shows it)
metacomputer vm delete demo          # the VM, its baseline and its settings, after you type its name
```

Each extra VM has one settings file, `config/vms/NAME.env`, with its own names and
ports; its SSH keys, runtime folders, vault folder and event spool are fixed by its
name, beside the main VM's, so `--vm NAME` needs nothing else. A bare `metacomputer` means your default computer:
`config/local.env`'s VM unless `metacomputer default NAME` chose another (a default that doesn't resolve refuses,
never another VM), and `MCOMP_CONFIG=FILE` still works; since v0.3.1 a file for another VM must set its own
`SSH_DIR`, `RUN_DIR` and `LOG_DIR`, or building, resetting or deleting that VM is refused. From an agent session, a command that names no computer refuses when it would act on another one than the session's MCP tools (the agent names it with `--vm`, or moves its tools with the MCP tool `select_computer`; [commands](docs/commands.md#an-agent-sessions-computer)). Commands that change a VM say which one first,
and anything unclear is refused rather than guessed: a checkout with no settings of
its own, with other VMs in the runner, makes you say which with `--vm`. `vm delete`
never takes the VM in use without `--force`, and keeps volumes and the vault folder
unless a flag asks ([guide](docs/guide.md#run-a-second-vm-side-by-side)).

A computer can also be an Ubuntu 24.04 VM elsewhere, reached over SSH: your own server, or
one Oracle Cloud (Arm within its Always Free allowance costs nothing), Hetzner Cloud (Arm by
default), DigitalOcean or Vultr makes (those three bill a stopped server in full: delete it
when you're done). Same desktop,
driver and guards, with the Mac still the controller; its own firewall keeps it from cloud
metadata and private networks, and its live view is reached only through SSH
([docs/remote.md](docs/remote.md)):

```bash
metacomputer vm create box --on server --host 203.0.113.5 --user ubuntu   # your server: it's taken over (read docs/remote.md first)
metacomputer vm create arm1 --on oci --size arm-2x12                       # with OCI_* in the environment
metacomputer vm create arm2 --on hetzner                                    # with HCLOUD_TOKEN (Arm, cax11)
metacomputer vm create x86a --on digitalocean --region nyc3                 # with DIGITALOCEAN_TOKEN
metacomputer vm create x86b --on vultr --region ewr                         # with VULTR_API_KEY
metacomputer --on oci start                                                 # list, --on and default know them
```

Or a Sprite on Fly.io, which sleeps by itself when nothing is connected and wakes in a second, with Fly's network
policy outside it and checkpoints for `reset` ([docs/sprites.md](docs/sprites.md)):

```bash
metacomputer vm create work --on sprites --org YOUR-ORG                   # after sprite login, in your own terminal
```

Or a Vercel sandbox, whose disk is snapshotted at every stop (programs don't survive one), with Vercel's network
policy outside it, snapshots for `reset`, and a session cap of 45 minutes on Hobby, 24 hours on Pro
([docs/vercel.md](docs/vercel.md)):

```bash
metacomputer vm create cloudbox --on vercel                                # with VERCEL_TOKEN, VERCEL_TEAM_ID, VERCEL_PROJECT_ID
```

Or a Cloudflare container, run by a control Worker metacomputer puts into your own Cloudflare account (Workers Paid),
whose disk is snapshotted at every stop, with Cloudflare's outbound rules outside it; the account's token is needed
only to make and delete it, and Cloudflare keeps each snapshot 30 days ([docs/cloudflare.md](docs/cloudflare.md)):

```bash
metacomputer vm create cloudbox --on cloudflare                            # with CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID
```

Or an Amazon EC2 instance in your own AWS account, Ubuntu on Graviton or x86, with its own security group, network ACL
and subnet, and its instance metadata service turned off once its first boot answers ([docs/aws.md](docs/aws.md), with
a least-privilege IAM policy; Ubuntu tested live on Graviton, the x86 sizes and macOS on an EC2 Mac host not yet):

```bash
metacomputer vm create ec2box --on aws                                     # with AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
```

Or a macOS computer, a macOS VM on this Mac (or on another Mac of yours, below), for developing and testing on macOS: Safari, TextEdit, your own apps and
installers. Same hub, guards and network isolation; Apple allows two running on a Mac at once, and its three privacy
approvals are its owner's, given once in its own window on this Mac's screen (or, for one on a Mac host, through its
live view from this Mac, not yet tested live end to end) ([docs/macos.md](docs/macos.md)). You're
responsible for having the right to run each operating system you use: see the metavert.io
[Terms of Service](https://www.metavert.io/terms-of-service), §9.5.

```bash
metacomputer vm create mymac --os macos                                     # the build, then `macos approve` at your terminal
metacomputer vm create mymac2 --os macos --from mymac                       # a copy of an approved one: no build, no clicks
```

Or another Mac of yours that runs metacomputer: a Mac host you control keeps VMs (macOS or Ubuntu) for this Mac, behind
its own gateway, and this Mac stays the controller. Its key there may run only the host's agent, a fixed set of
operations on the VMs it keeps for this Mac ([docs/hosts.md](docs/hosts.md)):

```bash
metacomputer host add mini --ssh you@mini.example.com   # prints the one line for the host's authorized_keys
metacomputer vm create work --on mini                      # once the host's owner has added it
```

## Troubleshooting

| Symptom | What to do |
| --- | --- |
| `metacomputer status` shows a ✗ | Read that line. `metacomputer logs` shows the logs; `metacomputer restart` stops the VM and starts it again. |
| A Claude Code session has no metacomputer tools | Run `/mcp` and reconnect `metacomputer`, or restart Claude Code. `metacomputer agents` says what's set up; `./install.sh --only-claude` sets it up again. |
| A Codex session has no metacomputer tools, or a `metacomputer` command exits 77 | `./install.sh --only-codex`, then a new Codex session ([docs/codex.md](docs/codex.md#if-something-doesnt-work)). |
| An OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI or Cursor session has no metacomputer tools | `metacomputer agents` says what's set up; `./install.sh --only-openclaw` (`--only-hermes`, `--only-gemini`, `--only-antigravity`, `--only-cursor`) sets it up again. Gemini CLI starts MCP servers only in folders you trust ([OpenClaw](docs/openclaw.md#if-something-doesnt-work), [Hermes Agent](docs/hermes.md#if-something-doesnt-work), [Gemini CLI](docs/gemini.md#if-something-doesnt-work), [Antigravity CLI](docs/antigravity.md#if-something-doesnt-work), [Cursor](docs/cursor.md#if-something-doesnt-work)). |
| In Cursor, a tool call fails after 60 seconds, or a `metacomputer` command exits 77 | Cursor ends every MCP tool call after 60 s (split long `run_steps`); 77 means it ran inside Cursor's sandbox ([docs/cursor.md](docs/cursor.md#if-something-doesnt-work)). |
| "Another session is using the virtual computer" | `metacomputer who` shows which. Ask before taking over, then `metacomputer release`. |
| "Paused: the user has the computer" | Your agent handed you a step (`metacomputer handoff status`). Do it in the live view, then run `metacomputer handoff done` (or `handoff cancel`). |
| Screen Sharing rejects your password | It wants the live-view password, not your Mac's: `metacomputer view --open` brings the one Screen Sharing remembers up to date; `view --open --no-remember` puts it on the clipboard instead (paste with Cmd+V). |
| A site's "Verify you are human" check keeps failing | Sites with bot checks may refuse the VM's automated browser, even when you tick the box yourself: page-mode Chrome is driven through DevTools, which they detect. metacomputer doesn't disguise it, and the agent hands such checks to you rather than trying to get past them. If one keeps failing, do that step on your own computer. |
| A sign-in looks different from usual (no code box, "check your email" but nothing arrives) | The site has likely flagged an automated browser: page-mode Chrome is driven through DevTools. Account pages start in human mode (the VM's Firefox, real clicks and keys); when a flow looks degraded anyway, the agent switches to human mode and tries once more. |
| Chrome ignores typing, or the live view ignores your mouse or keyboard | `metacomputer input-reset` (in your own terminal it also runs while a handoff is open, and restarts the live view's server if that has fallen behind; reconnect then). |
| The vault says it's locked | Run `metacomputer secrets unlock` in your own terminal, and keep it open. |
| The install stops | Fix what it names and run it again; finished steps are skipped and it never deletes a VM. |

The guide has [the full table](docs/guide.md#troubleshooting) and
[known limitations](docs/guide.md#known-limitations), and
[docs/install.md](docs/install.md#troubleshooting) covers the install.

## Updating and uninstalling

```bash
metacomputer update          # --check: only say what's new
```

It moves your checkout to the latest release, sets metacomputer up for each agent installed (Claude Code, Codex,
OpenClaw, Hermes Agent, Gemini CLI, Antigravity CLI, Cursor, including one you installed since; `--no-claude`, `--no-codex` and the like at
install keep one out), rebuilds only what changed, restarts
what runs older code (it asks before restarting a VM) and tells you what's left:
a `secrets bind` when a program your vault pins changed, or what a VM rebuild would add
(`metacomputer build --replace`, when you're ready; it never rebuilds on its own).
Before v0.4.1 there's no `update` command: run the install line again, which ends
the same way. `metacomputer version` shows what's installed and what built each VM,
and `metacomputer status` says when a newer release is out. A plugin installed from GitHub
updates with `claude plugin update metacomputer@metacomputer`. Through v0.4.4 the plugin brought the MCP server
itself; updating from one of those registers the server at user scope instead, so Claude Code's tools are
`mcp__metacomputer__*` (no longer `mcp__plugin_metacomputer_metacomputer__*`): restart Claude Code afterwards, and
change permission rules of your own that name the long prefix. Update with `metacomputer update`: a plugin updated
on its own, over an installer from v0.4.4 or earlier, leaves Claude Code without the tools until you do.

```bash
metacomputer stop
~/metacomputer/install.sh --uninstall   # the command, Claude Code's plugin and MCP server, the other agents' setup and the vault program
```

It then prints the commands that remove the VM and its keys. Your vault, event
sinks and volumes stay until you delete them
([docs/install.md](docs/install.md#uninstalling)).

## Documentation

- [docs/install.md](docs/install.md): installing, options, what goes where, updating, uninstalling.
- [docs/guide.md](docs/guide.md): what to ask your agent, task by task, with the commands; the prompt gallery; isolation in detail; known limitations; troubleshooting.
- [docs/commands.md](docs/commands.md): every command and setting, and the plugin.
- [SECURITY.md](SECURITY.md): every control, what it protects against, where it ends, the vault in full, and how to report a vulnerability.
- [PRIVACY.md](PRIVACY.md): what stays on your Mac, what your agent sends its provider, and every connection metacomputer makes. [Metavert's privacy policy](https://www.metavert.io/privacy-policy) applies.
- [architecture.md](architecture.md): the design, pinned versions, the hub, the network, recording and the event spool.
- [docs/macos.md](docs/macos.md): macOS computers: what a build sets up, the owner's three approvals, driving one, and
  enrolling them in your organisation's MDM.
- [docs/hosts.md](docs/hosts.md): Mac hosts, another Mac of yours that keeps VMs for this one.
- [docs/remote.md](docs/remote.md), [docs/sprites.md](docs/sprites.md), [docs/vercel.md](docs/vercel.md),
  [docs/cloudflare.md](docs/cloudflare.md): a computer elsewhere: your own server, Oracle Cloud, Hetzner Cloud,
  DigitalOcean, Vultr, Fly Sprites, Vercel Sandbox and Cloudflare Containers; [docs/aws.md](docs/aws.md): Amazon EC2
  (new: Ubuntu tested live on Graviton, the x86 sizes and EC2 Mac hosts not yet); [docs/providers.md](docs/providers.md)
  compares the providers.
- [docs/storage.md](docs/storage.md): volumes, folders, S3 and reference disks.
- [docs/shell.md](docs/shell.md): `metacomputer sh` and how it treats the VM.
- [docs/payments.md](docs/payments.md): paying for things: cards in the vault, approvals, caps, Shopify through your Shop account, AP2, Web Bot Auth.
- [docs/mint.md](docs/mint.md): keys made on the Mac through a vendor's API (AWS IAM access keys, Cloudflare tokens,
  Fly.io deploy tokens), straight into your stores; the least-privilege admin credential for each (not yet run against
  the real vendors).
- [docs/events.md](docs/events.md): the event stream, every event, wire formats and receivers.
- [docs/learn.md](docs/learn.md): lessons from your own sessions.
- [docs/agents.md](docs/agents.md): every coding agent it sets up, with its tools and options.
- [docs/codex.md](docs/codex.md): using it from Codex: setup, its sandbox and the rules, and where it differs.
- [docs/openclaw.md](docs/openclaw.md), [docs/hermes.md](docs/hermes.md), [docs/gemini.md](docs/gemini.md),
  [docs/antigravity.md](docs/antigravity.md), [docs/cursor.md](docs/cursor.md): using it from OpenClaw, Hermes Agent,
  Gemini CLI, Antigravity CLI and Cursor, and their packages (the Agent Plugins package, the Gemini CLI extension, the
  Cursor plugin).
- [docs/moving-from-spaces.md](docs/moving-from-spaces.md): coming from Cua Spaces' Keyvault.
- [bench/README.md](bench/README.md): the benchmark, with each cited run's records in [bench/runs/](bench/runs/).
- [TESTING.md](TESTING.md): every test and how to run it.
- [skills/metacomputer/](skills/metacomputer/): the skill itself, with the desktop and browser rules verified on an
  Ubuntu computer in [DESKTOP.md](skills/metacomputer/DESKTOP.md) and [BROWSER.md](skills/metacomputer/BROWSER.md), a
  macOS computer's in [MACOS-DESKTOP.md](skills/metacomputer/MACOS-DESKTOP.md), and sign-ins, API keys and paying in
  [SECRETS.md](skills/metacomputer/SECRETS.md); the plugin adds Cua Driver's own guide and `learn`, the lessons skill.
- [docs/chrome-investigation.md](docs/chrome-investigation.md): how Chrome was added and why the input guard exists.
- [CHANGELOG.md](CHANGELOG.md): what changed.

## Contributing

Issues and pull requests are welcome. Before you change code:
- Read [architecture.md](architecture.md) and [CLAUDE.md](CLAUDE.md), which describes the repository's conventions.
- Settings belong in `config/defaults.env` and `config/local.env`. Don't hard-code a machine's names, paths or hosts.
- The optional hardening stays off by default, so metacomputer behaves like Cua Driver out of the box.
- Each cloud provider, coding agent, browser, guest OS, event sink and payment rail is a folder of its own
  (`providers/`, `coding-agents/`, `browsers/`, `guests/`, `sinks/`, `payments/`, each with a README for
  contributors), with its kind's framework in `lib/` (`lib/cloud/`, `lib/agentkit/`, `lib/browserkit/`,
  `lib/guestkit/`, `lib/sinkkit/`, `lib/paykit/`; this Mac and your own server are built into `lib/cloud/`). Shared
  code names one only on the lines its test allows: a test fails when it names one anywhere else. The hub's guards
  are modules in `lib/hubguards/`, run in the order `lib/hubguards/registry.py` lists; when you move hub or payment
  code, `tests/test_hub_parity.py` and `tests/test_payments_parity.py --old-ref <base>` check that what the hub and
  the vault answer stays the same.
- Run the tests in [TESTING.md](TESTING.md) that cover your change, and `scripts/check-public.sh -a` (it needs gitleaks: `brew install gitleaks`), which checks the tree and history for anything personal. For a change to how the agent works the desktop, the benchmark shows whether it helps.

Report security problems privately, as [SECURITY.md](SECURITY.md#reporting-a-vulnerability)
describes. Bugs in Cua Driver or Lume themselves belong upstream at
[trycua/cua](https://github.com/trycua/cua).

## Acknowledgements

metacomputer stands on [Cua](https://github.com/trycua/cua), the open-source project by Cua AI, Inc. (MIT), and
couldn't exist without it. Our thanks to the Cua team for building these in the open:

- **Cua Driver** runs every desktop metacomputer gives an agent, Ubuntu and macOS, on your Mac, on your other Macs and
  in the clouds. Your agent's tools are Cua Driver's tools: reading the accessibility tree, clicking and typing,
  windows, browsers and recordings.
- **Lume** runs the VMs on Apple's Virtualization framework. [mcomp-vm](https://github.com/metavert-io/metacomputer-vm)
  is metacomputer's build of Lume, adding the flags that turn off its host sharing.
- **cua-netgw**, Cua's network gateway, is the only network a VM on your Mac has: the public internet, and nothing of
  yours. metacomputer builds it from Cua's source with a small patch that makes its name rules hold, so it runs as
  mcomp-netgw (it uses gvisor-tap-vsock, Apache-2.0).

metacomputer is a way to run Cua's open-source stack yourself. Like mcomp-vm, it's made by Metavert, not by Cua, and
isn't endorsed by them.

The shell channel's routing, the hub and the benchmark's method come from Microsoft Research's
[Hybrid Computer Use](https://github.com/microsoft/Hybrid-Computer-Use) work. `tools/qcow2raw` uses Lima's
[go-qcow2reader](https://github.com/lima-vm/go-qcow2reader) (Apache-2.0). An Ubuntu computer runs Ubuntu, Firefox,
LibreOffice and, optionally, Google Chrome. [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) lists them with their
licenses; the Claude Code plugin carries the same notices and license.

## License

MIT License, © 2026 Metavert LLC. See [LICENSE](LICENSE).
