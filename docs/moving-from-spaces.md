# Moving from Cua Spaces' Keyvault to `metacomputer secrets`

If you used Cua Spaces and now run Cua's open-source stack yourself (Lume, Cua Driver)
through metacomputer, you have probably used Spaces' **Keyvault**. It comes with every
Spaces plan, including the free one. Keyvault keeps your saved passwords and teleported
browser sessions, asks you before each use, and types a login into a Space's browser
without the agent seeing it. `metacomputer secrets` does the same job for metacomputer's
VM, and this page maps one onto the other.

metacomputer is MIT-licensed and shares no code with Spaces. Its vault is its own,
written from scratch. The compatibility described here covers names only: command verbs
and audit event names, matched to Keyvault's public documentation so that your habits
carry over. Nothing here talks to Spaces, and nothing needs a Cua account.

**There are no `request_site_login` or `teleport_browser_session` MCP tools.** Claude signs
in by running `metacomputer secrets fill` or `login` itself, under the same approvals
(below, "Signing in").

## At a glance

| Keyvault (Cua Spaces) | metacomputer |
| --- | --- |
| `cua keyvault status` | `metacomputer secrets status` |
| `cua keyvault init` / `init --passphrase` | `metacomputer secrets init` (always a passphrase, typed twice; `--passphrase` is accepted). The vault is also bound to this Mac's Secure Enclave, and `init` prints a recovery key once |
| `cua keyvault unlock` / `unlock --passphrase` | `metacomputer secrets unlock [--for 30m]`, in your own terminal, which stays open and shows every request (`--passphrase` is accepted) |
| `cua keyvault lock` | `metacomputer secrets lock` (anyone may: it only restricts), or Ctrl-C in the unlock terminal |
| `cua keyvault import-passwords --browser chrome [--profile P] [--site S]` | `metacomputer secrets import-passwords --browser chrome [--profile P] [--site S]`; also `--csv FILE` for an export from Chrome, the macOS Passwords app, 1Password or Bitwarden, and `--dry-run` |
| `cua keyvault import-session --app chrome --site S` | `metacomputer secrets import-session --browser chrome --site S --name NAME --to-profile P` (`--app chrome` is accepted) |
| `cua keyvault requests [--json]` | `metacomputer secrets requests [--json]` |
| `cua keyvault approve ID` (Touch ID or your login password) | `metacomputer secrets approve ID` (Touch ID or your login password); `--passphrase` uses the vault passphrase instead |
| `cua keyvault deny ID` | `metacomputer secrets deny ID` |
| Unlocking an item (no prompt for it) | `metacomputer secrets policy NAME --approval session` |
| An unattended rule for a site and an agent, with an expiry | `metacomputer secrets rule add --site https://S --project DIR --for 8h` (or `--secret NAME`, `--session NAME`); `rule list`, `rule remove ID` |
| MCP `request_site_login` | no such tool: Claude runs `metacomputer secrets fill` or `login` (below, "Signing in") |
| MCP `teleport_browser_session` | no such tool: Claude runs `metacomputer secrets session load NAME --site S` (below) |
| MCP `teleport_app` | not applicable (below) |
| SDK `space.request_site_login(url, options)` | no such call: a script runs `metacomputer secrets login` the same way |
| Audit `login.request`, `login.authorize`, `login.fill`, `login.denied` | the same names, in each record's `event` field beside metacomputer's own `op`; in webhook sinks as the CloudEvents extension `mcompevent`, in OTLP as `metacomputer.event` |
| Recovery key | `metacomputer secrets recover` with the recovery key `init` printed |

## Signing in

Claude follows skills/metacomputer/SECRETS.md, which comes with the plugin:

1. It opens the sign-in page in the VM's Firefox (human mode), which sites flag as automated
   less often than a Chrome driven through DevTools.
2. It clicks into the username field and runs `metacomputer secrets fill NAME --field username
   --human`, then the same for the password; a 2FA code takes `--field otp`. In page-mode
   Chrome, `metacomputer secrets login NAME --username-selector CSS --password-selector CSS`
   fills both fields under one approval; it can add `--origin https://site` to allow only one
   of a login's sites, and `--browser-pid PID` to allow only the Chrome it opened.
3. The vault checks each field in the VM, on the login's exact origin, and asks you:
   - in the unlock terminal;
   - or with `metacomputer secrets approve ID` (Touch ID or your login password; the
     request id is in the unlock terminal and in `secrets requests`).

   It then types the value itself. Claude gets back the site and the number of characters
   typed, never a value.
4. Claude submits the form itself and checks the page.

A session you imported with `import-session` loads the same way, as
`metacomputer secrets session load NAME --site github.com`. Only the cookies that site
gets go to the VM. A driver profile with no cookie store yet has to be opened once in
page-mode Chrome first; the vault says so before it asks you.

If Claude stops a `login` or `fill` (or it's killed), the vault withdraws the request: a
question still waiting is withdrawn, and no further step starts.

## What's the same

- Everything you import asks before every use by default (`each`), and one approval
  covers one use (a field; with `login`, the username and password together). A secret you add yourself
  with `set` doesn't ask once the vault is unlocked, unless you give it `--approval each`
  (or later `policy NAME --approval each`, or unlock with `--confirm each`).
- Approving with Touch ID or your login password, from any terminal (`approve ID`). With
  `unlock --touch-id`, every question also shows that dialog by itself.
- Items you relax (`policy ... --approval session`) and unattended rules that expire.
  Making either needs you: the passphrase, or the dialog for a rule.
- **Identity providers always ask** and can't be relaxed. These are Google's, Microsoft's,
  Apple's and Okta's sign-in pages; the list is in SECURITY.md, "Identity providers always
  ask".
- A password is typed only on its login's exact origin; a look-alike or a redirect is
  refused before anything is typed.
- Cookies are copied into the sandbox's own browser, re-encrypted with that browser's key.
  Your Mac's Chrome key is never copied anywhere.
- A hash-chained audit log, with the site-login event names, the requester (Claude Code
  session and project), the origin, the VM and a masked username.
- Importing Chrome's saved passwords reads Chrome's "Chrome Safe Storage" key from your
  login keychain, after macOS asks you.

## What differs

- **The unlock terminal.** The vault is unlocked by `unlock` in a terminal you keep open.
  It shows each request and its outcome, and by default you approve there by typing the
  secret's name. `approve ID` is an extra way to answer, not a replacement. The vault
  locks when that terminal closes, on Ctrl-C, when its time is up, or with `lock`.
- **The passphrase is always typed.** There is no OS-key-store unlock without a passphrase,
  and no `--passphrase-stdin`: a passphrase piped in by a script could be piped in by any
  program running as you. With the Secure Enclave (the default), a copy of the vault file
  can't be opened on another Mac with the passphrase alone; the recovery key opens it.
- **Who asked is a Claude Code session and its project folder**, taken from the process
  tree, not a signed app identity. Unattended rules are keyed on that project folder
  (`--project DIR`) instead of an agent's name.
- **The use happens while Claude waits.** `secrets login` and `fill` wait while you
  decide, and go ahead as soon as you allow them. A request waits for you for up to 2
  minutes; after that, it's refused.
- **Claude submits the form.** The vault types the values; Claude clicks the sign-in
  button and checks the page.
- TOTP codes and API keys (through a proxy with short-lived tokens) are metacomputer's own
  features.

## Not supported

- **`teleport_app`.** Spaces copies a Mac app's session into a macOS sandbox. metacomputer
  doesn't copy an app's session from your Mac: its Ubuntu VM can't run a Mac app, and a macOS
  computer ([docs/macos.md](macos.md)) starts with none of your apps or their data. The
  equivalent for the web is `secrets session load` (a sealed browser session, Ubuntu computers). For a Linux
  app, install it in the VM (README, "Add apps") and sign in there.
- **Firefox sessions and Firefox passwords.** Sessions load into Chrome only. For Firefox
  logins, export a CSV from a password manager and use `--csv`.
- **localStorage and IndexedDB.** `import-session` brings cookies only. Chrome keeps
  localStorage in LevelDB stores that can't be merged into another profile reliably, so a
  site that keeps its sign-in there needs a fresh sign-in in the VM.
- **Saved passwords delivered into the sandbox's browser.** As in Keyvault, an agent can
  only use a password to sign in, never have it delivered. metacomputer has no option to
  write passwords into the VM's Chrome.
- **A session's lifetime.** Loaded cookies stay in the driver profile until you delete it
  (`metacomputer browser profiles --delete NAME`) or reset the VM.
- **Relays.** The vault runs on your Mac and nowhere else. A computer on another Mac or in a
  cloud gets its fills from there too, so your Mac has to be on.
- **The Keyvault page in the Spaces app** (items per app, site icons, "Disable Keyvault").
  `metacomputer secrets list`, `requests`, `rule list` and `audit` cover the same ground
  in a terminal.

## Bringing your logins over

Keyvault documents no export, so bring your logins in from where they came from. Run
these in your own terminal:

```bash
metacomputer secrets init                      # once: a passphrase, and a recovery key to write down
metacomputer secrets import-passwords --browser chrome --dry-run    # what would come in: sites and masked usernames
metacomputer secrets import-passwords --browser chrome              # macOS asks about Chrome's key: Allow
metacomputer secrets import-passwords --csv ~/Downloads/Passwords.csv   # the macOS Passwords app (File > Export), with 2FA codes
metacomputer secrets import-passwords --csv ~/Downloads/1password.csv   # or a 1Password, Bitwarden or Chrome export
metacomputer secrets import-session --browser chrome --site github.com --name github --to-profile github
metacomputer secrets bind                      # pin the VM (check its host key fingerprint, then type yes)
metacomputer secrets unlock --for 2h           # keep this terminal open while Claude works
```

- Everything imported asks before each use, as items do in Keyvault until you unlock them.
  Relax one with `policy NAME --approval session`, or allow one project for a while with
  `rule add`.
- A CSV export holds every password in plain text: delete it once it's imported.
- Then ask Claude to "log me into github.com in the virtual computer". It runs
  `metacomputer secrets login` (or `fill`), and you approve in the unlock terminal or with
  `metacomputer secrets approve ID`.

SECURITY.md, "Secrets and logins", has the full model: what each check holds and what it
doesn't.
