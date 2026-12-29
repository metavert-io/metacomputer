// mcomp-vault: the commands.
import Darwin
import Foundation

/// `mcomp-vault help`: the core's commands, with the payment rails' lines in their two places (vault/PaymentRails.swift
/// railHelp), each rail's where its own order puts it.
let usageText = usageHead + railHelp(.yourTerminal) + usageMiddle + railHelp(.anywhere) + usageTail

private let usageHead = """
mcomp-vault: credentials for the metacomputer VM, used without passing through the conversation.
(Usually run as `metacomputer secrets ...`, which fills in the current VM.)

In your own terminal (these ask for the vault passphrase):
  init [--no-enclave] [--passphrase]     create the vault (bound to this Mac's Secure Enclave when it has one;
                                         prints a one-time recovery key)
  set NAME --kind password|totp|text --origin https://site [--origin ...]
      [--username U] [--approval session|each] [--project DIR ...] [--replace]
  set NAME --kind api --api-host api.example.com [--header 'Authorization: Bearer {value}']
      [--api-path-prefix /v1] [--answer-timeout 30m] [--approval session|each] [--project DIR ...] [--replace]
                                         store a secret (the value is typed, not echoed); --replace rotates it and keeps
                                         every setting you don't type again (it says which, and what changed);
                                         --answer-timeout: how long one proxied answer may take (default 10m, at most 1h)
  set NAME --kind card [--label "Agent Visa"] [--pay ask|agent] [--origin https://shop ...] [--currency USD]
      [--max-purchase 50] [--max-per 200/30d] [--merchant-max https://shop=100/30d ...] [--project DIR ...] [--replace]
                                         a payment card: number, expiry, security code, name and postal code are typed
                                         (hidden); every purchase asks you unless --pay agent (then the caps hold it)
  set NAME --kind shop [--label L] [--pay ask|agent] [caps as above]
                                         the policy and caps for purchases through your own Shop account
  delete NAME                            remove a secret
  bind VM --port P --host-key-line LINE --fill-key PATH --fill-user U --ops-key PATH --ops-user U
      [--proxy-key PATH --proxy-user U --proxy-port N] --gateway PATH
                                         pin how to reach a VM (you confirm with "yes")
  rekey [--enclave | --no-enclave]       new passphrase, new data key (and a new recovery key)
  recover [--no-enclave]                 open the vault with its recovery key; set a new passphrase
  rotate-session-key                     re-encrypt every sealed browser session under a new key
  session policy NAME --approval session|each      whether loading a sealed session asks first
  session delete NAME                    remove a sealed browser session
  audit-sink add NAME --kind webhook|otlp|syslog|ntfy --url URL|ask [--header 'Name: value|{ask}' ...]
      [--ca FILE] [--required]           send every audit event off this Mac (prints its key once;
                                         `ask` and {ask} are typed with the echo off)
  audit-sink show NAME --key | remove NAME
  policy NAME [--approval session|each] [--answer-timeout 30m|default]
                                         whether a secret's uses ask first; an api secret's answer time limit
                                         (without typing its value again)
  policy CARD [--pay ask|agent] [--label L] [--currency USD] [--max-purchase 50] [--max-per 200/30d]
      [--merchant-max https://shop=100/30d ...] [--no-caps]
                                         a card's (or shop entry's) pay policy and caps
  dest add NAME --run PROGRAM [--arg A ...] [--check-arg A ...] [--stdin value|line|env] [--pass-env VAR ...] [--replace]
  dest add NAME --vault --kind text --origin https://site [...] | --vault --kind api --api-host H [--header T] [--replace]
                                         where captured keys go: a program you pin (the value on its stdin, never its
                                         arguments) or this vault; `dest remove NAME`
  capture-policy --outside-rules refuse|ask
                                         a capture no capture rule covers: refused (the default) or asks you once
  capture-rollback NS/NAME [--to DEST ...]
                                         a rotated key's previous value back into its destinations
  mint-setup KIND --adapter PATH --python PATH [--setting NAME=VALUE ...] [--template NAME=FILE ...] [--replace
      [--keep-credential]]               a kind of key the vault makes itself through its vendor's API: the adapter
                                         pinned, the admin credential typed hidden and kept inside the vault
  mint-remove KIND | mint-revoke NS/NAME a kind (and its credential) out of the vault; a minted key deleted at the
                                         vendor (its destinations named)
  mint-resolve NS/NAME                   after you've looked at the vendor, forget the keys a mint that got no usable
                                         answer may have made; or give up a rotation that a destination hasn't taken
                                         (the new key deleted, the earlier one kept)

"""

private let usageMiddle = """
  presence on|off|auto                   presence mode by default (auto: on where this Mac has Touch ID)
  import-passwords --browser chrome [--profile NAME] [--site HOST ...] [--dry-run]
  import-passwords --csv FILE [--site HOST ...] [--dry-run]
                                         bring saved logins in: Chrome's (macOS asks for its Safe Storage key),
                                         or a Chrome, Passwords app, 1Password or Bitwarden export; they ask at each use
  import-session --browser chrome --site HOST [--site ...] --name NAME --vm VM --to-profile P
      [--profile NAME] [--allow-identity-provider] [--replace] [--dry-run]
                                         seal a site's cookies from your Chrome as a session for the VM's
                                         page-mode Chrome (cookies only, not localStorage); every load asks
  unlock [--for 30m] [--confirm session|each] [--allow-multiplexer] [--touch-id] [--require-presence | --no-require-presence]
                                         serve requests from this terminal until Ctrl-C or the time is up;
                                         --touch-id also shows macOS's Touch ID / login password dialog per question;
                                         presence mode: every approval needs that dialog or the passphrase

You, from any terminal (they need Touch ID / your login password, or the passphrase):
  approve ID [--passphrase]              allow one waiting request, for this one use
  rule add (--secret NAME | --site https://site | --session NAME) --project DIR --for 8h [--passphrase]
                                         an unattended rule: that use by Claude Code sessions in DIR doesn't ask,
                                         until it expires (at most 30d); never for an identity provider
  rule add code --site https://site --from stdin [--link-host H ...] [--project DIR] [--expires 7d] [--passphrase]
  rule add relay --from-host H --to https://site [--link-host H ...] [--project DIR] [--expires 7d] [--passphrase]
                                         one-time codes piped in with no terminal, or relayed from pages on H, go
                                         into that site without asking (at most 30d); never an identity provider
  rule add capture --site https://site --names NS/PATTERN [...] --to DEST [...] [--rotate | --allow-unchecked]
      [--expires 90d] [--passphrase]     keys a page on that site shows go into those destinations as those names
                                         without asking; new names only unless --rotate (your own terminal only; a
                                         destination with no --check-arg needs --allow-unchecked for new names only)
  rule add mint --kind KIND --targets PATTERN [...] --names NS/PATTERN [...] --to DEST [...] [--rotate |
      --allow-unchecked] [--lifetime 90d] [--project DIR] [--expires 90d] [--passphrase]
                                         keys of that kind made for those targets go into those destinations as those
                                         names without asking (your own terminal only); --rotate also deletes the old
                                         key at the vendor once every destination has the new one
  give ID --vm VM                        the value for a waiting one-time code request (of that VM), from stdin only (typed
                                         hidden at a terminal, or one line from a pipe); a terminal follows the
                                         usual approval, a pipe needs a `rule add code`

From anywhere (Claude uses these; they work only while the vault is unlocked):
  list [--json]                          names, kinds, sites, approval, age, use counts (never values)
  fill NAME --vm VM --field password|username|otp|text [--profile P] [--browser-pid PID] [--selector CSS] [--origin URL] [--request-id ID]
                                         type a value into the focused field of the VM's page-mode Chrome
  fill NAME --vm VM --field password|username|otp --human [--window-id N]
                                         ...or of a human-mode browser (Firefox, a Chrome started normally): its site
                                         from the address bar, typed as real keys through the driver
  ask --vm VM --site https://site --kind code|link --why TEXT [--into TAB/FIELD | --human] [--ttl 10m] [--wait 5m] [--json]
                                         a one-time code or sign-in link request for the person; prints its id at once
  code --vm VM --site https://site (--into TAB/FIELD | --human) [--kind link] [--json] < value
                                         ask, give (from stdin) and fill in one step; never prints the value
  relay --vm VM --from TAB/ELEMENT --to TAB/FIELD --site https://site [--kind code|link] [--json]
                                         read a code (or link) from a page element in the VM and fill (open) it
  fill --request ID --vm VM [--selector CSS | --human]   a given, approved request (of that VM) into the tab on its site
  login NAME --vm VM --password-selector CSS [--username-selector CSS] [--profile P] [--browser-pid PID] [--origin URL] [--request-id ID]
                                         sign in: username and password into those fields, under one approval
  session save NAME --vm VM --profile P [--replace]   seal a Chrome profile from the VM (always asks)
  session load NAME --vm VM [--profile P] [--site HOST ...]
                                         put a sealed profile back, under its own name (--site: only those
                                         sites' cookies, from an imported session)
  pay CARD --vm VM --origin https://shop (--total-selector CSS | --human [--total-label TEXT]) [--frame-origin URL ...]
      [--profile P] [--browser-pid PID] [--fill PART=CSS ...]
                                         start a purchase: the merchant's agent rules, the page's total, the caps, then
                                         your approval (unless an agent card); prints a purchase id (it lasts 10 min)
  pay --purchase KEY --vm VM --field number|exp|exp-long|exp-month|exp-year|exp-year2|cvc|name|zip [--selector CSS] [--human]
                                         one part of the card into the tab on that site (each part once; KEY: pay's purchase_id)
  pay --purchase KEY --done              end it

"""

private let usageTail = """
  token NAME --vm VM [--ttl 15m]         a short-lived token for an api secret, and the proxy URL in the VM
  token renew ID|--all --vm VM [--ttl 15m]
                                         keep live tokens going (the same token in the VM): asks like a new token,
                                         never past the unlock or 12 h after the token was made
  tokens [--json]   revoke ID|--all      live tokens; end them
  requests [--json]                      uses waiting for your approval: id, who asked, site, masked username, age
  settle [--timeout S]                   wait until the unlock process has finished every request it got before this
  lock                                   end the running unlock now (anyone may: it only restricts)
  deny ID                                refuse a waiting request
  rule list [--json] | rule remove ID    unattended rules; remove one (a capture rule: your own terminal, the passphrase)
  capture-info [--json] | dest list [--json]
                                         capture rules, destinations, what was captured (names and fingerprints)
  mint KIND --for TARGET --as NS/NAME [--id-as NS/NAME] [--to DEST ...] [--rotate] [--json]
                                         a key made by its vendor's API, straight into your destinations under your
                                         mint rules (never shown); mint-retry NS/NAME finishes one; mint-info [--json]
  audit-sink list | show NAME | test NAME

Any time:
  status [--json]    audit [--tail N] [--json] | --head | --verify    selftest    version [--json]

fill, login, session and token: exit 0 ok, 2 refused, 3 locked, 4 error, 5 no confirmation (the request was sent and
no answer came: run `settle` before relying on it having stopped). ask, give, code, relay and fill --request also: 6 the
request expired (or was used already), 7 it needs your approval (`approve ID`; nothing waits, it expires on its own). Ctrl-C, SIGTERM or SIGHUP withdraws one: the unlock
process stops it (before its next step; a step in progress is ended) and confirms. A program outside Claude Code that
passes a request on for a Claude Code process adds --on-behalf-pid PID (recorded, unverified).
"""

func runMain(_ argv: [String]) -> Int32 {
    signal(SIGPIPE, SIG_IGN)
    hardenProcess()
    let paths = Paths.current()
    guard let cmd = argv.first else { oprint(usageText); return Exit.ok }
    let rest = Array(argv.dropFirst())
    // ssh's ProxyCommand for a provider's tunnel (a binding's tunnel_program): it touches no vault.
    if cmd == "_tunnel" { return runTunnel(rest) }
    #if MCOMP_VAULT_TESTING
    // A test build never touches a real vault: it needs its own folder, outside ~/Library.
    if !["selftest", "version", "help", "-h", "--help"].contains(cmd) {
        let d = ProcessInfo.processInfo.environment["MCOMP_VAULT_DIR"] ?? ""
        let lib = URL(fileURLWithPath: homeDirectory() + "/Library").resolvingSymlinksInPath().path + "/"
        let resolved = URL(fileURLWithPath: absolutePath(d.isEmpty ? "/" : d)).resolvingSymlinksInPath().path + "/"
        if d.isEmpty || resolved.hasPrefix(lib) {
            eprint("mcomp-vault: this is a TEST build; it runs only with MCOMP_VAULT_DIR set to a folder outside ~/Library")
            return Exit.failed
        }
    }
    #endif
    do {
        // The command line against its form's declaration (vault/ArgSpecs.swift), before anything runs.
        #if MCOMP_VAULT_TESTING
        if cmd == "_argspecs" { return cmdArgSpecs() }
        if cmd == "_payment_rails" { return cmdPaymentRails() }
        if !["test-legacy-totp-link", "test-agent-kind", "test-sink-cases", "test-mint-record"].contains(cmd) { try checkArgs(cmd, rest) }
        // Test builds: MCOMP_PARSE_ONLY=1 ends a command line its declaration took (tests/test_vault_ops.py's valid rows),
        // with 99 ("parse only: nothing was done"), never success.
        if ProcessInfo.processInfo.environment["MCOMP_PARSE_ONLY"] == "1" { oprint("parse-only: mcomp-vault \(cmd): taken"); return 99 }
        #else
        try checkArgs(cmd, rest)
        #endif
        switch cmd {
        case "init": return try cmdInit(paths, rest)
        case "set": return try cmdSet(paths, rest)
        case "delete": return try cmdDelete(paths, rest)
        case "bind": return try cmdBind(paths, rest)
        case "rekey": return try cmdRekey(paths, rest)
        case "recover": return try cmdRecover(paths, rest)
        case "rotate-session-key": return try cmdRotateSessionKey(paths, rest)
        case "unlock": return try cmdUnlock(paths, rest)
        case "lock": return try cmdLock(paths, rest)
        case "list": return try cmdList(paths, rest)
        case "fill": return try cmdFill(paths, rest)
        case "login": return try cmdLogin(paths, rest)
        case "ask": return try cmdAsk(paths, rest)
        case "give": return try cmdGive(paths, rest)
        case "code": return try cmdCode(paths, rest)
        case "pay": return try cmdPay(paths, rest)
        case "relay": return try cmdRelay(paths, rest)
        case "requests": return try cmdRequests(paths, rest)
        case "settle": return try cmdSettle(paths, rest)
        case "approve": return try cmdApprove(paths, rest)
        case "deny": return try cmdDeny(paths, rest)
        case "rule": return try cmdRule(paths, rest)
        case "dest": return try cmdDest(paths, rest)
        case "capture-policy": return try cmdCapturePolicy(paths, rest)
        case "capture-info": return try cmdCaptureInfo(paths, rest)
        case "capture-rollback": return try cmdCaptureRollback(paths, rest)
        case "mint": return try cmdMint(paths, rest)
        case "mint-info": return try cmdMintInfo(paths, rest)
        case "mint-retry": return try cmdMintRetry(paths, rest)
        case "mint-setup": return try cmdMintSetup(paths, rest)
        case "mint-remove": return try cmdMintRemove(paths, rest)
        case "mint-revoke": return try cmdMintRevoke(paths, rest)
        case "mint-resolve": return try cmdMintResolve(paths, rest)
        case "policy": return try cmdPolicy(paths, rest)
        case "presence": return try cmdPresence(paths, rest)
        case "import-passwords": return try cmdImportPasswords(paths, rest)
        case "import-session": return try cmdImportSession(paths, rest)
        case "session": return try cmdSession(paths, rest)
        case "token": return try cmdToken(paths, rest)
        case "tokens": return try cmdTokens(paths, rest)
        case "revoke": return try cmdRevoke(paths, rest)
        case "disconnect": return try cmdDisconnect(paths, rest)
        case "audit-sink": return try cmdAuditSink(paths, rest)
        case "status": return try cmdStatus(paths, rest)
        case "audit": return try cmdAudit(paths, rest)
        case "selftest": return rest.contains("--local-auth") ? localAuthSelftest() : selftest()
        #if MCOMP_VAULT_TESTING
        case "test-legacy-totp-link": return try testLegacyTOTPLink(paths, rest)
        case "test-agent-kind": return try testAgentKind(rest)
        case "test-sink-cases": return try testSinkCases(rest)
        case "test-mint-record": return try testMintRecord(paths, rest)
        #endif
        case "version": return cmdVersion(rest)
        case "help", "-h", "--help": oprint(usageText); return Exit.ok
        default:
            // A payment rail's command (vault/PaymentRails.swift): only a word the core hasn't taken.
            if let rc = try runRailCommand(cmd, paths, rest) { return rc }
            throw usageError("unknown command '\(cmd)' (mcomp-vault help)")
        }
    } catch let e as VaultError {
        eprint("mcomp-vault: \(e.message)")
        return e.code
    } catch {
        eprint("mcomp-vault: \(error)")
        return Exit.failed
    }
}

// MARK: - passphrase helpers

/// Ask for the passphrase and open the vault with it (the key is the caller's).
func unlockKey(_ paths: Paths) throws -> (VaultKey, Payload) {
    _ = try readHeader(paths)
    var pass = try readPassphrase(confirm: false)
    defer { wipe(&pass) }
    let (key, opened) = try openWithPassphrase(paths, pass)
    var payload = opened
    // 2FA codes an earlier build tied to their login by name are tied by the login's id from now on: migrated once, in
    // the one write below, and what's returned is exactly what was written (each legacy login gets one id, used by every
    // reference to it).
    if hasLegacyTOTPLinks(payload) {
        var notes: [String] = []
        try updateVault(paths, key) { p in
            notes = migrateLegacyTOTPLinks(&p)
            payload = p
        }
        for n in notes { oprint(clean("2FA code \(n)", max: 300)) }
        if !notes.isEmpty { audit(paths, ["op": "totp_links", "result": "ok", "changes": notes], macKey: vaultAuditKey(paths, key)) }
    }
    // Unattended rules an earlier version left when what they were made for was deleted or replaced: never for another secret or session of
    // that name. This version drops them itself, so they're looked for only once an earlier one has written the vault.
    if payload.rules_checked != true {
        var left: [UnattendedRule] = []
        try updateVault(paths, key) { p in
            left = p.rulesLeftBehind
            p.rules = p.rules?.filter { r in !left.contains { $0.id == r.id } }
            p.rules_checked = true
            payload = p
        }
        _ = recordDroppedRules(paths, key, left.map { $0.id }, why: "what it was made for had been deleted or replaced")
        for r in left {
            oprint(clean("Removed the unattended rule \(r.id) (\(r.what), for Claude Code sessions in \(tildePath(r.project)), until \(r.expires)): "
                         + "\(r.secret ?? r.session ?? "what it's for") was deleted or replaced after the rule was made. To have it for the one with that "
                         + "name now, make it again (`metacomputer secrets rule add`).", max: 900))
        }
    }
    return (key, payload)
}

#if MCOMP_VAULT_TESTING
/// Test builds only: the agent each case is (agentKindOf), one line each ("-" for none), for the cases lib/owners.py is
/// checked against too (tests/fixtures/agent_argv.json, as tests/agent_argv_cases.py makes them: [{"name": kernel name,
/// "exe": its executable or absent, "argv": [...] or null, "cwd": its working folder or null}]).
func testAgentKind(_ argv: [String]) throws -> Int32 {
    guard argv.count == 1, let data = FileManager.default.contents(atPath: argv[0]),
          let cases = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
        throw usageError("usage: test-agent-kind CASES.json")
    }
    for c in cases {
        let name = c["name"] as? String ?? ""
        let args = c["argv"] as? [String]
        let exe = c["exe"] as? String, cwd = c["cwd"] as? String
        oprint(agentKindOf(name, exe: exe, args: { args }, cwd: { cwd }) ?? "-")
    }
    return Exit.ok
}

/// Test builds only: each case through the vault's own copy of a rule the event stream has too, one line each
/// ({"out": its answer}), for the cases the stream's code is checked against too (each kind's tests/vault_cases.json, as
/// tests/sink_cases.py makes them: [{"fn": the rule, "kind": its sink kind, "in": {"s": its text, ...}}]).
func testSinkCases(_ argv: [String]) throws -> Int32 {
    guard argv.count == 1, let data = FileManager.default.contents(atPath: argv[0]),
          let cases = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
        throw usageError("usage: test-sink-cases CASES.json")
    }
    for c in cases {
        let i = c["in"] as? [String: Any] ?? [:]
        let s = i["s"] as? String ?? ""
        var out: Any = NSNull()
        switch c["fn"] as? String ?? "" {
        case "header_name": out = validHeaderName(s)
        case "url_ok": out = checkSinkURL(c["kind"] as? String ?? "", s) == nil
        case "otlp_severity": out = [sinkSeverity(s).otlp, sinkSeverity(s).text] as [Any]
        case "syslog_pri": out = syslogFacility * 8 + sinkSeverity(s).syslog
        case "ntfy_severity": out = [ntfyPriority[s] ?? 0, ntfySeverityTags[s] ?? []] as [Any]
        case "otlp_url": out = otlpLogsURL(s)
        case "time_ns": out = epochNanos(s)
        case "rejected":       // how many records the answer says were refused, or "error": a count that isn't one
            out = otlpRejected(Data(s.utf8)).map { NSNumber(value: $0.0) as Any } ?? "error"
        case "sd_escape": out = sdEscape(s)
        case "syslog_field": out = syslogField(s, max: (i["max"] as? NSNumber)?.intValue ?? 32)
        case "ntfy_endpoint":
            let ev = OutEvent(seq: 1, raw: "{}", e: ["op": "x"], verified: true, tamper: false)
            if let (root, body) = ntfyRequest(s, ev), let b = parseJSONObject(Array(body.utf8)) {
                out = [root.absoluteString, b["topic"] as? String ?? ""] as [Any]
            }
        case "signature":
            let sink = AuditSink(kind: "webhook", url: "https://h.example/", headers: [], required: false,
                                 hmac_key: i["key"] as? String ?? "", ca_pem: nil, created: "", start_seq: 0)
            out = sinkHeaders(sink, s, contentType: "").first { $0.0 == sinkSignatureHeader }?.1 ?? NSNull()
        case "cloudevent_type":
            let ev = OutEvent(seq: 1, raw: "{}", e: ["op": s], verified: true, tamper: false)
            out = (parseJSONObject(Array(cloudEventBody(ev).utf8))?["type"] as? String) ?? NSNull()
        default: out = "unknown fn"
        }
        oprint(jsonLine(["out": out]))
    }
    return Exit.ok
}

/// Test builds only: tie a 2FA code to a login by name, as an earlier build did (tests/test_vault_import.py).
func testLegacyTOTPLink(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let noID = argv.count == 3 && argv[2] == "--no-id"
    guard argv.count == 2 || noID, validName(argv[0]), validName(argv[1]) else { throw usageError("usage: test-legacy-totp-link TOTP LOGIN [--no-id]") }
    try requireTTY("test-legacy-totp-link")
    installPromptSignalHandlers()
    _ = try readHeader(paths)
    var pass = try readPassphrase(confirm: false)
    defer { wipe(&pass) }
    let (key, _) = try openWithPassphrase(paths, pass)
    try updateVault(paths, key) { p in
        p.secrets[argv[0]]?.totp_for = argv[1]
        if noID { p.secrets[argv[1]]?.id = nil }      // a login saved by an earlier build had no id
    }
    oprint("tied \(argv[0]) to \(argv[1]) by name")
    return Exit.ok
}

/// Test builds only: a mint record written as given (FILE: its JSON; --captured: a capture's), or the Python a kind was set up
/// with (PATH, as named; --no-prefix: without its installation), as another version of the vault might have left it. With --same:
/// whether each setup in OTHER.json is the same as KIND.json's for a mint for TARGET (sameForMint), a line for each.
func testMintRecord(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    if argv.count >= 4 && argv[0] == "--same" {
        let ks = try argv[2...].map { try JSONDecoder().decode(MintKind.self, from: Data(contentsOf: URL(fileURLWithPath: $0))) }
        for k in ks.dropFirst() { oprint(sameForMint(ks[0], k, target: argv[1]) ? "same" : "different") }
        return Exit.ok
    }
    let bare = argv.count == 4 && argv[3] == "--no-prefix"
    let kind = (argv.count == 3 || bare) && argv[0] == "--python" ? argv[1] : nil
    let captured = argv.count == 3 && argv[1] == "--captured" ? try JSONDecoder().decode(CapturedEntry.self, from: Data(contentsOf: URL(fileURLWithPath: argv[2]))) : nil
    guard kind != nil || (argv.count == 2 || captured != nil) && validCaptureName(argv[0]) else {
        throw usageError("usage: test-mint-record NS/NAME [--captured] FILE.json | --python KIND PATH [--no-prefix] | --same TARGET KIND.json OTHER.json ...")
    }
    let e = kind != nil || captured != nil ? nil : try JSONDecoder().decode(MintedEntry.self, from: Data(contentsOf: URL(fileURLWithPath: argv[1])))
    try requireTTY("test-mint-record")
    installPromptSignalHandlers()
    _ = try readHeader(paths)
    var pass = try readPassphrase(confirm: false)
    defer { wipe(&pass) }
    let (key, _) = try openWithPassphrase(paths, pass)
    try updateVault(paths, key) { p in
        if let k = kind {
            p.mint_kinds?[k]?.python = argv[2]
            if bare { p.mint_kinds?[k]?.prefix = nil }
            return
        }
        if let captured { var c = p.captured ?? [:]; c[argv[0]] = captured; p.captured = c; return }
        var m = p.minted ?? [:]
        m[argv[0]] = e
        p.minted = m
    }
    oprint("wrote \(kind ?? argv[0])'s record")
    return Exit.ok
}
#endif

/// Earlier builds tied a 2FA code to its login by the login's name, which a later login can take. Move each such tie to
/// the login's id (giving the login one if it has none), or clear it when no login of that name is left. Returns what
/// was done, one line each (empty: nothing to do).
/// Whether any 2FA code is tied by something other than a secret's id (an earlier build's login name). Changes nothing.
func hasLegacyTOTPLinks(_ p: Payload) -> Bool {
    let ids = Set(p.secrets.values.compactMap(\.id))
    return p.secrets.values.contains { $0.kind == "totp" && $0.totp_for.map { !ids.contains($0) } == true }
}

func migrateLegacyTOTPLinks(_ p: inout Payload) -> [String] {
    let ids = Set(p.secrets.values.compactMap(\.id))
    var notes: [String] = []
    for (k, v) in p.secrets.sorted(by: { $0.key < $1.key }) where v.kind == "totp" {
        guard let link = v.totp_for, !ids.contains(link), p.secrets[link]?.id != link else { continue }
        if let login = p.secrets[link], login.kind == "password" {
            let lid = login.id ?? newSecretID()
            p.secrets[link]?.id = lid
            p.secrets[k]?.totp_for = lid
            notes.append("\(k): tied to the login \(link) by its id now")
        } else {
            p.secrets[k]?.totp_for = nil
            notes.append("\(k): no login named \(link) is left, so it's tied to no login now (a later import gives that site's login a code of its own)")
        }
    }
    return notes
}

/// The age of an ISO time, like "12 days".
func age(_ iso: String?) -> String? {
    guard let s = iso else { return nil }
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime]
    guard let d = f.date(from: s) else { return nil }
    let days = Int(Date().timeIntervalSince(d) / 86400)
    return days == 0 ? "today" : (days == 1 ? "1 day ago" : "\(days) days ago")
}

// MARK: - set / delete

/// Test builds only: take --api-host without checking it, as an earlier vault took ones it refuses now (a port past 65535,
/// an empty label), to test what a key saved with one does then (MCOMP_VAULT_TEST_EARLIER_API_HOST=1).
func testEarlierAPIHost() -> Bool {
    #if MCOMP_VAULT_TESTING
    return ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_EARLIER_API_HOST"] == "1"
    #else
    return false
    #endif
}

func cmdSet(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "set")
    guard a.positional.count == 1 else {
        throw usageError("usage: set NAME --kind password|totp|text|api|card|shop ... (mcomp-vault help)")
    }
    let name = a.positional[0]
    guard validName(name) else { throw usageError("names: letters, digits, '.', '_' and '-' (1-64), not starting with '-'") }
    let kind = a.last("kind") ?? ""
    guard ["password", "totp", "text", "api", "card", "shop"].contains(kind) else { throw usageError("--kind password, totp, text, api, card or shop") }
    let isPay = kind == "card" || kind == "shop"
    // (Amounts typed without --currency are in the card's own, so with --replace they're read once its settings are at hand.)
    let cardOpts = try parseCardOptions(a, existing: nil, amounts: !isPay || !a.has("replace") || a.last("currency") != nil)
    if kind != "card" && (cardOpts.singleUse || cardOpts.merchantLocked || cardOpts.allowFrames != nil) {
        throw usageError("--single-use, --merchant-locked and --allow-frame go with --kind card")
    }
    if !isPay && (cardOpts.given || a.has("no-caps")) {
        throw usageError("--pay, --label, --currency, --max-purchase, --max-per, --merchant-max and --no-caps go with --kind card or shop")
    }
    if isPay && a.last("approval") != nil {
        throw usageError("a card's purchases follow --pay ask|agent (every purchase asks you by default), not --approval")
    }
    var origins: [String] = []
    for o in a.all("origin") {
        guard let c = canonicalOrigin(o) else {
            throw usageError("--origin \(o): give a site as https://host[:port] (no path); http only for 127.0.0.1 or localhost with a port")
        }
        if !origins.contains(c) { origins.append(c) }
    }
    var apiHost: String?, apiHeader: String?, apiPrefix: String?, answerTimeout: Int?
    if kind == "api" {
        if let t = a.last("answer-timeout") { answerTimeout = try parseAnswerTimeout(t) }
        guard origins.isEmpty else { throw usageError("--origin is for secrets typed into pages; api secrets name --api-host") }
        guard let h = a.last("api-host")?.lowercased(), validAPIHost(h) || testEarlierAPIHost() else {
            throw usageError("--api-host: the API's host name, like api.example.com (no scheme or path; a port from 1 to 65535 allowed, as :8443)")
        }
        apiHost = h
        if let template = a.last("header") {
            guard splitTemplate(template) != nil, clean(template, max: 400) == template else {
                throw usageError("--header: 'Name: text with {value}' (once), like 'Authorization: Bearer {value}' or 'x-api-key: {value}'")
            }
            apiHeader = template
        }
        if let p = a.last("api-path-prefix") {
            guard p.hasPrefix("/"), clean(p, max: 200) == p, !p.contains(".."), !p.contains("?"), !p.contains("#") else {
                throw usageError("--api-path-prefix: a path like /v1 (whole segments: it allows /v1 and /v1/..., never /v10)")
            }
            // Kept without a trailing slash: the proxy matches whole segments (pathWithin), so
            // /v1 and /v1/ mean the same, and / means every path.
            var norm = p
            while norm.hasSuffix("/") { norm.removeLast() }
            apiPrefix = norm.isEmpty ? nil : norm
        }
    } else {
        guard a.last("api-host") == nil, a.last("header") == nil, a.last("api-path-prefix") == nil, a.last("answer-timeout") == nil else {
            throw usageError("--api-host, --header, --api-path-prefix and --answer-timeout go with --kind api")
        }
        // A card pays wherever the user's agent shops unless --origin limits it to some merchants; a Shop entry has no site.
        if kind == "shop" && !origins.isEmpty { throw usageError("--origin goes with cards; a shop entry is the policy for purchases through your Shop account") }
        guard isPay || !origins.isEmpty else { throw usageError("at least one --origin https://site is needed: a secret fills only into the sites it names") }
    }
    let approval = a.last("approval")
    guard approval.map({ ["session", "each"].contains($0) }) ?? true else { throw usageError("--approval session or each") }
    let username = a.last("username")
    if let u = username {
        guard kind == "password" else { throw usageError("--username goes with --kind password") }
        guard !u.isEmpty, u.count <= 256, clean(u, max: 256) == u else { throw usageError("--username: 1-256 printable characters") }
    }
    var projects: [String] = []
    for p in a.all("project") {
        var isDir: ObjCBool = false
        let full = realPath(absolutePath(p)) ?? ""
        guard clean(full, max: 4096) == full, FileManager.default.fileExists(atPath: full, isDirectory: &isDir), isDir.boolValue else {
            throw usageError("--project \(p): an existing folder")
        }
        if !projects.contains(full) { projects.append(full) }
    }
    /// What's saved, apart from the value: every option typed, and of the secret there now each setting whose option wasn't
    /// (its approval and projects whatever kind it is, the rest from one of the same kind).
    func settings(_ old: Secret?) throws -> Secret {
        let same = old?.kind == kind ? old : nil, now = isoTime()
        var s = Secret(kind: kind, value: "", username: username ?? same?.username, origins: origins.isEmpty ? same?.origins ?? [] : origins,
                       approval: isPay ? "each" : approval ?? old?.approval ?? "session", created: old?.created ?? now,
                       rotated: old == nil ? nil : now, last_used: old?.last_used, uses: old?.uses ?? 0,
                       projects: projects.isEmpty ? old?.projects : projects, gen: newGen())
        if kind == "api" {
            s.api_host = apiHost
            s.api_header = apiHeader ?? same?.api_header ?? defaultAPIHeader
            s.api_path_prefix = a.last("api-path-prefix") == nil ? same?.api_path_prefix : apiPrefix
            s.api_answer_timeout_s = answerTimeout ?? same?.api_answer_timeout_s
        }
        if isPay {
            let o = try parseCardOptions(a, existing: same?.caps)
            s.card_label = o.label ?? same?.card_label ?? name
            s.caps = o.clearCaps ? nil : o.caps ?? same?.caps
            // An agent card pays without asking at the sites that was said for, never at others typed now.
            let elsewhere = same.map { !$0.origins.isEmpty && !Set(s.origins).isSubset(of: $0.origins) } ?? false
            s.pay = o.pay ?? (elsewhere ? nil : same?.pay)
            if kind == "card" {
                s.single_use = o.singleUse || same?.single_use == true ? true : nil
                s.merchant_locked = o.merchantLocked || same?.merchant_locked == true ? true : nil
                s.allowed_frames = (o.allowFrames ?? same?.allowed_frames).flatMap { $0.isEmpty ? nil : $0 }
                if s.merchant_locked == true && s.origins.isEmpty {
                    throw usageError("--merchant-locked: name the merchant the card is locked to, with --origin https://shop")
                }
            }
        }
        let account = same.flatMap { sameAccount($0, s) ? $0 : nil }
        s.id = account?.id ?? newSecretID()
        s.totp_for = account?.totp_for
        return s
    }
    if !a.has("replace") { _ = try settings(nil) }
    try requireTTY("set")
    installPromptSignalHandlers()
    let (key, existing) = try unlockKey(paths)
    if existing.secrets[name] != nil && !a.has("replace") {
        throw VaultError("a secret named \(name) exists: add --replace to rotate its value (or delete it first)")
    }
    _ = try settings(existing.secrets[name])        // (what's wrong with it is said before the value is asked for)
    var value: [UInt8]
    switch kind {
    case "card":
        value = Array(try readCardFromTerminal(name).encoded().utf8)
    case "shop":
        value = Array("-".utf8)         // nothing secret: it holds the policy and caps only
    case "password":
        value = try readHidden("Password for \(name): ")
        var again = try readHidden("The same password again: ")
        defer { wipe(&again) }
        guard again == value else { wipe(&value); throw VaultError("the two passwords differ") }
    case "totp":
        var raw = try readHidden("TOTP seed for \(name) (base32, or an otpauth:// address): ")
        defer { wipe(&raw) }
        var seed = try parseTOTPSeed(String(decoding: raw, as: UTF8.self))
        value = Array(base32Encode(seed).utf8)
        wipe(&seed)
    case "api":
        value = try readHidden("API key for \(name) (\(apiHost!)): ")
    default:
        value = try readHidden("Value for \(name): ")
    }
    defer { wipe(&value) }
    guard !value.isEmpty, value.count <= 4096, String(validating: value, as: UTF8.self) != nil else {
        throw VaultError("the value must be 1-4096 bytes of text")
    }
    if kind == "api", value.count < 8 || !value.allSatisfy({ (0x21...0x7E).contains($0) }) {
        throw VaultError("an API key is at least 8 printable ASCII characters, without spaces")
    }
    let stored = String(decoding: value, as: UTF8.self)
    var was: Secret?, saved: Secret?
    var unlinked: [String] = [], rules: [String] = []
    try updateVault(paths, key) { p in
        // On the vault as it is now: what another terminal changed while the value was typed here stays changed.
        was = p.secrets[name]
        if was != nil && !a.has("replace") { throw VaultError("a secret named \(name) was saved in the meantime: this one wasn't (--replace rotates that one's value)") }
        if was == nil && existing.secrets[name] != nil { throw VaultError("\(name) was deleted in the meantime: nothing was saved") }
        var s = try settings(was)
        s.value = kind == "shop" ? "" : stored
        // Another account than before: any 2FA code that belonged to the old one belongs to no login now (said, and recorded),
        // and a rule that names the secret goes, so neither can pass to the new one.
        if let o = was, !sameAccount(o, s) {
            if let oldID = o.id { for (k, v) in p.secrets where v.totp_for == oldID { p.secrets[k]?.totp_for = nil; unlinked.append(k) } }
            rules = p.dropRules(secret: name)
        }
        p.secrets[name] = s
        saved = s
    }
    guard let saved else { throw VaultError("nothing was saved") }
    unlinked.sort()
    var rec: [String: Any] = ["op": was == nil ? "set" : "rotate", "result": "ok", "name": name, "kind": kind, "approval_mode": saved.approval]
    if !saved.origins.isEmpty { rec["origins"] = saved.origins }
    if let h = saved.api_host { rec["api_host"] = h }
    if let t = saved.api_answer_timeout_s { rec["answer_timeout_s"] = t }
    if let pr = saved.projects { rec["projects"] = pr }
    if !unlinked.isEmpty { rec["totp_unlinked"] = unlinked }
    let settled = was.map { replacedWords(name, $0, saved, typed: Set(a.values.keys).union(a.flags)) } ?? []
    if isPay {
        rec["label"] = saved.card_label ?? name
        rec["pay"] = saved.pay ?? "ask"
        rec["caps"] = saved.caps?.words ?? "no caps"
        rec["approval_mode"] = nil
    }
    audit(paths, rec, macKey: vaultAuditKey(paths, key))
    if !unlinked.isEmpty { oprint("No longer tied to a login (\(name) now holds another account): \(unlinked.joined(separator: ", ")). A later import gives the new account a code of its own.") }
    let ruled = recordDroppedRules(paths, key, rules, why: "\(name) now holds another account")
    if !ruled.isEmpty { oprint("\(name) now holds another account." + ruled) }
    if isPay {
        oprint(payPolicyWords(name, saved, saving: was == nil ? "Saved" : "Replaced"))
        settled.forEach { oprint($0) }
        if let after = try? loadPayload(paths, key), let w = uncountedWords(name, saved, after) { oprint(w) }
        if let w = reusableCardWarning(saved) { oprint(w) }
        if kind == "card" { oprint(virtualCardAdvice) }
        return Exit.ok
    }
    let where_ = kind == "api" ? "https://\(saved.api_host ?? "?")" + (saved.api_path_prefix ?? "") : saved.origins.joined(separator: ", ")
    oprint((was == nil ? "Saved" : "Rotated") + " \(name) (\(kind)) for \(where_)"
           + (saved.projects.map { ", only for Claude Code sessions in \($0.map(tildePath).joined(separator: ", "))" } ?? "")
           + (saved.api_answer_timeout_s.map { ", each answer within \(durationWords($0))" } ?? "")
           + (saved.approval == "each" ? "; every use asks at the unlock terminal." : "."))
    settled.forEach { oprint($0) }
    return Exit.ok
}

let defaultAPIHeader = "Authorization: Bearer {value}"

/// Whether a replacement is the same secret as before: the same kind, username, sites and API host. Then it keeps its id, and a
/// 2FA code the login it belongs to; anything else is another account, with an id of its own. A card or shop entry is always
/// the same one: what it spent before goes on counting.
func sameAccount(_ a: Secret, _ b: Secret) -> Bool {
    a.kind == b.kind && (["card", "shop"].contains(a.kind)
        || ((a.username ?? "") == (b.username ?? "") && Set(a.origins) == Set(b.origins) && a.api_host == b.api_host))
}

/// What `set --replace` did with the settings there before, by their options: the ones that weren't typed again and stay, the
/// ones that changed, and of those the ones that allow more than before.
func replacedWords(_ name: String, _ was: Secret, _ now: Secret, typed: Set<String>) -> [String] {
    var kept: [String] = [], changed: [String] = [], more: [String] = []
    /// One setting, before and now, in words (nil: as without the option, which `none` says).
    func setting(_ option: String, _ old: String?, _ new: String?, none: String, allowsMore: Bool = false) {
        if old == new {
            if let o = old, !typed.contains(option) { kept.append("--\(option)" + (o.isEmpty ? "" : " \(o)")) }
            return
        }
        let line = "--\(option) " + (new == "" ? "" : "\(new ?? none) ") + "(was \(old ?? none))"
        if allowsMore { more.append(line) } else { changed.append(line) }
    }
    func list(_ l: [String]?) -> String? { (l ?? []).isEmpty ? nil : l!.joined(separator: ", ") }
    let same = was.kind == now.kind, pays = ["card", "shop"].contains(now.kind)
    if !same { changed.append("--kind \(now.kind) (was \(was.kind))") }
    if !pays {
        setting("approval", was.approval == "each" ? "each" : nil, now.approval == "each" ? "each" : nil, none: "session", allowsMore: now.approval != "each")
    }
    setting("project", list(was.projects?.map(tildePath)), list(now.projects?.map(tildePath)), none: "any project",
            allowsMore: was.projects.map { p in !(now.projects ?? []).allSatisfy { insideAny($0, p) } } ?? false)
    if same {
        setting("username", was.username, now.username, none: "none")
        setting("origin", list(was.origins), list(now.origins), none: "any site", allowsMore: !was.origins.isEmpty && !Set(now.origins).isSubset(of: was.origins))
        setting("api-host", was.api_host, now.api_host, none: "none")
        setting("header", was.api_header == defaultAPIHeader ? nil : was.api_header, now.api_header == defaultAPIHeader ? nil : now.api_header, none: defaultAPIHeader)
        setting("api-path-prefix", was.api_path_prefix, now.api_path_prefix, none: "/",
                allowsMore: was.api_path_prefix.map { p in now.api_path_prefix.map { !pathWithin($0, prefix: p) } ?? true } ?? false)
        let (t0, t1) = (was.api_answer_timeout_s ?? defaultAnswerTimeout, now.api_answer_timeout_s ?? defaultAnswerTimeout)
        setting("answer-timeout", t0 == defaultAnswerTimeout ? nil : durationWords(t0), t1 == defaultAnswerTimeout ? nil : durationWords(t1),
                none: durationWords(defaultAnswerTimeout), allowsMore: t1 > t0)
    }
    if same && pays {
        setting("label", was.card_label, now.card_label, none: name)
        setting("pay", was.pay == "agent" ? "agent" : nil, now.pay == "agent" ? "agent" : nil, none: "ask", allowsMore: now.pay == "agent")
        setting("single-use", was.single_use == true ? "" : nil, now.single_use == true ? "" : nil, none: "not")
        setting("merchant-locked", was.merchant_locked == true ? "" : nil, now.merchant_locked == true ? "" : nil, none: "not")
        setting("allow-frame", list(was.allowed_frames), list(now.allowed_frames), none: "none",
                allowsMore: !Set(now.allowed_frames ?? []).isSubset(of: was.allowed_frames ?? []))
        let (c0, c1) = (was.caps?.words ?? "no caps", now.caps?.words ?? "no caps")
        if c0 != c1 {
            let line = "caps: \(c1) (was \(c0))"
            if was.caps.map({ $0.loosened(to: now.caps) }) ?? false { more.append(line) } else { changed.append(line) }
        } else if was.caps?.isEmpty == false && typed.isDisjoint(with: ["currency", "max-purchase", "max-per", "merchant-max", "no-caps"]) {
            kept.append("caps: \(c0)")
        }
    }
    var out: [String] = []
    if !kept.isEmpty { out.append("Kept from before: \(kept.joined(separator: "; ")). (Type an option again to change it; to go without one, delete \(name) and set it again.)") }
    if !changed.isEmpty { out.append("Changed: \(changed.joined(separator: "; ")).") }
    if !more.isEmpty { out.append("Allows more than before: \(more.joined(separator: "; ")).") }
    return out.map { clean($0, max: 2000) }
}

/// `--answer-timeout`: how long one proxied answer for an api secret may take, minAnswerTimeout to maxAnswerTimeout.
func parseAnswerTimeout(_ s: String) throws -> Int {
    guard let n = parseDuration(s), n >= minAnswerTimeout, n <= maxAnswerTimeout else {
        throw usageError("--answer-timeout: like 90s, 30m or 1h (at least \(minAnswerTimeout)s, at most \(maxAnswerTimeout / 3600)h; the default is \(defaultAnswerTimeout / 60)m)")
    }
    return n
}

/// 1800 -> "30 min", 90 -> "90 s", 3600 -> "1 h".
func durationWords(_ s: Int) -> String {
    s % 3600 == 0 ? "\(s / 3600) h" : (s % 60 == 0 ? "\(s / 60) min" : "\(s) s")
}

func cmdDelete(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "delete")
    guard a.positional.count == 1, validName(a.positional[0]) else { throw usageError("usage: delete NAME") }
    let name = a.positional[0]
    try requireTTY("delete")
    installPromptSignalHandlers()
    let (key, existing) = try unlockKey(paths)
    guard existing.secrets[name] != nil else { throw VaultError("no secret named \(name)") }
    // A 2FA code that belonged to this login belongs to none now: a later login, even one given this name, never
    // inherits it (codes are tied to a login's id, which is never reused).
    var unlinked: [String] = [], rules: [String] = []
    try updateVault(paths, key) { p in
        let gone = p.secrets[name]?.id
        p.secrets[name] = nil
        rules = p.dropRules(secret: name)
        if let g = gone {
            for (k, v) in p.secrets where v.totp_for == g { p.secrets[k]?.totp_for = nil; unlinked.append(k) }
        }
    }
    unlinked.sort()
    var rec: [String: Any] = ["op": "delete", "result": "ok", "name": name]
    if !unlinked.isEmpty { rec["totp_unlinked"] = unlinked }
    audit(paths, rec, macKey: vaultAuditKey(paths, key))
    let ruled = recordDroppedRules(paths, key, rules, why: "\(name) was deleted")
    oprint("Deleted \(name)." + (unlinked.isEmpty ? "" : " Its 2FA code (\(unlinked.joined(separator: ", "))) stays, tied to no login now; delete it too if it's no longer needed.") + ruled)
    return Exit.ok
}

// MARK: - bind

/// A path bind will show and pin: printable text only, so it can't disguise itself on the terminal.
func checkPrintablePath(_ p: String, _ flag: String) throws {
    guard clean(p, max: 4096) == p else { throw usageError("--\(flag): the path has control or invisible characters; refusing") }
}

/// An SSH private key file for bind: a plain path (ssh gets it on its command line), 0600.
func checkKeyFile(_ raw: String, _ flag: String) throws -> String {
    let p = absolutePath(raw)
    try checkPrintablePath(p, flag)
    guard !p.contains(where: { $0 == " " || $0 == "\"" || $0 == "'" || $0 == "\t" }) else {
        throw usageError("--\(flag): a path without spaces or quotes")
    }
    var st = stat()
    guard stat(p, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { throw VaultError("no key file at \(p)") }
    guard st.st_mode & 0o077 == 0 else { throw VaultError("\(p) is readable by others (chmod 600 it)") }
    return p
}

func cmdBind(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: bind VM --port P --host-key-line LINE --fill-key PATH --fill-user U --ops-key PATH --ops-user U [--proxy-key PATH --proxy-user U --proxy-port N] (--gateway PATH | --host ADDRESS --host-key-alias mcomp-VM [--tunnel PROGRAM [--tunnel-arg=ARG ...]])"
    let a = try parseArgs(argv, command: "bind")
    guard a.positional.count == 1, validName(a.positional[0]) else { throw usageError(usage) }
    let vm = a.positional[0]
    // A computer reached over SSH elsewhere (docs/remote.md): its address and the name its host key is pinned under,
    // instead of a gateway on this Mac.
    var host: String?, alias: String?, computerID: String?
    if let h = a.last("host") {
        guard validHost(h) else { throw usageError("--host: the computer's address (an IP address or a DNS name)") }
        guard let al = a.last("host-key-alias"), validHostKeyAlias(al) else { throw usageError("--host-key-alias: mcomp-VM, the name its host key is pinned under") }
        guard a.last("gateway") == nil else { throw usageError("--gateway is for a VM on this Mac; a computer at --host has none") }
        host = h
        alias = al
    }
    // A provider's tunnel (Fly Sprites: sprite proxy -W :22), ssh's ProxyCommand: its program pinned by contents, as
    // the gateway's is, and its arguments as they are now.
    var tunnelProgram: String?, tunnelSHA: String?, tunnelArgs: [String]?, tunnelID: String?, tunnelCheck: [String]?
    if let t = a.last("tunnel") {
        guard host != nil else { throw usageError("--tunnel is for a computer at --host (its provider's tunnel carries SSH there)") }
        try checkPrintablePath(absolutePath(t), "tunnel")
        let tp = URL(fileURLWithPath: absolutePath(t)).resolvingSymlinksInPath().path
        try checkPrintablePath(tp, "tunnel")
        guard matches(tp, "^/[A-Za-z0-9._/+@_-]{1,400}$") else { throw usageError("--tunnel: a program's absolute path, without spaces or quotes") }
        guard access(tp, X_OK) == 0 else { throw VaultError("no tunnel program at \(tp)") }
        guard let sha = fileSHA256(tp) else { throw VaultError("cannot read the tunnel program at \(tp)") }
        let targs = a.values["tunnel-arg"] ?? []
        guard targs.count <= 16, targs.allSatisfy(validTunnelArg) else {
            throw usageError("--tunnel-arg: at most 16 words of letters, digits and ._:/@=+_- each")
        }
        tunnelProgram = tp
        tunnelSHA = sha
        tunnelArgs = targs
        // The provider's own id for the computer, and how the program asks about it: both or neither.
        let cargs = a.values["tunnel-check-arg"] ?? []
        if let tid = a.last("tunnel-id") {
            guard matches(tid, "^[A-Za-z0-9_-]{4,80}$") else { throw usageError("--tunnel-id: the provider's id for the computer") }
            guard !cargs.isEmpty, cargs.count <= 16, cargs.allSatisfy(validTunnelArg) else {
                throw usageError("--tunnel-id needs --tunnel-check-arg=ARG ...: how the tunnel's program asks the provider about it")
            }
            tunnelID = tid
            tunnelCheck = cargs
        } else if !cargs.isEmpty {
            throw usageError("--tunnel-check-arg goes with --tunnel-id")
        }
    } else if a.values["tunnel-arg"] != nil || a.last("tunnel-id") != nil {
        throw usageError("--tunnel-arg and --tunnel-id go with --tunnel")
    }
    guard let ps = a.last("port"), let port = Int(ps), port >= 1, port <= 65535 else { throw usageError("--port: the VM's SSH port (on 127.0.0.1, or at --host)") }
    guard let hkl = a.last("host-key-line"), let hostKey = normalizeHostKey(hkl) else {
        throw usageError("--host-key-line: the VM's public host key ('ssh-ed25519 AAAA...', or its known_hosts line)")
    }
    guard let fk = a.last("fill-key"), let ok = a.last("ops-key") else { throw usageError(usage) }
    let fillKey = try checkKeyFile(fk, "fill-key"), opsKey = try checkKeyFile(ok, "ops-key")
    if host != nil {
        guard let cid = readComputerID(computerIDPath(opsKey: opsKey)) else {
            throw VaultError("no identity beside the computer's keys (\(computerIDPath(opsKey: opsKey))): set it up "
                             + "first, with \(vmCommand(vm, "build")), then bind it")
        }
        computerID = cid
    }
    guard let fillUser = a.last("fill-user"), validUser(fillUser) else { throw usageError("--fill-user: the VM's fill account (mcfill)") }
    guard let opsUser = a.last("ops-user"), validUser(opsUser) else { throw usageError("--ops-user: the VM's desktop user (e.g. cua)") }
    var proxyKey: String?, proxyUser: String?, proxyPort: Int?
    if let pk = a.last("proxy-key") {
        proxyKey = try checkKeyFile(pk, "proxy-key")
        guard let pu = a.last("proxy-user"), validUser(pu) else { throw usageError("--proxy-user: the VM's proxy account (mcproxy)") }
        guard let pp = a.last("proxy-port").flatMap({ Int($0) }), pp >= 1024, pp <= 65535 else { throw usageError("--proxy-port: the proxy's port inside the VM") }
        proxyUser = pu
        proxyPort = pp
    }
    var gateway: String?, gwSHA: String?
    if host == nil {
        guard let g = a.last("gateway"), !g.isEmpty else { throw usageError("--gateway: the gateway program that serves the port (mcomp-netgw)") }
        try checkPrintablePath(absolutePath(g), "gateway")
        let gw = URL(fileURLWithPath: absolutePath(g)).resolvingSymlinksInPath().path
        try checkPrintablePath(gw, "gateway")
        guard access(gw, X_OK) == 0 else { throw VaultError("no gateway program at \(gw)") }
        guard let sha = fileSHA256(gw) else { throw VaultError("cannot read the gateway program at \(gw)") }
        gateway = gw
        gwSHA = sha
    }
    let gwHash = String((gwSHA ?? "").prefix(16))
    try requireTTY("bind")
    installPromptSignalHandlers()

    // These settings come from files any program of yours can change (the config, known_hosts),
    // so the person checks them here before they're pinned.
    let fp = hostKeyFingerprint(hostKey)
    oprint("""
    About to pin VM \(vm):
      SSH           \(host.map { "\($0):\(port), a computer reached over SSH (its host key pinned as \(alias ?? ""))" } ?? "127.0.0.1:\(port)")\(computerID.map { "\n  computer      \(String($0.prefix(16)))... (made again under this name, it has another: bind again then)" } ?? "")\(tunnelProgram.map { "\n  tunnel        \($0) \((tunnelArgs ?? []).joined(separator: " ")) (sha256 \(String((tunnelSHA ?? "").prefix(16)))...), run by this vault as ssh's ProxyCommand and ended when ssh goes" + (tunnelID.map { "\n  provider id   \($0) (asked before every connection: another computer of that name gets nothing)" } ?? "") } ?? "")
      host key      \(fp) (\(hostKey.split(separator: " ").first ?? ""))
      fills         as \(fillUser), key \(fillKey)
      sessions      as \(opsUser), key \(opsKey)
    """ + (proxyUser.map { "\n  api tokens    as \($0), key \(proxyKey!), proxy at 127.0.0.1:\(proxyPort!) in the VM" } ?? "\n  api tokens    (none: this VM has no proxy account)") + """

      gateway       \(gateway.map { "\($0) (sha256 \(gwHash)...)" } ?? "none: no gateway on this Mac; the pinned host key is the check")
    Check the host key on the VM itself before you agree: in the live view (metacomputer view),
    open a terminal in the VM and run
      ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
    Its SHA256 fingerprint must be the one above. If it isn't, don't pin it.
    """)
    let answer = readVisible("Type yes to pin these settings: ")
    guard answer == "yes" else { throw VaultError("not pinned") }
    let (key, _) = try unlockKey(paths)
    let b = VMBinding(ssh_port: port, host_key_line: hostKey, ops_key_path: opsKey, guest_user: opsUser,
                      fill_key_path: fillKey, fill_user: fillUser, proxy_key_path: proxyKey, proxy_user: proxyUser, proxy_port: proxyPort,
                      gateway_path: gateway, gateway_sha256: gwSHA, bound: isoTime(), ssh_host: host, host_key_alias: alias,
                      computer_id: computerID, tunnel_program: tunnelProgram, tunnel_sha256: tunnelSHA, tunnel_args: tunnelArgs,
                      tunnel_id: tunnelID, tunnel_check_args: tunnelCheck)
    try updateVault(paths, key) { p in p.vms[vm] = b }
    audit(paths, ["op": "bind", "result": "ok", "vm": vm, "ssh_port": port, "host_key": fp, "gateway": gateway ?? "none",
                  "remote": host != nil, "proxy": proxyUser != nil, "tunnel": tunnelProgram != nil], macKey: vaultAuditKey(paths, key))
    oprint("Bound VM \(vm): \(host ?? "127.0.0.1"):\(port), host key \(fp), fills as \(fillUser), sessions as \(opsUser)"
           + (proxyUser.map { ", api tokens as \($0)" } ?? "") + (gateway.map { ", gateway \($0)" } ?? ", no gateway (reached over SSH)"))
    return Exit.ok
}

// MARK: - unlock

func cmdUnlock(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    try refusePassphraseStdin(argv)
    // --passphrase, as other vaults spell it: unlocking always asks for it here.
    let a = try parseArgs(argv, command: "unlock")
    guard a.positional.isEmpty else {
        throw usageError("usage: unlock [--for 30m] [--confirm session|each] [--allow-multiplexer] [--touch-id] [--require-presence | --no-require-presence]")
    }
    guard !(a.has("require-presence") && a.has("no-require-presence")) else { throw usageError("--require-presence or --no-require-presence, not both") }
    let dur = a.last("for") ?? "30m"
    guard let seconds = parseDuration(dur), seconds <= 12 * 3600 else { throw usageError("--for: like 90s, 30m or 2h (at most 12h)") }
    let confirm = a.last("confirm") ?? "session"
    guard ["session", "each"].contains(confirm) else { throw usageError("--confirm session or each") }
    try requireTTY("unlock")
    let mux = terminalMultiplexer()
    let flag: Bool? = a.has("require-presence") ? true : (a.has("no-require-presence") ? false : nil)
    let (bio, bioDetail) = detectBiometry()
    // With --touch-id or presence mode the confirmation is the system's dialog (or the passphrase), which nothing
    // typed into the pane can give. (The vault's own setting is read after the passphrase; this uses what's known.)
    if let m = mux, confirm == "each", !a.has("allow-multiplexer"), !a.has("touch-id"), !(flag ?? (bio == .touchID || bio == .unavailable)) {
        throw VaultError("this terminal runs inside \(m), where any program of yours can type into it (including the answer to a confirmation), so --confirm each would protect nothing. Unlock in a terminal outside \(m), add --require-presence or --touch-id to confirm with Touch ID or your login password instead, or add --allow-multiplexer if you accept that")
    }
    try ensurePrivateDir(paths.dir)
    _ = try readHeader(paths)
    _ = try unixAddress(paths.socket)
    // One unlock at a time: hold this lock for as long as we run.
    let lfd = open(paths.unlockLock, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
    guard lfd >= 0 else { throw VaultError("cannot open \(paths.unlockLock)") }
    if flock(lfd, LOCK_EX | LOCK_NB) != 0 {
        let other = (try? readFileBytes(paths.unlockLock, max: 64)).map { String(decoding: $0, as: UTF8.self) } ?? "?"
        close(lfd)
        throw VaultError("the vault is already unlocked in another terminal (pid \(clean(other.trimmingCharacters(in: .whitespacesAndNewlines), max: 12)))")
    }
    ftruncate(lfd, 0)
    _ = writeAll(lfd, Array("\(getpid())\n".utf8))
    installPromptSignalHandlers()
    let (key, opened) = try unlockKey(paths)
    var payload = opened
    // Touch ID enrolled, seen once, keeps presence mode on by default from then on (fail closed): kept in the vault.
    // The audit log keeps it too: a vault file put back to an older copy that lacks it (or that says `presence off`
    // where the log's last setting doesn't) is caught here, and the stricter of the two holds.
    let history = auditPresenceHistory(paths, macKey: vaultAuditKey(paths, key))
    var rollback: String?
    if history.seen && payload.biometry_seen == nil {
        rollback = "this vault file has no record of Touch ID being enrolled, but its audit log has: the file may have been put back to an older copy"
    }
    // The stricter of the file's setting and the log's last authenticated one (on, then auto, then off): a file put back
    // to a copy from before `presence on` (or `auto`) can't relax it, whether it says off or auto.
    var setting = payload.require_presence
    if let lastMode = history.lastMode, presenceRank(lastMode) > presenceRank(setting) {
        let was = setting ?? "auto"
        setting = lastMode == "on" ? "on" : nil
        rollback = (rollback.map { $0 + "; and " } ?? "") + "this vault file says `presence \(was)`, but the audit log's last setting is `presence \(lastMode)`: the file may have been put back to an older copy"
    }
    if (bio == .touchID || history.seen) && payload.biometry_seen == nil {
        let now = isoTime()
        try updateVault(paths, key) { p in p.biometry_seen = now }
        payload.biometry_seen = now
        audit(paths, ["op": "presence", "result": "ok", "mode": "biometry_seen"] as [String: Any], macKey: vaultAuditKey(paths, key))
    }
    if let r = rollback {
        audit(paths, ["op": "presence", "result": "ok", "mode": "rollback_suspected", "reason": r], macKey: vaultAuditKey(paths, key))
    }
    var presence = resolvePresence(flag: flag, setting: setting, biometry: bio, detail: bioDetail, seen: payload.biometry_seen != nil)
    if let r = rollback {
        presence.2 = r + "; presence mode keeps the stricter setting" + (presence.2.map { ". " + $0 } ?? "")
    }
    if history.unreadable {
        // Then nobody can tell whether the file was put back: the strict answer, unless this unlock's flag says otherwise.
        let stays = flag == nil && !presence.0
        if stays { presence = (true, "the audit log can't be read, so presence mode stays on", nil) }
        presence.2 = "\(auditUnreadable), so this unlock can't tell whether the vault file was put back to an older copy"
            + (stays ? ": presence mode stays on (`--no-require-presence` turns it off for one unlock)" : "")
            + (presence.2.map { ". " + $0 } ?? "")
    }
    let server = UnlockServer(paths: paths, key: key, seconds: seconds, confirmEach: confirm == "each",
                              multiplexer: mux, allowMultiplexer: a.has("allow-multiplexer"), touchID: a.has("touch-id"),
                              presence: presence)
    let rc = try server.serve()
    ftruncate(lfd, 0)
    close(lfd)
    return rc
}

/// `lock`: end the running unlock now. Anyone may (it only restricts); the unlock terminal says who asked.
func cmdLock(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "lock")
    guard a.positional.isEmpty else { throw usageError("usage: lock") }
    do {
        let res = try request(paths, ["op": "lock"], timeout: 15)
        if a.has("json") { printResult(res, ["ok", "reason"]); return exitFor(res) }
        if res["ok"] as? Bool == true { oprint("Locked: the unlock process is ending; tokens end with it.") } else {
            eprint(clean("mcomp-vault: \(res["reason"] as? String ?? "no answer")", max: 300))
        }
        return exitFor(res)
    } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": true, "reason": "already locked"])) } else { oprint("The vault is already locked.") }
        return Exit.ok
    }
}

// MARK: - client side

enum ClientError: Error { case locked }

/// How long a withdrawn request waits for the unlock process to confirm that it stopped (it stops within a fraction
/// of a second; recording the outcome and its audit sinks may take longer).
let withdrawAckSeconds: TimeInterval = 40

/// One request to the unlock process; .locked when nothing is serving.
///
/// cancellable (for the ops in withdrawableOps): the request is withdrawn when this process gets SIGINT, SIGTERM or
/// SIGHUP, when its parent process ends (a wrapper killed), or at `timeout`. Withdrawing closes this side of the connection for writing; the unlock process takes that as
/// "stop": it stops before its next step, ends a step in progress (its ssh's process group) and withdraws a question,
/// then answers (status "cancelled", or the outcome if it had finished). That answer is the confirmation, waited for
/// up to withdrawAckSeconds (a second signal ends the wait). With no answer the error is Exit.unconfirmed:
/// `mcomp-vault settle` then waits until the unlock process has finished what it was doing.
func request(_ paths: Paths, _ req: [String: Any], timeout: Int, cancellable: Bool = false) throws -> [String: Any] {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw VaultError("cannot make a socket", code: Exit.error) }
    defer { close(fd) }
    var addr = try unixAddress(paths.socket)
    let rc = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    if rc != 0 { throw ClientError.locked }
    guard let uid = peerUID(fd), uid == getuid() else { throw VaultError("the vault socket belongs to another user; refusing", code: Exit.error) }
    setTimeouts(fd, seconds: timeout)
    if cancellable { installCancelSignalHandlers() }
    let parent = getppid()
    guard writeAll(fd, Array((jsonLine(req) + "\n").utf8)) else { throw ClientError.locked }
    var limit = timeout
    #if MCOMP_VAULT_TESTING
    if cancellable, let s = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_CLIENT_TIMEOUT"], let n = Int(s), n > 0 { limit = n }
    #endif
    let deadline = Moment().addingTimeInterval(TimeInterval(limit))
    var withdrawn: Moment? = nil
    var signalsSeen: Int32 = 0
    while cancellable {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let r = poll(&pfd, 1, 200)
        if r < 0 && errno != EINTR { break }
        if r > 0 { break }                       // the answer (or the end of the connection): read below
        if let w = withdrawn {
            if Moment().timeIntervalSince(w) >= withdrawAckSeconds || cancelSignals > signalsSeen {
                throw VaultError("withdrew the request, but the unlock process didn't confirm that it stopped (`mcomp-vault settle` waits until it has)",
                                 code: Exit.unconfirmed)
            }
            continue
        }
        var why: String? = nil
        if cancelSignals > 0 { why = "stopped by a signal" }
        else if getppid() != parent { why = "the program that ran it ended" }
        else if Moment() >= deadline { why = "no answer in \(limit) s" }
        if let why {
            signalsSeen = cancelSignals
            withdrawn = Moment()
            _ = shutdown(fd, SHUT_WR)
            eprint("mcomp-vault: withdrawing the request (\(why)); waiting for the unlock process to confirm that it stopped")
        }
    }
    setTimeouts(fd, seconds: cancellable ? 15 : timeout)
    guard let msg = readMessage(fd), let res = parseJSONObject(msg) else {
        // Sent, and no answer: the unlock process may still be working on it (or has ended).
        throw VaultError("no answer from the unlock process" + (withdrawn != nil ? " after withdrawing the request" : "")
                         + " (`mcomp-vault settle` waits until it has finished what it was doing)", code: Exit.unconfirmed)
    }
    if res["status"] as? String == "locked" { throw ClientError.locked }
    return res
}

/// settle: wait until the unlock process has finished every request it got before this one (it answers only then), or
/// isn't running. A requester that couldn't confirm that its request stopped (exit 5) runs this before going on.
func cmdSettle(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "settle")
    guard a.positional.isEmpty, let t = Int(a.last("timeout") ?? "600"), t > 0, t <= 3600 else {
        throw usageError("usage: settle [--timeout SECONDS] [--json]")
    }
    do {
        let res = try request(paths, ["op": "settle"], timeout: t)
        guard res["settled"] as? Bool == true else {
            oprint(jsonLine(["ok": false, "settled": false, "reason": clean(res["reason"] as? String ?? "no answer", max: 200)]))
            return Exit.error
        }
        oprint(jsonLine(["ok": true, "settled": true, "unlock": "running"]))
    } catch ClientError.locked {
        // Nothing serves: the unlock process ended (it ends only after the request it was serving has stopped).
        oprint(jsonLine(["ok": true, "settled": true, "unlock": "none"]))
    }
    return Exit.ok
}

let lockedMessage = "the vault is locked. Ask the user to run `metacomputer secrets unlock` in their own terminal (never ask for the passphrase or the value in chat), then try again."
let noVaultMessage = "there is no vault yet. Ask the user to create one and store the secret in their own terminal (`metacomputer secrets init`, then `metacomputer secrets set NAME ...`); never ask for the value in chat."

func lockedHint(_ paths: Paths) -> String { vaultExists(paths) ? lockedMessage : noVaultMessage }

func exitFor(_ res: [String: Any]) -> Int32 {
    switch res["status"] as? String {
    case "ok", "filled", "given": return Exit.ok
    case "denied": return Exit.denied
    case "locked": return Exit.locked
    case "needs_approval": return Exit.needsApproval
    case "expired": return Exit.expired
    default: return Exit.error
    }
}

func printResult(_ res: [String: Any], _ keys: [String] = ["ok", "name", "vm", "field", "profile", "origin", "chars", "bytes", "route",
                                                           "request_id", "reason"]) {
    var out: [String: Any] = [:]
    for k in keys { if let v = res[k] { out[k] = v } }
    if out["ok"] == nil { out["ok"] = false }
    oprint(jsonLine((cleanAll(out) as? [String: Any]) ?? ["ok": false]))
}

/// --browser-pid PID: the Chrome a fill or sign-in is for, by its browser process id (as it reports it).
func browserPIDOption(_ a: Args, _ req: inout [String: Any]) throws {
    guard let s = a.last("browser-pid") else { return }
    guard let n = Int(s), n > 1, n < Int(Int32.max) else { throw usageError("--browser-pid: a process id") }
    req["browser_pid"] = n
}

/// --request-id ID (the id the request gets if it has to wait for approval; 8 hex digits, unused) and
/// --on-behalf-pid PID (the Claude Code process a client says it asks for: shown and recorded as unverified, never trusted).
func useOptions(_ a: Args, _ req: inout [String: Any]) throws {
    if let id = a.last("request-id") {
        guard validRequestID(id) else { throw usageError("--request-id: 8 hex digits (0-9, a-f)") }
        req["request_id"] = id
    }
    if let p = a.last("on-behalf-pid") {
        guard let n = Int32(p), n > 1 else { throw usageError("--on-behalf-pid: a process id") }
        req["on_behalf_pid"] = Int(n)
    }
}

/// A use refused because the vault is locked: recorded (without the vault key, so `op` is one of Sinks.swift's lockedUses),
/// and said in the client's output.
func lockedUse(_ paths: Paths, _ op: String, _ fields: [String: Any]) -> Int32 {
    var rec = fields
    rec["op"] = op
    rec["result"] = "locked"
    if op == "fill" || op == "login" { rec["event"] = "login.denied" }
    audit(paths, rec)
    var out = fields
    out["ok"] = false
    out["reason"] = "locked"
    printResult(out, ["ok", "name", "vm", "field", "profile", "reason"])
    eprint("mcomp-vault: \(lockedHint(paths))")
    return Exit.locked
}

func cmdFill(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "fill")
    if a.last("request") != nil { return try cmdFillRequest(paths, a) }
    guard a.positional.count == 1, let vm = a.last("vm"), let field = a.last("field") else {
        throw usageError("usage: fill NAME --vm VM --field password|username|otp|text [--profile P] [--browser-pid PID] [--selector CSS] [--origin https://site]"
                         + " | fill NAME --vm VM --field password|username|otp --human [--window-id N] | fill --request ID [--selector CSS | --human]")
    }
    let name = a.positional[0]
    guard validName(name), validName(vm) else { throw usageError("names: letters, digits, '.', '_' and '-'") }
    guard ["password", "username", "otp", "text"].contains(field) else { throw usageError("--field password, username, otp or text") }
    var req: [String: Any] = ["op": "fill", "name": name, "vm": vm, "field": field]
    if a.has("human") {
        guard field != "text", a.last("profile") == nil, a.last("selector") == nil, a.last("browser-pid") == nil else {
            throw usageError("--human fills the focused field of a human-mode browser (Firefox, or a Chrome started normally): --field password|username|otp, and no --profile, --selector or --browser-pid")
        }
        req["human"] = true
        if let w = a.last("window-id") {
            guard let n = Int(w), n > 0 else { throw usageError("--window-id: the browser window's id (list_windows)") }
            req["window_id"] = n
        }
    } else if a.last("window-id") != nil {
        throw usageError("--window-id goes with --human")
    }
    if let p = a.last("profile") {
        guard validName(p) else { throw usageError("--profile: a driver profile name") }
        req["profile"] = p
    }
    if let s = a.last("selector") {
        guard s.count <= 300 else { throw usageError("--selector: at most 300 characters") }
        req["selector"] = s
    }
    if let o = a.last("origin") {
        guard canonicalOrigin(o) == o else { throw usageError("--origin: one of the secret's sites, as list shows it (https://site)") }
        req["origin"] = o
    }
    try browserPIDOption(a, &req)
    try useOptions(a, &req)
    let res: [String: Any]
    do { res = try request(paths, req, timeout: 300, cancellable: true) } catch ClientError.locked {
        return lockedUse(paths, "fill", ["name": name, "vm": vm, "field": field])
    }
    printResult(res, ["ok", "name", "vm", "field", "profile", "origin", "chars", "bytes", "route", "mode", "request_id", "reason"])
    return exitFor(res)
}

func cmdLogin(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: login NAME --vm VM --password-selector CSS [--username-selector CSS] [--profile P] [--browser-pid PID] [--request-id ID] [--origin https://site]"
    let a = try parseArgs(argv, command: "login")
    guard a.positional.count == 1, let vm = a.last("vm"), let ps = a.last("password-selector") else { throw usageError(usage) }
    let name = a.positional[0]
    guard validName(name), validName(vm) else { throw usageError("names: letters, digits, '.', '_' and '-'") }
    var req: [String: Any] = ["op": "login", "name": name, "vm": vm]
    for (flag, key, v) in [("password-selector", "password_selector", Optional(ps)), ("username-selector", "username_selector", a.last("username-selector"))] {
        guard let v else { continue }
        guard !v.isEmpty, v.count <= 300 else { throw usageError("--\(flag): 1-300 characters of CSS that match exactly one field") }
        req[key] = v
    }
    if let p = a.last("profile") {
        guard validName(p) else { throw usageError("--profile: a driver profile name") }
        req["profile"] = p
    }
    if let o = a.last("origin") {
        guard canonicalOrigin(o) == o else { throw usageError("--origin: one of the secret's sites, as list shows it (https://site)") }
        req["origin"] = o
    }
    try browserPIDOption(a, &req)
    try useOptions(a, &req)
    let res: [String: Any]
    do { res = try request(paths, req, timeout: 300, cancellable: true) } catch ClientError.locked {
        return lockedUse(paths, "login", ["name": name, "vm": vm])
    }
    printResult(res, ["ok", "name", "vm", "profile", "origin", "chars", "fields", "username_hint", "request_id", "reason"])
    return exitFor(res)
}

func cmdToken(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    // `token renew ID|--all`: a token id (8 hex digits) or --all after "renew" makes it a renewal. Anything else after
    // it is a token for a secret named "renew", as before this command existed.
    if argv.first == "renew" {
        let rest = Array(argv.dropFirst())
        if rest.contains("--all") || rest.contains(where: { matches($0, "^[0-9a-f]{8}$") }) { return try cmdTokenRenew(paths, rest) }
    }
    let a = try parseArgs(argv, command: "token")
    guard a.positional.count == 1, let vm = a.last("vm"), validName(a.positional[0]), validName(vm) else {
        throw usageError("usage: token NAME --vm VM [--ttl 15m] | token renew ID|--all --vm VM [--ttl 15m]")
    }
    guard let ttl = parseDuration(a.last("ttl") ?? "15m"), ttl <= tokenMaxTTL else { throw usageError("--ttl: like 90s, 15m or 2h (at most 8h)") }
    let name = a.positional[0]
    var req: [String: Any] = ["op": "token", "name": name, "vm": vm, "ttl_s": ttl]
    try useOptions(a, &req)
    let res: [String: Any]
    do { res = try request(paths, req, timeout: 300, cancellable: true) } catch ClientError.locked {
        return lockedUse(paths, "token", ["name": name, "vm": vm])
    }
    printResult(res, ["ok", "name", "vm", "token_id", "token", "base_url", "header", "api_host", "expires", "expires_in_s", "reason"])
    return exitFor(res)
}

/// token renew ID|--all --vm VM [--ttl D]: a live token (or every live token on that VM) lives longer; the token in the
/// VM stays the same. The unlock process applies the same rules as for a new token, and asks where one would.
func cmdTokenRenew(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: token renew ID|--all --vm VM [--ttl 15m]"
    let a = try parseArgs(argv, command: "token renew")
    guard let vm = a.last("vm"), validName(vm), a.has("all") != (a.positional.count == 1), a.positional.count <= 1,
          a.positional.allSatisfy({ matches($0, "^[0-9a-f]{8}$") }) else { throw usageError(usage) }
    // Whether this runs at a terminal (you typing it): the unlock process checks the kernel's view too, and a renewal
    // of another requester's token from anywhere else asks.
    var req: [String: Any] = ["op": "renew", "vm": vm, "interactive": isatty(0) == 1 && isatty(2) == 1 && atUserTerminal()]
    if let id = a.positional.first { req["id"] = id } else { req["all"] = true }
    if let t = a.last("ttl") {
        guard let ttl = parseDuration(t), ttl <= tokenMaxTTL else { throw usageError("--ttl: like 90s, 15m or 2h (at most 8h)") }
        req["ttl_s"] = ttl
    }
    if a.has("all") && a.last("request-id") != nil { throw usageError("--request-id goes with one token id, not --all") }
    try useOptions(a, &req)
    let res: [String: Any]
    do { res = try request(paths, req, timeout: a.has("all") ? 1800 : 300, cancellable: true) } catch ClientError.locked {
        var f: [String: Any] = ["vm": vm]
        if let id = a.positional.first { f["token_id"] = id }
        return lockedUse(paths, "renew", f)
    }
    printResult(res, ["ok", "name", "vm", "token_id", "expires", "expires_in_s", "extended", "renewals", "longest_until",
                      "renewed", "not_renewed", "request_id", "reason"])
    return exitFor(res)
}

func cmdTokens(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "tokens")
    let res: [String: Any]
    do { res = try request(paths, ["op": "tokens"], timeout: 15) } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": false, "reason": "locked", "tokens": []])) } else { oprint("The vault is locked: no tokens are live.") }
        return Exit.locked
    }
    let list = res["tokens"] as? [[String: Any]] ?? []
    if a.has("json") { oprint(jsonPretty(["tokens": list])); return Exit.ok }
    oprint(list.isEmpty ? "No live tokens." : "Live tokens:")
    for t in list {
        oprint(clean("  \(t["id"] ?? "")  \(t["name"] ?? "") on VM \(t["vm"] ?? ""), \(t["expires_in_s"] ?? 0) s left, \(((t["requests"] as? String) ?? "none") == "none" ? "no" : (t["requests"] as? String ?? "no")) requests"
                     + ((t["project"] as? String).map { ", for Claude Code in \(tildePath($0))" } ?? ""), max: 300))
    }
    return Exit.ok
}

func cmdRevoke(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "revoke")
    let byVM = a.last("vm")
    guard [a.has("all"), a.positional.count == 1, byVM != nil].filter({ $0 }).count == 1,
          a.positional.allSatisfy({ matches($0, "^[0-9a-f]{8}$") }), byVM.map(validName) ?? true else {
        throw usageError("usage: revoke ID | revoke --vm VM | revoke --all")
    }
    var req: [String: Any] = ["op": "revoke"]
    if let id = a.positional.first { req["id"] = id }
    if let vm = byVM { req["vm"] = vm }
    do {
        let res = try request(paths, req, timeout: 15)
        let gone = res["revoked"] as? [String] ?? []
        oprint(gone.isEmpty ? "No such live token." : "Revoked \(gone.joined(separator: ", ")).")
        return Exit.ok
    } catch ClientError.locked {
        oprint("The vault is locked: no tokens are live.")
        return Exit.ok
    }
}

/// `disconnect --vm VM`: the vault closes its connections to that VM (the API proxy's tunnel), now; its tokens stay, and
/// the next request opens the tunnel again. `metacomputer stop` runs it for a computer that sleeps when nothing is
/// connected (Fly Sprites): an open tunnel would keep it awake, and billing. Anyone may (it only closes); other VMs'
/// connections are left as they are.
func cmdDisconnect(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "disconnect")
    guard a.positional.isEmpty, let vm = a.last("vm"), validName(vm) else { throw usageError("usage: disconnect --vm VM") }
    do {
        let res = try request(paths, ["op": "disconnect", "vm": vm], timeout: 15)
        let n = res["closed"] as? Int ?? 0
        oprint(n > 0 ? "Closed the vault's tunnel to \(vm)." : "The vault had no tunnel open to \(vm).")
        return Exit.ok
    } catch ClientError.locked {
        oprint("The vault is locked: it has no tunnels open.")
        return Exit.ok
    }
}

func cmdSession(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: session save NAME --vm VM --profile P [--replace] | load NAME --vm VM [--profile P] [--site HOST ...] | policy NAME --approval session|each | delete NAME"
    guard let sub = argv.first else { throw usageError(usage) }
    let a = try parseArgs(Array(argv.dropFirst()), command: "session")
    if sub == "policy" {
        guard a.positional.count == 1, validName(a.positional[0]), let ap = a.last("approval"), ["session", "each"].contains(ap) else {
            throw usageError("usage: session policy NAME --approval session|each")
        }
        let name = a.positional[0]
        try requireTTY("session policy")
        installPromptSignalHandlers()
        let (key, existing) = try unlockKey(paths)
        guard existing.sessions[name] != nil else { throw VaultError("no saved session named \(name)") }
        var covering: [UnattendedRule] = []
        try updateVault(paths, key) { p in
            p.sessions[name]?.approval = ap
            if ap == "each" { p.sessions[name]?.gen = newGen() }       // (ends the standing answers given before, as `policy` does)
            covering = p.rulesCovering(session: name)
        }
        audit(paths, ["op": "session_policy", "result": "ok", "name": name, "approval_mode": ap], macKey: vaultAuditKey(paths, key))
        oprint(ap == "session"
               ? (existing.sessions[name]!.alwaysAsks
                  ? "Saved, but loading \(name) still asks every time: it holds, or as a whole browser profile may hold, an identity provider's sign-in."
                  : "Loading \(name) into the VM it was saved from no longer asks (other VMs and replacing it still do).")
               : "Loading \(name) asks at the unlock terminal each time\(covering.isEmpty ? "" : ", unless an unattended rule covers it"). The approvals already given for it have ended."
                   + stillCoveredWords(covering))
        return Exit.ok
    }
    if sub == "delete" {
        guard a.positional.count == 1, validName(a.positional[0]) else { throw usageError("usage: session delete NAME") }
        let name = a.positional[0]
        try requireTTY("session delete")
        installPromptSignalHandlers()
        let (key, existing) = try unlockKey(paths)
        guard existing.sessions[name] != nil else { throw VaultError("no saved session named \(name)") }
        var rules: [String] = [], left: [String] = []
        try updateVault(paths, key, then: { left = removeSealed(paths, $0, name) }) { p in
            p.sessions[name] = nil
            rules = p.dropRules(session: name)
        }
        audit(paths, ["op": "session_delete", "result": "ok", "name": name], macKey: vaultAuditKey(paths, key))
        oprint("Deleted the sealed session \(name)." + recordDroppedRules(paths, key, rules, why: "the sealed session \(name) was deleted"))
        if !left.isEmpty {
            throw VaultError((left.count == 1 ? "its sealed file couldn't be deleted and is" : "its sealed files couldn't be deleted and are")
                             + " still there: \(left.joined(separator: ", ")). Delete \(left.count == 1 ? "it" : "them") yourself")
        }
        return Exit.ok
    }
    guard sub == "save" || sub == "load" else { throw usageError(usage) }
    let profile = a.last("profile")
    guard a.positional.count == 1, let vm = a.last("vm"), validName(a.positional[0]), validName(vm),
          profile.map(validName) ?? (sub == "load") else {
        throw usageError(sub == "save" ? "usage: session save NAME --vm VM --profile P [--replace]" : "usage: session load NAME --vm VM [--profile P] [--site HOST ...]")
    }
    let sites = a.all("site")
    if !sites.isEmpty {
        guard sub == "load" else { throw usageError("--site goes with session load (an imported session: only the cookies those sites get)") }
        guard sites.count <= 20, sites.allSatisfy(validSiteHost) else { throw usageError("--site: a host name like github.com (at most 20)") }
    }
    let name = a.positional[0]
    var req: [String: Any] = ["op": "session_\(sub)", "name": name, "vm": vm]
    if let p = profile { req["profile"] = p }
    if !sites.isEmpty { req["sites"] = sites }
    if a.has("replace") { req["replace"] = true }
    try useOptions(a, &req)
    let res: [String: Any]
    do { res = try request(paths, req, timeout: 1800, cancellable: true) } catch ClientError.locked {
        return lockedUse(paths, "session_\(sub)", ["name": name, "vm": vm, "profile": profile ?? ""])
    }
    printResult(res, ["ok", "name", "vm", "profile", "sites", "bytes", "cookies", "request_id", "reason"])
    return exitFor(res)
}

func cmdList(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "list")
    let res: [String: Any]
    do { res = try request(paths, ["op": "list"], timeout: 15) } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": false, "reason": "locked"])) }
        eprint("mcomp-vault: \(lockedHint(paths))")
        return Exit.locked
    }
    guard res["ok"] as? Bool == true else {
        eprint("mcomp-vault: \(res["reason"] as? String ?? "list failed")")
        return Exit.error
    }
    if a.has("json") {
        var out: [String: Any] = ["secrets": res["secrets"] ?? [], "vms": res["vms"] ?? [], "sessions": res["sessions"] ?? []]
        if let r = res["session_key_rotated"] { out["session_key_rotated"] = r }
        oprint(jsonPretty(out))
        return Exit.ok
    }
    let secrets = res["secrets"] as? [[String: Any]] ?? []
    oprint(secrets.isEmpty ? "No secrets yet (metacomputer secrets set ...)." : "Secrets:")
    for s in secrets {
        let kind = s["kind"] as? String ?? ""
        if kind == "card" || kind == "shop" {
            let sites = (s["origins"] as? [String] ?? [])
            oprint(clean("  \(s["name"] ?? "")  \(kind) \"\(s["label"] ?? "")\"  pays \(s["pay"] as? String == "agent" ? "without asking (agent card)" : "after your approval")"
                         + "  caps: \(s["caps"] ?? "none")" + ((s["spent_in_period"] as? String).map { " (\($0) in the period)" } ?? "")
                         + (sites.isEmpty ? "" : "  only at \(sites.joined(separator: " "))") + ((s["single_use"] as? Bool) == true ? "  single-use" : "")
                         + "  \(s["uses"] ?? 0) uses", max: 600))
            continue
        }
        let use = kind == "api" ? "[token] https://\(s["api_host"] ?? "")\(s["api_path_prefix"] ?? "") (\(s["api_header"] ?? "") header)"
            : "[--field \((s["fields"] as? [String] ?? []).joined(separator: "/"))] sites \((s["origins"] as? [String] ?? []).joined(separator: " "))"
        let user = (s["username"] as? String).map { " user \($0)" } ?? ""
        let used = (s["last_used"] as? String).map { "last used \($0)" } ?? "never used"
        let ages = "created \(age(s["created"] as? String) ?? "?")" + ((s["rotated"] as? String).flatMap { age($0) }.map { ", rotated \($0)" } ?? ", never rotated")
        let projects = (s["projects"] as? [String]).map { "  only in \($0.map(tildePath).joined(separator: ", "))" } ?? ""
        oprint(clean("  \(s["name"] ?? "")  \(kind) \(use)\(user)  approval \(s["approval"] ?? "")  \(ages)  \(s["uses"] ?? 0) uses, \(used)\(projects)", max: 600))
    }
    let vms = res["vms"] as? [[String: Any]] ?? []
    if !vms.isEmpty { oprint("VMs:") }
    for v in vms {
        oprint(clean("  \(v["name"] ?? "")  \(v["ssh_host"] ?? "127.0.0.1"):\(v["ssh_port"] ?? "")  host key \(v["host_key"] ?? "")  fills as \(v["fill_user"] ?? "-")"
                     + "  sessions as \(v["user"] ?? "")" + ((v["proxy_user"] as? String).map { "  api tokens as \($0)" } ?? "")
                     + (v["needs_bind"] != nil ? "  (bound by an earlier version: bind again)" : ""), max: 400))
    }
    let sessions = res["sessions"] as? [[String: Any]] ?? []
    if !sessions.isEmpty { oprint("Sealed browser sessions:" + ((res["session_key_rotated"] as? String).flatMap { age($0) }.map { " (key rotated \($0))" } ?? "")) }
    for s in sessions {
        if s["kind"] as? String == "cookies" {
            oprint(clean("  \(s["name"] ?? "")  cookies for \((s["sites"] as? [String] ?? []).joined(separator: ", ")) from \(s["source"] ?? "Chrome"), "
                         + "for profile \(s["profile"] ?? "") on VM \(s["vm"] ?? ""), imported \(s["saved_at"] ?? ""), loaded \(s["loads"] ?? 0)x, "
                         + "approval \(s["approval"] ?? "each")" + ((s["identity_provider"] as? Bool == true) ? " (identity provider: always asks)" : ""), max: 400))
            continue
        }
        oprint(clean("  \(s["name"] ?? "")  profile \(s["profile"] ?? "") from VM \(s["vm"] ?? ""), saved \(s["saved_at"] ?? ""), \(s["bytes"] ?? 0) bytes, "
                     + "loaded \(s["loads"] ?? 0)x, approval \(s["approval"] ?? "each")", max: 400))
    }
    return Exit.ok
}

func cmdStatus(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "status")
    var out: [String: Any] = ["vault": paths.vault, "socket": paths.socket, "exists": vaultExists(paths), "build": Build.kind,
                              "unlocked": false]
    if let h = try? readHeader(paths) {
        out["format"] = h.version
        out["enclave"] = h.enclave != nil
        out["recovery_key"] = h.wraps?.contains { $0.kind == "recovery" } ?? false
    }
    let (bio, bioDetail) = detectBiometry()
    out["biometry"] = bio.rawValue
    if !bioDetail.isEmpty { out["biometry_detail"] = bioDetail }
    if let res = try? request(paths, ["op": "status"], timeout: 10), res["ok"] as? Bool == true {
        out["unlocked"] = true
        for k in ["expires", "expires_in_s", "confirm", "pid", "since", "multiplexer", "tokens", "presence", "presence_why", "mint_unknowns"] { if let v = res[k] { out[k] = v } }
    } else {
        // Locked: the default here (the vault's own setting, inside it, and an unlock flag can change it).
        // (The vault's own setting and whether it has seen Touch ID enrolled are inside it: either can only turn it on,
        // except `presence off`.)
        let (on, why, _) = resolvePresence(flag: nil, setting: nil, biometry: bio, detail: bioDetail)
        out["presence_default"] = on
        out["presence_why"] = on ? why : why + " (unless this vault has seen Touch ID enrolled, or says presence on)"
    }
    if a.has("json") { oprint(jsonLine(out)); return Exit.ok }
    if !(out["exists"] as? Bool ?? false) {
        oprint("vault:    none yet (\(paths.vault)); create it with: metacomputer secrets init")
    } else if out["unlocked"] as? Bool == true {
        oprint("vault:    unlocked until \(out["expires"] ?? "?") (\(out["expires_in_s"] ?? 0) s left; confirm \(out["confirm"] ?? "?"); pid \(out["pid"] ?? "?"); \(out["tokens"] ?? 0) live tokens)")
    } else {
        oprint("vault:    locked (the user unlocks it with: metacomputer secrets unlock, in their own terminal)")
    }
    if out["exists"] as? Bool == true {
        oprint("keys:     format \(out["format"] ?? "?"), " + ((out["enclave"] as? Bool == true) ? "bound to this Mac's Secure Enclave, with a recovery key" : "passphrase only (no Secure Enclave)"))
    }
    if let on = out["presence"] as? Bool {
        oprint("approvals: " + (on ? "presence mode: Touch ID or the login password (or the passphrase) for every approval" : "typed at the unlock terminal")
               + " (\(out["presence_why"] ?? "?"))")
    } else if let on = out["presence_default"] as? Bool {
        oprint("approvals: " + (on ? "presence mode by default here" : "typed by default here") + " (\(out["presence_why"] ?? "?"); "
               + "`secrets presence on|off|auto` or an unlock flag changes it)")
    }
    for n in Set((out["mint_unknowns"] as? [[String: Any]] ?? []).compactMap { $0["name"] as? String }).sorted() {
        oprint(clean("mint:     a mint of \(n) got no usable answer, so the vendor may hold a key for it: look there (`metacomputer secrets mint --rules` "
                     + "says where), then `metacomputer secrets mint resolve \(n)`", max: 500))
    }
    oprint("file:     \(paths.vault)")
    oprint("socket:   \(paths.socket)")
    #if MCOMP_VAULT_TESTING
    oprint("build:    TEST (MCOMP_VAULT_TEST_* settings are honoured; never use it for real secrets)")
    #endif
    return Exit.ok
}

func cmdAudit(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "audit")
    // One of: the records (--tail N, --json), --verify (--json), --head; nothing another would leave unread.
    guard !a.has("head") || (a.flags == ["head"] && a.values.isEmpty), !a.has("verify") || a.last("tail") == nil else {
        throw usageError("usage: audit [--tail N] [--json] | audit --verify [--json] | audit --head")
    }
    let n = Int(a.last("tail") ?? "20") ?? 20
    // --verify asks the unlock process, which says so itself when the log is gone.
    if !a.has("verify") && !fileExists(paths.audit) {
        if vaultExists(paths) {
            throw VaultError("the audit log isn't there (\(paths.audit)): every unlock writes to it, so it was moved or deleted", code: Exit.error)
        }
        if a.has("head") { throw VaultError("there is no audit log yet (\(paths.audit)), so no head", code: Exit.error) }
        oprint("No audit records yet (\(paths.audit)).")
        return Exit.ok
    }
    if a.has("head") {
        // The last record as SEQ:HASH, for verify-audit.py --expect-head (note it at a moment you trust).
        guard readTail(paths.audit, 1) != nil else { throw VaultError("cannot read \(paths.audit)", code: Exit.error) }
        let end = lastAuditEvent(paths.audit, macKey: nil)
        oprint("\(end.last):\(end.hash)")
        return Exit.ok
    }
    if a.has("verify") {
        // Only the unlock process holds the audit key that checks each record's creation MAC.
        let res: [String: Any]
        do { res = try request(paths, ["op": "audit_verify"], timeout: 120) } catch ClientError.locked {
            eprint("mcomp-vault: \(lockedHint(paths)) (checking the records' creation MACs needs the unlocked vault)")
            return Exit.locked
        }
        let ok = res["ok"] as? Bool == true
        if a.has("json") { oprint(jsonPretty(res)); return ok ? Exit.ok : Exit.error }
        guard res["records"] != nil else {
            // The check itself couldn't run (the log or the vault couldn't be read): never "checks out".
            eprint(clean("mcomp-vault: audit --verify failed: \(res["reason"] as? String ?? "no answer")", max: 400))
            return Exit.error
        }
        let probs = res["problems"] as? [String] ?? []
        oprint(clean("\(res["records"] ?? 0) records: \(res["verified"] ?? 0) with a valid creation MAC, \(res["unverified"] ?? 0) "
                     + "written without the vault key (refusals while locked), \(res["legacy"] ?? 0) from before the vault had an audit key; "
                     + "head \(res["head"] ?? 0):\(res["head_hash"] ?? "")", max: 500))
        for p in probs { oprint(clean("  BAD " + p, max: 300)) }
        if let n = res["problem_count"] as? Int, n > probs.count { oprint("  ... and \(n - probs.count) more") }
        if ok && probs.isEmpty {
            oprint("The local log checks out.")
            return Exit.ok
        }
        if let r = res["reason"] as? String, probs.isEmpty { oprint(clean("  BAD " + r, max: 300)) }
        oprint("The local log doesn't check out.")
        return Exit.error
    }
    let lines = String(decoding: try readFileBytes(paths.audit, max: 256 << 20), as: UTF8.self).split(separator: "\n").suffix(max(1, n))
    for l in lines {
        if a.has("json") { oprint(clean(String(l), max: 4000)); continue }
        guard let r = parseJSONObject(Array(l.utf8)) else { continue }
        var s = "#\(r["seq"] ?? "-") \(r["ts"] ?? r["time"] ?? "")  \(r["op"] ?? "")"
        for k in ["name", "field", "vm", "profile"] { if let v = r[k] { s += " \(k)=\(v)" } }
        s += "  -> \(r["result"] ?? "")"
        if let o = r["origin"] { s += " \(o)" }
        if let c = r["chars"] { s += " (\(c) chars)" }
        if let st = r["status"] { s += " HTTP \(st)" }
        if let ap = r["approval"] as? String, ap != "-" { s += " [approval \(ap)]" }
        if let rq = r["requester"] as? [String: Any], let p = rq["project"] as? String { s += " [Claude Code in \(tildePath(p))]" }
        if let why = r["reason"] { s += ": \(why)" }
        oprint(clean(s, max: 600))
    }
    return Exit.ok
}

func cmdVersion(_ argv: [String]) -> Int32 {
    let info: [String: Any] = ["build": Build.kind, "source": buildSourceHash, "enclave_available": enclaveAvailable()]
    if (try? parseArgs(argv, command: "version"))?.has("json") == true { oprint(jsonLine(info)) } else {
        oprint("mcomp-vault \(Build.kind) build, source \(buildSourceHash)")
    }
    return Exit.ok
}

// MARK: - selftest

func selftest() -> Int32 {
    var failures = 0
    func check(_ name: String, _ ok: Bool) {
        oprint("\(ok ? "PASS" : "FAIL")  \(name)")
        if !ok { failures += 1 }
    }
    // RFC 6238 appendix B (SHA1; seed "12345678901234567890").
    let seed = Array("12345678901234567890".utf8)
    let vectors: [(UInt64, String)] = [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                                       (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")]
    for (t, want) in vectors {
        check("TOTP SHA1 8 digits at \(t)", totp(secret: seed, time: t, digits: 8) == want)
        check("TOTP SHA1 6 digits at \(t)", totp(secret: seed, time: t, digits: 6) == String(want.suffix(6)))
    }
    // PBKDF2-HMAC-SHA256 (RFC 7914 section 11 / common test vectors).
    check("PBKDF2-SHA256 c=1", pbkdf2SHA256(password: Array("password".utf8), salt: Array("salt".utf8), iterations: 1).map(sha256HexRaw)
          == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    check("PBKDF2-SHA256 c=4096", pbkdf2SHA256(password: Array("password".utf8), salt: Array("salt".utf8), iterations: 4096).map(sha256HexRaw)
          == "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
    // HMAC-SHA256 (RFC 4231 test case 2) and HKDF-SHA256 (RFC 5869 test case 1).
    check("HMAC-SHA256 RFC 4231 #2", hmacSHA256Hex(key: Array("Jefe".utf8), data: Array("what do ya want for nothing?".utf8))
          == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    check("HKDF-SHA256 RFC 5869 #1", sha256HexRaw(hkdf32([UInt8](repeating: 0x0b, count: 22), salt: hexToBytes("000102030405060708090a0b0c"),
                                                         info: hexToBytes("f0f1f2f3f4f5f6f7f8f9")))
          == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
    // AES-256-GCM round trip, and a changed byte or wrong AAD refused.
    let k = randomBytes(32), msg = Array("round trip".utf8), aad = Array("aad".utf8)
    let sealed = (try? sealGCM(key: k, plaintext: msg, aad: aad)) ?? []
    check("AES-GCM round trip", (try? openGCM(key: k, combined: sealed, aad: aad)) == msg)
    var bad = sealed
    if !bad.isEmpty { bad[bad.count / 2] ^= 1 }
    check("AES-GCM refuses a changed byte", (try? openGCM(key: k, combined: bad, aad: aad)) == nil)
    check("AES-GCM refuses other AAD", (try? openGCM(key: k, combined: sealed, aad: Array("other".utf8))) == nil)
    // base32 (RFC 4648 section 10).
    let b32: [(String, String)] = [("", ""), ("MY======", "f"), ("MZXQ====", "fo"), ("MZXW6===", "foo"), ("MZXW6YQ=", "foob"),
                                   ("MZXW6YTB", "fooba"), ("MZXW6YTBOI======", "foobar"), ("mzxw6ytboi", "foobar")]
    for (enc, dec) in b32 { check("base32 '\(enc)'", base32Decode(enc) == Array(dec.utf8)) }
    check("base32 encode", base32Encode(Array("foobar".utf8)) == "MZXW6YTBOI")
    check("base32 rejects '1'", base32Decode("MZXW1") == nil)
    let (rk, rkText) = newRecoveryKey()
    check("recovery key round trip", parseRecoveryKey(rkText) == rk && parseRecoveryKey(rkText.lowercased().replacingOccurrences(of: "-", with: " ")) == rk)
    check("otpauth URI", (try? parseTOTPSeed("otpauth://totp/Example:a?secret=JBSWY3DPEHPK3PXP&issuer=Example")) == base32Decode("JBSWY3DPEHPK3PXP"))
    check("otpauth SHA256 refused", (try? parseTOTPSeed("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256")) == nil)
    // Origins.
    let origins: [(String, String?)] = [
        ("https://example.com", "https://example.com"), ("https://Example.COM/", "https://example.com"),
        ("https://example.com:443", "https://example.com"), ("https://example.com:8443", "https://example.com:8443"),
        ("https://example.com/login", nil), ("http://example.com", nil), ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
        ("http://localhost:8000", "http://localhost:8000"), ("http://127.0.0.1", nil), ("ftp://example.com", nil),
        ("https://user@example.com", nil), ("https://-bad.example", nil), ("https://example.com:0", nil),
        ("https://example.com:99999", nil), ("example.com", nil), ("https://", nil), ("https://a..b", nil)]
    for (i, want) in origins { check("origin '\(i)'", canonicalOrigin(i) == want) }
    let near = ["http://127.0.0.1:8000", "http://localhost:8000", "http://localhost", "http://127.0.0.1", "https://localhost", "https://localhost:8443",
                "https://shop.localhost", "https://127.0.0.2:8443", "https://127.1", "https://2130706433:8443", "https://0x7f.1", "https://0.0.0.0:8443"]
    let far = ["https://shop.example", "https://localhost.example", "https://notlocalhost:8443", "https://127.example", "https://128.0.0.1",
               "https://10.0.0.1:127", "https://1.127.0.0"]
    check("the VM's own loopback, by a site's host", near.allSatisfy(isLoopbackOrigin) && !far.contains(where: isLoopbackOrigin))
    // Host keys and names.
    let blob = [0, 0, 0, 11] + Array("ssh-ed25519".utf8) + [0, 0, 0, 32] + [UInt8](repeating: 7, count: 32)
    let b64 = Data(blob).base64EncodedString()
    check("host key from known_hosts line", normalizeHostKey("[127.0.0.1]:2277 ssh-ed25519 \(b64)") == "ssh-ed25519 \(b64)")
    check("host key with the wrong type refused", normalizeHostKey("ssh-rsa \(b64)") == nil)
    check("host key from an alias line", normalizeHostKey("mcomp-box ssh-ed25519 \(b64)") == "ssh-ed25519 \(b64)")
    check("hosts", validHost("203.0.113.5") && validHost("vm.example.com") && validHost("2001:db8::5")
          && !validHost("-oProxyCommand=x") && !validHost("a@b") && !validHost("a b") && !validHost("1.2.3") && !validHost(""))
    check("host key aliases", validHostKeyAlias("mcomp-box") && !validHostKeyAlias("box") && !validHostKeyAlias("mcomp-")
          && !validHostKeyAlias("mcomp-a b"))
    let remotePin = pinnedHostKeyOptions(port: 22, hostKeyLine: "ssh-ed25519 \(b64)", alias: "mcomp-box") ?? []
    check("a remote pin is under its alias", remotePin.contains("HostKeyAlias=mcomp-box")
          && remotePin.contains("KnownHostsCommand=/bin/echo mcomp-box ssh-ed25519 \(b64)") && !remotePin.joined().contains("127.0.0.1"))
    check("a bad alias pins nothing", pinnedHostKeyOptions(port: 22, hostKeyLine: "ssh-ed25519 \(b64)", alias: "box") == nil)
    check("names", validName("x-login.1") && !validName("a/b") && !validName("..") && !validName(""))
    check("names can't start with '-'", !validName("-x") && !validName("--profile") && validName("x-"))
    // Text from the VM or a client can't drive the terminal.
    check("clean: escape sequences", clean("ok\u{1B}[2J\u{1B}]0;t\u{07}x") == "ok?[2J?]0;t?x")
    check("clean: C1, bidi and zero-width", clean("a\u{9B}b\u{202E}c\u{200B}d") == "a?b?c?d")
    check("clean: newlines and length", clean("a\nb\r\tc") == "a b  c" && clean("abcdef", max: 3) == "abc...")
    check("prompt text: whitespace collapsed, capped", promptText("a  \n b\tc", max: 80) == "a b c" && promptText(String(repeating: "x", count: 200), max: 80).count == 83)
    check("KDF rounds out of range refused", (try? passphraseKey(Array("x".utf8), KDFParams(name: "pbkdf2-sha256", iterations: 1 << 40,
                                                                                          salt: Data(randomBytes(16)).base64EncodedString()))) == nil)
    // Canonical JSON, as Python's json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True) writes it.
    let sample: [String: Any] = ["b": 1, "a": [true, false, "x\"y\\z\n\u{7f}é😀"] as [Any], "c": ["n": -2] as [String: Any]]
    check("canonical JSON", canonicalJSON(sample)
          == "{\"a\":[true,false,\"x\\\"y\\\\z\\n\\u007f\\u00e9\\ud83d\\ude00\"],\"b\":1,\"c\":{\"n\":-2}}")
    check("API header templates", splitTemplate("Authorization: Bearer {value}").map { "\($0.0)|\($0.1)|\($0.2)" } == "Authorization|Bearer |"
          && splitTemplate("x-api-key: {value}") != nil && splitTemplate("x: {value}{value}") == nil && splitTemplate("x: none") == nil)
    paymentSelftest(check)
    oprint(failures == 0 ? "selftest: all passed (\(Build.kind) build)" : "selftest: \(failures) failed")
    return failures == 0 ? Exit.ok : Exit.failed
}

func sha256HexRaw(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

/// `selftest --local-auth`: one request to LocalAuthentication through the function every approval uses, with
/// no vault and no log. A release build runs it only with MCOMP_VAULT_LOCAL_AUTH=noninteractive, so it never
/// shows a dialog and can only report that nothing was allowed: tests use it to show that a release build
/// ignores the test builds' stand-in for the person (MCOMP_VAULT_TEST_LOCAL_AUTH).
func localAuthSelftest() -> Int32 {
    #if !MCOMP_VAULT_TESTING
    guard ProcessInfo.processInfo.environment["MCOMP_VAULT_LOCAL_AUTH"] == "noninteractive" else {
        eprint("mcomp-vault: selftest --local-auth runs only with MCOMP_VAULT_LOCAL_AUTH=noninteractive (otherwise it would show the Touch ID dialog)")
        return Exit.usage
    }
    #endif
    let a = startLocalAuth("check that nothing is approved here")
    let deadline = Moment().addingTimeInterval(20)
    while !a.done && Moment() < deadline { usleep(50_000) }
    if !a.done { a.cancel() }
    oprint(a.ok ? "local-auth: allowed" : "local-auth: not allowed (\(a.why))")
    return a.ok ? Exit.ok : Exit.failed
}
