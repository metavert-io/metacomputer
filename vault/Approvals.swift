// mcomp-vault: approvals beyond the unlock terminal. Pending requests with ids (`requests`,
// `approve ID`, `deny ID`), confirming with Touch ID or the login password (LocalAuthentication,
// shown by macOS itself) or with the vault passphrase, unattended rules that expire, and the
// identity providers that always ask.
//
// Who can approve: only the person. Every process here runs as the same user as Claude Code, so a
// request on the vault's socket proves nothing about who sent it. An approval therefore needs one
// of: a line typed on the unlock terminal (as before), the system's own Touch ID / password dialog
// shown by the unlock process (nothing another process sends can answer it), or a proof that only
// the vault passphrase can make (an HMAC under a key derived from the vault's data key, which the
// approving command gets by opening the vault with the passphrase). A terminal of its own isn't
// enough on its own: `script` or `expect` can make one. Denying, listing and removing a rule
// only restrict, so they need nothing.
import Darwin
import Foundation
import LocalAuthentication

// MARK: - identity providers

/// Sign-in pages of identity providers: a login there opens every site that trusts it, so a use on
/// one always asks, every time. `NAME session` and `NAME unlock` answers, `unlock --confirm session`,
/// a secret's `--approval session` and unattended rules never cover them. `*.` covers subdomains.
let identityProviderHosts: [String] = [
    // Google
    "accounts.google.com", "myaccount.google.com", "accounts.youtube.com",
    // Microsoft (Entra ID, personal accounts)
    "login.microsoftonline.com", "login.microsoftonline.us", "login.partner.microsoftonline.cn", "login.microsoft.com",
    "login.live.com", "login.windows.net", "account.live.com", "account.microsoft.com",
    // Apple
    "appleid.apple.com", "idmsa.apple.com", "account.apple.com", "iforgot.apple.com",
    // Okta
    "*.okta.com", "*.oktapreview.com", "*.okta-emea.com", "*.okta-gov.com",
]

func isIdentityProviderHost(_ host: String) -> Bool {
    let h = host.lowercased()
    for e in identityProviderHosts {
        if e.hasPrefix("*.") {
            if h.hasSuffix("." + e.dropFirst(2)) { return true }
        } else if h == e {
            return true
        }
    }
    return false
}

/// The host of a canonical origin (https://host[:port], or an api secret's host[:port]).
func originHost(_ origin: String) -> String {
    var s = origin
    if let r = s.range(of: "://") { s = String(s[r.upperBound...]) }
    if let c = s.lastIndex(of: ":") { s = String(s[..<c]) }
    return s
}

func isIdentityProviderOrigin(_ origin: String) -> Bool { isIdentityProviderHost(originHost(origin)) }

/// Whether a cookie with this host key is sent to an identity provider's sign-in pages: a host-only
/// cookie ("accounts.google.com") on that host, a domain cookie (".google.com") on it or any of its
/// subdomains.
func cookieReachesIdentityProvider(_ hostKey: String) -> Bool {
    let domainCookie = hostKey.hasPrefix(".")
    let d = (domainCookie ? String(hostKey.dropFirst()) : hostKey).lowercased()
    guard !d.isEmpty else { return false }
    for e in identityProviderHosts {
        if e.hasPrefix("*.") {
            let base = String(e.dropFirst(2))
            if d.hasSuffix("." + base) || (domainCookie && d == base) { return true }
        } else if d == e || (domainCookie && e.hasSuffix("." + d)) {
            return true
        }
    }
    return false
}

// MARK: - masked usernames

/// A username as the audit log, `requests` and results show it: its first character, then `***`,
/// then the domain of an email address (`a***@example.com`).
func maskUsername(_ u: String) -> String {
    let s = clean(u, max: 256)
    guard let first = s.first else { return "" }
    if let at = s.lastIndex(of: "@"), at > s.startIndex, s.index(after: at) < s.endIndex {
        return String(first) + "***" + String(s[at...])
    }
    return String(first) + "***"
}

// MARK: - unattended rules

/// A standing approval the person wrote: this use of one secret (or of any secret on one site, or of one
/// sealed session) by Claude Code sessions in one folder, without asking, until it expires. Made only with
/// Touch ID / the login password or the passphrase; never covers an identity provider.
struct UnattendedRule: Codable {
    var id: String                  // 8 hex digits
    var use: String                 // fill (fill and sign-in) | token | session_load | code | relay
    var secret: String?             // fill, token: this secret
    var site: String?               // fill: any secret's fill into this origin; code, relay: the site codes go to
    var session: String?            // session_load: this sealed session (into the VM it belongs to)
    var project: String             // Claude Code sessions working in this folder or below ("" for a code or relay rule
                                    // made without --project: any requester, a script included)
    var created: String
    var expires: String
    var expires_unix: Double
    var confirmed: String           // local-auth | passphrase
    var source: String? = nil       // code: where the value comes from ("stdin": a program's input, no terminal)
    var from_host: String? = nil    // relay: the host of the page the code or link is read from
    var link_hosts: [String]? = nil // code, relay: other hosts a sign-in link may go to (a tracking redirect), named by you
    var names: [String]? = nil      // capture (Capture.swift): the NS/NAME patterns a key from `site` may be stored as
    var dests: [String]? = nil      // capture: the destinations it goes to, the first one first
    var rotate: Bool? = nil         // capture: may replace a stored value (the previous one kept); nil: new names only
    var unchecked: Bool? = nil      // capture, new names only: the owner allowed destinations that can't say a name exists
    var mint_kind: String? = nil    // mint (Mint.swift): the kind of key it lets the vault make (names, dests, rotate and
    var targets: [String]? = nil    //   unchecked as a capture rule's), for these targets (patterns), each key with
    var lifetime_s: Int? = nil      //   this lifetime

    /// How long it still holds, in seconds (0 or less: it has ended).
    var timeLeft: TimeInterval { min(expires_unix - Date().timeIntervalSince1970, ruleEnds.end(self).timeIntervalSinceNow) }
    var live: Bool { timeLeft > 0 }

    func covers(use u: String, name: String, site s: String?, who: Requester) -> Bool {
        guard use == u, live, let p = who.project, who.claudePID != nil, insideAny(p, [project]) else { return false }
        switch u {
        case "session_load": return session == name
        case "code", "relay": return false          // coversCode / coversRelay
        default:
            if let sec = secret { return sec == name }
            if let st = site, let s { return st == s }
            return false
        }
    }

    /// A code or relay rule's requester check: with a project, Claude Code sessions working there (as other rules);
    /// without one, any requester (a script with no terminal is what a code rule is for).
    func requesterOK(_ who: Requester) -> Bool {
        if project.isEmpty { return true }
        guard let p = who.project, who.claudePID != nil else { return false }
        return insideAny(p, [project])
    }

    /// A one-time code from a program's input (no terminal) filled into `site` (never an identity provider: callers check).
    func coversCode(site s: String, who: Requester) -> Bool {
        use == "code" && live && site == s && source == "stdin" && requesterOK(who)
    }

    /// A code or link read from a page on `fromHost` and filled or opened in `site`.
    func coversRelay(site s: String, fromHost: String, who: Requester) -> Bool {
        use == "relay" && live && site == s && from_host == fromHost && requesterOK(who)
    }

    var what: String {
        switch use {
        case "session_load": return "load the sealed session \(session ?? "?")"
        case "token": return "API tokens for \(secret ?? "?")"
        case "code": return "one-time codes from a program's input into \(site ?? "?")" + linkWords
        case "relay": return "codes and sign-in links relayed from \(from_host ?? "?") into \(site ?? "?")" + linkWords
        case "capture":
            return "keys a page on \(site ?? "?") shows, stored as \((names ?? []).joined(separator: ", ")) into "
                + "\((dests ?? []).joined(separator: " then ")) (" + (rotate == true ? "may replace a stored value, the previous one kept"
                    : (unchecked == true ? "new names only where the vault or the destination can tell; you allowed the rest" : "new names only")) + ")"
        case "mint":
            return "new \(mint_kind ?? "?") keys for \((targets ?? []).joined(separator: ", ")), stored as \((names ?? []).joined(separator: ", ")) into "
                + "\((dests ?? []).joined(separator: " then ")) (" + (rotate == true ? "may replace one, the old key deleted at the vendor once every destination has the new one"
                    : (unchecked == true ? "new names only where the vault or the destination can tell; you allowed the rest" : "new names only"))
                + "), each with a lifetime of \(lifetimeWords(lifetime_s ?? defaultMintLifetime))"
        default: return secret.map { "fills of \($0)" } ?? "fills into \(site ?? "?")"
        }
    }

    var linkWords: String { (link_hosts ?? []).isEmpty ? "" : " (links may also go to \((link_hosts ?? []).joined(separator: ", ")))" }

    var record: [String: Any] {
        var d: [String: Any] = ["rule_id": id, "use": use, "project": project, "expires": expires, "confirmed": confirmed]
        if let s = secret { d["name"] = s }
        if let s = site { d["origin"] = s }
        if let s = session { d["session"] = s }
        if let s = source { d["source"] = s }
        if let h = from_host { d["from_host"] = h }
        if let l = link_hosts, !l.isEmpty { d["link_hosts"] = l }
        if let n = names { d["names"] = n }
        if let t = dests { d["dests"] = t }
        if use == "capture" || use == "mint" { d["rotate"] = rotate == true; if unchecked == true { d["allow_unchecked"] = true } }
        if let k = mint_kind { d["kind"] = k }
        if let t = targets { d["targets"] = t }
        if let l = lifetime_s { d["lifetime_s"] = l }
        return d
    }

    var listing: [String: Any] {
        var d = record
        d["id"] = id
        d["created"] = created
        d["expires_in_s"] = max(0, Int(timeLeft))
        d["what"] = what
        return d
    }
}

/// When each unattended rule ends for this process, whatever the Mac's date is set to: a rule is kept with a date, so what's
/// left of it is measured once, when the process first reads it (decryptPayload), and counted on the steady clock from there.
/// A date set back later gives it no more time.
final class RuleEnds: @unchecked Sendable {
    private let lock = NSLock()
    private var ends: [String: Moment] = [:]

    func end(_ r: UnattendedRule) -> Moment {
        lock.lock()
        defer { lock.unlock() }
        let rule = "\(r.id)|\(r.expires_unix)"
        let e = ends[rule] ?? Moment().addingTimeInterval(r.expires_unix - Date().timeIntervalSince1970)
        ends[rule] = e
        return e
    }
}
let ruleEnds = RuleEnds()

extension Payload {
    /// The unattended rules that let a use of this secret, or a load of this sealed session, go ahead without asking: those
    /// that name it, and those for one of a login's sites.
    func rulesCovering(secret name: String? = nil, session: String? = nil) -> [UnattendedRule] {
        let sites = name.flatMap { secrets[$0]?.origins } ?? []
        if let s = session, sessions[s]?.alwaysAsks == true { return [] }
        return (rules ?? []).filter { r in
            r.live && ((name != nil && r.secret == name) || (session != nil && r.session == session) || (r.use == "fill" && r.site.map(sites.contains) == true))
        }
    }

    /// The secret or sealed session a rule names, as it is here (its generation); nil for a rule that names neither.
    func named(by r: UnattendedRule) -> String? {
        r.secret.map { secrets[$0].map(secretGen) ?? "-" } ?? r.session.map { sessionGen(sessions[$0]) }
    }

    /// Put in a rule that was confirmed, unless what it names isn't what it was then (`was`, by named(by:)): whether it was.
    mutating func addRule(_ rule: UnattendedRule, was: String?) -> Bool {
        guard named(by: rule) == was else { return false }
        rules = (rules ?? []).filter { $0.live } + [rule]
        return true
    }

    /// Take out the rules that name a secret or a sealed session that's gone, or whose name another account's has now: what
    /// was allowed for the one never covers the other. The ids of those that still held.
    mutating func dropRules(secret name: String? = nil, session: String? = nil) -> [String] {
        #if MCOMP_VAULT_TESTING
        if testKeepsRules { return [] }
        #endif
        let theirs = (rules ?? []).filter { (name != nil && $0.secret == name) || (session != nil && $0.session == session) }
        if !theirs.isEmpty { rules = (rules ?? []).filter { r in !theirs.contains { $0.id == r.id } } }
        return theirs.filter { $0.live }.map { $0.id }
    }

    /// The rules still holding that name a secret or a sealed session that's gone, or that were made before the name got the value it
    /// has now: v0.10.0 and earlier left them when they deleted or replaced what a rule named, whoever's account came next.
    var rulesLeftBehind: [UnattendedRule] {
        #if MCOMP_VAULT_TESTING
        if testKeepsRules { return [] }
        #endif
        let iso = ISO8601DateFormatter()
        return (rules ?? []).filter { r in
            guard r.live, r.secret != nil || r.session != nil else { return false }
            let s = r.secret.flatMap { secrets[$0] }, since = s?.rotated ?? s?.created ?? r.session.flatMap { sessions[$0]?.saved_at }
            guard let there = since.flatMap({ iso.date(from: $0) }), let ruled = iso.date(from: r.created) else { return true }
            return ruled < there
        }
    }
}

#if MCOMP_VAULT_TESTING
/// Whether rules stay when what they name is deleted or replaced, as v0.10.0 and earlier left them.
var testKeepsRules: Bool { ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_KEEP_RULES"] == "1" }
#endif

/// The audit records of rules dropped with what they named, and the words for the person (empty: there were none).
func recordDroppedRules(_ paths: Paths, _ key: VaultKey, _ ids: [String], why: String) -> String {
    recordDroppedRules(ids, why: why) { audit(paths, $0, macKey: vaultAuditKey(paths, key)) }
}

func recordDroppedRules(_ ids: [String], why: String, _ record: ([String: Any]) -> Void) -> String {
    for id in ids { record(["op": "rule_remove", "result": "ok", "rule_id": id, "reason": why]) }
    return ids.isEmpty ? "" : " The unattended rule\(ids.count == 1 ? "" : "s") that named it (\(ids.joined(separator: ", "))) went with it."
}

/// The same for a captured or minted key that took the name of another account's secret (Payload.storeCaptured).
func recordRulesOfAnother(_ name: String, _ ids: [String], _ record: ([String: Any]) -> Void) -> String {
    let said = recordDroppedRules(ids, why: "\(name) now holds another account", record)
    return said.isEmpty ? "" : "\(name) now holds another account." + said
}

/// One line for each rule that still covers what was just made to ask, and how to end it.
func stillCoveredWords(_ rules: [UnattendedRule]) -> String {
    rules.map { r in
        "\nRule \(r.id) (\(r.what)) still covers it without asking, for Claude Code sessions in \(tildePath(r.project)), until \(r.expires): "
            + "`metacomputer secrets rule remove \(r.id)` ends it."
    }.joined()
}

/// Why a rule that was confirmed isn't made: what it names has changed since (Payload.addRule).
func ruleNotMade(_ rule: UnattendedRule) -> String {
    "\(rule.secret ?? rule.session ?? "it") was replaced, deleted or changed after this was asked for: ask again"
}

let maxRuleSeconds = 30 * 86400

/// The longest text a confirmation (macOS's dialog) is given: a rule whose text is longer can't be confirmed there.
let maxConfirmText = 400
/// Room for a whole rule on one line: the most targets, names and destinations one can have, and its folder's path.
let maxRuleLine = 10_000

/// What macOS's dialog says for a request: its id, how far allowing it reaches, and what it would do.
func confirmRequestText(_ id: String, _ scope: ApprovalScope, name: String, _ summary: String) -> String {
    "approve request \(id), \(scopeWords(scope, name: name)): \(summary)"
}

/// Whether what a request would do (the use, every site it names, its computer) is shown whole wherever it can be approved.
/// macOS's dialog holds the least of those places, with the widest scope an approval could have named before it.
func shownWhole(_ what: String, name: String, oneUse: Bool) -> Bool {
    (oneUse ? [ApprovalScope.use] : [.use, .session, .unlock]).allSatisfy {
        confirmRequestText("00000000", $0, name: name, what).unicodeScalars.count <= maxConfirmText
    }
}

/// Why a request that couldn't be shown whole is never asked: whatever was cut off would be allowed unseen.
let tooLongToAsk = "what it would do is too long to be shown whole where you'd approve it, so it isn't asked: fewer sites at a time, or shorter names, may fit"

/// What confirming a rule allows, from exactly the fields that are stored: the secret, site or session, the project
/// and the absolute expiry. The dialog and the passphrase prompt show this text, and the rule stored must give it back
/// byte for byte.
func ruleConfirmText(secret: String?, site: String?, session: String?, project: String, expires: String) -> String {
    let what = secret.map { "uses of the secret \($0)" } ?? session.map { "loads of the sealed session \($0)" } ?? "fills into \(site ?? "?")"
    return "make an unattended rule: allow \(what) without asking, for Claude Code sessions in \(tildePath(project)), until \(expires)"
}

/// What confirming a code or relay rule allows, from exactly its stored fields (as ruleConfirmText).
func codeRuleConfirmText(use: String, site: String, fromHost: String?, linkHosts: [String], project: String, expires: String) -> String {
    let what = use == "relay"
        ? "relaying one-time codes and sign-in links read from pages on \(fromHost ?? "?") into \(site)"
        : "one-time codes from a program's input (no terminal) to be filled into \(site)"
    let links = linkHosts.isEmpty ? "" : ", with sign-in links also to \(linkHosts.joined(separator: ", "))"
    let whom = project.isEmpty ? "for any program that asks" : "for Claude Code sessions in \(tildePath(project))"
    return "make an unattended rule: allow \(what)\(links) without asking, \(whom), until \(expires)"
}

extension UnattendedRule {
    var confirmText: String {
        if use == "mint" {
            return mintRuleConfirmText(kind: mint_kind ?? "?", targets: targets ?? [], names: names ?? [], dests: dests ?? [],
                                       rotate: rotate == true, unchecked: unchecked == true, lifetime: lifetime_s ?? defaultMintLifetime,
                                       project: project, expires: expires)
        }
        if use == "capture" {
            return captureRuleConfirmText(site: site ?? "?", names: names ?? [], dests: dests ?? [], rotate: rotate == true,
                                          unchecked: unchecked == true, expires: expires)
        }
        if use == "code" || use == "relay" {
            return codeRuleConfirmText(use: use, site: site ?? "?", fromHost: from_host, linkHosts: link_hosts ?? [], project: project, expires: expires)
        }
        return ruleConfirmText(secret: secret, site: site, session: session, project: project, expires: expires)
    }
}

/// The longest a code or relay rule lasts (the default when no --expires is given is shorter: defaultCodeRuleSeconds).
let defaultCodeRuleSeconds = 7 * 86400

/// A code or relay rule, checked: (rule, error). Identity providers always ask, so no rule names one as its site or
/// as a link's host.
func buildCodeRule(use: String, site: String, fromHost: String?, linkHosts: [String], project: String, expires exp: Date,
                   confirmed: String) -> (UnattendedRule?, String?) {
    guard use == "code" || use == "relay" else { return (nil, "a code rule is `code` or `relay`") }
    guard canonicalOrigin(site) == site else { return (nil, "the site is https://host[:port], no path") }
    if isIdentityProviderOrigin(site) { return (nil, "\(site) is an identity provider's sign-in page, which always asks: no rule can cover it") }
    if use == "relay" {
        guard let h = fromHost, validSiteHost(h) else { return (nil, "--from-host: the host of the page the code is read from, like mail.example.com") }
    }
    for h in linkHosts {
        guard validSiteHost(h) else { return (nil, "--link-host: a host name like links.example.com") }
        if isIdentityProviderHost(h) { return (nil, "\(h) is an identity provider's, which always asks: no rule can send links there") }
    }
    let now = Date()
    return (UnattendedRule(id: newRuleID(), use: use, secret: nil, site: site, session: nil, project: project,
                           created: isoTime(now), expires: isoTime(exp), expires_unix: exp.timeIntervalSince1970, confirmed: confirmed,
                           source: use == "code" ? "stdin" : nil, from_host: use == "relay" ? fromHost?.lowercased() : nil,
                           link_hosts: linkHosts.isEmpty ? nil : linkHosts.map { $0.lowercased() }), nil)
}

func newRuleID() -> String { randomBytes(4).map { String(format: "%02x", $0) }.joined() }

// MARK: - pending requests

/// How a waiting request was decided.
enum Decision {
    case terminal(ApprovalScope)        // the name typed on the unlock terminal (with its scope)
    case terminalNo                     // anything else typed there
    case localAuth(ApprovalScope)       // Touch ID or the login password, in a dialog that named this scope
    case passphrase(ApprovalScope)      // `approve ID --passphrase [--scope S]`: a proof over this scope
    case denied(String)                 // `deny ID`, or a refusal at the Touch ID dialog
    case noAnswer(String)               // nobody decided: no answer in time, the terminal closing, the vault locking, the
                                        // asker gone (recorded each:none, so the audit log never shows a no nobody gave)

    var allows: Bool {
        switch self {
        case .terminal, .localAuth, .passphrase: return true
        case .terminalNo, .denied, .noAnswer: return false
        }
    }
}

/// A use waiting for the person. Lives only while the unlock process waits for its answer.
final class PendingRequest {
    let id: String
    let challenge: String = randomBytes(16).map { String(format: "%02x", $0) }.joined()
    let use: String                     // fill | login | token | session_save | session_load
    let name: String
    let vm: String
    let site: String?
    let usernameHint: String?
    let who: Requester
    let created = Date()
    let identityProvider: Bool
    let summary: String                 // one line: what approving it allows (shown, and signed by a passphrase proof)
    var decision: Decision?
    var localAuth: LocalAuthAttempt?    // the dialog in flight, if any: it names one scope, and only grants that one
    var autoLocalAuth = false           // the dialog `unlock --touch-id` showed by itself
    var waiters: [Int32] = []           // `approve ID` clients waiting for the dialog's answer
    var singleUse = false               // a purchase, a one-time code, a new key, a session save: only itself, never a grant
    var forceLocalAuth = false          // the person is at this Mac (the code dialog): macOS's dialog shows at once
    var dialogSummary: String?          // what macOS's dialog says, when it may say more than `summary` (a given link's host)

    init(id: String, use: String, name: String, vm: String, site: String?, usernameHint: String?, who: Requester,
         identityProvider: Bool, summary: String) {
        self.id = id
        self.use = use
        self.name = name
        self.vm = vm
        self.site = site
        self.usernameHint = usernameHint
        self.who = who
        self.identityProvider = identityProvider
        self.summary = summary
    }

    var listing: [String: Any] {
        var d: [String: Any] = ["id": id, "use": use, "name": name, "vm": vm, "age_s": Int(Date().timeIntervalSince(created)),
                                "created": isoTime(created), "requester": who.record, "asked_by": who.describe,
                                "summary": summary, "challenge": challenge, "identity_provider": identityProvider]
        if let s = site { d["site"] = s }
        if let u = usernameHint { d["username_hint"] = u }
        if let p = who.project { d["project"] = p }
        return d
    }
}

// MARK: - Touch ID or the login password (LocalAuthentication)

/// One request to macOS for the device owner, answered on another thread. Its scope is fixed when it starts and
/// named in the dialog's text: allowing it grants that scope and no other.
final class LocalAuthAttempt: @unchecked Sendable {
    let scope: ApprovalScope
    init(scope: ApprovalScope) { self.scope = scope }
    private let lock = NSLock()
    private var finished = false
    private var allowed = false
    private var reason = ""
    private var saidNo = false
    private var context: LAContext?

    var done: Bool { lock.lock(); defer { lock.unlock() }; return finished }
    var ok: Bool { lock.lock(); defer { lock.unlock() }; return allowed }
    var why: String { lock.lock(); defer { lock.unlock() }; return reason }
    /// The person answered no (cancelled, or failed to authenticate), as opposed to no dialog being possible.
    var refused: Bool { lock.lock(); defer { lock.unlock() }; return saidNo }

    func set(_ c: LAContext) { lock.lock(); context = c; lock.unlock() }

    func finish(_ ok: Bool, _ why: String, refused: Bool = false) {
        lock.lock()
        if !finished { finished = true; allowed = ok; reason = why; saidNo = refused }
        lock.unlock()
    }

    func cancel() {
        lock.lock()
        let c = context
        context = nil
        lock.unlock()
        c?.invalidate()
        finish(false, "cancelled")
    }
}

/// Ask macOS to confirm the device owner (`deviceOwnerAuthentication`): Touch ID, or the login password on a
/// Mac without it. macOS draws the dialog, naming this program and `reason`; no other process can answer it.
/// Returns at once; poll `done`. Test builds never show the real dialog: MCOMP_VAULT_TEST_LOCAL_AUTH stands
/// in for the person there (allow, deny, wait), and without it there is none. Release builds don't contain
/// that switch. MCOMP_VAULT_LOCAL_AUTH=noninteractive (release builds too) never shows the dialog: for a Mac
/// nobody sits at, where approvals then come from the terminal or the passphrase.
func startLocalAuth(_ reason: String, scope: ApprovalScope = .use) -> LocalAuthAttempt {
    let a = LocalAuthAttempt(scope: scope)
    #if MCOMP_VAULT_TESTING
    testTrace("local-auth " + clean(reason, max: maxConfirmText))   // what the dialog would show
    testLocalAuthCount += 1
    let mode = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_LOCAL_AUTH"] ?? ""
    // allow-first-after:N: the first dialog of this process is allowed N seconds after it opens; later ones wait.
    if mode.hasPrefix("allow-first-after:"), let secs = Double(mode.dropFirst("allow-first-after:".count)) {
        if testLocalAuthCount == 1 { DispatchQueue.global().asyncAfter(deadline: .now() + secs) { a.finish(true, "") } }
        return a
    }
    switch mode {
    case "allow": DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { a.finish(true, "") }
    case "deny": DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { a.finish(false, "you cancelled the dialog", refused: true) }
    case "wait": break
    default: a.finish(false, "a test build never shows the Touch ID dialog")
    }
    #else
    let ctx = LAContext()
    if ProcessInfo.processInfo.environment["MCOMP_VAULT_LOCAL_AUTH"] == "noninteractive" { ctx.interactionNotAllowed = true }
    a.set(ctx)
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
        a.finish(false, "this Mac can't ask for Touch ID or the login password here (\(localAuthError(err)))")
        return a
    }
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: clean(reason, max: maxConfirmText)) { ok, error in
        let e = error as NSError?
        let no = e.map { $0.domain == LAErrorDomain && ($0.code == LAError.userCancel.rawValue || $0.code == LAError.authenticationFailed.rawValue) } ?? false
        a.finish(ok, ok ? "" : localAuthError(e), refused: no)
    }
    #endif
    return a
}

#if MCOMP_VAULT_TESTING
nonisolated(unsafe) var testLocalAuthCount = 0
#endif

/// The words a dialog, a passphrase prompt and the audit use for how far an approval reaches.
func scopeWords(_ s: ApprovalScope, name: String) -> String {
    switch s {
    case .use: return "for this one use"
    case .session: return "for this use and the rest of this Claude Code session"
    case .unlock: return "for every use of \(name) until the vault locks"
    }
}

func scopeName(_ s: ApprovalScope) -> String { s == .use ? "use" : (s == .session ? "session" : "unlock") }

func parseScope(_ s: String) -> ApprovalScope? { ["use": .use, "session": .session, "unlock": .unlock][s] }

func localAuthError(_ e: NSError?) -> String {
    guard let e else { return "no answer" }
    if e.domain == LAErrorDomain {
        switch e.code {
        case LAError.userCancel.rawValue: return "you cancelled the dialog"
        case LAError.authenticationFailed.rawValue: return "Touch ID or the password wasn't accepted"
        case LAError.notInteractive.rawValue: return "no dialog can be shown here (not interactive)"
        case LAError.systemCancel.rawValue, LAError.appCancel.rawValue: return "the dialog was closed"
        case LAError.passcodeNotSet.rawValue: return "this account has no login password"
        default: break
        }
    }
    return clean("\(e.localizedDescription) (\(e.code))", max: 160)
}

// MARK: - presence mode

/// What LocalAuthentication's biometrics policy says about this Mac (no dialog): Touch ID with a finger enrolled
/// (or locked out for now), a sensor with no finger enrolled, no sensor (no Touch ID keyboard paired), or that it
/// can't tell right now: a paired Touch ID keyboard that's disconnected, biometry unavailable, any other error.
/// Only a clean answer counts as no Touch ID; anything else is `unavailable` and keeps presence mode on.
/// (macOS answers "not enrolled" on a Mac that has no sensor at all but could take a Touch ID keyboard.) Test
/// builds take MCOMP_VAULT_TEST_BIOMETRY (available, not-enrolled, none, unavailable; default none) instead;
/// release builds don't contain that switch. Returns the answer and, for `unavailable`, what the check said.
enum Biometry: String { case touchID = "touch-id", notEnrolled = "not-enrolled", none = "none", unavailable = "unavailable" }

func detectBiometry() -> (Biometry, String) {
    #if MCOMP_VAULT_TESTING
    switch ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_BIOMETRY"] ?? "" {
    case "available": return (.touchID, "")
    case "not-enrolled": return (.notEnrolled, "")
    case "unavailable": return (.unavailable, "the Touch ID keyboard is disconnected (test stand-in)")
    default: return (.none, "")
    }
    #else
    let ctx = LAContext()
    var err: NSError?
    if ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) { return (.touchID, "") }
    guard let e = err else { return (.unavailable, "the check gave no answer") }
    guard e.domain == LAErrorDomain else { return (.unavailable, clean("\(e.domain) \(e.code)", max: 80)) }
    switch e.code {
    case LAError.biometryNotEnrolled.rawValue: return (.notEnrolled, "")
    case LAError.biometryLockout.rawValue: return (.touchID, "")          // a sensor and fingers, locked for now
    case LAError.biometryNotPaired.rawValue: return (.none, "")           // no Touch ID keyboard paired
    case LAError.biometryDisconnected.rawValue: return (.unavailable, "the paired Touch ID keyboard is disconnected")
    case LAError.biometryNotAvailable.rawValue: return (.unavailable, "Touch ID isn't available right now")
    default: return (.unavailable, clean("\(e.localizedDescription) (\(e.code))", max: 120))
    }
    #endif
}

/// Presence mode: every approval, and every grant (`NAME session`, `NAME unlock`), needs macOS's dialog (Touch ID
/// or the login password) or the passphrase (`approve ID --passphrase`); what's typed at the unlock terminal only
/// chooses how far it reaches. The default fails closed: on where Touch ID is, on when the check can't tell, and on
/// for good once this vault has seen Touch ID enrolled on this Mac (`seen`, kept inside the vault), until the
/// person turns it off (`presence off`, with the passphrase). Only a clean "no sensor" or "no finger enrolled" on a
/// vault that never saw Touch ID leaves typed answers as the default. Changed by `unlock --require-presence |
/// --no-require-presence`, else by the vault's setting (`presence on|off|auto`). Returns (on, why, a warning for the
/// unlock terminal or nil).
func resolvePresence(flag: Bool?, setting: String?, biometry b: Biometry, detail: String = "", seen: Bool = false) -> (Bool, String, String?) {
    let how = "`metacomputer secrets unlock --require-presence`, or `metacomputer secrets presence on` to keep it"
    if let f = flag {
        return f ? (true, "--require-presence", nil)
            : (false, "--no-require-presence", "typed answers approve here (--no-require-presence): a program that can type into this terminal could approve")
    }
    if setting == "on" { return (true, "the vault's setting (presence on)", nil) }
    if setting == "off" {
        return (false, "the vault's setting (presence off)", "typed answers approve here (presence off): a program that can type into this terminal could approve; \(how) changes that")
    }
    let off = "`metacomputer secrets presence off` (with the passphrase) turns it off if you mean it"
    switch b {
    case .touchID: return (true, "this Mac has Touch ID", nil)
    case .unavailable:
        return (true, "Touch ID can't be checked right now (\(detail)), so presence mode stays on",
                "Touch ID can't be checked right now (\(detail)): presence mode stays on, so the dialog asks for your login password or Touch ID once it's back. \(off)")
    case _ where seen:
        return (true, "this vault has seen Touch ID enrolled on this Mac, so presence mode stays on",
                "this Mac's Touch ID reports \(b == .notEnrolled ? "no finger enrolled" : "no sensor") now, but this vault has seen it enrolled: presence mode stays on. \(off)")
    case .notEnrolled:
        return (false, "this Mac's Touch ID has no fingerprint enrolled",
                "this Mac's Touch ID sensor has no fingerprint enrolled, so typed answers approve here; a program that can type into this terminal could approve. Enroll a finger, or \(how) (your login password then confirms)")
    case .none:
        return (false, "this Mac has no Touch ID",
                "this Mac has no Touch ID, so typed answers approve here; a program that can type into this terminal could approve. \(how) makes every approval need your login password in macOS's dialog")
    }
}

/// What the audit log says about presence: whether Touch ID was ever seen enrolled, and the last `presence on|off|auto`
/// setting that is authenticated: its line is exactly as the vault wrote it and its creation MAC checks out under the
/// vault's audit key (only a command that opened the vault with the passphrase can make one). A genuine old record can be
/// copied to the end, so the last line isn't always the last setting: one that would loosen the setting before it counts
/// only when its time, under its MAC, is later than that of every setting before it. (One made after the Mac's clock was set
/// back has an earlier time: it counts when its number is higher than theirs and the chain holds from the log's first line to
/// it.) A stricter one always counts, and never lowers the highest number or the latest time. A vault file put back
/// to an older copy (any program running as you can do that) loses both from inside the vault; the log, appended to
/// separately, still has them. The caller only ever makes presence mode stricter with this: a Touch ID record, real or not,
/// can only keep it on, and a setting counts only when it's authenticated. `unreadable`: the log is there but can't be read
/// (or is over 1 GiB), which is never "it says nothing".
func auditPresenceHistory(_ paths: Paths, macKey: [UInt8]?) -> (seen: Bool, lastMode: String?, unreadable: Bool) {
    guard let bytes = try? readFileBytes(paths.audit, max: auditReadMax) else { return (false, nil, fileExists(paths.audit)) }
    let lines = bytes.split(separator: 0x0A)
    let marker = Array("\"op\":\"presence\"".utf8)
    var seen = false, broken = false
    var last: String?
    var top = 0, latest: Int64 = 0                  // the highest number and the latest time of the settings so far
    for (i, raw) in lines.enumerated() where raw.count <= auditLineMax && raw.firstRange(of: marker) != nil {
        let line = Array(raw)
        guard let o = parseJSONObject(line), o["op"] as? String == "presence", let mode = o["mode"] as? String else { continue }
        if mode == "biometry_seen" { seen = true; continue }
        guard ["on", "off", "auto"].contains(mode), let k = macKey, let mac = o["mac"] as? String, mac == auditRecordMAC(k, o),
              let seq = auditSeq(o, macKey: k), auditLineAsWritten(line, o), o["hash"] as? String == eventHash(o) else { continue }
        let at = Int64(epochNanos(o["ts"] as? String ?? "")) ?? 0
        if let l = last, presenceRank(mode) <= presenceRank(l), at <= latest {
            if seq > top && !broken { broken = !auditChainHolds(lines[...i], macKey: k) }
            if seq <= top || broken { continue }
        }
        (last, top, latest) = (mode, max(top, seq), max(latest, at))
    }
    return (seen, last, false)
}

/// Whether the audit log's chain holds through these lines, its first ones: every record exactly as the vault wrote it, with
/// the hash it says, numbered above the record before it (after a log was cut back, the numbers go on above what its audit sinks
/// had) and linked to it (or to the bytes of a line that isn't one).
func auditChainHolds(_ lines: ArraySlice<ArraySlice<UInt8>>, macKey: [UInt8]) -> Bool {
    var before = 0, link = zeroHash
    for raw in lines {
        let line = Array(raw)
        guard line.count <= auditLineMax, let e = parseJSONObject(line), let seq = auditSeq(e, macKey: macKey), let hash = e["hash"] as? String else {
            link = sha256Hex(line)
            continue
        }
        guard seq > before, e["prev"] as? String == link, auditLineAsWritten(line, e), hash == eventHash(e) else { return false }
        (before, link) = (seq, hash)
    }
    return true
}

/// How strict a presence setting is: on, then the default (auto), then off.
func presenceRank(_ setting: String?) -> Int { setting == "on" ? 2 : (setting == "off" ? 0 : 1) }

/// `presence on|off|auto`: the vault's own setting for presence mode (the passphrase, like `policy`).
func cmdPresence(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "presence")
    guard a.positional.count == 1, ["on", "off", "auto"].contains(a.positional[0]) else {
        throw usageError("usage: presence on|off|auto  (auto: on where this Mac has Touch ID)")
    }
    let mode = a.positional[0]
    try requireTTY("presence")
    installPromptSignalHandlers()
    let (key, existing) = try unlockKey(paths)
    defer { key.wipeKey() }
    try updateVault(paths, key) { p in p.require_presence = mode == "auto" ? nil : mode }
    audit(paths, ["op": "presence", "result": "ok", "mode": mode], macKey: vaultAuditKey(paths, key))
    let (bio, detail) = detectBiometry()
    let (on, why, _) = resolvePresence(flag: nil, setting: mode == "auto" ? nil : mode, biometry: bio, detail: detail,
                                       seen: existing.biometry_seen != nil)
    oprint("Presence mode: \(mode) (now \(on ? "on" : "off"): \(why)). It applies from the next unlock; `unlock --require-presence` or `--no-require-presence` overrides it for one unlock.")
    return Exit.ok
}

// MARK: - the passphrase proof

/// A key only a process holding the vault's data key has: the unlock process, and a command that just opened
/// the vault with the passphrase.
func approvalProofKey(_ key: VaultKey) -> [UInt8] {
    hkdf32(key.bytes, salt: Array("mcomp-vault".utf8), info: "mcomp-vault|approval-proof|1")
}

/// Binds the approval to this request, its one-time challenge, the summary the person was shown and how far it
/// reaches (the scope they were shown): a proof for one use can't be presented for a session or the whole unlock.
func approvalProof(_ k: [UInt8], id: String, challenge: String, summary: String, scope: ApprovalScope) -> String {
    hmacSHA256Hex(key: k, data: Array("mcomp-vault|approve|2|\(id)|\(challenge)|\(scopeName(scope))|\(summary)".utf8))
}

func constantTimeEqual(_ a: String, _ b: String) -> Bool {
    let x = Array(a.utf8), y = Array(b.utf8)
    guard x.count == y.count else { return false }
    var d: UInt8 = 0
    for i in 0..<x.count { d |= x[i] ^ y[i] }
    return d == 0
}

// MARK: - commands: requests, approve, deny

func validRequestID(_ s: String) -> Bool { matches(s, "^[0-9a-f]{8}$") }

func cmdRequests(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "requests")
    guard a.positional.isEmpty else { throw usageError("usage: requests [--json]") }
    let res: [String: Any]
    do { res = try request(paths, ["op": "requests"], timeout: 15) } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": false, "reason": "locked", "requests": []])) } else { oprint("The vault is locked: nothing waits for approval.") }
        return Exit.locked
    }
    let list = res["requests"] as? [[String: Any]] ?? []
    if a.has("json") {
        oprint(jsonPretty(["requests": list.map { r in r.filter { $0.key != "challenge" } }]))
        return Exit.ok
    }
    if list.isEmpty { oprint("Nothing waits for approval."); return Exit.ok }
    oprint("Waiting for approval:")
    for r in list {
        oprint(clean("  \(r["id"] ?? "")  \(r["age_s"] ?? 0) s  \(r["summary"] ?? "")"
                     + ((r["username_hint"] as? String).map { "  user \($0)" } ?? "")
                     + ((r["identity_provider"] as? Bool == true) ? "  (identity provider)" : ""), max: 600))
    }
    oprint("Approve one with `metacomputer secrets approve ID` (Touch ID or your login password; --passphrase uses the vault passphrase), or refuse it with `metacomputer secrets deny ID`.")
    return Exit.ok
}

func cmdApprove(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "approve")
    guard a.positional.count == 1, validRequestID(a.positional[0]), a.last("vm").map(validName) ?? true else {
        throw usageError("usage: approve ID [--passphrase] [--scope use|session|unlock] [--vm VM]  (ID: 8 hex digits, from `requests`; --vm: the VM a one-time code request is for)")
    }
    // How far it reaches is part of what's confirmed: the dialog's text and the passphrase proof both name it.
    guard let scope = parseScope(a.last("scope") ?? "use") else { throw usageError("--scope use, session or unlock (default: use, this one use)") }
    let id = a.positional[0]
    var req: [String: Any] = ["op": "approve", "id": id, "method": "local-auth", "scope": scopeName(scope)]
    if let vm = a.last("vm") { req["vm"] = vm }
    // Approving a waiting one-time code request fills it once allowed: like a fill, this client then withdraws it on a
    // signal (or when its wrapper is killed) and waits for the unlock process to confirm that it stopped. Only an
    // approval the list shows as another kind is sent as before; a list that can't be read counts as "may fill".
    let listed = (try? request(paths, ["op": "requests"], timeout: 15))?["requests"] as? [[String: Any]]
    let fills = !(listed ?? []).contains { ($0["id"] as? String) == id && $0["kind"] == nil } || listed == nil
    if a.has("passphrase") {
        try requireTTY("approve --passphrase")
        installPromptSignalHandlers()
        let pending: [String: Any]
        do { pending = try request(paths, ["op": "requests"], timeout: 15) } catch ClientError.locked {
            throw VaultError("the vault is locked: nothing waits for approval", code: Exit.locked)
        }
        guard let r = (pending["requests"] as? [[String: Any]] ?? []).first(where: { ($0["id"] as? String) == id }),
              let challenge = r["challenge"] as? String, let summary = r["summary"] as? String else {
            throw VaultError("no request \(id) waits for approval (metacomputer secrets requests)")
        }
        let name = r["name"] as? String ?? "it"
        oprint(clean("Approve request \(id), \(scopeWords(scope, name: name)): \(summary)?", max: 600))
        oprint("Your vault passphrase approves it \(scopeWords(scope, name: name)); Ctrl-C refuses nothing and leaves it waiting.")
        let (key, _) = try unlockKey(paths)
        var k = approvalProofKey(key)
        defer { wipe(&k); key.wipeKey() }
        req["method"] = "passphrase"
        req["proof"] = approvalProof(k, id: id, challenge: challenge, summary: summary, scope: scope)
    }
    let res: [String: Any]
    do { res = try request(paths, req, timeout: 200, cancellable: fills) } catch ClientError.locked {
        throw VaultError("the vault is locked: nothing waits for approval", code: Exit.locked)
    }
    if a.has("json") { printResult(res, ["ok", "id", "status", "state", "site", "kind", "reason"]); return exitFor(res) }
    if let st = res["state"] as? String {
        // A one-time code request: approving it acts at once (Codes.swift), and this says how that went.
        let link = (res["kind"] as? String) == "link", why = res["reason"] as? String
        if res["ok"] as? Bool == true {
            let done = st == "filled" ? (link ? "the sign-in link was opened" : "the code was filled") : "it waits for `fill --request \(id)`"
            oprint("Approved request \(id) for this one use: \(done).")
        } else if st == "given" {
            // Approved, but nothing of it was sent (its computer isn't the one bound, say). The reason comes last: it may be long.
            eprint(clean("mcomp-vault: request \(id) is approved, but \(link ? "the sign-in link wasn't opened" : "the code wasn't filled")"
                         + " (`fill --request \(id)` can try again until it expires): \(why ?? "no reason was given")", max: 600))
        } else {
            eprint(clean("mcomp-vault: request \(id): \(why ?? "not approved")", max: 400))
        }
        return exitFor(res)
    }
    if res["ok"] as? Bool == true { oprint("Approved request \(id) " + (res["scope_words"] as? String ?? "for this one use") + ".") } else {
        eprint(clean("mcomp-vault: not approved: \(res["reason"] as? String ?? "no answer")", max: 400))
    }
    return exitFor(res)
}

func cmdDeny(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "deny")
    guard a.positional.count == 1, validRequestID(a.positional[0]) else { throw usageError("usage: deny ID  (ID: 8 hex digits, from `requests`)") }
    let id = a.positional[0]
    let res: [String: Any]
    do { res = try request(paths, ["op": "deny", "id": id], timeout: 15) } catch ClientError.locked {
        oprint("The vault is locked: nothing waits for approval.")
        return Exit.locked
    }
    if a.has("json") { printResult(res, ["ok", "id", "reason"]); return exitFor(res) }
    if res["ok"] as? Bool == true { oprint("Refused request \(id).") } else {
        eprint(clean("mcomp-vault: \(res["reason"] as? String ?? "no answer")", max: 400))
    }
    return exitFor(res)
}

// MARK: - commands: rules

/// Why no rule may be for the Claude Code sessions in `project`, or nil: it's an existing folder's own path (no link in it), and
/// one project's, so not a folder that holds everything of yours. The unlock process checks it as the commands do: any program
/// of yours can ask it directly.
func ruleFolderProblem(_ project: String) -> String? {
    var isDir: ObjCBool = false
    guard clean(project, max: 4096) == project, realPath(project) == project,
          FileManager.default.fileExists(atPath: project, isDirectory: &isDir), isDir.boolValue else { return "an existing folder" }
    let home = realPath(homeDirectory()) ?? homeDirectory()
    return insideAny(home, [project]) ? "name the project's own folder, not your home folder or one above it" : nil
}

/// The unlock process's answer for a rule that Touch ID or the login password confirms. Stopping the command withdraws it, and a
/// vault that locks meanwhile makes none.
func requestRule(_ paths: Paths, _ req: [String: Any]) throws -> [String: Any] {
    do {
        var res = try request(paths, req, timeout: 200, cancellable: true)
        if let whole = res["rule_text"] { res["what"] = whole }
        return res
    } catch ClientError.locked {
        return ["ok": false, "status": "locked", "reason": "the vault locked before the rule was made"]
    }
}

/// The rule a `rule add` command describes, checked against the vault: (rule, error).
func buildRule(_ p: Payload, use: String, secret: String?, site: String?, session: String?, project: String, expires exp: Date,
               confirmed: String) -> (UnattendedRule?, String?) {
    var u = use
    if let s = secret {
        guard let sec = p.secrets[s] else { return (nil, "no secret named \(s)") }
        if sec.kind == "card" || sec.kind == "shop" {
            return (nil, "\(s) is a \(sec.kind): no rule covers purchases. A card that pays without asking is an agent card, with caps: `metacomputer secrets policy \(s) --pay agent --max-purchase ...`, in your own terminal")
        }
        if sec.kind == "api" {
            u = "token"
            if isIdentityProviderHost(originHost(sec.api_host ?? "")) { return (nil, "\(s) goes to an identity provider, which always asks: no rule can cover it") }
        } else {
            u = "fill"
            if !sec.origins.isEmpty && sec.origins.allSatisfy(isIdentityProviderOrigin) {
                return (nil, "every site of \(s) is an identity provider, which always asks: no rule can cover it")
            }
        }
    } else if let st = site {
        if isIdentityProviderOrigin(st) { return (nil, "\(st) is an identity provider's sign-in page, which always asks: no rule can cover it") }
        u = "fill"
    } else if let ss = session {
        guard let m = p.sessions[ss] else { return (nil, "no saved session named \(ss)") }
        if m.alwaysAsks {
            return (nil, "the sealed session \(ss) asks at every load (it holds, or as a whole browser profile may hold, an identity provider's sign-in): no rule can cover it")
        }
        u = "session_load"
    }
    let now = Date()
    return (UnattendedRule(id: newRuleID(), use: u, secret: secret, site: site, session: session, project: project,
                           created: isoTime(now), expires: isoTime(exp), expires_unix: exp.timeIntervalSince1970, confirmed: confirmed), nil)
}

func cmdRule(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: rule add (--secret NAME | --site https://site | --session NAME) --project DIR --for 8h [--passphrase]"
        + " | rule add code --site https://site --from stdin [--link-host H ...] [--project DIR] [--expires 7d] [--passphrase]"
        + " | rule add relay --from-host H --to https://site [--link-host H ...] [--project DIR] [--expires 7d] [--passphrase]"
        + " | rule add capture --site https://site --names NS/PATTERN [--names ...] --to DEST [--to ...] [--rotate | --allow-unchecked] [--expires 90d] [--passphrase]"
        + " | rule add mint --kind KIND --targets PATTERN [...] --names NS/PATTERN [...] --to DEST [...] [--rotate | --allow-unchecked] [--lifetime 90d] [--project DIR] [--expires 90d] [--passphrase]"
        + " | rule list [--json] | rule remove ID"
    guard let sub = argv.first else { throw usageError(usage) }
    let a = try parseArgs(Array(argv.dropFirst()), command: "rule")
    switch sub {
    case "add":
        if let kind = a.positional.first, kind == "code" || kind == "relay" {
            guard a.positional.count == 1 else { throw usageError(usage) }
            return try cmdCodeRuleAdd(paths, kind, a)
        }
        if a.positional.first == "capture" {
            guard a.positional.count == 1 else { throw usageError(usage) }
            return try cmdCaptureRuleAdd(paths, a)
        }
        if a.positional.first == "mint" {
            guard a.positional.count == 1 else { throw usageError(usage) }
            return try cmdMintRuleAdd(paths, a)
        }
        guard a.positional.isEmpty else { throw usageError(usage) }
        for k in ["from", "from-host", "to", "link-host", "expires"] where a.last(k) != nil {
            throw usageError("--\(k) goes with `rule add code` or `rule add relay`")
        }
        let picked = [a.last("secret"), a.last("site"), a.last("session")].compactMap { $0 }
        guard picked.count == 1 else { throw usageError("rule add: exactly one of --secret NAME, --site https://site or --session NAME") }
        if let s = a.last("secret") ?? a.last("session"), !validName(s) { throw usageError("names: letters, digits, '.', '_' and '-'") }
        var site: String?
        if let s = a.last("site") {
            guard let c = canonicalOrigin(s) else { throw usageError("--site: https://host[:port], no path") }
            site = c
        }
        guard let pr = a.last("project") else { throw usageError("rule add: --project DIR (the Claude Code sessions it covers: those working in DIR or below)") }
        let project = realPath(absolutePath(pr)) ?? ""
        if let why = ruleFolderProblem(project) { throw usageError("--project \(pr): \(why)") }
        guard let f = a.last("for") else { throw usageError("rule add: --for DURATION is required (a rule always expires): like 30m, 8h or 7d, at most 30d") }
        guard let seconds = parseDuration(f), seconds <= maxRuleSeconds else { throw usageError("--for: like 30m, 8h or 7d (at most 30d)") }
        let unlocked = (try? request(paths, ["op": "status"], timeout: 10))?["ok"] as? Bool == true
        if a.has("passphrase") || !unlocked {
            try requireTTY("rule add")
            installPromptSignalHandlers()
            // What the passphrase confirms, shown before it's asked for: the rule, for whom, and the expiry it will have
            // (fixed now, so a slow passphrase doesn't stretch it), and the rule stored must say exactly that.
            let exp = Date().addingTimeInterval(TimeInterval(seconds))
            let shown = ruleConfirmText(secret: a.last("secret"), site: site, session: a.last("session"), project: project, expires: isoTime(exp))
            oprint(clean("Make an unattended rule: " + shown.dropFirst("make an unattended rule: ".count) + ". Your vault passphrase confirms it.", max: maxRuleLine))
            let (key, existing) = try unlockKey(paths)
            defer { key.wipeKey() }
            let (rule, why) = buildRule(existing, use: "", secret: a.last("secret"), site: site, session: a.last("session"), project: project,
                                        expires: exp, confirmed: "passphrase")
            guard let rule else { throw VaultError(why ?? "can't make that rule") }
            guard rule.confirmText == shown else { throw VaultError("the rule to be stored isn't the one shown; nothing was saved") }
            var added = false
            try updateVault(paths, key) { p in added = p.addRule(rule, was: existing.named(by: rule)) }
            guard added else { throw VaultError("no rule made: " + ruleNotMade(rule), code: Exit.denied) }
            var rec = rule.record
            rec["op"] = "rule_add"
            rec["result"] = "ok"
            audit(paths, rec, macKey: vaultAuditKey(paths, key))
            oprint(clean("Rule \(rule.id): \(rule.what) without asking, for Claude Code sessions in \(tildePath(project)), until \(rule.expires).", max: maxRuleLine))
            return Exit.ok
        }
        var req: [String: Any] = ["op": "rule_add", "project": project, "for_s": seconds]
        if let s = a.last("secret") { req["secret"] = s }
        if let s = site { req["site"] = s }
        if let s = a.last("session") { req["session"] = s }
        let res = try requestRule(paths, req)
        if res["ok"] as? Bool == true {
            oprint(clean("Rule \(res["id"] ?? "?"): \(res["what"] ?? "") without asking, for Claude Code sessions in \(tildePath(project)), until \(res["expires"] ?? "?").", max: maxRuleLine))
            return Exit.ok
        }
        eprint(clean("mcomp-vault: no rule made: \(res["reason"] as? String ?? "no answer")", max: 400))
        return exitFor(res)
    case "list":
        let res: [String: Any]
        do { res = try request(paths, ["op": "rule_list"], timeout: 15) } catch ClientError.locked {
            if a.has("json") { oprint(jsonLine(["ok": false, "reason": "locked", "rules": []])) } else { oprint("The vault is locked: its rules are inside it. They apply only while it's unlocked.") }
            return Exit.locked
        }
        let list = res["rules"] as? [[String: Any]] ?? []
        if a.has("json") { oprint(jsonPretty(["rules": list])); return Exit.ok }
        oprint(list.isEmpty ? "No unattended rules." : "Unattended rules (uses that don't ask):")
        for r in list {
            let whom = (r["project"] as? String ?? "").isEmpty ? "for any program" : "for Claude Code sessions in \(tildePath(r["project"] as? String ?? "?"))"
            oprint(clean("  \(r["id"] ?? "")  \(r["what"] ?? "") \(whom), "
                         + "until \(r["expires"] ?? "?") (\((r["expires_in_s"] as? Int ?? 0) / 60) min left), confirmed with \(r["confirmed"] ?? "?")", max: maxRuleLine))
        }
        return Exit.ok
    case "remove":
        guard a.positional.count == 1, validRequestID(a.positional[0]) else { throw usageError("usage: rule remove ID") }
        let id = a.positional[0]
        do {
            let res = try request(paths, ["op": "rule_remove", "id": id], timeout: 15)
            if res["ok"] as? Bool == true {
                oprint("Removed rule \(id)." + (res["use"] as? String == "token"
                    ? " An API token it allowed goes on until it expires: `metacomputer secrets tokens` lists them, `metacomputer secrets revoke ID` ends one." : ""))
                return Exit.ok
            }
            // A capture rule is removed only here, at your own terminal, with the passphrase: removing one weakens the
            // hub's masking on its site (capture-sites.json), so no program may do it (the unlock process refuses).
            if res["owner_only"] as? Bool != true {
                eprint(clean("mcomp-vault: \(res["reason"] as? String ?? "no answer")", max: 400))
                return exitFor(res)
            }
            try requireTTY("rule remove (a capture or mint rule)")
            oprint("Rule \(id) is a capture or mint rule: your vault passphrase confirms removing it.")
            return try removeRuleWithPassphrase(paths, id)
        } catch ClientError.locked {
            // Locked: the rules are inside the vault; removing one needs the passphrase to rewrite it.
            try requireTTY("rule remove (while the vault is locked)")
            return try removeRuleWithPassphrase(paths, id)
        }
    default:
        throw usageError(usage)
    }
}

/// A rule removed at the owner's terminal with the passphrase (while locked, or a capture rule at any time).
func removeRuleWithPassphrase(_ paths: Paths, _ id: String) throws -> Int32 {
    installPromptSignalHandlers()
    let (key, existing) = try unlockKey(paths)
    defer { key.wipeKey() }
    guard (existing.rules ?? []).contains(where: { $0.id == id }) else { throw VaultError("no rule \(id)") }
    try updateVault(paths, key) { p in p.rules = (p.rules ?? []).filter { $0.id != id && $0.live } }
    let untold = tellHubSites(paths) { try loadPayload(paths, key) }
    audit(paths, ["op": "rule_remove", "result": "ok", "rule_id": id], macKey: vaultAuditKey(paths, key))
    oprint("Removed rule \(id).")
    if let untold { eprint(clean(untold, max: 1200)) }
    return Exit.ok
}

/// `rule add code|relay ...`: a standing approval for one-time codes from a program's input, or for relays, into one
/// site. Made like every rule: macOS's Touch ID / password dialog (shown by the unlock process) or the passphrase here.
func cmdCodeRuleAdd(_ paths: Paths, _ kind: String, _ a: Args) throws -> Int32 {
    for k in ["secret", "session", "for"] where a.last(k) != nil {
        throw usageError("--\(k) isn't for a \(kind) rule (`rule add \(kind)` takes --expires for how long it lasts)")
    }
    let siteFlag = kind == "code" ? "site" : "to"
    guard let raw = a.last(siteFlag), let site = canonicalOrigin(raw) else {
        throw usageError("rule add \(kind): --\(siteFlag) https://site (the site the codes go to; https://host[:port], no path)")
    }
    if kind == "code" {
        guard a.last("from") == "stdin" else {
            throw usageError("rule add code: --from stdin (codes a program pipes in with no terminal; the only source a code rule covers)")
        }
        guard a.last("from-host") == nil, a.last("site") != nil, a.last("to") == nil else { throw usageError("rule add code takes --site, not --to or --from-host") }
    } else {
        guard a.last("from") == nil, a.last("site") == nil else { throw usageError("rule add relay takes --from-host H --to https://site") }
        guard let h = a.last("from-host"), validSiteHost(h) else {
            throw usageError("rule add relay: --from-host H (the host of the page the code is read from, like mail.example.com)")
        }
    }
    let linkHosts = a.all("link-host").map { $0.lowercased() }
    guard linkHosts.count <= 8, linkHosts.allSatisfy(validSiteHost) else { throw usageError("--link-host: a host name like links.example.com (at most 8)") }
    var project = ""
    if let pr = a.last("project") {
        project = realPath(absolutePath(pr)) ?? ""
        if let why = ruleFolderProblem(project) { throw usageError("--project \(pr): \(why)") }
    }
    var seconds = defaultCodeRuleSeconds
    if let e = a.last("expires") {
        guard let n = parseDuration(e), n <= maxRuleSeconds else { throw usageError("--expires: like 8h, 7d or 30d (at most 30d; 7d when left out)") }
        seconds = n
    }
    let fromHost = a.last("from-host")?.lowercased()
    let unlocked = (try? request(paths, ["op": "status"], timeout: 10))?["ok"] as? Bool == true
    if a.has("passphrase") || !unlocked {
        try requireTTY("rule add")
        installPromptSignalHandlers()
        let exp = Date().addingTimeInterval(TimeInterval(seconds))
        let shown = codeRuleConfirmText(use: kind, site: site, fromHost: fromHost, linkHosts: linkHosts, project: project, expires: isoTime(exp))
        oprint(clean("Make an unattended rule: " + shown.dropFirst("make an unattended rule: ".count) + ". Your vault passphrase confirms it.", max: maxRuleLine))
        let (key, _) = try unlockKey(paths)
        defer { key.wipeKey() }
        let (rule, why) = buildCodeRule(use: kind, site: site, fromHost: fromHost, linkHosts: linkHosts, project: project, expires: exp,
                                        confirmed: "passphrase")
        guard let rule else { throw VaultError(why ?? "can't make that rule") }
        guard rule.confirmText == shown else { throw VaultError("the rule to be stored isn't the one shown; nothing was saved") }
        try updateVault(paths, key) { p in p.rules = (p.rules ?? []).filter { $0.live } + [rule] }
        var rec = rule.record
        rec["op"] = "rule_add"
        rec["result"] = "ok"
        audit(paths, rec, macKey: vaultAuditKey(paths, key))
        oprint(clean("Rule \(rule.id): \(rule.what) without asking, " + (project.isEmpty ? "for any program" : "for Claude Code sessions in \(tildePath(project))")
                     + ", until \(rule.expires).", max: maxRuleLine))
        return Exit.ok
    }
    var req: [String: Any] = ["op": "rule_add", "use": kind, "site": site, "for_s": seconds, "project": project]
    if let h = fromHost { req["from_host"] = h }
    if !linkHosts.isEmpty { req["link_hosts"] = linkHosts }
    let res = try requestRule(paths, req)
    if res["ok"] as? Bool == true {
        oprint(clean("Rule \(res["id"] ?? "?"): \(res["what"] ?? "") without asking, " + (project.isEmpty ? "for any program" : "for Claude Code sessions in \(tildePath(project))")
                     + ", until \(res["expires"] ?? "?").", max: maxRuleLine))
        return Exit.ok
    }
    eprint(clean("mcomp-vault: no rule made: \(res["reason"] as? String ?? "no answer")", max: 400))
    return exitFor(res)
}

// MARK: - command: policy (a secret's approval, without retyping its value)

func cmdPolicy(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: policy NAME [--approval session|each] [--answer-timeout 30m|default]"
        + " | policy CARD [--pay ask|agent] [--label L] [--currency USD] [--max-purchase 50] [--max-per 200/30d] [--merchant-max https://site=100/30d ...] [--no-caps]"
    let a = try parseArgs(argv, command: "policy")
    let ap = a.last("approval"), at = a.last("answer-timeout")
    let cardGiven = !Set(a.values.keys).intersection(cardValueFlags).isEmpty || !a.flags.intersection(cardBoolFlags).isEmpty
    if cardGiven {
        guard a.positional.count == 1, validName(a.positional[0]), ap == nil, at == nil else { throw usageError(usage) }
        return try cmdCardPolicy(paths, a.positional[0], a)
    }
    guard a.positional.count == 1, validName(a.positional[0]), ap != nil || at != nil, ap.map({ ["session", "each"].contains($0) }) ?? true else {
        throw usageError(usage)
    }
    // --answer-timeout D (an api secret's limit for one proxied answer) or `default` (back to the default).
    var timeout: Int? = nil
    if let t = at, t != "default" { timeout = try parseAnswerTimeout(t) }
    let name = a.positional[0]
    try requireTTY("policy")
    installPromptSignalHandlers()
    let (key, existing) = try unlockKey(paths)
    defer { key.wipeKey() }
    guard let s = existing.secrets[name] else { throw VaultError("no secret named \(name)") }
    if s.kind == "card" || s.kind == "shop" { throw usageError("\(name) is a \(s.kind): its purchases follow --pay ask|agent and its caps (policy \(name) --pay ...)") }
    if at != nil && s.kind != "api" { throw usageError("--answer-timeout is for api secrets (\(name) is a \(s.kind) secret)") }
    var covering: [UnattendedRule] = []
    try updateVault(paths, key) { p in
        if let ap { p.secrets[name]?.approval = ap }
        // Made to ask, it's as a card's policy is: tokens and standing answers given before it end, their generation gone.
        if ap == "each" { p.secrets[name]?.gen = newGen() }
        if at != nil { p.secrets[name]?.api_answer_timeout_s = timeout }
        covering = p.rulesCovering(secret: name)
    }
    var rec: [String: Any] = ["op": "policy", "result": "ok", "name": name]
    if let ap { rec["approval_mode"] = ap }
    if at != nil { rec["answer_timeout_s"] = timeout ?? defaultAnswerTimeout }
    audit(paths, rec, macKey: vaultAuditKey(paths, key))
    if let ap {
        let idp = s.kind == "api" ? isIdentityProviderHost(originHost(s.api_host ?? "")) : s.origins.contains(where: isIdentityProviderOrigin)
        oprint(ap == "session"
               ? "Uses of \(name) no longer ask (unless the unlock says --confirm each)" + (idp ? "; on an identity provider's site they still ask, every time." : ".")
               : (covering.isEmpty ? "Every use of \(name) asks first." : "Uses of \(name) ask first, unless an unattended rule covers them.")
                   + " The approvals" + (s.kind == "api" ? " and API tokens" : "") + " already given for it have ended." + stillCoveredWords(covering))
    }
    if at != nil {
        oprint("Each proxied answer for \(name) may take up to \(durationWords(timeout ?? defaultAnswerTimeout))"
               + (timeout == nil ? " (the default)." : ". Tokens already given use it from their next request."))
    }
    return Exit.ok
}

/// `policy CARD --pay ask|agent ...`: a card's (or Shop entry's) pay policy, label and caps, at the user's own terminal.
func cmdCardPolicy(_ paths: Paths, _ name: String, _ a: Args) throws -> Int32 {
    try requireTTY("policy")
    installPromptSignalHandlers()
    let (key, existing) = try unlockKey(paths)
    defer { key.wipeKey() }
    guard let s = existing.secrets[name] else { throw VaultError("no secret named \(name)") }
    guard s.kind == "card" || s.kind == "shop" else {
        throw usageError("--pay, --label, --currency and the caps are for cards and shop entries (\(name) is a \(s.kind) secret)")
    }
    let o = try parseCardOptions(a, existing: s.caps)
    if o.pay == "agent" && s.source == "shop-spend-request" { throw usageError("\(name) is a single-use card from a Shop spend request: its purchase always asks") }
    if s.kind == "shop" && (o.singleUse || o.merchantLocked || o.allowFrames != nil) {
        throw usageError("--single-use, --merchant-locked and --allow-frame go with cards")
    }
    if o.merchantLocked && s.origins.isEmpty { throw usageError("--merchant-locked: the card needs its merchant (set it again with --origin https://shop)") }
    // Any change here invalidates purchases already approved under the old policy (their generation no longer matches).
    try updateVault(paths, key) { p in
        if let v = o.pay { p.secrets[name]?.pay = v }
        if let l = o.label { p.secrets[name]?.card_label = l }
        if o.clearCaps { p.secrets[name]?.caps = nil } else if let c = o.caps { p.secrets[name]?.caps = c }
        if o.singleUse { p.secrets[name]?.single_use = true }
        if o.merchantLocked { p.secrets[name]?.merchant_locked = true }
        if let fr = o.allowFrames { p.secrets[name]?.allowed_frames = fr.isEmpty ? nil : fr }
        p.secrets[name]?.gen = randomBytes(8).map { String(format: "%02x", $0) }.joined()
    }
    let after = try? loadPayload(paths, key)
    let saved = after?.secrets[name]
    audit(paths, ["op": "policy", "result": "ok", "name": name, "label": saved?.card_label ?? name, "pay": saved?.pay ?? "ask",
                  "caps": saved?.caps?.words ?? "no caps"], macKey: vaultAuditKey(paths, key))
    oprint(payPolicyWords(name, saved, saving: "Changed"))
    if let after, let saved, let w = uncountedWords(name, saved, after) { oprint(w) }
    if saved?.pay == "agent" && s.kind == "card" {
        if let w = reusableCardWarning(saved) { oprint(w) }
        oprint(virtualCardAdvice)
    }
    oprint("Purchases already approved with \(name) and still open end at their next part (the policy changed).")
    return Exit.ok
}
