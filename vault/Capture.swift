// mcomp-vault: keys a site makes, captured (SECURITY.md, "Keys a site makes (capture)").
//
// A site that creates a key inside the VM shows it on its page. The hub (lib/secretmask.py, in the hub) hides it
// from the agent as a handle and keeps the value in memory; `metacomputer secrets capture HANDLE --as NS/NAME` has the
// hub hand the value to the unlock process here (op "capture"), which alone decides:
//  - a capture rule the owner made (`rule add capture`, Touch ID / the login password or the passphrase, at their own
//    terminal) must cover it: the page's site exactly, the name by one of its patterns, every destination asked for;
//    outside every rule it's refused, or asks the owner once when they set `capture-policy --outside-rules ask`;
//  - a name already stored (by a capture, in the vault, or as a destination's own check says) is never replaced
//    unless the rule says --rotate; then the value it replaces is kept, for `capture rollback`. A new-names-only rule
//    whose command destination can't say whether a name exists is refused when it's made, unless the owner allowed
//    that there (--allow-unchecked);
//  - every destination it would reach is checked before the first gets anything (defined, its program as pinned, the
//    value in a form it takes: one line for a line or env form, a variable's name for env), and the name is reserved in
//    the vault's record before anything is sent;
//  - the value goes to the owner's destinations (`dest add`, passphrase, their own terminal), the first one first: the
//    vault itself, or a command the owner pinned (its path and contents), run here from / with a fixed environment
//    and the value on its standard input, and nothing of it on a command line, in the environment, in a file, in
//    what's answered or recorded.
// The agent names a destination; it never defines one, passes a command or an argument, or changes a rule. What it
// gets back, and what the audit log and the event say, is the name, length, a keyed fingerprint of a stored value (a
// random capture id for one that wasn't stored), the kind it looked like, the site, the destinations and the rule:
// never the value.
import Darwin
import Foundation

/// Where captured values go: defined only by the owner (`dest add`, passphrase, their own terminal).
struct CaptureDest: Codable, Equatable {
    var kind: String                // "command" | "vault"
    var program: String? = nil      // command: an absolute path (links resolved when it was added)
    var program_sha256: String? = nil   // ...and its contents then: a changed program is refused until it's added again
    var args: [String]? = nil       // its arguments, with {name} (NS/NAME), {ns} and {var} filled in at the capture
    var check_args: [String]? = nil // the same program with these answers whether a name exists: 0 yes, 1 no
    var stdin_form: String? = nil   // "value" (as it is) | "line" (and a newline) | "env" (VAR=value and a newline)
    var pass_env: [String]? = nil   // variables of the unlock's own environment the program gets (names only)
    var vault_kind: String? = nil   // vault: "text" (fills into origins) | "api" (tokens through the proxy)
    var origins: [String]? = nil    // vault text: the sites it fills into
    var api_host: String? = nil     // vault api: as `set --kind api`
    var api_header: String? = nil
    var api_path_prefix: String? = nil
    var created: String
    var confirmed: String = "passphrase"
}

/// What captures stored, by NS/NAME: the value (the vault keeps every capture), the one a rotation replaced, and where
/// it went. A rule's new-only check, a retry to the destinations a capture didn't reach, and `capture rollback` read it.
struct CapturedEntry: Codable, Equatable {
    var value: String
    var previous: String? = nil
    var fingerprint: String
    var kind: String
    var site: String
    var dests: [String]
    var created: String
    var rotated: String? = nil
    var rule: String? = nil
    var pending: Bool? = nil        // reserved before its destinations got it: their answer isn't recorded (yet)
    var rolled: [String]? = nil     // a rollback that reached only these so far: the rest get the previous value next
    var given: [String]? = nil      // those a value was sent to that never said whether they have it: written before it's sent
    var earlier: [String]? = nil    // those a rotation hasn't reached: they had this name's value from before it, or might
}

extension CapturedEntry {
    /// The destinations known to have the value, and every one it's known of: that has it or may, got the previous one back from a
    /// rollback that isn't finished, or wasn't reached by the last rotation.
    var sure: [String] { dests.filter { !(given ?? []).contains($0) } }
    var holders: [String] {
        [given, rolled, earlier].reduce(into: dests) { all, more in all += (more ?? []).filter { !all.contains($0) } }
    }
    /// What a rotation keeps when it replaces this one: its value, or the one before it when no destination ever said it has this.
    var lastKnown: String { dests.isEmpty && !(given ?? []).isEmpty ? previous ?? value : value }
}

/// Writes NAME's capture record (nil: removes it). That can fail with the vault's file already the new one (its folder couldn't be
/// flushed): what the vault holds counts then. Under the name's lock nothing else writes it.
func saveCaptured(_ paths: Paths, _ key: VaultKey, _ name: String, _ e: CapturedEntry?) -> Bool {
    #if MCOMP_VAULT_TESTING
    // A stand-in for a disk with no room left: a file's presence.
    if let f = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_CAPTURE_RECORD_FAIL"], access(f, F_OK) == 0 { return false }
    #endif
    do {
        try updateVault(paths, key) { q in var c = q.captured ?? [:]; c[name] = e; q.captured = c }
        return true
    } catch {
        guard let now = try? loadPayload(paths, key) else { return false }
        return now.captured?[name] == e
    }
}

let maxCaptureBytes = 8192
let captureSources: Set<String> = ["handle", "field", "clipboard", "selection"]
let captureStdinForms: Set<String> = ["value", "line", "env"]
let defaultCaptureRuleSeconds = 90 * 86400
let maxCaptureRuleSeconds = 365 * 86400
let destTimeout: TimeInterval = 60
/// One capture's destinations' checks and deliveries, in all: what's left when one starts is its time (the hub waits
/// for the vault's answer longer than an approval and this together: its CAPTURE_VAULT_S).
let captureDeliveryBudget: TimeInterval = 180
/// The longest summary an approval shows whole (approve() cuts what's longer): a capture outside the rules asks only
/// when every destination fits.
let captureSummaryMax = 400
/// The PATH a destination's program gets: fixed (a program that needs another names it by its absolute path).
let destPath = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"

/// NS/NAME: a namespace and a name (letters, digits, '.', '_', '-'; neither starts with '.' or '-').
func validCaptureName(_ s: String) -> Bool { matches(s, "^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$") }

/// A rule's name pattern: NS/NAME with * (any run of characters but '/') and ? (one), like myapp/AWS_*.
func validCapturePattern(_ s: String) -> Bool { matches(s, "^[A-Za-z0-9_*?][A-Za-z0-9._*?-]{0,63}/[A-Za-z0-9_*?][A-Za-z0-9._*?-]{0,63}$") }

func validDestName(_ s: String) -> Bool { matches(s, "^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$") }

/// A variable a destination's program may get from the unlock's environment (`dest add --pass-env`): never one that
/// changes how a program, its interpreter or its loader runs (PATH and the locale are the vault's own).
func passEnvAllowed(_ k: String) -> Bool {
    let u = k.uppercased()
    let exact: Set<String> = ["PATH", "HOME", "LANG", "LC_ALL", "BASH_ENV", "ENV", "ZDOTDIR", "SHELLOPTS", "BASHOPTS", "IFS",
                              "PS4", "CDPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "TCLLIBPATH",
                              "MCOMP_CAPTURE_NAME", "MCOMP_CAPTURE_MODE"]
    let prefixes = ["PYTHON", "NODE_", "NPM_CONFIG_", "DYLD_", "LD_", "PERL", "RUBY", "GEM_", "BUNDLE_", "LUA_", "LC_"]
    return matches(k, "^[A-Za-z_][A-Za-z0-9_]{0,63}$") && !exact.contains(u) && !prefixes.contains(where: { u.hasPrefix($0) })
}

/// Whether NAME fits PATTERN (* any run of characters but '/', ? one character), case-sensitive, the whole name.
func capturePatternMatches(_ pattern: String, _ name: String) -> Bool {
    var rx = "^"
    for c in pattern {
        switch c {
        case "*": rx += "[^/]*"
        case "?": rx += "[^/]"
        default: rx += NSRegularExpression.escapedPattern(for: String(c))
        }
    }
    return matches(name, rx + "$")
}

/// The vault secret a vault destination stores NS/NAME as: NS.NAME (vault names have no '/'). One name each way: a
/// namespace with a '.' in it can't be stored there (prod.team/KEY and prod/team.KEY would both be prod.team.KEY).
func captureVaultName(_ name: String) -> String? {
    let parts = name.split(separator: "/", maxSplits: 1).map(String.init)
    guard parts.count == 2, !parts[0].contains(".") else { return nil }
    let v = parts[0] + "." + parts[1]
    return validName(v) ? v : nil
}

/// A key only a process holding the vault's data key has: fingerprints of captured values, so a fingerprint shown or
/// recorded can't be checked against guesses of a short value by anyone without the vault.
func captureFingerprintKey(_ key: VaultKey) -> [UInt8] {
    hkdf32(key.bytes, salt: Array("mcomp-vault".utf8), info: "mcomp-vault|capture-fingerprint|1")
}

/// A stored value's fingerprint, of its name and its value: the same value under another name has another one, so
/// fingerprints can't be compared across names (only a stored value has one; a request that stores nothing gets a
/// random capture id instead).
func captureFingerprint(_ k: [UInt8], name: String, _ value: [UInt8]) -> String {
    String(hmacSHA256Hex(key: k, data: Array("mcomp-capture|2|".utf8) + Array(name.utf8) + [0] + value).prefix(16))
}

func newCaptureID() -> String { "c" + randomBytes(6).map { String(format: "%02x", $0) }.joined() }

/// The capture rules' sites, for the hub's stronger masking there (lib/secretmask.py reads it): capture-sites.json in
/// the vault folder, 0600, written whenever the rules change and at unlock. Sites only (never a name or a destination).
/// What to tell the owner when it can't be written: the hub goes by the one it has, so a new rule's site is masked like any other.
func tellHubSites(_ paths: Paths, _ load: () throws -> Payload) -> String? {
    do {
        let sites = Array(Set((try load().rules ?? []).filter { $0.use == "capture" && $0.live }.compactMap(\.site))).sorted()
        try writeFileAtomic(paths.dir + "/capture-sites.json", Array((jsonLine(["v": 1, "sites": sites]) + "\n").utf8))
        return nil
    } catch {
        return "WARNING: the hub couldn't be told the capture rules' sites (\(tildePath(paths.dir))/capture-sites.json couldn't be written; is the disk full?): "
            + "until it is, keys on a new rule's site are masked only as on any other site. Put that right, then lock and unlock the vault: "
            + "`metacomputer secrets lock`, `metacomputer secrets unlock`"
    }
}

// MARK: - capture rules (UnattendedRule with use "capture")

/// What confirming a capture rule allows, from exactly its stored fields (as ruleConfirmText).
func captureRuleConfirmText(site: String, names: [String], dests: [String], rotate: Bool, unchecked: Bool = false,
                            expires: String) -> String {
    "make a capture rule: let keys a page on \(site) shows be stored as \(names.joined(separator: ", ")) into "
        + "\(dests.joined(separator: " then ")) (" + (rotate ? "replacing a stored value, the previous one kept"
            : (unchecked ? "new names only as far as the vault and the destinations that can tell know; one that can't may be overwritten" : "new names only"))
        + "), for any program that asks, until \(expires)"
}

/// The command destinations among dests that can't say whether a name exists (no --check-arg): a new-names-only rule
/// can't keep its word there.
func uncheckedDests(_ p: Payload, _ dests: [String]) -> [String] {
    dests.filter { t in
        guard let d = p.capture_dests?[t] else { return false }
        return d.kind == "command" && (d.check_args ?? []).isEmpty
    }
}

/// A capture rule, checked against the vault's destinations: (rule, error).
func buildCaptureRule(_ p: Payload, site: String, names: [String], dests: [String], rotate: Bool, unchecked: Bool = false,
                      expires exp: Date, confirmed: String) -> (UnattendedRule?, String?) {
    guard canonicalOrigin(site) == site else { return (nil, "the site is https://host[:port], no path") }
    guard !names.isEmpty, names.count <= 16, names.allSatisfy(validCapturePattern) else {
        return (nil, "--names NS/NAME patterns (* and ? as wildcards), like myapp/API_*: at most 16")
    }
    guard !dests.isEmpty, dests.count <= 8, Set(dests).count == dests.count, dests.allSatisfy(validDestName) else {
        return (nil, "--to DEST: at least one destination, each once, at most 8")
    }
    if let bad = dests.first(where: { (p.capture_dests ?? [:])[$0] == nil }) {
        return (nil, "no destination named \(bad): define it first with `metacomputer secrets dest add \(bad) ...` in your own terminal")
    }
    let blind = uncheckedDests(p, dests)
    if !rotate && !unchecked && !blind.isEmpty {
        return (nil, "\(blind.joined(separator: ", ")) can't say whether a name exists there (it has no --check-arg), so a rule for new names only couldn't keep its word: give it a check (`dest add \(blind[0]) ... --check-arg ... --replace`), or add --allow-unchecked to this rule if overwriting there is acceptable to you")
    }
    let now = Date()
    var r = UnattendedRule(id: newRuleID(), use: "capture", secret: nil, site: site, session: nil, project: "",
                           created: isoTime(now), expires: isoTime(exp), expires_unix: exp.timeIntervalSince1970, confirmed: confirmed)
    r.names = names
    r.dests = dests
    r.rotate = rotate ? true : nil
    r.unchecked = (unchecked && !rotate) ? true : nil
    return (r, nil)
}

/// The rule a capture falls under, or why none does (the closest miss, said in words the agent can pass on).
func coveringCaptureRule(_ p: Payload, site: String?, name: String, asked: [String]) -> (UnattendedRule?, String) {
    let rules = (p.rules ?? []).filter { $0.use == "capture" && $0.live }
    guard let s = site else {
        return (nil, "the page's site isn't known (the hub couldn't read the browser's address bar for that window), so no capture rule covers it")
    }
    let onSite = rules.filter { $0.site == s }
    guard !onSite.isEmpty else { return (nil, "no capture rule covers \(s)") }
    let named = onSite.filter { r in (r.names ?? []).contains { capturePatternMatches($0, name) } }
    guard !named.isEmpty else {
        return (nil, "\(name) is outside the names the capture rule for \(s) allows (\(Set(onSite.flatMap { $0.names ?? [] }).sorted().joined(separator: ", ")))")
    }
    if let r = named.first(where: { r in asked.allSatisfy { (r.dests ?? []).contains($0) } }) { return (r, "") }
    return (nil, "the capture rule for \(s) doesn't send \(name) to \(asked.joined(separator: ", ")) (it allows \(Set(named.flatMap { $0.dests ?? [] }).sorted().joined(separator: ", ")))")
}

// MARK: - destinations

/// The environment a destination's program gets: a fixed PATH, HOME and the C locale, the variables the owner named
/// (from the unlock's own environment; never one that changes how a program or its interpreter runs: passEnvAllowed),
/// and which name it is and whether it may replace one (MCOMP_CAPTURE_MODE: what the vault decided, for the program's
/// own words; the vault keeps new-only through the destination's check, never through this). Never the value.
func destEnv(_ d: CaptureDest, name: String, rotate: Bool) -> [String] {
    var env = helperEnv().filter { !$0.hasPrefix("PATH=") } + ["PATH=\(destPath)"]
    let mine = ProcessInfo.processInfo.environment
    for k in d.pass_env ?? [] where passEnvAllowed(k) {
        if let v = mine[k] { env.append("\(k)=\(v)") }
    }
    env.append("MCOMP_CAPTURE_NAME=\(name)")
    env.append("MCOMP_CAPTURE_MODE=\(rotate ? "rotate" : "new")")
    return env
}

/// A destination's arguments with {name}, {ns} and {var} filled in (the name is checked: no other characters reach them).
func destArgs(_ args: [String], name: String) -> [String] {
    let parts = name.split(separator: "/", maxSplits: 1).map(String.init)
    return args.map {
        $0.replacingOccurrences(of: "{name}", with: name).replacingOccurrences(of: "{ns}", with: parts.first ?? "")
            .replacingOccurrences(of: "{var}", with: parts.count > 1 ? parts[1] : "")
    }
}

/// Why a command destination's program can't run as the owner pinned it, or nil.
func destProgramProblem(_ d: CaptureDest) -> String? {
    guard let prog = d.program, prog.hasPrefix("/") else { return "it names no program" }
    guard let bytes = try? readFileBytes(prog, max: 512 << 20) else { return "its program \(prog) can't be read" }
    guard access(prog, X_OK) == 0 else { return "its program \(prog) isn't executable" }
    guard sha256Hex(bytes) == d.program_sha256 else {
        return "its program \(prog) changed since you added the destination: add it again (`dest add NAME ... --replace`, your own terminal) if the change is yours"
    }
    return nil
}

/// Why this value can't go to a command destination in its form: a line break in a line or env form (one more line
/// would be one more value, or one more variable, that no rule checked), a name that isn't a variable's for env.
func destFormProblem(_ d: CaptureDest, name: String, value: [UInt8]) -> String? {
    let form = d.stdin_form ?? "line"
    if (form == "line" || form == "env") && (value.contains(0x0A) || value.contains(0x0D)) {
        return "the value has a line break, and its --stdin \(form) takes one line"
    }
    if form == "env" {
        let v = name.split(separator: "/", maxSplits: 1).last.map(String.init) ?? name
        guard matches(v, "^[A-Za-z_][A-Za-z0-9_]{0,63}$") else { return "\(v) isn't a variable's name (its --stdin env writes VAR=value)" }
    }
    return nil
}

/// What giving a destination a value came to: it has it, or why not. One that was given it and failed may hold it all the same;
/// it's unsure when its program never got to say (it was stopped, or died).
struct Handed {
    var ok = false
    var why: String? = nil
    var may = false
    var unsure = false
}

/// What a vault destination came to whose write failed: the file may be the new one already (its folder couldn't be flushed), so
/// the vault is read again. GEN is what the secret would have there, its own at every write (the value alone could be another
/// account's); nil when it didn't get that far: WHY, when it was refused.
func vaultTook(_ paths: Paths, _ key: VaultKey, _ name: String, _ gen: String?, _ why: String?) -> Handed {
    guard let gen, why == nil else { return Handed(why: why ?? "the vault couldn't be written") }
    guard let p = try? loadPayload(paths, key) else { return Handed(why: "the vault couldn't be written, nor read again", may: true, unsure: true) }
    if p.secrets[name]?.gen == gen { return Handed(ok: true) }
    return Handed(why: "the vault couldn't be written")
}

/// Run a command destination with the value on its standard input. Its output and error output are
/// read and dropped (a program may echo what it got); only whether it worked is kept. It runs from / (its working
/// folder), with destEnv's environment and its pinned absolute path, within timeout.
func runCaptureDest(_ d: CaptureDest, name: String, value: [UInt8], rotate: Bool, timeout: TimeInterval = destTimeout) -> Handed {
    if let why = destProgramProblem(d) { return Handed(why: why) }
    if let why = destFormProblem(d, name: name, value: value) { return Handed(why: why) }
    guard timeout >= 1 else { return Handed(why: "the capture's time for its destinations (\(Int(captureDeliveryBudget)) s) ran out first") }
    var input: [UInt8]
    switch d.stdin_form ?? "line" {
    case "value": input = value
    case "env":
        let v = name.split(separator: "/", maxSplits: 1).last.map(String.init) ?? name
        input = Array("\(v)=".utf8) + value + [0x0A]
    default: input = value + [0x0A]
    }
    defer { wipe(&input) }
    var r = runProcess(d.program!, destArgs(d.args ?? [], name: name), env: destEnv(d, name: name, rotate: rotate), stdin: input,
                       timeout: timeout, maxStdout: 1 << 16, cwd: "/")
    defer { wipe(&r.stdout); wipe(&r.stderr) }
    // (Nothing of the value went to its input: it can't have it.)
    let got = r.written > 0
    func stopped(_ why: String) -> Handed { Handed(why: why, may: got, unsure: got) }
    if let why = r.refused { return stopped(got ? "stopped while its value was being written: " + why : why) }
    if r.cancelled { return stopped("stopped: the program that asked went away") }
    if r.timedOut { return stopped("it didn't finish within \(Int(timeout)) s") }
    if r.interrupted { return stopped("the vault was stopped while it ran") }
    if r.tooLarge { return stopped("it wrote more than 64 KiB") }
    if r.status == 0 { return Handed(ok: true) }
    guard r.spawned else { return Handed(why: "its program couldn't be started") }
    return r.status >= 128 ? stopped("its program was ended by a signal or exited with \(r.status)") : Handed(why: "its program exited with \(r.status)", may: got)
}

/// Whether NAME already exists in a command destination, as the owner's check arguments answer: true (0), false (1),
/// or nil (anything else: unclear). No check arguments: false (a rule for new names only can't name such a destination
/// without the owner's --allow-unchecked; the vault's own record of captures is checked first).
func destHasName(_ d: CaptureDest, name: String, timeout: TimeInterval = destTimeout) -> Bool? {
    guard let check = d.check_args, !check.isEmpty else { return false }
    if destProgramProblem(d) != nil || timeout < 1 { return nil }
    var r = runProcess(d.program!, destArgs(check, name: name), env: destEnv(d, name: name, rotate: false), stdin: [],
                       timeout: timeout, maxStdout: 1 << 16, cwd: "/")
    defer { wipe(&r.stdout); wipe(&r.stderr) }
    if r.timedOut || r.interrupted || r.cancelled || r.tooLarge || r.refused != nil { return nil }
    return r.status == 0 ? true : (r.status == 1 ? false : nil)
}

/// Why a vault destination's API host takes no key: an earlier version of the vault saved ones that are refused now.
func apiHostProblem(_ d: CaptureDest) -> String? {
    guard (d.vault_kind ?? "text") == "api", !validAPIHost(d.api_host ?? "") else { return nil }
    return "its API host (\(clean(d.api_host ?? "none", max: 60))) isn't one a key can go to; the owner adds it again: `metacomputer secrets "
        + "dest add NAME --vault --kind api --api-host HOST --replace`"
}

/// A vault destination's secret for this value (`set`'s rules for the kind): the one there now with a new value when that's the
/// same account (its kind, sites and API host), as `set --replace` tells.
func captureVaultSecret(_ d: CaptureDest, value: [UInt8], old: Secret?) -> (Secret?, String?) {
    guard value.count <= 4096, String(validating: value, as: UTF8.self) != nil else { return (nil, "the value is longer than the vault takes (4096 bytes)") }
    let kind = d.vault_kind ?? "text"
    if let why = apiHostProblem(d) { return (nil, why) }
    if kind == "api" && (value.count < 8 || !value.allSatisfy({ (0x21...0x7E).contains($0) })) {
        return (nil, "an API key is at least 8 printable ASCII characters, without spaces")
    }
    let now = isoTime()
    var s = Secret(kind: kind, value: String(decoding: value, as: UTF8.self), username: nil, origins: kind == "api" ? [] : (d.origins ?? []),
                   approval: old?.approval ?? "session", created: old?.created ?? now, rotated: old == nil ? nil : now,
                   last_used: old?.last_used, uses: old?.uses ?? 0, projects: old?.projects,
                   api_host: kind == "api" ? d.api_host : nil, api_header: kind == "api" ? (d.api_header ?? "Authorization: Bearer {value}") : nil,
                   api_path_prefix: kind == "api" ? d.api_path_prefix : nil,
                   gen: randomBytes(8).map { String(format: "%02x", $0) }.joined(), totp_for: nil, api_answer_timeout_s: old?.api_answer_timeout_s)
    s.id = old.flatMap { sameAccount($0, s) ? $0.id : nil } ?? newSecretID()
    return (s, nil)
}

extension Payload {
    /// Whether the vault is one of these destinations and has a secret under the name this value would get there.
    func hasSecret(for name: String, in targets: [String]) -> Bool {
        guard let v = captureVaultName(name), secrets[v] != nil else { return false }
        return targets.contains { capture_dests?[$0]?.kind == "vault" }
    }

    /// Stores a captured or minted value in a vault destination, made from the secret of that name as it is now. Why it can't
    /// be (without `replace`, another one stored there since the caller looked stays), and the unattended rules that went: those
    /// that named the secret when it was another account's (recordRulesOfAnother). `untied` gets that account's 2FA codes, which belong
    /// to no login now (as after `set --replace`).
    mutating func storeCaptured(_ d: CaptureDest, _ name: String, _ value: [UInt8], replace: Bool,
                                untied: ([String]) -> Void = { _ in }) -> (why: String?, rules: [String]) {
        let old = secrets[name]
        let (new, why) = captureVaultSecret(d, value: value, old: old)
        guard let new else { return (why, []) }
        if !replace, let o = old, !sameAccount(o, new) || o.value != new.value {
            return ("a secret named \(name) was stored in the vault meanwhile, and it's never replaced", [])
        }
        secrets[name] = new
        if let o = old, !sameAccount(o, new), let id = o.id {
            let codes = secrets.filter { $0.value.totp_for == id }.keys.sorted()
            for c in codes { secrets[c]?.totp_for = nil }
            untied(codes)
        }
        return (nil, old.map { sameAccount($0, new) } ?? true ? [] : dropRules(secret: name))
    }
}

/// A login's 2FA codes once a captured key has its name (storeCaptured's `untied`), said as `set` says it.
func untiedWords(_ name: String, _ codes: [String]) -> String {
    "No longer tied to a login (\(name) now holds another account): \(codes.joined(separator: ", "))."
}

/// Why one destination can't take this value, checked before any of them gets it: it isn't defined (any more), its
/// program isn't as pinned, the value isn't in a form it takes, or the vault couldn't store it under that name.
func destProblem(_ p: Payload, _ t: String, name: String, value: [UInt8]) -> String? {
    guard let d = p.capture_dests?[t] else {
        return "the destination \(t) isn't defined (any more): only the owner adds it again, in their own terminal"
    }
    if d.kind == "vault" {
        guard let vname = captureVaultName(name) else {
            return "the vault stores \(name) as NS.NAME: a namespace with a '.' in it (or a name past 64 characters) can't be one there"
        }
        return captureVaultSecret(d, value: value, old: p.secrets[vname]).1.map { "\(t): \($0)" }
    }
    if let why = destProgramProblem(d) { return "\(t): \(why)" }
    return destFormProblem(d, name: name, value: value).map { "\(t): \($0)" }
}

/// The minted key (Mint.swift) whose name this is, as its own or as where its id went, while the vendor may still have a key of it.
func mintedHolder(_ p: Payload, _ name: String) -> String? {
    p.minted?.first { ($0.key == name || $0.value.id_name == name) && mintEntryLive($0.value) }?.key
}

/// Where NAME already exists among targets: a vault destination's secret, a command destination's own check. (names,
/// unclear): unclear names a destination whose check couldn't say.
func captureExists(_ p: Payload, name: String, targets: [String], deadline: Moment) -> ([String], String?) {
    var found: [String] = []
    for t in targets {
        guard let d = p.capture_dests?[t] else { continue }
        if d.kind == "vault" {
            if let v = captureVaultName(name), p.secrets[v] != nil { found.append(t) }
        } else {
            switch destHasName(d, name: name, timeout: min(destTimeout, deadline.timeIntervalSinceNow)) {
            case .some(true): found.append(t)
            case .some(false): break
            case .none: return (found, t)
            }
        }
    }
    return (found, nil)
}

// MARK: - the unlock process's side

extension UnlockServer {
    func opCaptureInfo() -> [String: Any] {
        guard let p = try? load() else { return failed("cannot read the vault") }
        let rules = (p.rules ?? []).filter { $0.use == "capture" && $0.live }.map { $0.listing }
        let dests = (p.capture_dests ?? [:]).sorted { $0.key < $1.key }.map { destListing($0.key, $0.value) }
        let caps = (p.captured ?? [:]).sorted { $0.key < $1.key }.map { (k, e) -> [String: Any] in
            var d: [String: Any] = ["name": k, "fingerprint": e.fingerprint, "kind": e.kind, "site": e.site, "dests": e.sure,
                                    "created": e.created, "previous_kept": e.previous != nil]
            if let r = e.rotated { d["rotated"] = r }
            if e.pending == true { d["pending"] = true }
            if let g = e.given, !g.isEmpty { d["may_hold"] = g }
            let before = (e.earlier ?? []).filter { e.given?.contains($0) != true }
            if !before.isEmpty { d["earlier_in"] = before }
            if let r = e.rolled, !r.isEmpty { d["rollback_reached"] = r }
            return d
        }
        return ["ok": true, "status": "ok", "rules": rules, "dests": dests, "captured": caps,
                "outside_rules": p.capture_outside ?? "refuse"]
    }

    func opCapture(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        guard let name = req["name"] as? String, validCaptureName(name) else { return failed("bad request: the name is NS/NAME") }
        guard let raw = req["value"] as? String else { return failed("bad request: no value") }
        var value = Array(raw.utf8)
        defer { wipe(&value) }
        guard !value.isEmpty, value.count <= maxCaptureBytes, !value.contains(0) else { return failed("bad request: the value is 1-\(maxCaptureBytes) bytes") }
        let kind = req["kind"] as? String ?? "a secret"
        guard matches(kind, "^[a-z][A-Za-z0-9 ().'-]{0,59}$") else { return failed("bad request: the kind") }
        let vm = req["vm"] as? String ?? ""
        guard vm.isEmpty || validName(vm) else { return failed("bad request: the VM") }
        let source = req["source"] as? String ?? "handle"
        guard captureSources.contains(source) else { return failed("bad request: the source") }
        let asked = (req["dests"] as? [String]) ?? []
        guard asked.count <= 8, Set(asked).count == asked.count, asked.allSatisfy(validDestName) else { return failed("bad request: the destinations") }
        let siteRaw = req["site"] as? String ?? ""
        // The site as the vault names one (canonicalOrigin's own form), or none: one in another form is the VM's word
        // that no rule can name, refused like any other (below), never a bad request that skips the record.
        let siteOK = siteRaw.isEmpty || canonicalOrigin(siteRaw) == siteRaw
        let site: String? = siteRaw.isEmpty || !siteOK ? nil : siteRaw
        // One name at a time, from before the vault is read until its record says what each destination came to: a mint or another capture
        // of it meanwhile is refused, and the owner's rollback waits.
        let lock = MintLock.take(paths, name, wait: 0)
        defer { _ = lock }
        var p: Payload
        do { p = try load() } catch { return failed("cannot read the vault") }
        // Every request has a random capture id; only a stored value has a fingerprint (of its name and value), so what
        // a refused request's record or answer shows can't be compared with a guess of a value.
        let cid = newCaptureID()
        let fpKey = captureFingerprintKey(key)
        let chars = String(decoding: value, as: UTF8.self).count
        // The site is the VM's word (its address bar), and the value's length the page's choice: the audit log and the
        // events, which may leave this Mac (audit sinks, event sinks), get a site only when it's one of your rules' (your
        // own words), and the length only as a class, so a VM can't spell what it was given in them (as for fills).
        let ruleSites = Set((p.rules ?? []).filter { $0.use == "capture" && $0.live }.compactMap(\.site))
        let recSite: String
        if siteRaw.isEmpty { recSite = "" } else if let s = site, ruleSites.contains(s) { recSite = s } else { recSite = "(a site no capture rule names)" }
        func recorded(_ text: String) -> String {
            guard !siteRaw.isEmpty, !ruleSites.contains(siteRaw) else { return text }
            return text.replacingOccurrences(of: siteRaw, with: recSite)
        }
        let shownSite = siteRaw.isEmpty ? "no known site" : recorded(siteRaw)
        var rec: [String: Any] = ["op": "capture", "name": name, "capture_id": cid, "kind": kind, "site": recSite, "vm": vm,
                                  "source": source, "chars": chars < 16 ? "under 16" : (chars < 64 ? "16-63" : (chars < 256 ? "64-255" : "256 or more")),
                                  "requester": who.record]
        func refuse(_ why: String) -> [String: Any] {
            var r = rec
            r["result"] = "denied"
            r["reason"] = recorded(why)
            if !asked.isEmpty { r["dests"] = asked }
            record(r)
            say("\(clockTime())  capture of \(name) from \(siteRaw.isEmpty ? "no site" : siteRaw) refused: \(why)")
            dropSpoolEvent(family: "security", type: "secret_capture_refused", severity: "warn", vm: vm,
                           message: recorded("A capture of \(name) from \(shownSite) was refused: \(why)"),
                           action: "metacomputer secrets capture --rules", project: who.claimedProject ?? who.project,
                           data: ["name": name, "site": recSite, "capture_id": cid, "reason": recorded(why)])
            flushSinks(force: true)
            var out = denied(why)
            out["capture_id"] = cid
            return out
        }
        if !siteOK {
            return refuse("the page's site isn't one a capture rule can name (https://host[:port], or http to this computer's loopback with its port), so no rule covers it")
        }
        if let bad = asked.first(where: { p.capture_dests?[$0] == nil }) {
            return refuse("no destination named \(bad) (`metacomputer secrets capture --rules` lists them; only the owner defines one, in their own terminal)")
        }
        guard lock != nil else {
            return refuse("\(name) is being changed right now (another capture, a mint, or the owner's rollback, revoke or resolve): try again shortly")
        }
        if let of = mintedHolder(p, name) {
            return refuse("\(name) belongs to the key minted as \(of), and a capture never replaces that: the owner names another, or ends that key first (`metacomputer secrets mint revoke \(of)`, their own terminal)")
        }
        // The rule, or the owner's one answer when they asked for that outside the rules.
        let (rule, miss) = coveringCaptureRule(p, site: site, name: name, asked: asked)
        var targets: [String]
        var how: String
        if let r = rule {
            let all = r.dests ?? []
            targets = asked.isEmpty ? all : all.filter { asked.contains($0) }
            how = "rule:\(r.id)"
        } else if p.capture_outside == "ask" {
            guard !asked.isEmpty else { return refuse(miss + "; outside a rule, name the destination with --to") }
            targets = asked
            // An ask never replaces a stored value: a destination that can't say whether the name exists can't take it.
            let blind = uncheckedDests(p, targets)
            if !blind.isEmpty {
                return refuse("\(blind.joined(separator: ", ")) can't say whether \(name) exists there, and a capture outside the rules never replaces a stored value")
            }
            // (The question names the page's site as the hub read it: what the owner decides on. Records and events
            // name only a rule's site, below.)
            let summary = "store a key a page showed (\(chars) chars, capture \(cid), looks like \(kind)) from \(siteRaw.isEmpty ? "no known site" : siteRaw) as \(name) into \(targets.joined(separator: " then "))"
            // Every destination is named in what's asked, whole, or nothing is asked (approve() cuts a longer summary).
            let at = " on VM \(vm.isEmpty ? "-" : vm)", suffix = at + ", asked by \(who.describe)", first = "Capture\(at): \(summary)?"
            if (summary + suffix).unicodeScalars.count > captureSummaryMax || first.unicodeScalars.count > 500 {
                return refuse("the question would be too long to show every destination whole, so it isn't asked: name fewer destinations, or a shorter name")
            }
            let q = "\(first)\n  No capture rule covers it (\(miss)). It's never replaced: an existing \(name) refuses.\n  Asked by \(who.describe)."
            // The question (your terminal, macOS's dialog) names the page's site; the request's record and its event only a
            // site of your rules'.
            let outcome = approve("capture", name, q, who, vm: vm.isEmpty ? "-" : vm, site: site.flatMap { ruleSites.contains($0) ? $0 : nil },
                                  use: "capture", summary: summary, singleUse: true)
            guard outcome.yes else { return refuse("not allowed: \(outcome.why)") }
            how = outcome.how
            // Everything again from here on, on the vault as it is now (the owner may have changed it while the question waited).
            do { p = try load() } catch { return refuse("the vault couldn't be read again after the answer, so nothing was sent") }
            guard p.capture_outside == "ask", uncheckedDests(p, targets).isEmpty else {
                return refuse("checked again after the owner's answer, it no longer fits what was asked, so nothing was sent")
            }
        } else {
            return refuse(miss + ". Only the owner adds a capture rule, in their own terminal (`metacomputer secrets rule add capture --site ... --names ... --to ...`)")
        }
        guard !targets.isEmpty else { return refuse("the rule names no destination") }
        // Every destination it would reach, checked before the first gets anything.
        if let why = targets.lazy.compactMap({ destProblem(p, $0, name: name, value: value) }).first { return refuse(why + ": nothing was sent") }
        let rotate = rule?.rotate == true
        if rule != nil && !rotate && rule?.unchecked != true, let blind = uncheckedDests(p, targets).first {
            return refuse("\(blind) can't say whether \(name) exists there, and the rule is for new names only: nothing was sent")
        }
        rec["dests"] = targets
        rec["approval"] = how
        if let r = rule { rec["rule_id"] = r.id }
        let deadline = Moment().addingTimeInterval(captureDeliveryBudget)
        #if MCOMP_VAULT_TESTING
        // A stand-in for what else can happen while the checks run: a capture waits here while a file is there.
        if let f = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_CAPTURE_HOLD"], access(f, F_OK) == 0 {
            _ = FileManager.default.createFile(atPath: f + "-waits", contents: nil)
            while access(f, F_OK) == 0 { usleep(20_000) }
        }
        #endif
        // The same value again under its name (a capture that reached only some of its destinations): only the ones it
        // didn't reach get it, without a rotation. Anything else already stored is replaced only under --rotate.
        let old = p.captured?[name]
        // A rollback that reached only some destinations: they hold the previous value, the rest the current one. No
        // capture of the name (the same value or another) until the owner finishes it: "had it already" would be wrong
        // for the ones it reached, and a new value would leave the rollback's record behind.
        if let r = old?.rolled, !r.isEmpty {
            return refuse("a rollback of \(name) reached only \(r.joined(separator: ", ")) so far: the owner finishes it first (`metacomputer secrets capture rollback \(name)`, their own terminal), then capture it again")
        }
        let again = old.map { Array($0.value.utf8) == value } ?? false
        // Those that were sent this very value and never said: they get it again, and may be the ones that have the name.
        let sent = again ? old?.given ?? [] : []
        var reached: [String] = []
        if again, let o = old, o.pending != true || o.given != nil {
            reached = o.sure.filter { targets.contains($0) }
            targets = targets.filter { !o.sure.contains($0) }
            if targets.isEmpty {
                rec["result"] = "ok"
                rec["already"] = true
                rec["fingerprint"] = o.fingerprint
                record(rec)
                return ["ok": true, "status": "ok", "name": name, "chars": chars, "fingerprint": o.fingerprint, "kind": kind,
                        "site": siteRaw, "dests": reached.map { ["name": $0, "ok": true, "reason": "had it already"] },
                        "rotated": false, "previous_kept": o.previous != nil, "asked": rule == nil, "rule": rule?.id ?? "",
                        "capture_id": cid]
            }
        }
        var exists: [String] = []
        if old != nil && !again { exists.append("this vault's captures") }
        let (found, unclear) = captureExists(p, name: name, targets: targets, deadline: deadline)
        exists += found.filter { !rotate || !sent.contains($0) }.map { sent.contains($0) ? "\($0), which may have been sent this value before" : $0 }
        if let u = unclear { return refuse("the destination \(u) couldn't say whether \(name) exists there (its check failed), so nothing was stored") }
        if !exists.isEmpty && !rotate {
            return refuse("\(name) already exists (\(exists.joined(separator: ", "))): a capture never replaces a stored value unless its rule says --rotate")
        }
        if let prob = requiredSinkProblem("capture", ["name": name, "site": recSite, "capture_id": cid], who) { return refuse(prob) }
        // The name is reserved in the vault's record before anything is sent (pending: what reaches the destinations
        // isn't recorded yet), so a record that can't be written stops the capture, and new-only holds whatever follows.
        // Only while the name, the destinations and the rule are still those checked above (a check can take a minute), and
        // without --rotate while the vault still has no secret under that name for a destination of its own.
        let fp = captureFingerprint(fpKey, name: name, value)
        let now = isoTime()
        let replacing = old != nil && !again
        var entry = CapturedEntry(value: String(decoding: value, as: UTF8.self),
                                  previous: replacing ? (rotate ? old?.lastKnown : nil) : old?.previous,
                                  fingerprint: fp, kind: kind, site: siteRaw, dests: again ? (old?.dests ?? []) : [],
                                  created: old?.created ?? now,
                                  rotated: replacing ? now : old?.rotated, rule: rule?.id ?? old?.rule, pending: true)
        entry.given = sent + targets.filter { !sent.contains($0) }      // (from here on it may be sent to any of them)
        entry.earlier = replacing ? old?.holders : old?.earlier         // (until this value is stored there)
        // While a rotation is under way its record is still the earlier value's, which may be put back: when that was captured stays. One that
        // was cut off began when it was reserved.
        let captured = old.map { replacing ? now : ($0.pending == true ? $0.rotated ?? $0.created : $0.created) } ?? now
        let dests = p.capture_dests ?? [:]
        var unchanged = false
        do {
            try updateVault(paths, key) { q in
                var c = q.captured ?? [:]
                unchanged = c[name] == old && targets.allSatisfy { q.capture_dests?[$0] == dests[$0] }
                    && (rule == nil || (q.rules ?? []).contains { $0.id == rule?.id && $0.live })
                    && (rotate || !q.hasSecret(for: name, in: targets))
                if unchanged { c[name] = entry; q.captured = c }
            }
        } catch {
            if unchanged { _ = saveCaptured(paths, key, name, old) }        // (the vault's file may be the new one all the same)
            return refuse("the vault's record of captures couldn't be written, so nothing was sent")
        }
        guard unchanged else {
            return refuse("\(name), a destination or the rule was changed while this was being checked, so nothing was sent: capture it again")
        }
        rec["fingerprint"] = fp
        // The destinations, the first one first: nothing goes on without it. What each came to is written down before the next one
        // gets anything, so a stop at any point leaves every one that has the value, or may, named in the record.
        var results: [[String: Any]] = []
        var stored: [String] = []
        var unsure = false
        for (i, t) in targets.enumerated() {
            let d = dests[t]!                   // (destProblem checked every target is defined)
            var got = Handed()
            let left = deadline.timeIntervalSinceNow
            if left < 1 {
                got.why = "the capture's time for its destinations (\(Int(captureDeliveryBudget)) s) ran out first"
            } else if d.kind == "vault" {
                let vname = captureVaultName(name)!
                var why: String? = nil, rules: [String] = [], codes: [String] = [], gen: String? = nil
                do {
                    try updateVault(paths, key) { q in
                        (why, rules) = q.storeCaptured(d, vname, value, replace: rotate) { codes = $0 }
                        gen = q.secrets[vname]?.gen
                    }
                    got = Handed(ok: why == nil, why: why)
                } catch { got = vaultTook(paths, key, vname, gen, why) }
                if !got.ok { (rules, codes) = ([], []) }
                let ruled = recordRulesOfAnother(vname, rules) { record($0) }
                if !ruled.isEmpty { say("          " + ruled) }
                if !codes.isEmpty {
                    rec["totp_unlinked"] = codes
                    say("          " + untiedWords(vname, codes))
                }
            } else {
                got = runCaptureDest(d, name: name, value: value, rotate: rotate, timeout: min(destTimeout, left))
            }
            let ok = got.ok, may = !ok && (got.may || sent.contains(t))
            var one: [String: Any] = ["name": t, "ok": ok]
            if let w = got.why { one["reason"] = w }
            if may { one["may_hold"] = true }
            results.append(one)
            unsure = unsure || got.unsure
            if ok {
                stored.append(t)
                if !entry.dests.contains(t) { entry.dests.append(t) }
                entry.earlier?.removeAll { $0 == t }
            }
            if !may { entry.given?.removeAll { $0 == t } }
            if !ok && i == 0 && reached.isEmpty { break }
            // (A write that fails leaves the record before it, which names this one and those still to come.)
            if i + 1 < targets.count { _ = saveCaptured(paths, key, name, entry) }
        }
        // (Nothing went to the ones after a first that failed.)
        entry.given?.removeAll { t in !sent.contains(t) && !results.contains { $0["name"] as? String == t } }
        // The new record stays when any destination has the value, or may; not for a new name whose destination said it failed (the
        // answer names it). Otherwise the one from before is back.
        let may = targets.filter { (entry.given ?? []).contains($0) }
        let kept = !stored.isEmpty || !reached.isEmpty || unsure || (old != nil && !may.isEmpty)
        entry.dests.sort { (targets.firstIndex(of: $0) ?? 99, $0) < (targets.firstIndex(of: $1) ?? 99, $1) }
        if entry.given?.isEmpty == true { entry.given = nil }
        if entry.earlier?.isEmpty == true { entry.earlier = nil }
        // (An earlier version's record that was cut off doesn't say where the value went: only every destination having it settles that.)
        entry.pending = again && old?.pending == true && old?.given == nil && stored.count < targets.count ? true : nil
        // A record that can't be written leaves the one from before this, which names every destination that was sent the value; the name
        // stays reserved, and the capture is said to have failed.
        entry.created = captured
        let recordOK = saveCaptured(paths, key, name, kept ? entry : old)
        if kept && !recordOK { results.append(["name": "(the vault's record)", "ok": false, "reason": "couldn't be written: \(name) stays reserved"]) }
        let allOK = stored.count == targets.count && recordOK
        // A value was there before (in the captures, or a destination said so), or this finishes a rotation that was cut off.
        let replaced = !exists.isEmpty || (!sent.isEmpty && old?.previous != nil)
        let previousKept = kept && recordOK && entry.previous != nil
        rec["result"] = allOK ? "ok" : (kept ? "partial" : "error")
        rec["delivered"] = results.map { r -> [String: Any] in
            var one: [String: Any] = ["dest": r["name"] ?? "", "ok": r["ok"] ?? false]
            if let m = r["may_hold"] { one["may_hold"] = m }
            return one
        }
        if replaced { rec["rotated"] = true }
        if kept { rec["fingerprint"] = fp } else { rec["fingerprint"] = nil }
        record(rec)
        let went = results.map { "\($0["name"] ?? "?")" + (($0["ok"] as? Bool) == true ? "" : ($0["may_hold"] == nil ? " (failed)" : " (may have it)")) }.joined(separator: ", ")
        let fpWords = stored.isEmpty ? "capture \(cid)" : "fingerprint \(fp)"
        say("\(clockTime())  captured \(name) (\(fpWords), \(kind)) from \(siteRaw.isEmpty ? "no site" : siteRaw) into \(went), \(how), asked by \(who.describe)")
        var data: [String: Any] = ["name": name, "site": recSite, "capture_id": cid, "kind": kind, "dests": stored.joined(separator: ","),
                                   "rule": rule?.id ?? "", "rotated": replaced ? "yes" : "no"]
        if !stored.isEmpty { data["fingerprint"] = fp }
        dropSpoolEvent(family: "security", type: allOK ? "secret_captured" : "secret_capture_failed", severity: allOK ? "info" : "warn", vm: vm,
                       message: "Captured \(name) (\(fpWords), \(kind)) from \(shownSite) into \(went)",
                       action: "metacomputer secrets capture --rules", project: who.claimedProject ?? who.project,
                       data: data)
        flushSinks(force: true)
        var out: [String: Any] = ["ok": allOK, "status": allOK ? "ok" : "error", "name": name,
                                  "chars": chars, "kind": kind, "capture_id": cid,
                                  "site": siteRaw, "dests": results, "rotated": replaced, "previous_kept": previousKept,
                                  "asked": rule == nil]
        if kept { out["fingerprint"] = fp }
        if let r = rule { out["rule"] = r.id }
        if !allOK {
            let has = (reached + stored).joined(separator: ", "), maybe = may.joined(separator: ", ")
            var why: String
            if !has.isEmpty {
                why = "stored in \(has)" + (recordOK ? "; the rest failed" + (may.isEmpty ? "" : " (\(maybe) may have it all the same)") + ": capture it again (the same value) for the ones that didn't take it"
                    : ", but the vault's record couldn't be written: \(name) stays reserved")
            } else if kept {
                why = "no destination says it has it (\(maybe) may have it)" + (recordOK ? ": capture it again (the same value)" : ", and the vault's record couldn't be written: \(name) stays reserved")
                    + (previousKept ? ", or the owner puts the one it replaced back with `metacomputer secrets capture rollback \(name)`" : "")
            } else {
                why = "no destination took it" + (may.isEmpty ? "" : " (\(maybe) had it before it failed: look for \(name) there)")
                    + (recordOK ? "" : " (and the vault's record couldn't be put back: \(name) stays reserved)")
            }
            out["reason"] = why
        }
        return out
    }
}

func destListing(_ name: String, _ d: CaptureDest) -> [String: Any] {
    var out: [String: Any] = ["name": name, "kind": d.kind, "created": d.created]
    if d.kind == "vault" {
        out["vault_kind"] = d.vault_kind ?? "text"
        if let o = d.origins, !o.isEmpty { out["origins"] = o }
        if let h = d.api_host { out["api_host"] = h }
    } else {
        out["program"] = d.program ?? ""
        out["args"] = d.args ?? []
        out["stdin"] = d.stdin_form ?? "line"
        out["checks_names"] = !(d.check_args ?? []).isEmpty
    }
    return out
}

// MARK: - commands: dest, capture-policy, capture-info, capture-rollback

func cmdDest(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: dest add NAME --run PROGRAM [--arg A ...] [--check-arg A ...] [--stdin value|line|env] [--pass-env VAR ...] [--replace]"
        + " | dest add NAME --vault --kind text --origin https://site [--origin ...] [--replace]"
        + " | dest add NAME --vault --kind api --api-host HOST [--header 'Name: {value}'] [--api-path-prefix /v1] [--replace]"
        + " | dest list [--json] | dest remove NAME"
    guard let sub = argv.first else { throw usageError(usage) }
    let a = try parseArgs(Array(argv.dropFirst()), command: "dest")
    switch sub {
    case "list":
        let res: [String: Any]
        do { res = try request(paths, ["op": "capture_info"], timeout: 15) } catch ClientError.locked {
            if a.has("json") { oprint(jsonLine(["ok": false, "reason": "locked", "dests": []])) } else { oprint("The vault is locked: its destinations are inside it.") }
            return Exit.locked
        }
        let list = res["dests"] as? [[String: Any]] ?? []
        if a.has("json") { oprint(jsonPretty(["dests": list])); return Exit.ok }
        oprint(list.isEmpty ? "No capture destinations." : "Capture destinations (only you define them, in your own terminal):")
        for d in list { oprint(clean("  \(d["name"] ?? "")  \(destWords(d))", max: 500)) }
        return Exit.ok
    case "add":
        guard a.positional.count == 1, validDestName(a.positional[0]) else {
            throw usageError("dest add NAME: letters, digits, '.', '_' and '-' (1-32), then --run PROGRAM or --vault")
        }
        let name = a.positional[0]
        var d = CaptureDest(kind: a.has("vault") ? "vault" : "command", created: isoTime())
        if a.has("vault") {
            guard a.last("run") == nil, a.all("arg").isEmpty, a.all("check-arg").isEmpty, a.last("stdin") == nil, a.all("pass-env").isEmpty else {
                throw usageError("--vault stores the value in this vault: --run, --arg, --check-arg, --stdin and --pass-env go with a command")
            }
            let kind = a.last("kind") ?? "text"
            guard ["text", "api"].contains(kind) else { throw usageError("--kind text (fills into --origin sites) or api (tokens for --api-host)") }
            d.vault_kind = kind
            if kind == "api" {
                guard a.all("origin").isEmpty else { throw usageError("--origin goes with --kind text") }
                guard let h = a.last("api-host")?.lowercased(), validAPIHost(h) || testEarlierAPIHost() else {
                    throw usageError("--api-host: the API's host name, like api.example.com (no scheme or path; a port from 1 to 65535 allowed, as :8443)")
                }
                d.api_host = h
                let template = a.last("header") ?? "Authorization: Bearer {value}"
                guard splitTemplate(template) != nil, clean(template, max: 400) == template else {
                    throw usageError("--header: 'Name: text with {value}' (once)")
                }
                d.api_header = template
                if let pp = a.last("api-path-prefix") {
                    guard pp.hasPrefix("/"), clean(pp, max: 200) == pp, !pp.contains(".."), !pp.contains("?"), !pp.contains("#") else {
                        throw usageError("--api-path-prefix: a path like /v1")
                    }
                    var norm = pp
                    while norm.hasSuffix("/") { norm.removeLast() }
                    d.api_path_prefix = norm.isEmpty ? nil : norm
                }
            } else {
                guard a.last("api-host") == nil, a.last("header") == nil, a.last("api-path-prefix") == nil else {
                    throw usageError("--api-host, --header and --api-path-prefix go with --kind api")
                }
                var origins: [String] = []
                for o in a.all("origin") {
                    guard let c = canonicalOrigin(o) else { throw usageError("--origin \(o): https://host[:port], no path") }
                    if !origins.contains(c) { origins.append(c) }
                }
                guard !origins.isEmpty else { throw usageError("--kind text: at least one --origin https://site, the sites the stored value fills into") }
                d.origins = origins
            }
        } else {
            guard a.last("kind") == nil, a.all("origin").isEmpty, a.last("api-host") == nil, a.last("header") == nil, a.last("api-path-prefix") == nil else {
                throw usageError("--kind, --origin, --api-host, --header and --api-path-prefix go with --vault")
            }
            guard let prog = a.last("run"), prog.hasPrefix("/") else {
                throw usageError("--run PROGRAM: the absolute path of the program that receives the value on its standard input (no shell runs it)")
            }
            guard let real = realPath(prog), clean(real, max: 4096) == real else { throw usageError("--run \(prog): no such program") }
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: real, isDirectory: &isDir), !isDir.boolValue, access(real, X_OK) == 0,
                  let bytes = try? readFileBytes(real, max: 512 << 20) else {
                throw usageError("--run \(prog): an executable file")
            }
            d.program = real
            d.program_sha256 = sha256Hex(bytes)
            let args = a.all("arg"), checks = a.all("check-arg")
            guard args.count <= 32, checks.count <= 32, (args + checks).allSatisfy({ clean($0, max: 1000) == $0 && !$0.isEmpty }) else {
                throw usageError("--arg / --check-arg: at most 32 each, printable, not empty (an option as --arg=--flag)")
            }
            d.args = args
            d.check_args = checks.isEmpty ? nil : checks
            let form = a.last("stdin") ?? "line"
            guard captureStdinForms.contains(form) else { throw usageError("--stdin value (as it is), line (and a newline) or env (VAR=value and a newline)") }
            d.stdin_form = form
            let pass = a.all("pass-env")
            guard pass.count <= 16, pass.allSatisfy({ matches($0, "^[A-Za-z_][A-Za-z0-9_]{0,63}$") }) else {
                throw usageError("--pass-env VAR: a variable's name (at most 16)")
            }
            if let bad = pass.first(where: { !passEnvAllowed($0) }) {
                throw usageError("--pass-env \(bad): not a variable a destination gets (PATH, HOME and the locale are the vault's own; PYTHON*, NODE_*, DYLD_*, LD_* and the like change how a program runs)")
            }
            d.pass_env = pass.isEmpty ? nil : pass
        }
        try requireTTY("dest add")
        installPromptSignalHandlers()
        oprint(clean("Add the capture destination \(name): \(destWords(destListing(name, d))). Your vault passphrase confirms it.", max: 2000))
        let (key, existing) = try unlockKey(paths)
        defer { key.wipeKey() }
        if existing.capture_dests?[name] != nil && !a.has("replace") {
            throw VaultError("a destination named \(name) exists: add --replace to change it")
        }
        try updateVault(paths, key) { p in var m = p.capture_dests ?? [:]; m[name] = d; p.capture_dests = m }
        var rec = destListing(name, d)
        rec["op"] = existing.capture_dests?[name] == nil ? "dest_add" : "dest_replace"
        rec["result"] = "ok"
        rec["dest"] = name
        rec["name"] = nil
        audit(paths, rec, macKey: vaultAuditKey(paths, key))
        oprint("Saved the capture destination \(name). A capture rule names it with `rule add capture ... --to \(name)`.")
        return Exit.ok
    case "remove":
        guard a.positional.count == 1, validDestName(a.positional[0]) else { throw usageError("usage: dest remove NAME") }
        let name = a.positional[0]
        try requireTTY("dest remove")
        installPromptSignalHandlers()
        let (key, existing) = try unlockKey(paths)
        defer { key.wipeKey() }
        guard existing.capture_dests?[name] != nil else { throw VaultError("no destination named \(name)") }
        try updateVault(paths, key) { p in p.capture_dests?[name] = nil }
        audit(paths, ["op": "dest_remove", "result": "ok", "dest": name], macKey: vaultAuditKey(paths, key))
        oprint("Removed the capture destination \(name). Rules that name it refuse until you add it again.")
        return Exit.ok
    default:
        throw usageError(usage)
    }
}

func destWords(_ d: [String: Any]) -> String {
    if (d["kind"] as? String) == "vault" {
        if (d["vault_kind"] as? String) == "api" { return "this vault, as an API key for \(d["api_host"] ?? "?") (tokens through the proxy)" }
        return "this vault, as text that fills into \((d["origins"] as? [String] ?? []).joined(separator: ", "))"
    }
    let args = (d["args"] as? [String] ?? []).map { $0.contains(" ") ? "'\($0)'" : $0 }.joined(separator: " ")
    return "runs \(d["program"] ?? "?")\(args.isEmpty ? "" : " " + args) with the value on its standard input (\(d["stdin"] ?? "line"))"
        + ((d["checks_names"] as? Bool) == true ? "; it says whether a name exists" : "")
}

/// `capture-policy --outside-rules refuse|ask`: whether a capture no rule covers is refused (the default) or asks you once.
func cmdCapturePolicy(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "capture-policy")
    guard a.positional.isEmpty, let v = a.last("outside-rules"), ["refuse", "ask"].contains(v) else {
        throw usageError("usage: capture-policy --outside-rules refuse|ask")
    }
    try requireTTY("capture-policy")
    installPromptSignalHandlers()
    let (key, _) = try unlockKey(paths)
    defer { key.wipeKey() }
    try updateVault(paths, key) { p in p.capture_outside = v == "ask" ? "ask" : nil }
    audit(paths, ["op": "capture_policy", "result": "ok", "outside_rules": v], macKey: vaultAuditKey(paths, key))
    oprint(v == "ask" ? "A capture no rule covers now asks you once (at the unlock terminal, Touch ID or `approve ID`)."
           : "A capture no rule covers is refused.")
    return Exit.ok
}

/// `capture-info [--json]`: the capture rules, the destinations, what was captured (never a value). Anyone may read it.
func cmdCaptureInfo(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "capture-info")
    let res: [String: Any]
    do { res = try request(paths, ["op": "capture_info"], timeout: 15) } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": false, "status": "locked", "reason": lockedHint(paths)])) } else { eprint("mcomp-vault: \(lockedHint(paths))") }
        return Exit.locked
    }
    if a.has("json") { oprint(jsonPretty(res)); return Exit.ok }
    let rules = res["rules"] as? [[String: Any]] ?? []
    oprint(rules.isEmpty ? "No capture rules: every capture is refused" + ((res["outside_rules"] as? String) == "ask" ? " unless you allow it when asked." : ".")
           : "Capture rules (keys a site makes, stored without asking):")
    for r in rules {
        oprint(clean("  \(r["id"] ?? "")  \(r["what"] ?? ""), until \(r["expires"] ?? "?")", max: maxRuleLine))
    }
    oprint("Outside the rules: " + ((res["outside_rules"] as? String) == "ask" ? "asks you once." : "refused."))
    let dests = res["dests"] as? [[String: Any]] ?? []
    oprint(dests.isEmpty ? "No destinations." : "Destinations:")
    for d in dests { oprint(clean("  \(d["name"] ?? "")  \(destWords(d))", max: 600)) }
    let caps = res["captured"] as? [[String: Any]] ?? []
    if !caps.isEmpty { oprint("Captured (names and fingerprints only):") }
    for c in caps {
        let may = c["may_hold"] as? [String] ?? [], sure = c["dests"] as? [String] ?? []
        oprint(clean("  \(c["name"] ?? "")  \(c["fingerprint"] ?? "")  \(c["kind"] ?? ""), from \(c["site"] ?? "")" + (sure.isEmpty ? "" : ", in \(sure.joined(separator: ", "))")
                     + (may.isEmpty ? "" : "; may be in \(may.joined(separator: ", ")): nothing says whether it's stored there (capture it again, the same value)")
                     + ((c["earlier_in"] as? [String]).map { "; may still have an earlier value: \($0.joined(separator: ", "))" } ?? "")
                     + ((c["previous_kept"] as? Bool) == true ? "; the previous value is kept (capture rollback)" : "")
                     + ((c["pending"] as? Bool) == true && may.isEmpty ? "; reserved: where it went isn't recorded (a capture whose record couldn't be written)" : "")
                     + ((c["rollback_reached"] as? [String]).map { "; a rollback reached only \($0.joined(separator: ", ")) so far" } ?? ""), max: 600))
    }
    return Exit.ok
}

/// `capture-rollback NS/NAME [--to DEST ...]` (your own terminal, the passphrase): the value a rotation replaced goes
/// back to the destinations (all it went to, or those named), and becomes the current one once every destination it
/// went to has it back. A rollback that reaches only some is recorded so (CapturedEntry.rolled): the next one sends the
/// same previous value to the rest, never the newer one.
func cmdCaptureRollback(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "capture-rollback")
    guard a.positional.count == 1, validCaptureName(a.positional[0]) else { throw usageError("usage: capture-rollback NS/NAME [--to DEST ...]") }
    let name = a.positional[0]
    let only = a.all("to")
    guard only.allSatisfy(validDestName) else { throw usageError("--to DEST: a destination's name") }
    try requireTTY("capture rollback")
    installPromptSignalHandlers()
    let (key, before) = try unlockKey(paths)
    defer { key.wipeKey() }
    guard before.captured?[name] != nil else { throw VaultError("nothing was captured as \(name)") }
    // A capture of the name in progress finishes first, and none starts until this is done: it goes by what that one left.
    let lock = try ownerMintLock(paths, name, "capture")
    defer { _ = lock }
    let p = try loadPayload(paths, key)
    guard var e = p.captured?[name] else { throw VaultError("nothing was captured as \(name)") }
    guard let prev = e.previous else { throw VaultError("\(name) has no previous value: only a rotation (a rule with --rotate) keeps one") }
    // (One that a rotation didn't reach and you've removed since can't be sent anything: it stays listed.)
    let removed = (e.earlier ?? []).filter { p.capture_dests?[$0] == nil && !(e.dests + (e.given ?? []) + (e.rolled ?? [])).contains($0) }
    let done = e.rolled ?? [], holders = e.holders.filter { !removed.contains($0) }, sent = e.given ?? []
    let untold = e.pending == true && e.given == nil        // (an earlier version's, cut off: others may have the newer value)
    guard !holders.isEmpty else { throw VaultError("where \(name) went isn't recorded (a capture of it was cut off), so nothing was sent: capture it again first") }
    let named = only.isEmpty ? holders : holders.filter { only.contains($0) }
    guard !named.isEmpty else { throw VaultError("\(name) didn't go to \(only.joined(separator: ", ")) (it went to \(holders.joined(separator: ", ")))") }
    let targets = named.filter { !done.contains($0) }
    var value = Array(prev.utf8)
    defer { wipe(&value) }
    // Every destination checked before the first gets anything (as a capture's).
    if let why = targets.lazy.compactMap({ destProblem(p, $0, name: name, value: value) }).first {
        throw VaultError("rollback of \(name): \(why): nothing was sent")
    }
    // Who's about to get it is written down before anything is sent, and what each came to before the next one gets anything: a
    // stop at any point leaves every one named that may have either value, and the next rollback goes on from there.
    e.given = holders.filter { sent.contains($0) || targets.contains($0) }
    guard targets.isEmpty || saveCaptured(paths, key, name, e) else { throw VaultError("the vault's record couldn't be written, so nothing was sent") }
    var failed: [String] = [], reached: [String] = [], tried: [String] = [], codes: [String] = []
    for t in targets where receivedSignal == 0 {
        let d = p.capture_dests![t]!
        var got = Handed()
        if d.kind == "vault" {
            let vname = captureVaultName(name)!
            var why: String? = nil, rules: [String] = [], theirs: [String] = [], gen: String? = nil
            do {
                try updateVault(paths, key) { q in
                    (why, rules) = q.storeCaptured(d, vname, value, replace: true) { theirs = $0 }
                    gen = q.secrets[vname]?.gen
                }
                got = Handed(ok: why == nil, why: why)
            } catch { got = vaultTook(paths, key, vname, gen, why) }
            if got.ok { codes += theirs } else { rules = [] }
            let ruled = recordRulesOfAnother(vname, rules) { audit(paths, $0, macKey: vaultAuditKey(paths, key)) }
            if !ruled.isEmpty { oprint(ruled) }
        } else {
            got = runCaptureDest(d, name: name, value: value, rotate: true)
        }
        tried.append(t)
        if got.ok { reached.append(t) } else { failed.append("\(t) (\(got.why ?? "error")\(got.may ? "; it may have it all the same" : ""))") }
        if got.ok || !(got.may || sent.contains(t)) { e.given?.removeAll { $0 == t } }
        e.rolled = holders.filter { done.contains($0) || reached.contains($0) }
        if t != targets.last { _ = saveCaptured(paths, key, name, e) }
    }
    // (Nothing went to the ones a stop left out.)
    e.given?.removeAll { targets.contains($0) && !tried.contains($0) && !sent.contains($0) }
    if e.given?.isEmpty == true { e.given = nil }
    if e.rolled?.isEmpty == true { e.rolled = nil }
    let fp = captureFingerprint(captureFingerprintKey(key), name: name, value)
    let has = e.rolled ?? [], left = holders.filter { !has.contains($0) }
    let whole = left.isEmpty
    if whole {
        e.previous = e.value
        e.value = prev
        e.fingerprint = fp
        e.rotated = isoTime()
        (e.dests, e.rolled, e.given, e.earlier, e.pending) = (holders, nil, nil, removed.isEmpty ? nil : removed, untold ? true : nil)
    }
    let recorded = saveCaptured(paths, key, name, e)
    var rec: [String: Any] = ["op": "capture_rollback", "result": whole && recorded ? "ok" : (has.isEmpty ? "error" : "partial"),
                              "name": name, "fingerprint": fp, "dests": targets, "failed": failed, "reached": has]
    if let g = e.given { rec["may_hold"] = g }
    if !recorded { rec["note"] = "the vault's record couldn't be written" }
    if !codes.isEmpty { rec["totp_unlinked"] = codes }
    audit(paths, rec, macKey: vaultAuditKey(paths, key))
    if !codes.isEmpty { oprint(untiedWords(captureVaultName(name)!, codes)) }
    let again = "`metacomputer secrets capture rollback \(name)`"
    if whole && recorded {
        oprint("Rolled \(name) back to its previous value (fingerprint \(fp)) in \(holders.joined(separator: ", ")); the value it replaced is kept as the previous one.")
        return Exit.ok
    }
    if !recorded {
        eprint(clean("mcomp-vault: rollback of \(name): " + (whole ? "every destination has its previous value again" : (has.isEmpty ? "no destination says it has its previous value" : "only \(has.joined(separator: ", ")) has its previous value so far"))
                     + (failed.isEmpty ? "" : " (failed in \(failed.joined(separator: ", ")))") + ", but the vault's record couldn't be written: run \(again) again, which sends it to every one it isn't recorded for", max: 1200))
        return Exit.error
    }
    if !failed.isEmpty {
        eprint(clean("mcomp-vault: rollback of \(name): failed in \(failed.joined(separator: ", ")); the destinations that took it are recorded, and the next rollback sends the same previous value to the rest", max: 1200))
        return Exit.error
    }
    let rest = "it becomes the current one once \(left.joined(separator: ", ")) has it too (run capture rollback again)"
    if tried.count < targets.count {
        eprint(clean("mcomp-vault: rollback of \(name): stopped" + (has.isEmpty ? " before anything was sent" : "; \(has.joined(separator: ", ")) has its previous value, and \(rest)"), max: 1200))
        return Exit.error
    }
    oprint((targets.isEmpty ? "\(named.joined(separator: ", ")) has \(name)'s previous value already" : "Sent \(name)'s previous value to \(reached.joined(separator: ", "))") + "; \(rest).")
    return Exit.ok
}

/// `rule add capture --site https://site --names NS/PATTERN ... --to DEST ... [--rotate] [--expires 90d]`: keys a page on
/// that site shows may be stored under those names into those destinations without asking. Only at your own terminal
/// (never from inside an agent session), and confirmed like every rule: macOS's Touch ID / password dialog (shown by the
/// unlock process) or the passphrase here.
func cmdCaptureRuleAdd(_ paths: Paths, _ a: Args) throws -> Int32 {
    for k in ["secret", "session", "for", "from", "from-host", "link-host", "project"] where a.last(k) != nil {
        throw usageError("--\(k) isn't for a capture rule (it covers any program that asks: the site, the names and the destinations bound it)")
    }
    guard let raw = a.last("site"), let site = canonicalOrigin(raw) else {
        throw usageError("rule add capture: --site https://site (the page's site, https://host[:port], no path)")
    }
    let names = a.all("names"), dests = a.all("to")
    guard !names.isEmpty, names.allSatisfy(validCapturePattern) else {
        throw usageError("rule add capture: --names NS/NAME (repeatable; * and ? as wildcards in either part, like myapp/API_*)")
    }
    guard !dests.isEmpty, dests.allSatisfy(validDestName) else {
        throw usageError("rule add capture: --to DEST (repeatable, the first one first: destinations you defined with `dest add`)")
    }
    var seconds = defaultCaptureRuleSeconds
    if let e = a.last("expires") {
        guard let n = parseDuration(e), n <= maxCaptureRuleSeconds else { throw usageError("--expires: like 30d or 180d (at most 365d; 90d when left out)") }
        seconds = n
    }
    let rotate = a.has("rotate")
    let unchecked = a.has("allow-unchecked")
    // Only the owner, at their own terminal: an agent never triggers the dialog for a capture rule.
    try requireTTY("rule add capture")
    let unlocked = (try? request(paths, ["op": "status"], timeout: 10))?["ok"] as? Bool == true
    if a.has("passphrase") || !unlocked {
        installPromptSignalHandlers()
        let exp = Date().addingTimeInterval(TimeInterval(seconds))
        let shown = captureRuleConfirmText(site: site, names: names, dests: dests, rotate: rotate,
                                           unchecked: unchecked && !rotate, expires: isoTime(exp))
        oprint(clean("Make a capture rule: " + shown.dropFirst("make a capture rule: ".count) + ". Your vault passphrase confirms it.", max: maxRuleLine))
        let (key, existing) = try unlockKey(paths)
        defer { key.wipeKey() }
        let (rule, why) = buildCaptureRule(existing, site: site, names: names, dests: dests, rotate: rotate, unchecked: unchecked,
                                           expires: exp, confirmed: "passphrase")
        guard let rule else { throw VaultError(why ?? "can't make that rule") }
        guard rule.confirmText == shown else { throw VaultError("the rule to be stored isn't the one shown; nothing was saved") }
        try updateVault(paths, key) { p in p.rules = (p.rules ?? []).filter { $0.live } + [rule] }
        let untold = tellHubSites(paths) { try loadPayload(paths, key) }
        var rec = rule.record
        rec["op"] = "rule_add"
        rec["result"] = "ok"
        audit(paths, rec, macKey: vaultAuditKey(paths, key))
        oprint(clean("Rule \(rule.id): \(rule.what), for any program that asks, until \(rule.expires).", max: maxRuleLine))
        if let untold { eprint(clean(untold, max: 1200)) }
        return Exit.ok
    }
    let req: [String: Any] = ["op": "rule_add", "use": "capture", "site": site, "names": names, "dests": dests, "rotate": rotate,
                              "unchecked": unchecked, "for_s": seconds, "project": ""]
    let res = try requestRule(paths, req)
    if res["ok"] as? Bool == true {
        oprint(clean("Rule \(res["id"] ?? "?"): \(res["what"] ?? ""), for any program that asks, until \(res["expires"] ?? "?").", max: maxRuleLine))
        if let untold = res["sites_untold"] as? String { eprint(clean(untold, max: 1200)) }
        return Exit.ok
    }
    eprint(clean("mcomp-vault: no rule made: \(res["reason"] as? String ?? "no answer")", max: 600))
    return exitFor(res)
}
