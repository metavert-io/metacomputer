// mcomp-vault: keys made on the Mac (SECURITY.md, "Keys made on the Mac (mint)").
//
// Where a vendor has an API that creates keys, the vault makes one itself and stores it, with no page, no VM and no
// detector involved: `metacomputer secrets mint KIND --for TARGET --as NS/NAME` asks the unlock process (op "mint"),
// which alone decides:
//  - a kind is made by an adapter the owner set up at their own terminal (`mint setup KIND`, the passphrase): a program
//    in its provider's folder, pinned by its real path and its SHA-256, run with the Python the owner named, in
//    isolated mode (-I -S -B), from /, with the vault's fixed environment, the request (the admin credential among it)
//    on its standard input and the new key on its standard output. The admin credential lives inside the vault
//    (mint_kinds, never a secret that fills or makes tokens), reaches only that program, and is never in an answer, a
//    record, an argument or the environment;
//  - a mint rule the owner made (`rule add mint`, Touch ID / the login password or the passphrase, their own terminal)
//    must cover it: the kind, the target by one of its patterns (an agent names a target; what a key may do comes only
//    from the adapter's kind and, for a kind with templates, the owner's template of that name), every name, every
//    destination asked for, and a rotation only where the rule says --rotate. Outside every rule it's refused, or asks
//    the owner once when they chose that with `capture-policy --outside-rules ask` (never for a rotation);
//  - every destination is checked before anything is made, and every name is new unless it's a rotation; the record
//    is reserved before the vendor is asked, and holds the vendor's key id as soon as it answers;
//  - the key goes to the owner's destinations (Capture.swift's: the vault, or a pinned command, value on stdin), the
//    first one first; the vault keeps the value only until every destination has it (`mint retry` finishes a delivery);
//  - a rotation deletes the old key at the vendor only once every destination has the new one; a mint that reached no
//    destination at all deletes its new key again. `mint revoke NS/NAME` (the owner's terminal) deletes one at the
//    vendor and says which destinations still hold it.
// What the agent gets back, and what the audit log and the event say: the name, the kind, the target, the vendor's key
// id (not a secret), a keyed fingerprint, the length, the expiry, the destinations and the rule. Never the value.
import Darwin
import Foundation

/// A field an adapter declares (a part of the admin credential, or a setting): its name, words, and the pattern a value
/// must match.
struct MintField: Codable {
    var name: String
    var label: String
    var pattern: String
}

/// What an adapter says one kind is (its describe answer, checked and kept when the owner sets the kind up).
struct MintSpec: Codable {
    var label: String
    var target: String              // what a target is, in words ("a user's name", "an app's name")
    var target_pattern: String
    var key_id_pattern: String
    var credential: [MintField]
    var settings: [MintField]
    var templates: Bool             // a target is one of the owner's templates (what the key may do, in the vendor's terms)
    var expiry: Bool                // the vendor's keys expire (the rule's lifetime is sent); false: a rotate-by date
    var id_is_credential: Bool      // the key's id is part of what a program needs (delivered with --id-as)
    var max_lifetime_s: Int?
}

/// A kind the owner set up: its adapter (pinned), the Python that runs it, and the admin credential, inside the vault.
struct MintKind: Codable {
    var spec: MintSpec
    var adapter: String             // its real path when set up
    var adapter_sha256: String      // ...and its contents then: a changed adapter is refused until it's set up again
    var python: String              // the interpreter, as named (an absolute path; its real path is checked at each run)
    var credential: [String: String]
    var settings: [String: String]
    var templates: [String: String]? = nil   // name -> the owner's template, as JSON text
    var created: String
    var confirmed: String = "passphrase"
}

/// A key the vault minted, by the NS/NAME its value is stored as.
struct MintedEntry: Codable {
    var kind: String
    var target: String
    var state: String               // minting (asked, no answer recorded) | delivering | active | revoked
    var id_name: String? = nil      // where its id goes too (a kind whose id is part of the key)
    var key_id: String? = nil       // the vendor's id for it (not a secret)
    var fingerprint: String? = nil
    var value: String? = nil        // kept only while a destination still lacks it
    var targets: [String] = []      // the destinations it's for, in order
    var dests: [String] = []        // the ones every part reached
    var reached: [String: [String]]? = nil   // a destination part of it reached: the names it has
    var created: String
    var expires: String? = nil      // the vendor's expiry
    var rotate_by: String? = nil    // a kind whose keys don't expire: when the rule's lifetime says to rotate it
    var lifetime_s: Int? = nil
    var rule: String? = nil
    var rotate: Bool? = nil         // it replaced a stored value
    var old_key_id: String? = nil   // a rotation's previous key, to be deleted at the vendor once every destination has
    var old_target: String? = nil   //   the new one (and its target)
    var revoked: String? = nil
    var vendor_name: String? = nil  // the name it has at the vendor, where the vendor names keys
    var interrupted: String? = nil  // a later mint of this name that got no answer: the vendor name of a key it may have made
}

let defaultMintLifetime = 90 * 86400
let minMintLifetime = 3600
let maxMintLifetime = 365 * 86400
let mintAdapterTimeout: TimeInterval = 90
let maxMintValueBytes = 8192
let maxTemplateBytes = 16384

func validMintKind(_ s: String) -> Bool { matches(s, "^[a-z][a-z0-9-]{1,40}$") }
/// A rule's target pattern: the characters a target may have, with * and ? as wildcards.
func validMintTargetPattern(_ s: String) -> Bool { matches(s, "^[A-Za-z0-9+=,.@_*?-]{1,128}$") }
func validTemplateName(_ s: String) -> Bool { matches(s, "^[a-z0-9][a-z0-9_-]{0,31}$") }
func newMintID() -> String { "m" + randomBytes(6).map { String(format: "%02x", $0) }.joined() }

/// "90 days", "12 hours", "45 minutes".
func lifetimeWords(_ s: Int) -> String {
    func n(_ v: Int, _ w: String) -> String { "\(v) \(w)\(v == 1 ? "" : "s")" }
    if s % 86400 == 0 { return n(s / 86400, "day") }
    if s % 3600 == 0 { return n(s / 3600, "hour") }
    return n(max(1, s / 60), "minute")
}

/// A pattern an adapter declares: anchored, and one NSRegularExpression takes.
func validDeclaredPattern(_ p: String) -> Bool {
    p.hasPrefix("^") && p.hasSuffix("$") && p.count <= 200 && (try? NSRegularExpression(pattern: p)) != nil
}

/// The kinds an adapter's describe answer declares, each checked: (kinds, why not).
func parseMintKinds(_ ans: [String: Any]) -> ([String: MintSpec], String?) {
    guard ans["ok"] as? Bool == true, (ans["v"] as? NSNumber)?.intValue == 1, let kinds = ans["kinds"] as? [String: Any],
          !kinds.isEmpty, kinds.count <= 8 else { return ([:], "its describe answer isn't one (ok, v 1, kinds)") }
    func text(_ v: Any?, _ max: Int) -> String? {
        guard let s = v as? String, !s.isEmpty, clean(s, max: max) == s else { return nil }
        return s
    }
    func fields(_ v: Any?, most: Int) -> [MintField]? {
        guard let list = v as? [[String: Any]], list.count <= most else { return nil }
        var out: [MintField] = []
        for f in list {
            guard let n = f["name"] as? String, matches(n, "^[a-z][a-z0-9_]{0,31}$"), let l = text(f["label"], 160),
                  let p = f["pattern"] as? String, validDeclaredPattern(p), !out.contains(where: { $0.name == n }) else { return nil }
            out.append(MintField(name: n, label: l, pattern: p))
        }
        return out
    }
    var out: [String: MintSpec] = [:]
    for (k, v) in kinds {
        guard validMintKind(k), let d = v as? [String: Any], let label = text(d["label"], 160), let target = text(d["target"], 160),
              let tp = d["target_pattern"] as? String, validDeclaredPattern(tp),
              let kp = d["key_id_pattern"] as? String, validDeclaredPattern(kp),
              let cred = fields(d["credential"], most: 4), !cred.isEmpty, let settings = fields(d["settings"], most: 8),
              let tpl = d["templates"] as? Bool, let exp = d["expiry"] as? Bool, let idc = d["id_is_credential"] as? Bool else {
            return ([:], "its kind \(clean(k, max: 40)) isn't declared as the vault reads one")
        }
        var maxLife: Int? = nil
        if let m = d["max_lifetime_s"], !(m is NSNull) {
            guard let n = (m as? NSNumber)?.intValue, n >= minMintLifetime else { return ([:], "its kind \(k)'s max_lifetime_s") }
            maxLife = n
        }
        out[k] = MintSpec(label: label, target: target, target_pattern: tp, key_id_pattern: kp, credential: cred, settings: settings,
                          templates: tpl, expiry: exp, id_is_credential: idc, max_lifetime_s: maxLife)
    }
    return (out, nil)
}

/// The longest lifetime a kind's keys may have (the vendor's, and never past a year).
func mintMaxLifetime(_ s: MintSpec) -> Int { min(maxMintLifetime, s.max_lifetime_s ?? maxMintLifetime) }

/// Why a kind's adapter can't run as the owner set it up, or nil: it moved or changed, or it or its Python can be
/// changed by other users. (The Python and its standard library are named, not pinned by content: SECURITY.md.)
func mintAdapterProblem(_ kind: String, _ k: MintKind) -> String? {
    let again = "set the kind up again (`metacomputer secrets mint setup \(kind) --replace --keep-credential`, your own terminal) if the change is yours"
    guard let real = realPath(k.adapter), real == k.adapter else { return "its adapter \(k.adapter) isn't there any more: \(again)" }
    if let w = runPathProblem(real) { return "its adapter: \(w)" }
    guard let b = try? readFileBytes(real, max: 4 << 20), sha256Hex(b) == k.adapter_sha256 else {
        return "its adapter \(real) changed since you set the kind up: \(again)"
    }
    guard k.python.hasPrefix("/"), let py = realPath(k.python), access(py, X_OK) == 0 else { return "its Python \(k.python) can't be run: \(again)" }
    if let w = runPathProblem(py) { return "its Python: \(w)" }
    return nil
}

/// The template a kind with templates sends for TARGET, as JSON.
func mintTemplate(_ k: MintKind, _ target: String) -> Any? {
    guard k.spec.templates, let t = k.templates?[target], let o = try? JSONSerialization.jsonObject(with: Data(t.utf8)) else { return nil }
    return o
}

/// One request to a kind's adapter: (its answer, why not). The request carries the admin credential and the kind's
/// settings, written to the program's standard input and wiped; its standard output is the answer (one JSON object);
/// its error output is read and dropped. Nothing of it is on a command line or in the environment.
func runMintAdapter(_ kind: String, _ k: MintKind, op: String, _ extra: [String: Any], timeout: TimeInterval = mintAdapterTimeout,
                    secrets extraSecrets: [String] = []) -> ([String: Any]?, String?) {
    if let why = mintAdapterProblem(kind, k) { return (nil, why) }
    var req: [String: Any] = ["op": op, "kind": kind, "credential": k.credential, "settings": k.settings]
    for (key, v) in extra { req[key] = v }
    var timeout = timeout
    #if MCOMP_VAULT_TESTING
    // Test builds only: a stand-in for the vendor's API on this Mac's loopback (the adapters refuse any other endpoint),
    // and a shorter wait for an adapter that doesn't answer.
    if let e = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_MINT_ENDPOINT"], !e.isEmpty { req["endpoint"] = e }
    if let t = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_MINT_TIMEOUT"], let n = Double(t), n > 0 { timeout = min(timeout, n) }
    #endif
    var input = Array((jsonLine(req) + "\n").utf8)
    req["credential"] = nil
    defer { wipe(&input) }
    var r = runProcess(k.python, ["-I", "-S", "-B", k.adapter, "run"], env: helperEnv(), stdin: input, timeout: timeout,
                       maxStdout: 1 << 20, cwd: "/")
    defer { wipe(&r.stdout); wipe(&r.stderr) }
    if r.timedOut { return (nil, "the adapter didn't answer within \(Int(timeout)) s (the vendor may or may not have acted)") }
    if r.interrupted { return (nil, "the vault was stopped while the adapter ran (the vendor may or may not have acted)") }
    if r.tooLarge { return (nil, "the adapter wrote more than 1 MiB") }
    guard r.status == 0, let ans = parseJSONObject(r.stdout) else { return (nil, "the adapter failed (exit \(r.status))") }
    if ans["ok"] as? Bool == true { return (ans, nil) }
    // Its error, in words: never one holding the admin credential (or a value), whatever the adapter put there.
    var why = clean(ans["error"] as? String ?? "no reason given", max: 600)
    let held = Array(k.credential.values) + extraSecrets
    if held.contains(where: { $0.count >= 8 && why.contains($0) }) { why = "the adapter's error (withheld: it held a secret)" }
    return (nil, why)
}

/// The vendor-side name of a minted key (where the vendor names keys): metacomputer, the name and when.
func mintVendorName(_ name: String) -> String { String("metacomputer \(name) \(isoTime())".prefix(120)) }

// MARK: - mint rules (UnattendedRule with use "mint")

func mintRuleConfirmText(kind: String, targets: [String], names: [String], dests: [String], rotate: Bool, unchecked: Bool,
                         lifetime: Int, project: String, expires: String) -> String {
    "make a mint rule: let new \(kind) keys be made for \(targets.joined(separator: ", ")) and stored as "
        + "\(names.joined(separator: ", ")) into \(dests.joined(separator: " then ")) ("
        + (rotate ? "may replace a stored one: the old key is deleted at the vendor once every destination has the new one"
            : (unchecked ? "new names only as far as the vault and the destinations that can tell know; one that can't may be overwritten" : "new names only"))
        + "), each with a lifetime of \(lifetimeWords(lifetime)), "
        + (project.isEmpty ? "for any program that asks" : "for agent sessions in \(tildePath(project))") + ", until \(expires)"
}

func buildMintRule(_ p: Payload, kind: String, targets: [String], names: [String], dests: [String], rotate: Bool, unchecked: Bool,
                   lifetime: Int?, project: String, expires exp: Date, confirmed: String) -> (UnattendedRule?, String?) {
    guard let k = p.mint_kinds?[kind] else {
        return (nil, "no kind \(kind) is set up: set it up first (`metacomputer secrets mint setup \(kind)`, your own terminal)")
    }
    guard !targets.isEmpty, targets.count <= 16, targets.allSatisfy(validMintTargetPattern) else {
        return (nil, "--targets PATTERN: \(k.spec.target), * and ? as wildcards, at most 16")
    }
    if k.spec.templates, let bad = targets.first(where: { t in !t.contains("*") && !t.contains("?") && k.templates?[t] == nil }) {
        return (nil, "\(kind) has no template named \(bad) (its templates: \((k.templates ?? [:]).keys.sorted().joined(separator: ", ")))")
    }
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
    let life = lifetime ?? min(defaultMintLifetime, mintMaxLifetime(k.spec))
    guard life >= minMintLifetime, life <= mintMaxLifetime(k.spec) else {
        return (nil, "--lifetime: 1h to \(lifetimeWords(mintMaxLifetime(k.spec))) for \(kind)")
    }
    let now = Date()
    var r = UnattendedRule(id: newRuleID(), use: "mint", secret: nil, site: nil, session: nil, project: project,
                           created: isoTime(now), expires: isoTime(exp), expires_unix: exp.timeIntervalSince1970, confirmed: confirmed)
    r.mint_kind = kind
    r.targets = targets
    r.names = names
    r.dests = dests
    r.rotate = rotate ? true : nil
    r.unchecked = (unchecked && !rotate) ? true : nil
    r.lifetime_s = life
    return (r, nil)
}

/// The rule a mint falls under, or why none does (the closest miss, in words the agent can pass on).
func coveringMintRule(_ p: Payload, kind: String, target: String, names: [String], asked: [String], rotate: Bool,
                      who: Requester) -> (UnattendedRule?, String) {
    let rules = (p.rules ?? []).filter { $0.use == "mint" && $0.live && $0.mint_kind == kind }
    guard !rules.isEmpty else { return (nil, "no mint rule covers \(kind)") }
    let forTarget = rules.filter { r in (r.targets ?? []).contains { capturePatternMatches($0, target) } }
    guard !forTarget.isEmpty else {
        return (nil, "\(target) is outside the targets the mint rules for \(kind) allow (\(Set(rules.flatMap { $0.targets ?? [] }).sorted().joined(separator: ", ")))")
    }
    let named = forTarget.filter { r in names.allSatisfy { n in (r.names ?? []).contains { capturePatternMatches($0, n) } } }
    guard !named.isEmpty else {
        return (nil, "\(names.joined(separator: " and ")) is outside the names the mint rule for \(kind) and \(target) allows (\(Set(forTarget.flatMap { $0.names ?? [] }).sorted().joined(separator: ", ")))")
    }
    let mine = named.filter { $0.requesterOK(who) }
    guard !mine.isEmpty else {
        return (nil, "the mint rule for \(kind) and \(target) is for agent sessions in \(named.map { tildePath($0.project) }.joined(separator: ", ")), and this request isn't from one")
    }
    let sending = mine.filter { r in asked.allSatisfy { (r.dests ?? []).contains($0) } }
    guard !sending.isEmpty else {
        return (nil, "the mint rule for \(kind) and \(target) doesn't send it to \(asked.joined(separator: ", ")) (it allows \(Set(mine.flatMap { $0.dests ?? [] }).sorted().joined(separator: ", ")))")
    }
    if rotate {
        guard let r = sending.first(where: { $0.rotate == true }) else {
            return (nil, "the mint rule for \(kind) and \(target) is for new names only: a rotation (--rotate) needs a rule that says --rotate")
        }
        return (r, "")
    }
    return (sending.first(where: { $0.rotate != true }) ?? sending[0], "")
}

// MARK: - destinations, before anything is made

/// Why a destination can't take NAMES (what can be told before the value exists): it isn't defined, its program isn't
/// as pinned, the vault can't store such a name, or an env form's name isn't a variable's.
func mintDestPreProblem(_ p: Payload, _ t: String, names: [String]) -> String? {
    guard let d = p.capture_dests?[t] else {
        return "the destination \(t) isn't defined (any more): only the owner adds it again, in their own terminal"
    }
    if d.kind == "vault" {
        if let bad = names.first(where: { captureVaultName($0) == nil }) {
            return "\(t): the vault stores \(bad) as NS.NAME, and a namespace with a '.' in it can't be one there"
        }
        return nil
    }
    if let why = destProgramProblem(d) { return "\(t): \(why)" }
    if (d.stdin_form ?? "line") == "env", let bad = names.first(where: { n in
        !matches(n.split(separator: "/", maxSplits: 1).last.map(String.init) ?? n, "^[A-Za-z_][A-Za-z0-9_]{0,63}$") }) {
        return "\(t): \(bad)'s second part isn't a variable's name (its --stdin env writes VAR=value)"
    }
    return nil
}

func mintedListing(_ name: String, _ e: MintedEntry) -> [String: Any] {
    var d: [String: Any] = ["name": name, "kind": e.kind, "target": e.target, "state": e.state, "created": e.created,
                            "dests": e.dests, "targets": e.targets]
    if let v = e.id_name { d["id_name"] = v }
    if let v = e.key_id { d["key_id"] = v }
    if let v = e.fingerprint { d["fingerprint"] = v }
    if let v = e.expires { d["expires"] = v }
    if let v = e.rotate_by {
        d["rotate_by"] = v
        if e.state == "active", let t = ISO8601DateFormatter().date(from: v), t < Date() { d["rotation_due"] = true }
    }
    if let v = e.rule { d["rule"] = v }
    if let v = e.old_key_id { d["old_key_id"] = v }
    if let v = e.revoked { d["revoked"] = v }
    if let v = e.interrupted { d["interrupted"] = v }
    if let v = e.vendor_name, e.state == "minting" { d["vendor_name"] = v }
    let missing = e.targets.filter { !e.dests.contains($0) }
    if e.state == "delivering" && !missing.isEmpty { d["missing"] = missing }
    return d
}

// MARK: - the unlock process's side

extension UnlockServer {
    func opMintInfo() -> [String: Any] {
        guard let p = try? load() else { return failed("cannot read the vault") }
        let kinds = (p.mint_kinds ?? [:]).sorted { $0.key < $1.key }.map { (k, v) -> [String: Any] in
            var d: [String: Any] = ["kind": k, "label": v.spec.label, "target": v.spec.target, "adapter": v.adapter, "python": v.python,
                                    "created": v.created, "settings": v.settings, "expiry": v.spec.expiry,
                                    "id_is_credential": v.spec.id_is_credential,
                                    "credential_fields": v.spec.credential.map(\.name)]
            if v.spec.templates { d["templates"] = (v.templates ?? [:]).keys.sorted() }
            if let why = mintAdapterProblem(k, v) { d["problem"] = why }
            return d
        }
        let rules = (p.rules ?? []).filter { $0.use == "mint" && $0.live }.map { $0.listing }
        let minted = (p.minted ?? [:]).sorted { $0.key < $1.key }.map { mintedListing($0.key, $0.value) }
        return ["ok": true, "status": "ok", "kinds": kinds, "rules": rules, "minted": minted, "outside_rules": p.capture_outside ?? "refuse",
                "dests": (p.capture_dests ?? [:]).keys.sorted()]
    }

    /// Writes a minted entry (nil: removes it). False when it couldn't be written.
    @discardableResult
    func saveMinted(_ name: String, _ e: MintedEntry?) -> Bool {
        do { try updateVault(paths, key) { q in var m = q.minted ?? [:]; m[name] = e; q.minted = m }; return true } catch { return false }
    }

    /// Every destination in order gets each part it lacks; the first one must have every part before any other gets
    /// anything (the source of truth first). Updates the entry's dests and reached; returns each destination's result.
    func deliverMinted(_ p: Payload, _ e: inout MintedEntry, items: [(String, [UInt8])], deadline: Date) -> [[String: Any]] {
        var results: [[String: Any]] = []
        var reached = e.reached ?? [:]
        for (i, t) in e.targets.enumerated() {
            if e.dests.contains(t) { results.append(["name": t, "ok": true, "reason": "had it already"]); continue }
            var have = reached[t] ?? []
            var why: String? = nil
            if let d = p.capture_dests?[t] {
                for (n, v) in items where !have.contains(n) {
                    let left = deadline.timeIntervalSinceNow
                    if left < 1 { why = "the time for its destinations (\(Int(captureDeliveryBudget)) s) ran out first"; break }
                    var ok = false
                    if d.kind == "vault" {
                        let vname = captureVaultName(n)!          // (mintDestPreProblem checked it)
                        let (sec, problem) = captureVaultSecret(d, value: v, old: (try? load())?.secrets[vname])
                        if let sec {
                            do { try updateVault(paths, key) { q in q.secrets[vname] = sec }; ok = true } catch { why = "the vault couldn't be written" }
                        } else { why = problem }
                    } else {
                        (ok, why) = runCaptureDest(d, name: n, value: v, rotate: e.rotate == true, timeout: min(destTimeout, left))
                    }
                    if ok { have.append(n) } else { break }
                }
            } else {
                why = "isn't defined any more (only the owner adds it again)"
            }
            let full = items.allSatisfy { have.contains($0.0) }
            if full { e.dests.append(t); reached[t] = nil } else if !have.isEmpty { reached[t] = have }
            var one: [String: Any] = ["name": t, "ok": full]
            if !full { one["reason"] = (why ?? "failed") + (have.isEmpty ? "" : " (it has \(have.joined(separator: ", ")) only)") }
            results.append(one)
            if !full && i == 0 { break }
        }
        e.reached = reached.isEmpty ? nil : reached
        return results
    }

    /// A delivered rotation's old key, deleted at the vendor (only once every destination has the new one): what to say.
    func deleteOldMinted(_ name: String, _ e: inout MintedEntry, _ p: Payload) -> String? {
        guard e.state == "active", let old = e.old_key_id else { return nil }
        guard let k = p.mint_kinds?[e.kind] else {
            return "the old key \(old) is still active at the vendor: \(e.kind) isn't set up any more, so the vault can't delete it (delete it at the vendor yourself)"
        }
        let (ans, why) = runMintAdapter(e.kind, k, op: "delete", ["target": e.old_target ?? e.target, "key_id": old])
        guard let a = ans else {
            return "the old key \(old) is still active at the vendor: `metacomputer secrets mint retry \(name)` deletes it (\(why ?? "error"))"
        }
        e.old_key_id = nil
        e.old_target = nil
        return a["gone"] as? Bool == true ? "the old key \(old) was already gone at the vendor" : "the old key \(old) was deleted at the vendor"
    }

    func opMint(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        guard let kind = req["kind"] as? String, validMintKind(kind) else { return failed("bad request: the kind") }
        guard let target = req["target"] as? String, !target.isEmpty, target.count <= 200, clean(target, max: 200) == target else {
            return failed("bad request: the target")
        }
        guard let name = req["name"] as? String, validCaptureName(name) else { return failed("bad request: the name is NS/NAME") }
        let idName = req["id_name"] as? String
        if let i = idName { guard validCaptureName(i), i != name else { return failed("bad request: --id-as is another NS/NAME") } }
        let asked = (req["dests"] as? [String]) ?? []
        guard asked.count <= 8, Set(asked).count == asked.count, asked.allSatisfy(validDestName) else { return failed("bad request: the destinations") }
        let rotate = req["rotate"] as? Bool == true
        let p: Payload
        do { p = try load() } catch { return failed("cannot read the vault") }
        let mid = newMintID()
        let names = [name] + (idName.map { [$0] } ?? [])
        let k = p.mint_kinds?[kind]
        // The target is the agent's word: recorded as given only when it's one the kind takes.
        let targetOK = k.map { matches(target, $0.spec.target_pattern) } ?? matches(target, "^[A-Za-z0-9+=,.@_-]{1,64}$")
        let recTarget = targetOK ? target : "(not a target of this kind)"
        var rec: [String: Any] = ["op": "mint", "name": name, "kind": kind, "target": recTarget, "mint_id": mid, "requester": who.record]
        if let i = idName { rec["id_name"] = i }
        if rotate { rec["rotate"] = true }
        func refuse(_ why: String) -> [String: Any] {
            var r = rec
            r["result"] = "denied"
            r["reason"] = why
            if !asked.isEmpty { r["dests"] = asked }
            record(r)
            say("\(clockTime())  mint of \(name) (\(kind) for \(recTarget)) refused: \(why)")
            dropSpoolEvent(family: "security", type: "secret_mint_refused", severity: "warn", vm: "",
                           message: "A mint of \(name) (\(kind) for \(recTarget)) was refused: \(why)",
                           action: "metacomputer secrets mint --rules", project: who.claimedProject ?? who.project,
                           data: ["name": name, "kind": kind, "target": recTarget, "mint_id": mid, "reason": why])
            flushSinks(force: true)
            var out = denied(why)
            out["mint_id"] = mid
            return out
        }
        guard let k else {
            return refuse("no \(kind) key can be made here: the owner sets the kind up first (`metacomputer secrets mint setup \(kind)`, their own terminal; `metacomputer secrets mint --kinds` lists the kinds)")
        }
        guard targetOK else { return refuse("\(clean(target, max: 80)) isn't \(k.spec.target)") }
        if k.spec.templates && k.templates?[target] == nil {
            return refuse("\(kind) has no template named \(target) (the owner's: \((k.templates ?? [:]).keys.sorted().joined(separator: ", ")))")
        }
        if idName != nil && !k.spec.id_is_credential { return refuse("--id-as: a \(kind)'s id isn't part of the key (it's recorded and shown, never delivered)") }
        if idName == nil && k.spec.id_is_credential {
            return refuse("a \(kind) is used with its id: add --id-as NS/NAME for it (like myapp/KEY_ID beside myapp/KEY_SECRET)")
        }
        let dests = p.capture_dests ?? [:]
        if let bad = asked.first(where: { dests[$0] == nil }) {
            return refuse("no destination named \(bad) (`metacomputer secrets mint --rules` lists them; only the owner defines one, in their own terminal)")
        }
        // The rule, or the owner's one answer when they asked for that outside the rules.
        let (rule, miss) = coveringMintRule(p, kind: kind, target: target, names: names, asked: asked, rotate: rotate, who: who)
        var targets: [String]
        var how: String
        var lifetime: Int
        if let r = rule {
            let all = r.dests ?? []
            targets = asked.isEmpty ? all : all.filter { asked.contains($0) }
            how = "rule:\(r.id)"
            lifetime = r.lifetime_s ?? min(defaultMintLifetime, mintMaxLifetime(k.spec))
        } else if p.capture_outside == "ask" {
            guard !rotate else { return refuse(miss + "; a rotation deletes a key at the vendor, so only a mint rule with --rotate allows one") }
            guard !asked.isEmpty else { return refuse(miss + "; outside a rule, name the destinations with --to") }
            targets = asked
            if let blind = uncheckedDests(p, targets).first {
                return refuse("\(blind) can't say whether \(name) exists there, and a mint outside the rules never replaces a stored value")
            }
            lifetime = min(defaultMintLifetime, mintMaxLifetime(k.spec))
            let summary = "make a new \(kind) for \(target) as \(names.joined(separator: " and ")) into \(targets.joined(separator: " then ")), "
                + (k.spec.expiry ? "valid for \(lifetimeWords(lifetime))" : "due for rotation after \(lifetimeWords(lifetime))")
            let suffix = " on VM -, asked by \(who.describe)"
            if (summary + suffix).unicodeScalars.count > captureSummaryMax || ("Mint: " + summary + "?").unicodeScalars.count > 500 {
                return refuse("the question would be too long to show every destination whole, so it isn't asked: name fewer destinations, or shorter names")
            }
            let q = "Mint: \(summary)?\n  No mint rule covers it (\(miss)). It's never replaced: an existing \(name) refuses."
            let outcome = approve("mint", name, q, who, vm: "-", site: nil, use: "mint", summary: summary, singleUse: true)
            guard outcome.yes else { return refuse("not allowed: \(outcome.why)") }
            how = outcome.how
        } else {
            return refuse(miss + ". Only the owner adds a mint rule, in their own terminal (`metacomputer secrets rule add mint --kind \(kind) --targets ... --names ... --to ...`)")
        }
        guard !targets.isEmpty else { return refuse("the rule names no destination") }
        // Every destination, checked before anything is made (what can be told before the value exists).
        if let why = targets.lazy.compactMap({ mintDestPreProblem(p, $0, names: names) }).first { return refuse(why + ": nothing was made") }
        if rule != nil && rule?.rotate != true && rule?.unchecked != true, let blind = uncheckedDests(p, targets).first {
            return refuse("\(blind) can't say whether \(name) exists there, and the rule is for new names only: nothing was made")
        }
        if let why = mintAdapterProblem(kind, k) { return refuse("the \(kind) adapter can't run: \(why): nothing was made") }
        // What exists already: a new name only, unless it's a rotation.
        let old = p.minted?[name]
        if let o = old, o.state == "minting" || o.state == "delivering" || o.old_key_id != nil {
            return refuse("\(name)'s last mint isn't finished (\(o.state == "minting" ? "it was interrupted before the vendor's answer was recorded" : (o.state == "delivering" ? "a destination still lacks it" : "its old key isn't deleted yet"))): `metacomputer secrets mint retry \(name)` first (or the owner's `mint revoke \(name)`)")
        }
        if rotate, let o = old, o.kind != kind { return refuse("\(name) was minted as a \(o.kind): a rotation makes the same kind") }
        let deadline = Date().addingTimeInterval(captureDeliveryBudget)
        var exists: [String] = []
        for n in names {
            if p.minted?[n] != nil || (p.minted ?? [:]).values.contains(where: { $0.id_name == n && $0.state != "revoked" }) {
                exists.append("\(n) in this vault's minted keys")
            }
            if p.captured?[n] != nil { exists.append("\(n) in this vault's captures") }
            let (found, unclear) = captureExists(p, name: n, targets: targets, deadline: deadline)
            if let u = unclear { return refuse("the destination \(u) couldn't say whether \(n) exists there (its check failed), so nothing was made") }
            exists += found.map { "\(n) in \($0)" }
        }
        if !exists.isEmpty && !rotate {
            return refuse("already there: \(exists.joined(separator: ", ")). A mint never replaces a stored key unless it's a rotation (--rotate, under a rule that allows one)")
        }
        if let prob = requiredSinkProblem("mint", ["name": name, "kind": kind, "mint_id": mid], who) { return refuse(prob) }
        // The record, reserved before the vendor is asked (minting: a key may exist at the vendor once it's asked).
        let now = Date()
        var entry = MintedEntry(kind: kind, target: target, state: "minting", id_name: idName, targets: targets, created: isoTime(now))
        entry.rule = rule?.id
        entry.lifetime_s = lifetime
        let vendorName = mintVendorName(name)
        entry.vendor_name = vendorName
        entry.rotate = exists.isEmpty ? nil : true
        if rotate, let o = old, o.state == "active", let okid = o.key_id {
            entry.old_key_id = okid
            entry.old_target = o.target
        }
        guard saveMinted(name, entry) else { return refuse("the vault's record of minted keys couldn't be written, so nothing was made") }
        rec["dests"] = targets
        rec["approval"] = how
        if let r = rule { rec["rule_id"] = r.id }
        func failure(_ why: String, keep: Bool) -> [String: Any] {
            if !keep { saveMinted(name, old) }
            var r = rec
            r["result"] = "error"
            r["reason"] = why
            record(r)
            say("\(clockTime())  mint of \(name) (\(kind) for \(target)) failed: \(why)")
            dropSpoolEvent(family: "security", type: "secret_mint_failed", severity: "warn", vm: "",
                           message: "A mint of \(name) (\(kind) for \(target)) failed: \(why)",
                           action: "metacomputer secrets mint --rules", project: who.claimedProject ?? who.project,
                           data: ["name": name, "kind": kind, "target": target, "mint_id": mid, "reason": why])
            flushSinks(force: true)
            return ["ok": false, "status": "error", "reason": why, "mint_id": mid, "name": name, "kind": kind, "target": target]
        }
        // The vendor makes it.
        var extra: [String: Any] = ["target": target, "name": vendorName, "lifetime_s": lifetime]
        if k.spec.templates { extra["template"] = mintTemplate(k, target) ?? NSNull() }
        let (made, whyNot) = runMintAdapter(kind, k, op: "create", extra)
        guard let a = made, let kid = a["key_id"] as? String, matches(kid, k.spec.key_id_pattern), let raw = a["value"] as? String else {
            // A timeout or an interrupted run may have left a key at the vendor: the record says so. A first mint's record stays
            // (minting, no id: the owner's `mint revoke` clears it); a rotation's earlier key stays the current one, noted.
            let unsure = whyNot?.contains("may or may not") == true
            let words = "the vendor didn't make it: \(whyNot ?? "its answer wasn't a key")"
            guard unsure else { return failure(words, keep: false) }
            if var o = old {
                o.interrupted = vendorName
                saveMinted(name, o)
                return failure("no answer in time, so \(name) is still the key it was; the vendor may hold a new key for \(target) made at \(entry.created) (`mint --rules` names it): the owner looks there and deletes it if so. (\(words))", keep: true)
            }
            return failure("no answer in time: the owner looks at the vendor for a key for \(target) made at \(entry.created) (`mint --rules` names it), then runs `metacomputer secrets mint revoke \(name)`; the record stays until then. (\(words))", keep: true)
        }
        var value = Array(raw.utf8)
        defer { wipe(&value) }
        guard !value.isEmpty, value.count <= maxMintValueBytes, !value.contains(0) else {
            _ = runMintAdapter(kind, k, op: "delete", ["target": target, "key_id": kid])
            return failure("the vendor's key wasn't one the vault keeps (1 to \(maxMintValueBytes) bytes): it was deleted at the vendor again", keep: false)
        }
        let fpKey = captureFingerprintKey(key)
        let fp = captureFingerprint(fpKey, name: name, value)
        entry.key_id = kid
        entry.value = raw
        entry.state = "delivering"
        entry.fingerprint = fp
        if let e = a["expires"] as? String, matches(e, "^[0-9][0-9T:.+Z-]{9,39}$") { entry.expires = e }
        if !k.spec.expiry { entry.rotate_by = isoTime(now.addingTimeInterval(TimeInterval(lifetime))) }
        rec["key_id"] = kid
        rec["fingerprint"] = fp
        guard saveMinted(name, entry) else {
            let (gone, _) = runMintAdapter(kind, k, op: "delete", ["target": target, "key_id": kid], secrets: [raw])
            return failure(gone != nil ? "the new key couldn't be recorded, so it was deleted at the vendor again"
                           : "the new key couldn't be recorded, and deleting it at the vendor failed too: delete key \(kid) for \(target) at the vendor yourself",
                           keep: false)
        }
        // Every destination takes each part in its form, now that the value is known (else the new key goes again).
        let items: [(String, [UInt8])] = [(name, value)] + (idName.map { [($0, Array(kid.utf8))] } ?? [])
        if let why = targets.lazy.compactMap({ t in items.lazy.compactMap { destProblem(p, t, name: $0.0, value: $0.1) }.first }).first {
            let (gone, _) = runMintAdapter(kind, k, op: "delete", ["target": target, "key_id": kid], secrets: [raw])
            if gone == nil {
                return failure("nothing was sent, and deleting the new key at the vendor failed: `metacomputer secrets mint retry \(name)` tries again, or the owner's `mint revoke \(name)` deletes it (\(why))", keep: true)
            }
            return failure("nothing was sent, and the new key was deleted at the vendor again: \(why)", keep: false)
        }
        return finishMint(name, entry, items: items, rec: rec, deadline: deadline, who: who, how: how, raw: raw, old: old)
    }

    /// Deliveries (a mint's, or a retry's), then what follows from them, recorded and answered: every destination has
    /// it (the value dropped; a rotation's old key deleted at the vendor), some do (kept for `mint retry`; an old key
    /// stays), or none did on a first mint (the new key deleted at the vendor again, the earlier record back).
    func finishMint(_ name: String, _ start: MintedEntry, items: [(String, [UInt8])], rec: [String: Any], deadline: Date,
                    who: Requester, how: String, raw: String, old: MintedEntry?, retry: Bool = false) -> [String: Any] {
        var entry = start
        var rec = rec
        guard let p = try? load() else { return failed("cannot read the vault") }
        let hadAny = !entry.dests.isEmpty || !(entry.reached ?? [:]).isEmpty
        let results = deliverMinted(p, &entry, items: items, deadline: deadline)
        let all = entry.targets.allSatisfy { entry.dests.contains($0) }
        let reachedAny = !entry.dests.isEmpty || !(entry.reached ?? [:]).isEmpty
        var note: String? = nil
        var kept = true
        if all {
            entry.value = nil
            entry.reached = nil
            entry.state = "active"
            if !saveMinted(name, entry) { note = "the record couldn't be written: it stays as delivering" }
            else {
                note = deleteOldMinted(name, &entry, p)
                if !saveMinted(name, entry) { note = (note ?? "") + "; the record couldn't be updated" }
            }
        } else if !reachedAny && !hadAny && !retry, let k = p.mint_kinds?[entry.kind], let kid = entry.key_id {
            // Nothing reached anywhere: the new key goes again, so no destination can hold one the vendor deleted.
            let (gone, why) = runMintAdapter(entry.kind, k, op: "delete", ["target": entry.target, "key_id": kid], secrets: [raw])
            if gone != nil {
                saveMinted(name, old)
                kept = false
                note = "no destination took it, so the new key was deleted at the vendor again"
            } else {
                saveMinted(name, entry)
                note = "no destination took it, and deleting the new key at the vendor failed: `metacomputer secrets mint retry \(name)` delivers it once the destination works, or the owner's `mint revoke \(name)` deletes it (\(why ?? "error"))"
            }
        } else {
            saveMinted(name, entry)
            note = "the rest didn't take it: `metacomputer secrets mint retry \(name)` sends it to them"
                + (entry.old_key_id != nil ? "; the old key stays active at the vendor until every destination has the new one" : "")
        }
        rec["result"] = all ? "ok" : (kept && reachedAny ? "partial" : "error")
        rec["delivered"] = results.map { ["dest": $0["name"] ?? "", "ok": $0["ok"] ?? false] }
        if let n = note { rec["note"] = n }
        if retry { rec["op"] = "mint_retry" }
        record(rec)
        let went = results.map { "\($0["name"] ?? "?")" + (($0["ok"] as? Bool) == true ? "" : " (failed)") }.joined(separator: ", ")
        say("\(clockTime())  \(retry ? "mint retry of" : "minted") \(name) (\(entry.kind) for \(entry.target), key \(entry.key_id ?? "?"), fingerprint \(entry.fingerprint ?? "?")) into \(went), \(how), asked by \(who.describe)"
            + (note.map { ": \($0)" } ?? ""))
        var data: [String: Any] = ["name": name, "kind": entry.kind, "target": entry.target, "key_id": entry.key_id ?? "",
                                   "dests": entry.dests.joined(separator: ","), "rule": entry.rule ?? "", "rotated": entry.rotate == true ? "yes" : "no"]
        if let f = entry.fingerprint, kept { data["fingerprint"] = f }
        if let m = rec["mint_id"] { data["mint_id"] = m }
        dropSpoolEvent(family: "security", type: all ? "secret_minted" : "secret_mint_failed", severity: all ? "info" : "warn", vm: "",
                       message: "\(retry ? "Mint retry of" : "Minted") \(name) (\(entry.kind) for \(entry.target)) into \(went)" + (note.map { ": \($0)" } ?? ""),
                       action: "metacomputer secrets mint --rules", project: who.claimedProject ?? who.project, data: data)
        flushSinks(force: true)
        var out: [String: Any] = ["ok": all, "status": all ? "ok" : "error", "name": name, "kind": entry.kind, "target": entry.target,
                                  "dests": results, "rotated": entry.rotate == true, "asked": !how.hasPrefix("rule:")]
        if let i = entry.id_name { out["id_name"] = i }
        if kept {
            if let v = entry.key_id { out["key_id"] = v }
            if let v = entry.fingerprint { out["fingerprint"] = v }
            if let v = entry.expires { out["expires"] = v }
            if let v = entry.rotate_by { out["rotate_by"] = v }
            out["chars"] = items.first.map { String(decoding: $0.1, as: UTF8.self).count } ?? 0
        }
        if let r = entry.rule { out["rule"] = r }
        if let m = rec["mint_id"] { out["mint_id"] = m }
        if let n = note { if all { out["note"] = n } else { out["reason"] = n } }
        if let o = entry.old_key_id { out["old_key_active"] = o }
        return out
    }

    /// `mint retry NS/NAME`: what an earlier mint of NAME didn't finish: its destinations that lack it get it (the same
    /// value, the same names), then a rotation's old key is deleted at the vendor.
    func opMintRetry(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        guard let name = req["name"] as? String, validCaptureName(name) else { return failed("bad request: the name is NS/NAME") }
        let p: Payload
        do { p = try load() } catch { return failed("cannot read the vault") }
        guard let e = p.minted?[name] else { return denied("nothing was minted as \(name)") }
        let rec: [String: Any] = ["op": "mint_retry", "name": name, "kind": e.kind, "target": e.target, "key_id": e.key_id ?? "",
                                  "requester": who.record, "dests": e.targets]
        switch e.state {
        case "minting":
            return denied("\(name)'s mint got no answer from the vendor: the owner runs `metacomputer secrets mint revoke \(name)` in their own terminal, after looking at the vendor for a key for \(e.target) made at \(e.created) (`mint --rules` names it)")
        case "revoked":
            return denied("\(name) was revoked: mint a new one (with --rotate under a rule that allows it)")
        case "active":
            guard e.old_key_id != nil else { return ["ok": true, "status": "ok", "name": name, "note": "nothing to finish: every destination has it"] }
            var entry = e
            let note = deleteOldMinted(name, &entry, p)
            saveMinted(name, entry)
            var r = rec
            r["result"] = entry.old_key_id == nil ? "ok" : "error"
            r["note"] = note ?? ""
            record(r)
            say("\(clockTime())  mint retry of \(name): \(note ?? "")")
            return ["ok": entry.old_key_id == nil, "status": entry.old_key_id == nil ? "ok" : "error", "name": name, "note": note ?? "",
                    "kind": e.kind, "target": e.target, "key_id": e.key_id ?? ""]
        default:
            guard let raw = e.value, let kid = e.key_id else { return failed("\(name)'s record has no value to deliver") }
            var value = Array(raw.utf8)
            defer { wipe(&value) }
            let items: [(String, [UInt8])] = [(name, value)] + (e.id_name.map { [($0, Array(kid.utf8))] } ?? [])
            let missing = e.targets.filter { !e.dests.contains($0) }
            if let why = missing.lazy.compactMap({ t in items.lazy.compactMap { destProblem(p, t, name: $0.0, value: $0.1) }.first }).first {
                var r = rec
                r["result"] = "denied"
                r["reason"] = why
                record(r)
                return denied(why + ": nothing was sent")
            }
            return finishMint(name, e, items: items, rec: rec, deadline: Date().addingTimeInterval(captureDeliveryBudget), who: who,
                              how: e.rule.map { "rule:\($0)" } ?? "retry", raw: raw, old: nil, retry: true)
        }
    }
}

// MARK: - commands

/// `mint KIND --for TARGET --as NS/NAME [--id-as NS/NAME] [--to DEST ...] [--rotate] [--json]`: the unlock process
/// makes the key and stores it; this prints what it says (never a value).
func cmdMint(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: mint KIND --for TARGET --as NS/NAME [--id-as NS/NAME] [--to DEST ...] [--rotate] [--json]"
    let a = try parseArgs(argv, command: "mint")
    guard a.positional.count == 1, validMintKind(a.positional[0]), let target = a.last("for"), !target.isEmpty,
          clean(target, max: 200) == target, let name = a.last("as"), validCaptureName(name) else { throw usageError(usage) }
    if let i = a.last("id-as") { guard validCaptureName(i), i != name else { throw usageError("--id-as: another NS/NAME") } }
    let to = a.all("to")
    guard to.allSatisfy(validDestName) else { throw usageError("--to DEST: a destination's name (`metacomputer secrets mint --rules` lists them)") }
    var req: [String: Any] = ["op": "mint", "kind": a.positional[0], "target": target, "name": name, "dests": to, "rotate": a.has("rotate")]
    if let i = a.last("id-as") { req["id_name"] = i }
    let res: [String: Any]
    do { res = try request(paths, req, timeout: 900) } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": false, "status": "locked", "reason": lockedHint(paths)])) } else { eprint("mcomp-vault: \(lockedHint(paths))") }
        return Exit.locked
    }
    printMintResult(res, json: a.has("json"))
    return exitFor(res)
}

func printMintResult(_ res: [String: Any], json: Bool) {
    let keys = ["ok", "status", "name", "id_name", "kind", "target", "key_id", "fingerprint", "chars", "expires", "rotate_by", "dests",
                "rotated", "asked", "rule", "mint_id", "note", "reason", "old_key_active"]
    var out: [String: Any] = [:]
    for k in keys { if let v = res[k] { out[k] = v } }
    if json { oprint(jsonLine(out)); return }
    let name = "\(res["name"] ?? "?")" + ((res["id_name"] as? String).map { " (its id as \($0))" } ?? "")
    if res["ok"] as? Bool == true {
        let went = (res["dests"] as? [[String: Any]] ?? []).compactMap { $0["name"] as? String }.joined(separator: ", ")
        oprint(clean("minted \(name): \(res["kind"] ?? "?") for \(res["target"] ?? "?"), key \(res["key_id"] ?? "?"), \(res["chars"] ?? "?") chars, "
                     + "fingerprint \(res["fingerprint"] ?? "?")"
                     + ((res["expires"] as? String).map { ", expires \($0)" } ?? "") + ((res["rotate_by"] as? String).map { ", rotate by \($0)" } ?? "")
                     + ", in \(went)" + ((res["rule"] as? String).map { ", under rule \($0)" } ?? "")
                     + ((res["note"] as? String).map { "; \($0)" } ?? ""), max: 1200))
        return
    }
    if let d = res["dests"] as? [[String: Any]], !d.isEmpty {
        for x in d {
            eprint(clean("  \(x["name"] ?? "?"): " + ((x["ok"] as? Bool) == true ? "has it" : "failed: \(x["reason"] ?? "?")"), max: 500))
        }
    }
    eprint(clean("mcomp-vault: mint of \(name): \(res["reason"] ?? "no answer")", max: 1200))
}

/// `mint-retry NS/NAME [--json]`: what an earlier mint didn't finish (its destinations, a rotation's old key).
func cmdMintRetry(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "mint-retry")
    guard a.positional.count == 1, validCaptureName(a.positional[0]) else { throw usageError("usage: mint-retry NS/NAME [--json]") }
    let res: [String: Any]
    do { res = try request(paths, ["op": "mint_retry", "name": a.positional[0]], timeout: 900) } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": false, "status": "locked", "reason": lockedHint(paths)])) } else { eprint("mcomp-vault: \(lockedHint(paths))") }
        return Exit.locked
    }
    if res["ok"] as? Bool == true && res["dests"] == nil {
        if a.has("json") { oprint(jsonLine(res)) } else { oprint(clean("\(a.positional[0]): \(res["note"] ?? "done")", max: 600)) }
        return Exit.ok
    }
    printMintResult(res, json: a.has("json"))
    return exitFor(res)
}

/// `mint-info [--json]`: the kinds set up (never a credential), the mint rules, what was minted (names, ids, fingerprints).
func cmdMintInfo(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "mint-info")
    let res: [String: Any]
    do { res = try request(paths, ["op": "mint_info"], timeout: 15) } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": false, "status": "locked", "reason": lockedHint(paths)])) } else { eprint("mcomp-vault: \(lockedHint(paths))") }
        return Exit.locked
    }
    if a.has("json") { oprint(jsonPretty(res)); return Exit.ok }
    let kinds = res["kinds"] as? [[String: Any]] ?? []
    oprint(kinds.isEmpty ? "No kinds set up: no key can be minted (the owner runs `metacomputer secrets mint setup KIND`)." : "Kinds set up (keys the vault can make):")
    for k in kinds {
        let settings = (k["settings"] as? [String: String] ?? [:]).sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " ")
        oprint(clean("  \(k["kind"] ?? "")  \(k["label"] ?? ""); --for \(k["target"] ?? "")"
                     + ((k["templates"] as? [String]).map { " (templates: \($0.joined(separator: ", ")))" } ?? "")
                     + (settings.isEmpty ? "" : "; \(settings)") + ((k["problem"] as? String).map { "; CAN'T RUN: \($0)" } ?? ""), max: 700))
    }
    let rules = res["rules"] as? [[String: Any]] ?? []
    oprint(rules.isEmpty ? "No mint rules: every mint is refused" + ((res["outside_rules"] as? String) == "ask" ? " unless the owner allows it when asked." : ".")
           : "Mint rules (keys made without asking):")
    for r in rules {
        let whom = (r["project"] as? String ?? "").isEmpty ? "for any program" : "for agent sessions in \(tildePath(r["project"] as? String ?? "?"))"
        oprint(clean("  \(r["id"] ?? "")  \(r["what"] ?? ""), \(whom), until \(r["expires"] ?? "?")", max: 700))
    }
    oprint("Outside the rules: " + ((res["outside_rules"] as? String) == "ask" ? "asks the owner once (never a rotation)." : "refused."))
    oprint("Destinations: " + ((res["dests"] as? [String] ?? []).joined(separator: ", ").isEmpty ? "none" : (res["dests"] as? [String] ?? []).joined(separator: ", ")))
    let minted = res["minted"] as? [[String: Any]] ?? []
    if !minted.isEmpty { oprint("Minted (names, ids and fingerprints only):") }
    for m in minted {
        var line = "  \(m["name"] ?? "")" + ((m["id_name"] as? String).map { " (+\($0))" } ?? "") + "  \(m["kind"] ?? "") for \(m["target"] ?? ""), "
            + "key \(m["key_id"] ?? "-"), \(m["state"] ?? "")"
        if let f = m["fingerprint"] { line += ", fingerprint \(f)" }
        if let e = m["expires"] { line += ", expires \(e)" }
        if let r = m["rotate_by"] { line += ", rotate by \(r)" + ((m["rotation_due"] as? Bool) == true ? " (DUE)" : "") }
        line += ", in \((m["dests"] as? [String] ?? []).joined(separator: ", "))"
        if let miss = m["missing"] as? [String] { line += "; not yet in \(miss.joined(separator: ", ")) (mint retry)" }
        if let o = m["old_key_id"] { line += "; old key \(o) still active (mint retry deletes it)" }
        if m["state"] as? String == "minting" {
            line += "; got no answer from the vendor: look there for a key for \(m["target"] ?? "?") made at \(m["created"] ?? "?")"
                + ((m["vendor_name"] as? String).map { " (named \"\($0)\" where the vendor names keys)" } ?? "") + ", then mint revoke"
        }
        if m["state"] as? String == "revoked" { line += "; revoked \(m["revoked"] ?? ""): its destinations still hold the deleted key's value" }
        if let i = m["interrupted"] { line += "; a later mint got no answer: the vendor may hold a key named \"\(i)\" (delete it there if so)" }
        oprint(clean(line, max: 900))
    }
    return Exit.ok
}

/// `mint-setup KIND --adapter PATH --python PATH [--setting NAME=VALUE ...] [--template NAME=FILE ...] [--replace
/// [--keep-credential]]` (your own terminal, the passphrase): pin a kind's adapter and its Python, check what it
/// declares, and store the admin credential it asks for (typed hidden) inside the vault.
func cmdMintSetup(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: mint-setup KIND --adapter PATH --python PATH [--setting NAME=VALUE ...] [--template NAME=FILE ...] [--replace [--keep-credential]]"
    let a = try parseArgs(argv, command: "mint-setup")
    guard a.positional.count == 1, validMintKind(a.positional[0]) else { throw usageError(usage) }
    let kind = a.positional[0]
    guard let adapterGiven = a.last("adapter"), adapterGiven.hasPrefix("/"), let pyGiven = a.last("python"), pyGiven.hasPrefix("/") else {
        throw usageError(usage + " (absolute paths: `metacomputer secrets mint setup KIND` fills both in)")
    }
    if a.has("keep-credential") && !a.has("replace") { throw usageError("--keep-credential goes with --replace") }
    try requireTTY("mint setup")
    installPromptSignalHandlers()
    guard let adapter = realPath(adapterGiven), clean(adapter, max: 4096) == adapter, fileExists(adapter) else {
        throw VaultError("--adapter \(adapterGiven): no such file")
    }
    if let w = runPathProblem(adapter) { throw VaultError("not set up: the adapter: \(w)") }
    guard let pyReal = realPath(pyGiven), access(pyReal, X_OK) == 0, clean(pyGiven, max: 4096) == pyGiven else {
        throw VaultError("--python \(pyGiven): not a program that runs")
    }
    if let w = runPathProblem(pyReal) { throw VaultError("not set up: the Python: \(w)") }
    let bytes = try readFileBytes(adapter, max: 4 << 20)
    var k = MintKind(spec: MintSpec(label: "", target: "", target_pattern: "^$", key_id_pattern: "^$", credential: [], settings: [],
                                    templates: false, expiry: false, id_is_credential: false, max_lifetime_s: nil),
                     adapter: adapter, adapter_sha256: sha256Hex(bytes), python: pyGiven, credential: [:], settings: [:], created: isoTime())
    // What it makes, as it says itself (the pinned file, run the way the vault will run it).
    let (desc, why) = runMintAdapter(kind, k, op: "describe", [:], timeout: 30)
    guard let d = desc else { throw VaultError("not set up: the adapter's describe failed: \(why ?? "no answer")") }
    let (specs, bad) = parseMintKinds(d)
    if let b = bad { throw VaultError("not set up: \(b)") }
    guard let spec = specs[kind] else { throw VaultError("not set up: \(adapter) doesn't make \(kind) (it makes \(specs.keys.sorted().joined(separator: ", ")))") }
    k.spec = spec
    // Settings: each one it declares, by name, matching its pattern.
    for s in a.all("setting") {
        guard let eq = s.firstIndex(of: "=") else { throw usageError("--setting NAME=VALUE") }
        let n = String(s[..<eq]), v = String(s[s.index(after: eq)...])
        guard let f = spec.settings.first(where: { $0.name == n }) else {
            throw usageError("--setting \(n): \(kind) takes \(spec.settings.isEmpty ? "no settings" : spec.settings.map(\.name).joined(separator: ", "))")
        }
        guard matches(v, f.pattern), k.settings[n] == nil else { throw usageError("--setting \(n): \(f.label) (once)") }
        k.settings[n] = v
    }
    // Templates (a kind with templates): what its keys may do, the owner's own words in the vendor's terms.
    let tpl = a.all("template")
    if !spec.templates && !tpl.isEmpty { throw usageError("--template: \(kind) takes none (what its keys may do is fixed by the kind)") }
    if spec.templates {
        guard !tpl.isEmpty else { throw usageError("\(kind) needs at least one --template NAME=FILE: what a key made from it may do") }
        var out: [String: String] = [:]
        for t in tpl {
            guard let eq = t.firstIndex(of: "=") else { throw usageError("--template NAME=FILE") }
            let n = String(t[..<eq]), f = String(t[t.index(after: eq)...])
            guard validTemplateName(n), out[n] == nil else { throw usageError("--template \(n): a name of lowercase letters, digits, '_' and '-' (once)") }
            let b = try readFileBytes(absolutePath(f), max: maxTemplateBytes + 1)
            guard b.count <= maxTemplateBytes, let obj = try? JSONSerialization.jsonObject(with: Data(b)), obj is [String: Any] else {
                throw VaultError("--template \(n): \(f) isn't a JSON object of at most \(maxTemplateBytes) bytes")
            }
            let (chk, why) = runMintAdapter(kind, k, op: "check-template", ["template": obj], timeout: 30)
            guard chk != nil else { throw VaultError("--template \(n): \(why ?? "refused")") }
            let canon = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
            out[n] = String(decoding: canon, as: UTF8.self)
        }
        k.templates = out
    }
    oprint(clean("Set up \(kind): \(spec.label). Targets: \(spec.target). The adapter \(adapter) (SHA-256 \(String(k.adapter_sha256.prefix(16)))…), run with \(pyGiven)"
                 + (k.settings.isEmpty ? "" : "; settings " + k.settings.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " "))
                 + ((k.templates?.keys.sorted()).map { "; templates \($0.joined(separator: ", "))" } ?? "")
                 + ". Your vault passphrase confirms it.", max: 2000))
    let (key, existing) = try unlockKey(paths)
    defer { key.wipeKey() }
    let before = existing.mint_kinds?[kind]
    if before != nil && !a.has("replace") { throw VaultError("\(kind) is set up already: add --replace to change it (--keep-credential keeps its admin credential)") }
    if a.has("keep-credential") {
        guard let b = before else { throw VaultError("\(kind) isn't set up yet, so there's no credential to keep") }
        guard Set(b.credential.keys) == Set(spec.credential.map(\.name)) else { throw VaultError("the adapter now asks for other credential fields: set it up without --keep-credential") }
        k.credential = b.credential
    } else {
        oprint(clean("The admin credential (each part typed hidden; it stays inside the vault and goes only to this adapter):", max: 300))
        for f in spec.credential {
            var v = try readHidden("  \(f.label): ")
            defer { wipe(&v) }
            let s = String(decoding: v, as: UTF8.self).trimmingCharacters(in: .whitespaces)
            guard matches(s, f.pattern) else { throw VaultError("that isn't \(f.label): nothing was saved") }
            k.credential[f.name] = s
        }
    }
    k.created = isoTime()
    try updateVault(paths, key) { p in var m = p.mint_kinds ?? [:]; m[kind] = k; p.mint_kinds = m }
    var rec: [String: Any] = ["op": before == nil ? "mint_setup" : "mint_replace", "result": "ok", "kind": kind, "adapter": adapter,
                              "adapter_sha256": k.adapter_sha256, "python": pyGiven, "settings": k.settings,
                              "credential_kept": a.has("keep-credential")]
    if let t = k.templates { rec["templates"] = t.keys.sorted() }
    audit(paths, rec, macKey: vaultAuditKey(paths, key))
    oprint(clean("Saved \(kind). A mint rule names it: `metacomputer secrets rule add mint --kind \(kind) --targets PATTERN --names NS/PATTERN --to DEST`.", max: 600))
    return Exit.ok
}

/// `mint-remove KIND` (your own terminal, the passphrase): the kind's adapter and admin credential out of the vault.
func cmdMintRemove(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "mint-remove")
    guard a.positional.count == 1, validMintKind(a.positional[0]) else { throw usageError("usage: mint-remove KIND") }
    let kind = a.positional[0]
    try requireTTY("mint remove")
    installPromptSignalHandlers()
    oprint("Remove \(kind): its admin credential leaves the vault, and its rules refuse until you set it up again. Your vault passphrase confirms it.")
    let (key, existing) = try unlockKey(paths)
    defer { key.wipeKey() }
    guard existing.mint_kinds?[kind] != nil else { throw VaultError("\(kind) isn't set up") }
    try updateVault(paths, key) { p in p.mint_kinds?[kind] = nil }
    audit(paths, ["op": "mint_remove", "result": "ok", "kind": kind], macKey: vaultAuditKey(paths, key))
    let open = (existing.minted ?? [:]).filter { $0.value.kind == kind && ($0.value.state != "revoked") }.keys.sorted()
    oprint("Removed \(kind)." + (open.isEmpty ? "" : " Keys minted with it stay at the vendor (\(open.joined(separator: ", "))): the vault can't rotate or revoke them until you set it up again."))
    return Exit.ok
}

/// `mint-revoke NS/NAME` (your own terminal, the passphrase): the key deleted at the vendor (a rotation's old one too),
/// the record kept as revoked, and the destinations that still hold its value named.
func cmdMintRevoke(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "mint-revoke")
    guard a.positional.count == 1, validCaptureName(a.positional[0]) else { throw usageError("usage: mint-revoke NS/NAME") }
    let name = a.positional[0]
    try requireTTY("mint revoke")
    installPromptSignalHandlers()
    oprint("Revoke \(name): the key is deleted at the vendor. Your vault passphrase confirms it.")
    let (key, p) = try unlockKey(paths)
    defer { key.wipeKey() }
    guard var e = p.minted?[name] else { throw VaultError("nothing was minted as \(name)") }
    guard e.state != "revoked" || e.old_key_id != nil else { throw VaultError("\(name) was revoked already (\(e.revoked ?? "?"))") }
    var said: [String] = []
    var failedWhy: [String] = []
    for (kid, tgt) in [(e.key_id, e.target), (e.old_key_id, e.old_target ?? e.target)] {
        guard let kid else { continue }
        guard let k = p.mint_kinds?[e.kind] else { failedWhy.append("\(kid): \(e.kind) isn't set up, so the vault can't reach the vendor (set it up again, or delete it there yourself)"); continue }
        let (ans, why) = runMintAdapter(e.kind, k, op: "delete", ["target": tgt, "key_id": kid], secrets: e.value.map { [$0] } ?? [])
        if let a = ans { said.append("key \(kid) " + (a["gone"] as? Bool == true ? "was already gone at the vendor" : "deleted at the vendor")) }
        else { failedWhy.append("\(kid): \(why ?? "error")") }
    }
    let holders = e.dests + (e.reached ?? [:]).keys.sorted()
    if failedWhy.isEmpty {
        if e.key_id == nil && e.state == "minting" {
            said.append("its mint was interrupted before the vendor answered, so the vault has no key id: look at the vendor for a key for \(e.target) made at \(e.created) (named \"\(e.vendor_name ?? "metacomputer \(name)")\" where the vendor names keys) and delete it there")
        }
        e.state = "revoked"
        e.revoked = isoTime()
        e.value = nil
        e.old_key_id = nil
        e.old_target = nil
        try updateVault(paths, key) { q in var m = q.minted ?? [:]; m[name] = e; q.minted = m }
    }
    audit(paths, ["op": "mint_revoke", "result": failedWhy.isEmpty ? "ok" : "error", "name": name, "kind": e.kind, "target": e.target,
                  "key_id": e.key_id ?? "", "holders": holders, "failed": failedWhy], macKey: vaultAuditKey(paths, key))
    if !failedWhy.isEmpty {
        eprint(clean("mcomp-vault: revoke of \(name) failed: \(failedWhy.joined(separator: "; ")); nothing was changed in the vault's record (run it again)", max: 1200))
        return Exit.error
    }
    let parts = [name] + (e.id_name.map { [$0] } ?? [])
    oprint(clean("Revoked \(name): \(said.joined(separator: "; ")).", max: 1200))
    if !holders.isEmpty {
        oprint(clean("These destinations still hold \(parts.joined(separator: " and ")), which no longer works: \(holders.joined(separator: ", ")). "
                     + "Remove it from each with that store's own command (its value is dead, but a program reading it will fail), "
                     + "or mint a new one into the same name: `metacomputer secrets mint \(e.kind) --for \(e.target) --as \(name)"
                     + (e.id_name.map { " --id-as \($0)" } ?? "") + " --rotate` (a rule with --rotate).", max: 1500))
    }
    return Exit.ok
}

/// `rule add mint --kind KIND --targets PATTERN ... --names NS/PATTERN ... --to DEST ... [--rotate | --allow-unchecked]
/// [--lifetime 90d] [--project DIR] [--expires 90d]`: keys of that kind may be made for those targets and stored under
/// those names into those destinations without asking. Only at your own terminal (never from inside an agent session),
/// and confirmed like every rule: macOS's Touch ID / password dialog (shown by the unlock process) or the passphrase.
func cmdMintRuleAdd(_ paths: Paths, _ a: Args) throws -> Int32 {
    guard let kind = a.last("kind"), validMintKind(kind) else { throw usageError("rule add mint: --kind KIND (`metacomputer secrets mint --kinds` lists them)") }
    let targets = a.all("targets"), names = a.all("names"), dests = a.all("to")
    guard !targets.isEmpty, targets.allSatisfy(validMintTargetPattern) else {
        throw usageError("rule add mint: --targets PATTERN (repeatable; what the kind's keys are for, like a user's name, an app's or a template's: `metacomputer secrets mint --kinds` says which; * and ? as wildcards)")
    }
    guard !names.isEmpty, names.allSatisfy(validCapturePattern) else {
        throw usageError("rule add mint: --names NS/NAME (repeatable; * and ? as wildcards in either part, like myapp/DEPLOY_*)")
    }
    guard !dests.isEmpty, dests.allSatisfy(validDestName) else {
        throw usageError("rule add mint: --to DEST (repeatable, the first one first: destinations you defined with `dest add`)")
    }
    var seconds = defaultCaptureRuleSeconds
    if let e = a.last("expires") {
        guard let n = parseDuration(e), n <= maxCaptureRuleSeconds else { throw usageError("--expires: like 30d or 180d (at most 365d; 90d when left out)") }
        seconds = n
    }
    var lifetime: Int? = nil
    if let l = a.last("lifetime") {
        guard let n = parseDuration(l), n >= minMintLifetime, n <= maxMintLifetime else { throw usageError("--lifetime: like 30d or 90d (1h to 365d; 90d when left out)") }
        lifetime = n
    }
    var project = ""
    if let pr = a.last("project") {
        var isDir: ObjCBool = false
        project = realPath(absolutePath(pr)) ?? ""
        guard clean(project, max: 4096) == project, FileManager.default.fileExists(atPath: project, isDirectory: &isDir), isDir.boolValue,
              project != "/", project != realPath(homeDirectory()) else {
            throw usageError("--project \(pr): an existing folder, the project's own (not / or your home folder)")
        }
    }
    let rotate = a.has("rotate")
    let unchecked = a.has("allow-unchecked")
    if rotate && unchecked { throw usageError("--rotate or --allow-unchecked, not both") }
    // Only the owner, at their own terminal: an agent never triggers the dialog for a mint rule.
    try requireTTY("rule add mint")
    let unlocked = (try? request(paths, ["op": "status"], timeout: 10))?["ok"] as? Bool == true
    if a.has("passphrase") || !unlocked {
        installPromptSignalHandlers()
        // What the passphrase confirms, shown before it's asked for (its expiry fixed now), and the rule stored must say
        // exactly that.
        let exp = Date().addingTimeInterval(TimeInterval(seconds))
        let shown = mintRuleConfirmText(kind: kind, targets: targets, names: names, dests: dests, rotate: rotate, unchecked: unchecked,
                                        lifetime: lifetime ?? defaultMintLifetime, project: project, expires: isoTime(exp))
        oprint(clean("Make a mint rule: " + shown.dropFirst("make a mint rule: ".count) + ". Your vault passphrase confirms it.", max: 4500))
        let (key, existing) = try unlockKey(paths)
        defer { key.wipeKey() }
        let (rule, why) = buildMintRule(existing, kind: kind, targets: targets, names: names, dests: dests, rotate: rotate, unchecked: unchecked,
                                        lifetime: lifetime ?? defaultMintLifetime, project: project, expires: exp, confirmed: "passphrase")
        guard let rule else { throw VaultError(why ?? "can't make that rule") }
        guard rule.confirmText == shown else { throw VaultError("the rule to be stored isn't the one shown; nothing was saved") }
        try updateVault(paths, key) { p in p.rules = (p.rules ?? []).filter { $0.live } + [rule] }
        var rec = rule.record
        rec["op"] = "rule_add"
        rec["result"] = "ok"
        audit(paths, rec, macKey: vaultAuditKey(paths, key))
        oprint(clean("Rule \(rule.id): \(rule.what), \(project.isEmpty ? "for any program that asks" : "for agent sessions in \(tildePath(project))"), until \(rule.expires).", max: 900))
        return Exit.ok
    }
    var req: [String: Any] = ["op": "rule_add", "use": "mint", "mint_kind": kind, "targets": targets, "names": names, "dests": dests,
                              "rotate": rotate, "unchecked": unchecked, "for_s": seconds, "project": project]
    if let l = lifetime { req["lifetime_s"] = l }
    let res = try request(paths, req, timeout: 200)
    if res["ok"] as? Bool == true {
        oprint(clean("Rule \(res["id"] ?? "?"): \(res["what"] ?? ""), \(project.isEmpty ? "for any program that asks" : "for agent sessions in \(tildePath(project))"), until \(res["expires"] ?? "?").", max: 900))
        return Exit.ok
    }
    eprint(clean("mcomp-vault: no rule made: \(res["reason"] as? String ?? "no answer")", max: 600))
    return exitFor(res)
}
