// mcomp-vault: keys made on the Mac (SECURITY.md, "Keys made on the Mac (mint)").
//
// Where a vendor has an API that creates keys, the vault makes one itself and stores it, with no page, no VM and no
// detector involved: `metacomputer secrets mint KIND --for TARGET --as NS/NAME` asks the unlock process (op "mint"),
// which alone decides:
//  - a kind is made by an adapter the owner set up at their own terminal (`mint setup KIND`, the passphrase): one file
//    in its provider's folder, pinned by its real path and its SHA-256, run with a Python that only root can change
//    (owned by root, writable by no other account, every folder and link on the way to it and its whole installation
//    too: what they lead to is the program that's checked, kept and run), in isolated mode (-I -S -B), from /, with the
//    vault's fixed environment, the pinned bytes themselves as its program (-c: no file is
//    opened again after the check), the request (the admin credential among it) on its standard input and one answer
//    on its standard output. The admin credential lives inside the vault (mint_kinds, never a secret that fills or
//    makes tokens), reaches only that program, and is never in an answer, a record, an argument or the environment;
//  - an adapter's answer is an outcome (created, not created, unknown: sent with no usable answer) and a fixed code: a
//    vendor's own words never reach anything, and an id that holds a secret is never recorded;
//  - a mint rule the owner made (`rule add mint`, at their own terminal only, checked here too: Touch ID / the login
//    password or the passphrase) must cover it: the kind, the target by one of its patterns, every name, every
//    destination, a rotation only where the rule says --rotate, and the requester where it names a project. Outside
//    every rule it's refused, or asks the owner once (`capture-policy --outside-rules ask`), never for a rotation, and
//    everything is checked again after the answer;
//  - a rotation replaces only the key this vault minted under that name: the same kind, target, names and
//    destinations; its old key is deleted at the vendor only once every destination has the new one;
//  - every destination is checked before anything is made, every name is new unless it's a rotation, the record is
//    reserved before the vendor is asked, and a create that got no usable answer is kept as unknown until the owner
//    resolves it (`mint resolve`): no live key goes untracked;
//  - mint, retry, revoke and resolve of one name never overlap (a lock per name, held across the vendor's calls and the
//    deliveries, by the unlock process and the owner's terminal alike, and a revision checked at every write);
//  - each key is bound to the kind's setup that made it (its generation: the credential and settings), and is deleted
//    with that setup; a vendor's "no such key" counts as deleted only then.
// What the agent gets back, and what the audit log and the event say: the name, the kind, the target, the vendor's key
// id (not a secret), a keyed fingerprint, the length, the expiry, the destinations and the rule. Never the value.
import Darwin
import Foundation

/// A field an adapter declares (a part of the admin credential, or a setting): its name, words, and the pattern a value
/// must match.
struct MintField: Codable, Equatable {
    var name: String
    var label: String
    var pattern: String
}

/// What an adapter says one kind is (its describe answer, checked and kept when the owner sets the kind up).
struct MintSpec: Codable, Equatable {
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

/// An earlier setup of a kind (another credential or settings) that keys still in use were made with: kept to delete
/// them with until none is left.
struct MintRetired: Codable, Equatable {
    var credential: [String: String]
    var settings: [String: String]
    var retired: String
}

/// A kind the owner set up: its adapter (pinned), the Python that runs it, and the admin credential, inside the vault.
struct MintKind: Codable, Equatable {
    var spec: MintSpec
    var adapter: String             // its real path when set up
    var adapter_sha256: String      // ...and its contents then: a changed adapter is refused until it's set up again
    var python: String              // the program that runs it (mintPython's; an earlier version kept its path as named)
    var credential: [String: String]
    var settings: [String: String]
    var templates: [String: String]? = nil   // name -> the owner's template, as JSON text
    var created: String
    var confirmed: String = "passphrase"
    var gen: String? = nil          // this setup's generation (a new credential or settings: a new one)
    var prefix: String? = nil       // the Python's installation (sys.prefix, real path): checked root's at every run
    var retired: [String: MintRetired]? = nil
}

/// A create that got no usable answer: the vendor may hold a key the vault can't name (or can, by key_id, when its
/// answer had a usable id). The owner checks the vendor and clears it (`mint resolve`); until then the name can't be
/// minted again.
struct MintUnknown: Codable {
    var at: String
    var target: String
    var vendor_name: String
    var key_id: String? = nil
    var kind_gen: String? = nil

    var listing: [String: Any] {
        var m: [String: Any] = ["at": at, "target": target, "vendor_name": vendor_name]
        if let i = key_id { m["key_id"] = i }
        return m
    }
}

/// A key the vault minted, by the NS/NAME its value is stored as.
struct MintedEntry: Codable {
    var kind: String
    var target: String
    var state: String               // pending (the vendor asked) | unknown | delivering | active | revoked
    var rev: Int? = nil             // bumped at every write: a write that finds another revision refuses
    var id_name: String? = nil      // where its id goes too (a kind whose id is part of the key)
    var key_id: String? = nil       // the vendor's id for it (not a secret)
    var fingerprint: String? = nil
    var value: String? = nil        // kept (encrypted, in the vault) only while a destination still lacks it
    var targets: [String] = []      // the destinations it's for, in order
    var dests: [String] = []        // the ones every part reached
    var reached: [String: [String]]? = nil   // a destination part of it reached: the names it has
    var given: [String]? = nil      // the ones that may have it though they never said so (mayHold): written before it's sent
    var created: String             // when the key it speaks of was made: during a rotation, still the earlier one's
    var began: String? = nil        // when a rotation under way began: `created` once every destination has the new key
    var expires: String? = nil      // the vendor's expiry
    var rotate_by: String? = nil    // a kind whose keys don't expire: when the rule's lifetime says to rotate it
    var lifetime_s: Int? = nil
    var rule: String? = nil
    var rotate: Bool? = nil         // it replaced a key minted before under this name
    var kind_gen: String? = nil     // the kind's setup that made it
    var old_key_id: String? = nil   // a rotation's previous key, to be deleted at the vendor once every destination has
    var old_target: String? = nil   //   the new one; its target, its setup, and the destinations that hold it
    var old_kind_gen: String? = nil
    var old_dests: [String]? = nil
    var revoked: String? = nil
    var vendor_name: String? = nil  // the name it has at the vendor, where the vendor names keys
    var unknowns: [MintUnknown]? = nil
    var previous: String? = nil     // a rotation under way: the entry it replaces, as JSON, put back if it never finishes or is given up
    var interrupted: String? = nil  // (an earlier version's recovery note: read, never written; counts as an unknown key)
}

/// The states the vault writes. A record in any other (from another version) counts as unknown: it blocks new mints of
/// its name and is the owner's to resolve, never dropped.
let mintStates: Set<String> = ["pending", "unknown", "delivering", "active", "revoked"]

extension MintedEntry {
    /// The state as this code reads it: one it doesn't know is "unknown".
    var stateKnown: String { mintStates.contains(state) ? state : "unknown" }
    /// Whether the vendor may hold a key this record can't name: unknowns listed, an earlier version's note, or a state
    /// the code doesn't know.
    var hasUnknowns: Bool { !(unknowns ?? []).isEmpty || interrupted != nil || !mintStates.contains(state) }
    /// The destinations that may hold the key though nothing says they do: each one it's being sent to, until it answers, and one
    /// whose program had it and then failed or was stopped. An earlier version's record doesn't say: any it still lacks may.
    var mayHold: [String] {
        let lacking = targets.filter { !dests.contains($0) }
        return given.map { g in lacking.filter { g.contains($0) } } ?? (stateKnown == "delivering" ? lacking : [])
    }
    /// When the vendor was asked for its newest key.
    var asked: String { began ?? created }
    /// The record is the new key's from here on, no longer the earlier one's.
    mutating func isNew() { (created, began, previous) = (asked, nil, nil) }
    /// A rotation's: the record of the key it replaces, as it was. A record that didn't keep it whole noted that key's id, target,
    /// setup and destinations: nothing else in it is that key's.
    var earlier: MintedEntry? {
        if let prev = previous, let pe = try? JSONDecoder().decode(MintedEntry.self, from: Data(prev.utf8)) { return pe }
        guard let okid = old_key_id else { return nil }
        var pe = self
        pe.state = "active"
        pe.key_id = okid
        pe.target = old_target ?? target
        pe.kind_gen = old_kind_gen
        pe.dests = old_dests ?? dests
        (pe.old_key_id, pe.old_target, pe.old_kind_gen, pe.old_dests) = (nil, nil, nil, nil)
        (pe.reached, pe.given, pe.began, pe.value, pe.previous) = (nil, nil, nil, nil, nil)
        (pe.fingerprint, pe.expires, pe.rotate_by, pe.vendor_name) = (nil, nil, nil, nil)
        return pe
    }
    /// No key id, and a mint that got no usable answer (or was cut off before its answer was recorded).
    var orphan: Bool { key_id == nil && (stateKnown == "pending" || stateKnown == "unknown") }
    /// Every key the vendor may hold that this record can't account for, with where to look: the ones it lists, and the one
    /// its state speaks of when none of those is it: a mint cut off before its answer was recorded, or a record the code
    /// can't read whole (another version's words for it).
    func possibleKeys(_ name: String) -> [MintUnknown] {
        let listed = unknowns ?? []
        guard interrupted != nil || !mintStates.contains(state) || (orphan && listed.isEmpty) else { return listed }
        let u = MintUnknown(at: asked, target: target, vendor_name: clean(interrupted ?? vendor_name ?? "metacomputer \(name)", max: 120), kind_gen: kind_gen)
        return listed.contains { $0.at == u.at && $0.vendor_name == u.vendor_name } ? listed : listed + [u]
    }
}

/// Every such key in the vault, by the name it was to be stored as (`status`).
func mintPossibleKeys(_ p: Payload) -> [[String: Any]] {
    (p.minted ?? [:]).sorted { $0.key < $1.key }.flatMap { name, e in
        e.possibleKeys(name).map { $0.listing.merging(["name": name, "kind": e.kind]) { _, new in new } }
    }
}

let defaultMintLifetime = 90 * 86400
let minMintLifetime = 3600
let maxMintLifetime = 365 * 86400
let mintAdapterTimeout: TimeInterval = 90
let maxMintValueBytes = 8192
let maxTemplateBytes = 16384
let maxAdapterBytes = 1 << 20
/// The longest the owner's terminal waits for a mint of the same name the unlock process is serving.
let mintLockWaitOwner: TimeInterval = 900

func validMintKind(_ s: String) -> Bool { matches(s, "^[a-z][a-z0-9-]{1,40}$") }
/// A rule's target pattern: the characters a target may have, with * and ? as wildcards.
func validMintTargetPattern(_ s: String) -> Bool { matches(s, "^[A-Za-z0-9+=,.@_*?-]{1,128}$") }
func validTemplateName(_ s: String) -> Bool { matches(s, "^[a-z0-9][a-z0-9_-]{0,31}$") }
func newMintID() -> String { "m" + randomBytes(6).map { String(format: "%02x", $0) }.joined() }
func newMintGen() -> String { randomBytes(8).map { String(format: "%02x", $0) }.joined() }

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

// MARK: - the Python and the adapter's bytes

/// Why what's at PATH (ST: its lstat) could be changed by an account other than root: it must be owned by root and writable
/// by no group (but wheel) and no other account. A link's own mode says nothing (it changes only with its folder).
func rootOnlyProblem(_ path: String, _ st: stat) -> String? {
    guard st.st_uid == 0 else { return "\(path) isn't owned by root" }
    if (st.st_mode & S_IFMT) != S_IFLNK && (st.st_mode & 0o002 != 0 || (st.st_mode & 0o020 != 0 && st.st_gid != 0)) {
        return "\(path) can be changed by others"
    }
    return nil
}

/// Where PATH leads, once only root can change any of the way there: every folder it names, every link it goes through
/// and every folder on the way to that link's target, and what's at the end; else why not. The names and links are
/// followed here one at a time, so what's returned holds no link and is what was checked.
func rootOnlyPath(_ path: String) -> (real: String?, why: String?) {
    var real = "/", links = 0
    var left = path.split(separator: "/").map(String.init)
    var st = stat()
    guard path.hasPrefix("/"), lstat("/", &st) == 0 else { return (nil, "\(path) can't be read") }
    if let w = rootOnlyProblem("/", st) { return (nil, w) }
    while !left.isEmpty {
        let name = left.removeFirst()
        if name == "." { continue }
        if name == ".." { real = (real as NSString).deletingLastPathComponent; continue }
        let next = (real == "/" ? "" : real) + "/" + name
        guard lstat(next, &st) == 0 else { return (nil, "\(next) can't be read") }
        if let w = rootOnlyProblem(next, st) { return (nil, w) }
        guard (st.st_mode & S_IFMT) == S_IFLNK else { real = next; continue }
        links += 1
        guard links <= 32, let to = try? FileManager.default.destinationOfSymbolicLink(atPath: next) else { return (nil, "\(next) can't be followed") }
        if to.hasPrefix("/") { real = "/" }
        left = to.split(separator: "/").map(String.init) + left
    }
    return (real, nil)
}

/// Why something in DIR's tree (links not followed) could be changed by an account other than root, or nil.
func rootOnlyTreeProblem(_ dir: String, limit: Int = 50_000) -> String? {
    guard let en = FileManager.default.enumerator(atPath: dir) else { return "\(dir) can't be read" }
    var n = 0
    while let rel = en.nextObject() as? String {
        n += 1
        guard n <= limit else { return "\(dir) holds more than \(limit) files" }
        var st = stat()
        let full = dir + "/" + rel
        guard lstat(full, &st) == 0 else { return "\(full) can't be read" }
        if let w = rootOnlyProblem(full, st) { return w }
    }
    return nil
}

/// The program an adapter runs with, from the Python named, or why there's none: unless only root can change it, the way
/// to it and its installation (PREFIX; nil before setup has asked it), a program running as this account could change
/// what gets the admin credential. It must be a part of that installation: one that isn't (macOS's own /usr/bin/python3)
/// only starts another Python, and which one is this account's to change. What's returned is what was checked, so it's
/// what runs, never the name given.
func mintPython(_ python: String, prefix: String?) -> (run: String?, why: String?) {
    guard python.hasPrefix("/"), access(python, X_OK) == 0 else { return (nil, "\(python) can't be run") }
    #if MCOMP_VAULT_TESTING
    // Test builds only: the test suites' own Python (a user's), as the capture destinations run theirs.
    if ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_MINT_ANY_PYTHON"] == "1", let real = realPath(python) {
        let w = runPathProblem(real)
        return (w == nil ? real : nil, w)
    }
    #endif
    let (found, why) = rootOnlyPath(python)
    guard let real = found else { return (nil, "the Python must be one only root can change: \(why ?? python)") }
    if let pre = prefix {
        guard real.hasPrefix(pre + "/") else { return (nil, "\(real) only starts another Python, which could be changed (now it's the one in \(pre))") }
        if let w = rootOnlyPath(pre).why ?? rootOnlyTreeProblem(pre) { return (nil, "the Python's installation must be one only root can change: \(w)") }
    }
    return (real, nil)
}

/// The program KIND's adapter runs with, checked again as setup checked it, or why it can't run: a setup that doesn't say
/// where its Python is installed can't be checked.
func mintKindPython(_ kind: String, _ k: MintKind) -> (run: String?, why: String?) {
    var (run, why): (String?, String?) = (nil, "\(kind)'s setup doesn't say where its Python is installed")
    if let pre = k.prefix { (run, why) = mintPython(k.python, prefix: pre) }
    return (run, why.map { "\($0): set the kind up again (`metacomputer secrets mint setup \(kind) --replace --keep-credential`, your own terminal)" })
}

/// The adapter's bytes, read once and checked against the pin (and its folders: owned by this account or root, writable
/// by no other), or why not. These very bytes are what runs (python -c): nothing is opened again after this check.
func mintAdapterSource(_ kind: String, _ k: MintKind) -> (String?, String?) {
    let again = "set the kind up again (`metacomputer secrets mint setup \(kind) --replace --keep-credential`, your own terminal) if the change is yours"
    guard let real = realPath(k.adapter), real == k.adapter else { return (nil, "its adapter \(k.adapter) isn't there any more: \(again)") }
    if let w = runPathProblem(real) { return (nil, "its adapter: \(w)") }
    guard var b = try? readFileBytes(real, max: maxAdapterBytes + 1), b.count <= maxAdapterBytes else { return (nil, "its adapter can't be read") }
    defer { wipe(&b) }
    guard sha256Hex(b) == k.adapter_sha256 else { return (nil, "its adapter \(real) changed since you set the kind up: \(again)") }
    guard !b.contains(0), let src = String(validating: b, as: UTF8.self) else { return (nil, "its adapter isn't text") }
    return (src, nil)
}

/// Why a kind's adapter can't run (its Python, its pin), or nil.
func mintAdapterProblem(_ kind: String, _ k: MintKind) -> String? {
    mintKindPython(kind, k).why ?? mintAdapterSource(kind, k).1
}

/// Whether A and B are one setup to a mint for TARGET. Every field counts, a new one too, but when and how the kind was set up,
/// the setups it replaced and other targets' templates: the mint uses none of those.
func sameForMint(_ a: MintKind, _ b: MintKind, target: String) -> Bool {
    func used(_ k: MintKind) -> MintKind {
        var k = k
        k.created = ""
        k.confirmed = ""
        k.retired = nil
        k.templates = k.templates?.filter { $0.key == target }
        return k
    }
    return used(a) == used(b)
}

/// The template a kind with templates sends for TARGET, as JSON.
func mintTemplate(_ k: MintKind, _ target: String) -> Any? {
    guard k.spec.templates, let t = k.templates?[target], let o = try? JSONSerialization.jsonObject(with: Data(t.utf8)) else { return nil }
    return o
}

/// The admin credential and settings a key made with setup GEN is handled with: the kind's current ones, or an earlier
/// setup's kept for its keys. nil when that setup is gone.
func mintConfig(_ k: MintKind, gen: String?) -> (credential: [String: String], settings: [String: String])? {
    if gen == nil || gen == k.gen { return (k.credential, k.settings) }
    if let g = gen, let r = k.retired?[g] { return (r.credential, r.settings) }
    return nil
}

// MARK: - running an adapter

/// The codes an adapter answers with (the vault's own words for each): a vendor's words never pass.
let mintCodeWords: [String: String] = [
    "bad_request": "the adapter refused the request as made",
    "bad_credential": "the stored admin credential isn't in the form the adapter takes (set the kind up again)",
    "bad_target": "the target isn't one the adapter takes",
    "bad_template": "the template isn't one the adapter sends",
    "endpoint_refused": "the adapter refused an endpoint other than its vendor's",
    "unreachable": "the vendor couldn't be reached (nothing was sent)",
    "no_answer": "the request went and no usable answer came back",
    "bad_answer": "the vendor's answer wasn't one the adapter takes",
    "unauthorized": "the vendor refused the admin credential",
    "forbidden": "the vendor says the admin credential may not do that",
    "not_found": "the vendor has no such target",
    "limit": "the vendor's limit on keys for that target is reached: delete or revoke one there first",
    "throttled": "the vendor asked to slow down: try again later",
    "vendor_refused": "the vendor refused it",
    "vendor_error": "the vendor had an error",
    "scope_mismatch": "the target isn't in the scope the kind is set up for",
]

/// An adapter's answer: its outcome (created, not_created, unknown, deleted, gone, failed; ok or error for describe and
/// check-template), its code (one the vault knows), the HTTP status, the vault's own words (why), and its fields.
struct MintAnswer {
    var outcome: String
    var code: String? = nil
    var http: Int? = nil
    var why: String? = nil
    var fields: [String: Any] = [:]

    /// What to say: the vault's words for the code, with the status.
    var words: String {
        if let w = why { return w }
        let base = mintCodeWords[code ?? ""] ?? "the vendor refused it"
        return base + (http.map { " (HTTP \($0))" } ?? "")
    }
}

/// One request to a kind's adapter. The request carries the admin credential and the settings (the given setup's, for a
/// key made with an earlier one), written to the program's standard input and wiped; its standard output is the answer
/// (one JSON object); its error output is read and dropped. Nothing of it is on a command line or in the environment;
/// the program is the pinned bytes (-c), run by a Python only root can change. A run that ends without an answer is
/// "unknown" for a create or a delete (it may have acted).
func runMintAdapter(_ kind: String, _ k: MintKind, op: String, _ extra: [String: Any], gen: String? = nil,
                    timeout: TimeInterval = mintAdapterTimeout) -> MintAnswer {
    let acting = op == "create" || op == "delete"
    let refusedOutcome = op == "create" ? "not_created" : (op == "delete" ? "failed" : "error")
    let (py, whyPy) = mintKindPython(kind, k)
    guard let python = py else { return MintAnswer(outcome: refusedOutcome, why: whyPy) }
    let (srcOpt, why) = mintAdapterSource(kind, k)
    guard let src = srcOpt else { return MintAnswer(outcome: refusedOutcome, why: why) }
    guard let cfg = mintConfig(k, gen: gen) else {
        return MintAnswer(outcome: refusedOutcome, why: "the setup of \(kind) that made it is gone, so the vault can't reach that key (delete it at the vendor yourself)")
    }
    var req: [String: Any] = ["op": op, "kind": kind, "credential": cfg.credential, "settings": cfg.settings]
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
    #if MCOMP_VAULT_TESTING
    // A stand-in for the vault starting to lock right before the adapter runs (a lock answered during an earlier step).
    if let f = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_LOCK_BEFORE_MINT"], fileExists(f) { testLockNow?() }
    #endif
    var r = runProcess(python, ["-I", "-S", "-B", "-c", src, "run"], env: helperEnv(), stdin: input, timeout: timeout,
                       maxStdout: 1 << 20, cwd: "/")
    defer { wipe(&r.stdout); wipe(&r.stderr) }
    let lost = acting ? "unknown" : "error"
    // Stopped by the vault's locking (runProcess) before any of the request went: the adapter had nothing to act on, so
    // it's the refused outcome (a create not_created: its reservation is restored), never an unknown key.
    if let why = r.refused { return MintAnswer(outcome: r.written == 0 ? refusedOutcome : lost, code: "no_answer", why: why) }
    if r.timedOut { return MintAnswer(outcome: lost, code: "no_answer", why: "the adapter didn't answer within \(Int(timeout)) s (the vendor may or may not have acted)") }
    if r.interrupted { return MintAnswer(outcome: lost, code: "no_answer", why: "the vault was stopped while the adapter ran (the vendor may or may not have acted)") }
    if r.tooLarge { return MintAnswer(outcome: lost, code: "bad_answer", why: "the adapter wrote more than 1 MiB") }
    guard r.status == 0, let ans = parseJSONObject(r.stdout) else {
        return MintAnswer(outcome: lost, code: "bad_answer", why: "the adapter ended without an answer (exit \(r.status))")
    }
    let code = (ans["error"] as? String).flatMap { mintCodeWords[$0] != nil ? $0 : "vendor_refused" }
    let http = (ans["http"] as? NSNumber).map(\.intValue).flatMap { (100...599).contains($0) ? $0 : nil }
    if acting {
        let allowed: Set<String> = op == "create" ? ["created", "not_created", "unknown"] : ["deleted", "gone", "failed", "unknown"]
        guard let o = ans["outcome"] as? String, allowed.contains(o) else {
            return MintAnswer(outcome: lost, code: "bad_answer", why: "the adapter's answer wasn't one the vault takes")
        }
        return MintAnswer(outcome: o, code: code, http: http, fields: ans)
    }
    return MintAnswer(outcome: ans["ok"] as? Bool == true ? "ok" : "error", code: code, http: http, fields: ans)
}

/// Whether ID is safe to show and record beside the secrets it came with: no stretch of 12 characters of it is in the
/// minted value or a part of the admin credential, nor the other way round. An id that fails is never recorded.
func mintIDIsSafe(_ id: String, secrets: [String]) -> Bool {
    let chars = Array(id)
    for s in secrets where s.count >= 8 {
        if id.contains(s) || (id.count >= 12 && s.contains(id)) { return false }
        if chars.count >= 12 {
            for i in 0...(chars.count - 12) where s.contains(String(chars[i..<(i + 12)])) { return false }
        }
    }
    return true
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

/// The rule a mint (or a retry) falls under, or why none does (the closest miss, in words the agent can pass on).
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
        return apiHostProblem(d).map { "\(t): \($0)" }
    }
    if let why = destProgramProblem(d) { return "\(t): \(why)" }
    if (d.stdin_form ?? "line") == "env", let bad = names.first(where: { n in
        !matches(n.split(separator: "/", maxSplits: 1).last.map(String.init) ?? n, "^[A-Za-z_][A-Za-z0-9_]{0,63}$") }) {
        return "\(t): \(bad)'s second part isn't a variable's name (its --stdin env writes VAR=value)"
    }
    return nil
}

/// Whether an entry still involves a key (or a possible one) at the vendor: anything but a finished revoke.
func mintEntryLive(_ e: MintedEntry) -> Bool {
    e.stateKnown != "revoked" || e.old_key_id != nil || e.hasUnknowns
}

func mintedListing(_ name: String, _ e: MintedEntry) -> [String: Any] {
    var d: [String: Any] = ["name": name, "kind": e.kind, "target": e.target, "state": e.stateKnown, "created": e.created,
                            "dests": e.dests, "targets": e.targets]
    if let v = e.id_name { d["id_name"] = v }
    if let v = e.key_id { d["key_id"] = v }
    if let v = e.fingerprint { d["fingerprint"] = v }
    if let v = e.expires { d["expires"] = v }
    if let v = e.rotate_by {
        d["rotate_by"] = v
        if e.stateKnown == "active", let t = ISO8601DateFormatter().date(from: v), t < Date() { d["rotation_due"] = true }
    }
    if let v = e.rule { d["rule"] = v }
    if let v = e.old_key_id { d["old_key_id"] = v; d["old_dests"] = e.old_dests ?? [] }
    if let v = e.revoked { d["revoked"] = v }
    let unk = e.possibleKeys(name).map(\.listing)
    if !unk.isEmpty { d["unknowns"] = unk }
    let missing = e.targets.filter { !e.dests.contains($0) }
    if ["delivering", "active"].contains(e.stateKnown) && !missing.isEmpty { d["missing"] = missing }
    if !e.mayHold.isEmpty { d["may_hold"] = e.mayHold }
    return d
}

// MARK: - one name at a time

/// A lock on one minted or captured name, held for a whole mint, retry, revoke or resolve (vendor calls and deliveries
/// included), and a whole capture or its rollback, by the unlock process and the owner's terminal alike: a flock on its own
/// file in the vault's folder (mint-locks/).
final class MintLock {
    private let fd: Int32
    private init(_ fd: Int32) { self.fd = fd }

    /// The lock on NAME, waiting at most WAIT seconds (0: not at all); nil when another holds it past then.
    static func take(_ paths: Paths, _ name: String, wait: TimeInterval) -> MintLock? {
        let dir = paths.dir + "/mint-locks"
        if mkdir(dir, 0o700) != 0 && errno != EEXIST { return nil }
        var st = stat()
        guard lstat(dir, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == getuid() else { return nil }
        let file = dir + "/" + String(sha256Hex(Array(name.utf8)).prefix(32)) + ".lock"
        let fd = open(file, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return nil }
        let deadline = Moment().addingTimeInterval(wait)
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            if errno != EWOULDBLOCK && errno != EINTR || Moment() >= deadline || receivedSignal != 0 { close(fd); return nil }
            usleep(200_000)
        }
        return MintLock(fd)
    }

    deinit {
        flock(fd, LOCK_UN)
        close(fd)
    }
}

// MARK: - the lifecycle (the unlock process's, and the owner's terminal's)

#if MCOMP_VAULT_TESTING
/// Test builds: how many records this process has written (MintCtx.save).
nonisolated(unsafe) var testMintWrites = 0
#endif

/// Where one operation's lifecycle writes: the vault, its records, its words, its events and the required-sink gate.
/// The unlock process makes one per request; the owner's terminal (revoke, resolve, a retry no rule covers) its own.
struct MintCtx {
    let paths: Paths
    let key: VaultKey
    let who: Requester?                                     // nil: the owner, at their own terminal
    let record: ([String: Any]) -> Void
    let say: (String) -> Void
    let event: (_ type: String, _ severity: String, _ message: String, _ data: [String: Any]) -> Void
    let sinkProblem: (_ fields: [String: Any]) -> String?

    func load() throws -> Payload { try loadPayload(paths, key) }

    /// Writes NAME's entry (nil: removes it) only when the vault still holds revision EXPECT (nil: no entry, or one
    /// with no revision): another revision means something else changed it, and nothing is written. Nor is it when WHEN
    /// says no to the vault as it is then. The written entry's revision is the next one.
    func save(_ name: String, _ e: inout MintedEntry?, expect: Int?, when: (Payload) -> Bool = { _ in true }) -> Bool {
        var ok = false
        let next = (expect ?? 0) + 1
        if e != nil { e!.rev = next }
        let toWrite = e
        #if MCOMP_VAULT_TESTING
        // A stand-in for a disk with no room left: no record can be written while a file is there.
        if let f = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_MINT_RECORD_FAIL"], access(f, F_OK) == 0 { return false }
        #endif
        do {
            try updateVault(paths, key) { q in
                var m = q.minted ?? [:]
                guard m[name]?.rev == expect else { return }
                guard when(q) else { return }
                m[name] = toWrite
                q.minted = m
                ok = true
            }
        } catch {
            // The vault's file may be the new one already when this fails (its folder couldn't be flushed): what it holds counts.
            // Under the name's lock only this write makes that revision.
            guard ok, let now = try? load(), toWrite == nil ? now.minted?[name] == nil : now.minted?[name]?.rev == toWrite?.rev else { return false }
        }
        #if MCOMP_VAULT_TESTING
        // A stand-in for the process being stopped right after its Nth write of a record.
        if ok, let n = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_MINT_STOP_AFTER"].flatMap({ Int($0) }) {
            testMintWrites += 1
            if testMintWrites == n { kill(getpid(), SIGKILL) }
        }
        #endif
        return ok
    }

    func save(_ name: String, _ e: inout MintedEntry, expect: Int?, when: (Payload) -> Bool = { _ in true }) -> Bool {
        var o: MintedEntry? = e
        let ok = save(name, &o, expect: expect, when: when)
        if ok, let n = o { e = n }
        return ok
    }
}

/// What asking the vendor to delete a key came to: it's gone, it's still there (nothing was asked, or it refused), or nobody can say.
enum MintGone { case yes, no, unknown }

/// What deleting one key at the vendor came to (deleted, or gone where that's proof: yes), and the words for it. The kind is read again
/// for it: the vendor and the destinations can take minutes, and what gets the admin credential is what it's set up with now.
/// When the vault can't be read (after a rekey, say), nothing is deleted but a key a mint has only just made and hasn't
/// written down: it goes again with what made it (MADE: the vault as that mint read it).
func mintDeleteKey(_ ctx: MintCtx, kind: String, target: String, keyID: String, gen: String?, made: Payload? = nil) -> (gone: MintGone, said: String) {
    guard let p = (try? ctx.load()) ?? made else { return (.no, "the vault couldn't be read, so key \(keyID) wasn't deleted") }
    guard let k = p.mint_kinds?[kind] else {
        return (.no, "\(kind) isn't set up any more, so the vault can't reach the vendor (delete key \(keyID) there yourself)")
    }
    let a = runMintAdapter(kind, k, op: "delete", ["target": target, "key_id": keyID], gen: gen)
    switch a.outcome {
    case "deleted": return (.yes, "key \(keyID) deleted at the vendor")
    case "gone":
        // A vendor's "no such key" is proof only from the setup that made it (its credential, its account or organization).
        if mintConfig(k, gen: gen) != nil { return (.yes, "key \(keyID) was already gone at the vendor") }
        return (.unknown, "the vendor says it has no key \(keyID), but the setup that made it is gone, so that isn't proof: look at the vendor")
    case "unknown": return (.unknown, "deleting key \(keyID) got no usable answer (\(a.words)): it may still be live")
    default: return (.no, "deleting key \(keyID) failed: \(a.words)")
    }
}

/// NAME's record while the vendor may hold a key that mustn't be delivered (U): on a rotation the key it was to replace stays the
/// current one, with this one listed; on a first mint the record is an unknown one. Every version reads both so: nothing
/// delivers that key, no mint takes the name, and ending it is the owner's.
func mintSetAside(_ e: MintedEntry, old: MintedEntry?, _ u: MintUnknown) -> MintedEntry {
    var x = old ?? e
    x.unknowns = (x.unknowns ?? []) + [u]
    if old == nil {
        x.state = "unknown"
        x.key_id = nil
        x.value = nil
        x.fingerprint = nil
        x.expires = nil
        x.rotate_by = nil
    }
    return x
}

/// A new key that no destination has is deleted at the vendor again, and NAME's record goes back to OLD. The record is set aside
/// before the vendor is asked, so whatever stops this, nothing delivers a deleted key later. E stays the new key's, whatever the
/// record says after: what's answered and recorded of this mint is that key's, never the one in use. Returns whether the key is
/// gone, and what to say.
func mintUndo(_ ctx: MintCtx, _ name: String, _ e: inout MintedEntry, old: MintedEntry?) -> (gone: Bool, said: String) {
    let kid = e.key_id ?? ""
    // (A revoke deletes the new key by its id, but on a rotation the one in use too.)
    let alone = e.old_key_id == nil
    let later = "`metacomputer secrets mint retry \(name)` delivers it once the destination works, or the owner's "
        + (alone ? "`mint revoke \(name)` deletes it" : "`mint resolve \(name)` deletes it and keeps the old one")
    let end = alone ? "the owner's `metacomputer secrets mint revoke \(name)` deletes it"
        : "the owner looks for key \(kid) at the vendor, deletes it there and runs `metacomputer secrets mint resolve \(name)`"
    var aside = mintSetAside(e, old: old, MintUnknown(at: e.asked, target: e.target, vendor_name: e.vendor_name ?? mintVendorName(name),
                                                      key_id: kid, kind_gen: e.kind_gen))
    guard ctx.save(name, &aside, expect: e.rev) else {
        return (false, "the vault's record couldn't be written, so the new key stays at the vendor: \(later)")
    }
    let (gone, said) = mintDeleteKey(ctx, kind: e.kind, target: e.target, keyID: kid, gen: e.kind_gen)
    if gone == .yes {
        var back = old
        if ctx.save(name, &back, expect: aside.rev) { return (true, "the new key was deleted at the vendor again") }
        return (true, "the new key was deleted at the vendor again, but the vault's record couldn't be put back: \(name) can't be minted again until the owner runs `metacomputer secrets mint resolve \(name)`")
    }
    if gone == .no, ctx.save(name, &e, expect: aside.rev) { return (false, "deleting the new key failed: \(later) (\(said))") }
    return (false, (gone == .no ? "deleting the new key failed, and the vault's record couldn't be put back: " : "the new key may still be at the vendor: ") + "\(end) (\(said))")
}

/// Each destination in order gets each part it lacks; the first one must have every part before any other gets
/// anything (the source of truth first). What each came to goes into the entry (dests, reached, given) and NAME's record before
/// the next one gets anything, so a stop at any point leaves every destination that has the key, or may, named there. Returns
/// each one's result, whether one was given it with no word of how that ended, and the 2FA codes of a login whose name a key took in
/// the vault. EARLIER: those that may have it already.
func mintDeliver(_ ctx: MintCtx, _ p: Payload, _ name: String, _ e: inout MintedEntry, items: [(String, [UInt8])], earlier: [String],
                 deadline: Moment) -> (results: [[String: Any]], unsure: Bool, untied: [String]) {
    var results: [[String: Any]] = [], untied: [String] = []
    var reached = e.reached ?? [:]
    var may = Set(earlier)
    var unsure = false
    for (i, t) in e.targets.enumerated() {
        if e.dests.contains(t) { results.append(["name": t, "ok": true, "reason": "had it already"]); continue }
        var have = reached[t] ?? []
        var got = Handed()
        if let d = p.capture_dests?[t] {
            for (n, v) in items where !have.contains(n) {
                let left = deadline.timeIntervalSinceNow
                if left < 1 { got = Handed(why: "the time for its destinations (\(Int(captureDeliveryBudget)) s) ran out first"); break }
                if d.kind == "vault" {
                    let vname = captureVaultName(n)!          // (mintDestPreProblem checked it)
                    var why: String? = nil, rules: [String] = [], codes: [String] = [], gen: String? = nil
                    do {
                        try updateVault(ctx.paths, ctx.key) { q in
                            (why, rules) = q.storeCaptured(d, vname, v, replace: e.rotate == true) { codes = $0 }
                            gen = q.secrets[vname]?.gen
                        }
                        got = Handed(ok: why == nil, why: why)
                    } catch { got = vaultTook(ctx.paths, ctx.key, vname, gen, why) }
                    if !got.ok { (rules, codes) = ([], []) }
                    let ruled = recordRulesOfAnother(vname, rules, ctx.record)
                    if !ruled.isEmpty { ctx.say(ruled) }
                    if !codes.isEmpty {
                        untied += codes
                        ctx.say(untiedWords(vname, codes))
                    }
                } else {
                    got = runCaptureDest(d, name: n, value: v, rotate: e.rotate == true, timeout: min(destTimeout, left))
                }
                if got.ok { have.append(n) } else { break }
            }
        } else {
            got.why = "isn't defined any more (only the owner adds it again)"
        }
        let full = items.allSatisfy { have.contains($0.0) }
        if full { e.dests.append(t); reached[t] = nil } else if !have.isEmpty { reached[t] = have }
        if full { may.remove(t) } else if got.may { may.insert(t) }
        unsure = unsure || got.unsure
        var one: [String: Any] = ["name": t, "ok": full]
        if !full { one["reason"] = (got.why ?? "failed") + (have.isEmpty ? "" : " (it has \(have.joined(separator: ", ")) only)") }
        if may.contains(t) { one["may_hold"] = true }
        results.append(one)
        e.reached = reached.isEmpty ? nil : reached
        e.given = e.targets.filter { may.contains($0) }
        if !full && i == 0 { break }
        // (The ones still to come stay named. A write that fails leaves the record before it, which names this one as well.)
        let next = e.targets.dropFirst(i + 1).filter { !e.dests.contains($0) }
        if !next.isEmpty {
            var now = e
            now.given = e.targets.filter { may.contains($0) || next.contains($0) }
            _ = ctx.save(name, &now, expect: e.rev)
            e.rev = now.rev
        }
    }
    return (results, unsure, untied)
}

/// Deliveries (a mint's, or a retry's), then what follows from them, recorded and answered: every destination has it
/// (the value dropped; a rotation's old key deleted at the vendor), some do or may (kept for `mint retry`; an old key stays),
/// or none did on a first mint (the new key deleted at the vendor again, the earlier record back). The entry is
/// already saved (delivering) at revision start.rev.
func mintFinish(_ ctx: MintCtx, _ name: String, _ start: MintedEntry, items: [(String, [UInt8])], rec: [String: Any],
                deadline: Moment, how: String, old: MintedEntry?, retry: Bool) -> [String: Any] {
    var entry = start
    var rec = rec
    let again = "`metacomputer secrets mint retry \(name)`"
    var results: [[String: Any]] = [], codes: [String] = []
    var unsure = false
    // Who's about to get it is written down before anything is sent (a mint's record says so already, a retry's may not).
    var unsent: String? = nil
    let p = try? ctx.load()
    let missing = entry.targets.filter { !entry.dests.contains($0) }, earlier = retry ? entry.mayHold : []
    if p == nil {
        unsent = "the vault couldn't be read"
    } else if !missing.allSatisfy(entry.mayHold.contains) {
        var now = entry
        now.given = missing
        if ctx.save(name, &now, expect: start.rev) { entry = now } else { unsent = "the vault's record couldn't be written" }
    }
    if let p, unsent == nil {
        (results, unsure, codes) = mintDeliver(ctx, p, name, &entry, items: items, earlier: earlier, deadline: deadline)
    } else {
        results = missing.map { ["name": $0, "ok": false, "reason": "nothing was sent to it"] }
    }
    let all = entry.targets.allSatisfy { entry.dests.contains($0) }
    let reachedAny = !entry.dests.isEmpty || !(entry.reached ?? [:]).isEmpty
    let may = unsent == nil ? entry.mayHold : earlier
    var note: String? = nil
    var kept = true
    var success = all
    if all {
        entry.value = nil
        entry.reached = nil
        entry.given = nil
        entry.state = "active"
        entry.isNew()
        if !ctx.save(name, &entry, expect: entry.rev) {
            success = false
            note = "every destination has it, but the vault's record couldn't be written: \(again) finishes it"
        } else if let oldID = entry.old_key_id {
            let (gone, said) = mintDeleteKey(ctx, kind: entry.kind, target: entry.old_target ?? entry.target, keyID: oldID, gen: entry.old_kind_gen)
            if gone == .yes {
                let r = entry.rev
                entry.old_key_id = nil
                entry.old_target = nil
                entry.old_kind_gen = nil
                entry.old_dests = nil
                note = "the old " + said
                if !ctx.save(name, &entry, expect: r) { note = (note ?? "") + "; the record couldn't be updated" }
            } else {
                note = "the old key \(oldID) is still active at the vendor: \(again) deletes it (\(said))"
            }
        }
    } else if !retry && unsent == nil && !reachedAny && !unsure && (may.isEmpty || entry.old_key_id == nil) {
        // No destination has it: the new key goes again. One whose program had it and failed is named; on a rotation it may have
        // that one in place of the key that works, so there the new key stays.
        let (gone, said) = mintUndo(ctx, name, &entry, old: old)
        kept = !gone
        note = "no destination took it, and \(said)"
        if !may.isEmpty { note! += ". \(may.joined(separator: ", ")) had it before it failed" + (gone ? ": if it's stored there, it doesn't work any more" : "") }
    } else {
        var said = reachedAny ? "the rest didn't take it" : "no destination says it has it"
        if !may.isEmpty { said += " (\(may.joined(separator: ", ")) may have it)" }
        if let why = unsent { said = "\(why), so nothing was sent" }
        said += ": \(again) sends it to them"
        if !reachedAny && !retry && entry.old_key_id == nil { said += ", or the owner's `mint revoke \(name)` deletes it" }
        if entry.old_key_id != nil {
            said += "; the old key stays active at the vendor until every destination has the new one. To give the new one up, the owner's "
                + "`metacomputer secrets mint resolve \(name)` deletes it and keeps the old one (`mint revoke` would end both)"
        }
        if unsent == nil && !ctx.save(name, &entry, expect: entry.rev) { said += "; the vault's record couldn't be written, so it doesn't say yet what each came to" }
        note = said
    }
    rec["result"] = success ? "ok" : (kept && (reachedAny || !may.isEmpty) ? "partial" : "error")
    rec["delivered"] = results.map { r -> [String: Any] in
        var one: [String: Any] = ["dest": r["name"] ?? "", "ok": r["ok"] ?? false]
        if let m = r["may_hold"] { one["may_hold"] = m }
        return one
    }
    if !codes.isEmpty { rec["totp_unlinked"] = codes }
    if let n = note { rec["note"] = n }
    if retry { rec["op"] = "mint_retry" }
    ctx.record(rec)
    let went = results.map { "\($0["name"] ?? "?")" + (($0["ok"] as? Bool) == true ? "" : ($0["may_hold"] == nil ? " (failed)" : " (may have it)")) }.joined(separator: ", ")
    ctx.say("\(clockTime())  \(retry ? "mint retry of" : "minted") \(name) (\(entry.kind) for \(entry.target), key \(entry.key_id ?? "?"), fingerprint \(entry.fingerprint ?? "?")) into \(went), \(how)"
            + (ctx.who.map { ", asked by \($0.describe)" } ?? ", at the owner's terminal") + (note.map { ": \($0)" } ?? ""))
    var data: [String: Any] = ["name": name, "kind": entry.kind, "target": entry.target, "key_id": entry.key_id ?? "",
                               "dests": entry.dests.joined(separator: ","), "rule": entry.rule ?? "", "rotated": entry.rotate == true ? "yes" : "no"]
    if let f = entry.fingerprint, kept { data["fingerprint"] = f }
    if let m = rec["mint_id"] { data["mint_id"] = m }
    ctx.event(success ? "secret_minted" : "secret_mint_failed", success ? "info" : "warn",
              "\(retry ? "Mint retry of" : "Minted") \(name) (\(entry.kind) for \(entry.target)) into \(went)" + (note.map { ": \($0)" } ?? ""), data)
    var out: [String: Any] = ["ok": success, "status": success ? "ok" : "error", "name": name, "kind": entry.kind, "target": entry.target,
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
    if let n = note { if success { out["note"] = n } else { out["reason"] = n } }
    if let o = entry.old_key_id { out["old_key_active"] = o }
    return out
}

/// What retrying NAME does, once allowed (a covering rule and the sink, or the owner at their terminal): the
/// destinations that lack it get it (the same value and names), then a rotation's old key is deleted at the vendor.
func mintRetryCore(_ ctx: MintCtx, _ p: Payload, _ name: String, _ e: MintedEntry, how: String) -> [String: Any] {
    var rec: [String: Any] = ["op": "mint_retry", "name": name, "kind": e.kind, "target": e.target, "key_id": e.key_id ?? "",
                              "dests": e.targets]
    if let w = ctx.who { rec["requester"] = w.record } else { rec["requester"] = "the owner, at their own terminal" }
    if e.stateKnown == "active" {
        var entry = e
        guard let oldID = e.old_key_id else { return ["ok": true, "status": "ok", "name": name, "note": "nothing to finish: every destination has it"] }
        let (gone, said) = mintDeleteKey(ctx, kind: e.kind, target: e.old_target ?? e.target, keyID: oldID, gen: e.old_kind_gen)
        let done = gone == .yes
        var saved = true
        if done {
            entry.old_key_id = nil
            entry.old_target = nil
            entry.old_kind_gen = nil
            entry.old_dests = nil
            saved = ctx.save(name, &entry, expect: e.rev)
        }
        let ok = done && saved
        rec["result"] = ok ? "ok" : "error"
        rec["note"] = said + (saved ? "" : "; the record couldn't be written")
        ctx.record(rec)
        ctx.say("\(clockTime())  mint retry of \(name): \(said)")
        var out: [String: Any] = ["ok": ok, "status": ok ? "ok" : "error", "name": name, "kind": e.kind, "target": e.target,
                                  "key_id": e.key_id ?? ""]
        let words = ok ? "the old " + said : "the old key \(oldID) is still active at the vendor: `metacomputer secrets mint retry \(name)` tries again (\(said))"
        if ok { out["note"] = words } else { out["reason"] = words; out["old_key_active"] = oldID }
        return out
    }
    guard e.stateKnown == "delivering", let raw = e.value, let kid = e.key_id else {
        return ["ok": false, "status": "error", "name": name, "reason": "\(name)'s record has no key to deliver"]
    }
    var value = Array(raw.utf8)
    defer { wipe(&value) }
    let items: [(String, [UInt8])] = [(name, value)] + (e.id_name.map { [($0, Array(kid.utf8))] } ?? [])
    let missing = e.targets.filter { !e.dests.contains($0) }
    if let why = missing.lazy.compactMap({ t in items.lazy.compactMap { destProblem(p, t, name: $0.0, value: $0.1) }.first }).first {
        rec["result"] = "denied"
        rec["reason"] = why
        ctx.record(rec)
        return ["ok": false, "status": "denied", "name": name, "reason": why + ": nothing was sent"]
    }
    return mintFinish(ctx, name, e, items: items, rec: rec, deadline: Moment().addingTimeInterval(captureDeliveryBudget), how: how,
                      old: nil, retry: true)
}

// MARK: - the unlock process's side

struct MintRequest {
    var kind: String
    var target: String
    var name: String
    var idName: String?
    var asked: [String]
    var rotate: Bool
}

/// What a mint will do once allowed: the kind, the rule (or the owner's answer), the destinations, the lifetime, the
/// entry it replaces (a rotation), the names.
struct MintPlan {
    var k: MintKind
    var rule: UnattendedRule?
    var how: String
    var targets: [String]
    var lifetime: Int
    var old: MintedEntry?
    var names: [String]
    var replacing: Bool
}

enum MintPlanned {
    case plan(MintPlan)
    case refuse(String)
    case ask(miss: String, targets: [String], lifetime: Int)
}

/// Every check a mint must pass, against payload P: the kind, the target, the names, a rotation's bounds (only the key
/// this vault minted under NAME: its kind, target, id name and destinations), the rule (or, with APPROVED, the owner's
/// answer), the destinations, the adapter, and new names only. Run again on a fresh payload after the owner answers.
func planMint(_ p: Payload, _ r: MintRequest, who: Requester, approved: String?, existenceBudget: TimeInterval = captureDeliveryBudget) -> MintPlanned {
    guard let k = p.mint_kinds?[r.kind] else {
        return .refuse("no \(r.kind) key can be made here: the owner sets the kind up first (`metacomputer secrets mint setup \(r.kind)`, their own terminal; `metacomputer secrets mint --kinds` lists the kinds)")
    }
    guard matches(r.target, k.spec.target_pattern) else { return .refuse("the target isn't \(k.spec.target)") }
    if k.spec.templates && k.templates?[r.target] == nil {
        return .refuse("\(r.kind) has no template named \(r.target) (the owner's: \((k.templates ?? [:]).keys.sorted().joined(separator: ", ")))")
    }
    if r.idName != nil && !k.spec.id_is_credential { return .refuse("--id-as: a \(r.kind)'s id isn't part of the key (it's recorded and shown, never delivered)") }
    if r.idName == nil && k.spec.id_is_credential {
        return .refuse("a \(r.kind) is used with its id: add --id-as NS/NAME for it (like myapp/KEY_ID beside myapp/KEY_SECRET)")
    }
    let dests = p.capture_dests ?? [:]
    if let bad = r.asked.first(where: { dests[$0] == nil }) {
        return .refuse("no destination named \(bad) (`metacomputer secrets mint --rules` lists them; only the owner defines one, in their own terminal)")
    }
    let names = [r.name] + (r.idName.map { [$0] } ?? [])
    let minted = p.minted ?? [:]
    let old = minted[r.name]
    if let o = old {
        if o.stateKnown == "pending" || o.stateKnown == "unknown" {
            return .refuse("\(r.name)'s last mint got no usable answer from the vendor: the owner looks there and runs `metacomputer secrets mint resolve \(r.name)` first")
        }
        if o.hasUnknowns {
            return .refuse("a mint of \(r.name) got no usable answer, so the vendor may hold a key the vault can't name: the owner looks there and runs `metacomputer secrets mint resolve \(r.name)` first")
        }
        if o.stateKnown == "revoked" && o.old_key_id != nil {
            return .refuse("\(r.name) was revoked, but its old key isn't deleted yet: the owner runs `metacomputer secrets mint revoke \(r.name)` again first")
        }
        if o.stateKnown == "delivering" || o.old_key_id != nil {
            return .refuse("\(r.name)'s last mint isn't finished (\(o.stateKnown == "delivering" ? "a destination still lacks it" : "its old key isn't deleted yet")): `metacomputer secrets mint retry \(r.name)` first"
                + (o.stateKnown == "delivering" && o.old_key_id != nil ? ", or the owner gives the new key up with `metacomputer secrets mint resolve \(r.name)`" : ""))
        }
    }
    // Names another entry or a capture holds are never this mint's, rotation or not.
    for n in names {
        if let other = minted.first(where: { $0.key != r.name && ($0.key == n || $0.value.id_name == n) && mintEntryLive($0.value) }) {
            return .refuse("\(n) belongs to the key minted as \(other.key): a mint never touches another key's names")
        }
        if p.captured?[n] != nil { return .refuse("\(n) holds a captured key: a mint never replaces one") }
    }
    var replacing = false
    var targetsFixed: [String]? = nil
    if r.rotate, let o = old {
        // A rotation replaces only what this vault minted under NAME, and keeps everything that bounds it.
        guard o.kind == r.kind else { return .refuse("\(r.name) was minted as a \(o.kind): a rotation makes the same kind") }
        guard o.target == r.target else { return .refuse("a rotation keeps the target: \(r.name) is \(o.kind) for \(o.target)") }
        guard r.idName == o.id_name else {
            return .refuse("a rotation keeps where the id goes: \(r.name)'s is \(o.id_name ?? "nowhere") (changing it is the owner's: revoke, then mint anew)")
        }
        if !r.asked.isEmpty && Set(r.asked) != Set(o.targets) {
            return .refuse("a rotation reaches every destination the old key went to (\(o.targets.joined(separator: ", "))): leave --to out (moving it is the owner's)")
        }
        replacing = true
        targetsFixed = o.targets
    } else if r.rotate {
        return .refuse("nothing was minted as \(r.name), so there's nothing to rotate: leave --rotate out to mint a new key")
    }
    let asked = targetsFixed ?? r.asked
    let (rule, miss) = coveringMintRule(p, kind: r.kind, target: r.target, names: names, asked: asked, rotate: replacing, who: who)
    var targets: [String]
    var how: String
    var lifetime: Int
    if let ru = rule {
        targets = targetsFixed ?? (r.asked.isEmpty ? (ru.dests ?? []) : (ru.dests ?? []).filter { r.asked.contains($0) })
        how = "rule:\(ru.id)"
        lifetime = ru.lifetime_s ?? min(defaultMintLifetime, mintMaxLifetime(k.spec))
    } else if let a = approved {
        guard !replacing else { return .refuse(miss + "; a rotation deletes a key at the vendor, so only a mint rule with --rotate allows one") }
        targets = r.asked
        how = a
        lifetime = min(defaultMintLifetime, mintMaxLifetime(k.spec))
    } else if p.capture_outside == "ask" {
        guard !replacing && !r.rotate else { return .refuse(miss + "; a rotation deletes a key at the vendor, so only a mint rule with --rotate allows one") }
        guard !r.asked.isEmpty else { return .refuse(miss + "; outside a rule, name the destinations with --to") }
        targets = r.asked
        how = ""
        lifetime = min(defaultMintLifetime, mintMaxLifetime(k.spec))
    } else {
        return .refuse(miss + ". Only the owner adds a mint rule, in their own terminal (`metacomputer secrets rule add mint --kind \(r.kind) --targets ... --names ... --to ...`)")
    }
    guard !targets.isEmpty else { return .refuse("the rule names no destination") }
    if let why = targets.lazy.compactMap({ mintDestPreProblem(p, $0, names: names) }).first { return .refuse(why + ": nothing was made") }
    if rule?.rotate != true && rule?.unchecked != true, let blind = uncheckedDests(p, targets).first {
        return .refuse("\(blind) can't say whether \(r.name) exists there, and \(rule == nil ? "a mint outside the rules" : "the rule") is for new names only: nothing was made")
    }
    if let why = mintAdapterProblem(r.kind, k) { return .refuse("the \(r.kind) adapter can't run: \(why): nothing was made") }
    if !replacing {
        // New names only: not in this vault's records (minted or captured, checked above), nor where a destination says.
        let deadline = Moment().addingTimeInterval(existenceBudget)
        var exists: [String] = []
        for n in names {
            if minted[n] != nil { exists.append("\(n) in this vault's minted keys") }
            let (found, unclear) = captureExists(p, name: n, targets: targets, deadline: deadline)
            if let u = unclear { return .refuse("the destination \(u) couldn't say whether \(n) exists there (its check failed), so nothing was made") }
            exists += found.map { "\(n) in \($0)" }
        }
        if !exists.isEmpty {
            return .refuse("already there: \(exists.joined(separator: ", ")). A mint never replaces a stored key unless it's a rotation of the key this vault minted under that name (--rotate, under a rule that allows one)")
        }
    }
    if rule == nil && approved == nil { return .ask(miss: miss, targets: targets, lifetime: lifetime) }
    return .plan(MintPlan(k: k, rule: rule, how: how, targets: targets, lifetime: lifetime, old: old, names: names, replacing: replacing))
}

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

    /// The unlock process's lifecycle context for one requester.
    func mintCtx(_ who: Requester) -> MintCtx {
        MintCtx(paths: paths, key: key, who: who, record: { [unowned self] r in self.record(r) }, say: { [unowned self] s in self.say(s) },
                event: { [unowned self] type, sev, msg, data in
                    dropSpoolEvent(family: "security", type: type, severity: sev, vm: "", message: msg,
                                   action: "metacomputer secrets mint --rules", project: who.claimedProject ?? who.project, data: data)
                    self.flushSinks(force: true)
                },
                sinkProblem: { [unowned self] fields in self.requiredSinkProblem("mint", fields, who) })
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
        let r = MintRequest(kind: kind, target: target, name: name, idName: idName, asked: asked, rotate: req["rotate"] as? Bool == true)
        let ctx = mintCtx(who)
        let mid = newMintID()
        var p: Payload
        do { p = try load() } catch { return failed("cannot read the vault") }
        // The target is the agent's word: recorded as given only when it's one the kind takes.
        let targetOK = p.mint_kinds?[kind].map { matches(target, $0.spec.target_pattern) } ?? matches(target, "^[A-Za-z0-9+=,.@_-]{1,64}$")
        let recTarget = targetOK ? target : "(not a target of this kind)"
        var rec: [String: Any] = ["op": "mint", "name": name, "kind": kind, "target": recTarget, "mint_id": mid, "requester": who.record]
        if let i = idName { rec["id_name"] = i }
        if r.rotate { rec["rotate"] = true }
        func refuse(_ why: String) -> [String: Any] {
            // Once the program that asked has gone, that's what ended it: its question went with it, and nobody refused.
            let left = requesterGone()
            let why = left ? "stopped: the program that asked went away or withdrew the request, so no key was made" : why
            var x = rec
            x["result"] = left ? "cancelled" : "denied"
            x["reason"] = why
            if !asked.isEmpty { x["dests"] = asked }
            record(x)
            say("\(clockTime())  mint of \(name) (\(kind) for \(recTarget)) \(left ? why : "refused: " + why)")
            var out = left ? ["ok": false, "status": "cancelled", "reason": why] : denied(why)
            out["name"] = name
            out["mint_id"] = mid
            if left { return out }
            ctx.event("secret_mint_refused", "warn", "A mint of \(name) (\(kind) for \(recTarget)) was refused: \(why)",
                      ["name": name, "kind": kind, "target": recTarget, "mint_id": mid, "reason": why])
            return out
        }
        // One name at a time: never alongside a retry, the owner's revoke or resolve.
        let busy = "\(name) is being changed right now (another mint, a retry, or the owner's revoke or resolve): try again shortly"
        guard let lock = MintLock.take(paths, name, wait: 0) else { return refuse(busy) }
        var idLock: MintLock? = nil
        if let i = idName {
            idLock = MintLock.take(paths, i, wait: 0)
            if idLock == nil { return refuse(busy) }
        }
        defer { _ = lock; _ = idLock }
        var plan: MintPlan
        switch planMint(p, r, who: who, approved: nil) {
        case .refuse(let why): return refuse(why)
        case .plan(let pl): plan = pl
        case .ask(let miss, let targets, let lifetime):
            guard let k = p.mint_kinds?[kind] else { return refuse("no \(kind) key can be made here") }
            let names = [name] + (idName.map { [$0] } ?? [])
            let summary = "make a new \(kind) for \(target) as \(names.joined(separator: " and ")) into \(targets.joined(separator: " then ")), "
                + (k.spec.expiry ? "valid for \(lifetimeWords(lifetime))" : "due for rotation after \(lifetimeWords(lifetime))")
            let suffix = " on VM -, asked by \(who.describe)"
            if (summary + suffix).unicodeScalars.count > captureSummaryMax || ("Mint: " + summary + "?").unicodeScalars.count > 500 {
                return refuse("the question would be too long to show every destination whole, so it isn't asked: name fewer destinations, or shorter names")
            }
            let q = "Mint: \(summary)?\n  No mint rule covers it (\(miss)). It's never replaced: an existing \(name) refuses.\n  Asked by \(who.describe)."
            let outcome = approve("mint", name, q, who, vm: "-", site: nil, use: "mint", summary: summary, singleUse: true)
            guard outcome.yes else { return refuse("not allowed: \(outcome.why)") }
            // Everything again, on the vault as it is now (the owner may have changed it while the question waited).
            do { p = try load() } catch { return refuse("the vault couldn't be read again after the answer, so nothing was made") }
            switch planMint(p, r, who: who, approved: outcome.how) {
            case .refuse(let why): return refuse(why + " (checked again after the owner's answer)")
            case .ask: return refuse("checked again after the owner's answer, it no longer fits what was asked")
            case .plan(let pl):
                guard pl.targets == targets, pl.lifetime == lifetime else { return refuse("checked again after the owner's answer, it no longer fits what was asked") }
                plan = pl
            }
        }
        let k = plan.k
        if let prob = ctx.sinkProblem(["name": name, "kind": kind, "mint_id": mid]) { return refuse(prob) }
        // The last look at whether the program that asked is still there. Once the vendor is asked there may be a key, so from here
        // on the mint goes to its end (stored and recorded, or deleted again) whoever waits for it: none of its steps is cut short.
        if requesterGone() { return refuse("stopped") }
        requesterProbe = nil
        requesterFD = -1
        // The record, reserved before the vendor is asked (pending: a key may exist at the vendor once it's asked), and only
        // while the kind is still set up as it was read, and a new key's names are still free in the vault: the checks since took
        // minutes at most, and nothing is made with an adapter, a credential or a template you've replaced, or that a vault
        // destination couldn't take.
        let now = Date()
        let old = plan.old
        var entry = MintedEntry(kind: kind, target: target, state: "pending", id_name: idName, targets: plan.targets, created: old?.created ?? isoTime(now))
        if old != nil { entry.began = isoTime(now) }
        entry.rule = plan.rule?.id
        entry.lifetime_s = plan.lifetime
        entry.rotate = plan.replacing ? true : nil
        entry.kind_gen = k.gen
        let vendorName = mintVendorName(name)
        entry.vendor_name = vendorName
        if plan.replacing, let o = old, o.stateKnown == "active", let okid = o.key_id {
            entry.old_key_id = okid
            entry.old_target = o.target
            entry.old_kind_gen = o.kind_gen
            entry.old_dests = Array(Set(o.dests + o.mayHold + (o.reached ?? [:]).keys)).sorted()
        }
        // A rotation's reservation keeps the entry it replaces whole: if the vault stops before the vendor's answer is
        // recorded, resolving the name puts that key (and its destinations) back, never loses it.
        if plan.replacing, let o = old, let data = try? JSONEncoder().encode(o) { entry.previous = String(decoding: data, as: UTF8.self) }
        guard ctx.save(name, &entry, expect: old?.rev, when: { q in
            q.mint_kinds?[kind].map { sameForMint($0, k, target: target) } == true
                && (plan.replacing || !plan.names.contains { q.hasSecret(for: $0, in: plan.targets) })
        }) else {
            return refuse("the vault's record of \(name) couldn't be written (or it, a secret of that name or \(kind)'s setup changed meanwhile), so nothing was made")
        }
        rec["dests"] = plan.targets
        rec["approval"] = plan.how
        if let ru = plan.rule { rec["rule_id"] = ru.id }
        /// The record as it was before the reservation; what to say when it can't be written (the name stays reserved).
        func putBack() -> String {
            var back: MintedEntry? = old
            if ctx.save(name, &back, expect: entry.rev) { return "" }
            return "; the vault's record couldn't be put back, so \(name) can't be minted again until the owner runs `metacomputer secrets mint resolve \(name)`"
        }
        func failure(_ why: String) -> [String: Any] {
            var x = rec
            x["result"] = "error"
            x["reason"] = why
            record(x)
            say("\(clockTime())  mint of \(name) (\(kind) for \(target)) failed: \(why)")
            ctx.event("secret_mint_failed", "warn", "A mint of \(name) (\(kind) for \(target)) failed: \(why)",
                      ["name": name, "kind": kind, "target": target, "mint_id": mid, "reason": why])
            return ["ok": false, "status": "error", "reason": why, "mint_id": mid, "name": name, "kind": kind, "target": target]
        }
        /// A create that may have made a key the vault can't use or name: kept, so it's never lost. On a rotation the
        /// earlier key stays the current one, with this noted; on a first mint the record stays, as unknown.
        func unknown(_ why: String, keyID: String?, at: String? = nil) -> [String: Any] {
            var aside = mintSetAside(entry, old: old, MintUnknown(at: entry.asked, target: at ?? target, vendor_name: vendorName, key_id: keyID, kind_gen: k.gen))
            let saved = ctx.save(name, &aside, expect: entry.rev)
            return failure("no usable answer from the vendor, so a key may exist there" + (old != nil ? " (\(name) is still the key it was)" : "")
                           + ": the owner looks for it (\(keyID.map { "key \($0), " } ?? "")for \(at ?? target), made at \(entry.asked); `mint --rules` names it) and runs `metacomputer secrets mint resolve \(name)`. (\(why))"
                           + (saved ? "" : " The vault's record couldn't be written: tell the owner"))
        }
        // The vendor makes it.
        var extra: [String: Any] = ["target": target, "name": vendorName, "lifetime_s": plan.lifetime]
        if k.spec.templates { extra["template"] = mintTemplate(k, target) ?? NSNull() }
        let made = runMintAdapter(kind, k, op: "create", extra, gen: k.gen)
        let creds = Array(k.credential.values)
        // Every field of the answer the vault records or says is checked against the minted value (when the answer has
        // one) as well as the admin credential: one that shares anything with them is never recorded or shown.
        let rawValue = made.fields["value"] as? String
        let answerSecrets = creds + (rawValue.map { [$0] } ?? [])
        // Where the vendor says the key is, when that's another target than the one asked for (recorded only in the
        // kind's form): never deleted, or called gone, against a target it isn't under.
        let elsewhere = (made.fields["target"] as? String).flatMap { matches($0, k.spec.target_pattern) && $0 != target && mintIDIsSafe($0, secrets: answerSecrets) ? $0 : nil }
        let otherTarget = made.fields["target"] != nil && (made.fields["target"] as? String) != target
        // (With no word that the adapter deleted it there again, whatever it calls the outcome, a key may be there.)
        let deletedThere = made.fields["deleted"] as? Bool == true
        if made.outcome == "not_created" && (!otherTarget || deletedThere) {
            let left = putBack()
            if let other = elsewhere {
                return failure("the vendor made it for another target (\(other)), so the adapter deleted it there again: \(made.words)" + left)
            }
            return failure("the vendor didn't make it: \(made.words)" + left)
        }
        // An id is recorded only when it's the kind's form and holds nothing of a secret.
        let idCandidate = (made.fields["key_id"] as? String).flatMap { matches($0, k.spec.key_id_pattern) ? $0 : nil }
        let safeID = idCandidate.flatMap { mintIDIsSafe($0, secrets: answerSecrets) ? $0 : nil }
        let madeWords = made.outcome == "created" ? "the vendor made a key" : made.words
        if let other = elsewhere {
            return unknown(madeWords + " (the vendor names another target for it: \(other))", keyID: safeID, at: other)
        }
        if otherTarget {
            // Another target the vault can't record (not the kind's form, or holding a secret): where the key is isn't
            // known, so nothing is deleted by its id, and the record keeps no id that would be deleted in the wrong place.
            return unknown(madeWords + " (the vendor named another target for it, one the vault can't record)"
                           + (safeID.map { "; the key's id is \($0)" } ?? ""), keyID: nil)
        }
        if made.outcome == "unknown" {
            if let kid = safeID {
                if mintDeleteKey(ctx, kind: kind, target: target, keyID: kid, gen: k.gen, made: p).gone == .yes {
                    return failure("the vendor's answer wasn't a usable key (\(made.words)), so it was deleted at the vendor again" + putBack())
                }
            }
            return unknown(made.words, keyID: safeID)
        }
        guard let kid = safeID, let raw = rawValue else {
            return unknown("the vendor's answer held no id the vault can record", keyID: nil)
        }
        var value = Array(raw.utf8)
        defer { wipe(&value) }
        guard !value.isEmpty, value.count <= maxMintValueBytes, !value.contains(0), value.last != 0x0A, value.last != 0x0D, !creds.contains(raw) else {
            let (gone, said) = mintDeleteKey(ctx, kind: kind, target: target, keyID: kid, gen: k.gen, made: p)
            if gone == .yes { return failure("the vendor's key wasn't one the vault keeps (1 to \(maxMintValueBytes) bytes, with no line break at the end), so it was deleted at the vendor again" + putBack()) }
            return unknown("the vendor's key wasn't one the vault keeps, and deleting it failed: \(said)", keyID: kid)
        }
        let fp = captureFingerprint(captureFingerprintKey(key), name: name, value)
        entry.key_id = kid
        entry.value = raw
        entry.state = "delivering"
        entry.given = plan.targets              // (from here on it may be sent to any of them)
        if entry.old_key_id == nil { entry.previous = nil }
        entry.fingerprint = fp
        if let e = made.fields["expires"] as? String, matches(e, "^[0-9][0-9T:.+Z-]{9,39}$"), mintIDIsSafe(e, secrets: answerSecrets) { entry.expires = e }
        if !k.spec.expiry { entry.rotate_by = isoTime(now.addingTimeInterval(TimeInterval(plan.lifetime))) }
        rec["key_id"] = kid
        rec["fingerprint"] = fp
        let reservedRev = entry.rev
        guard ctx.save(name, &entry, expect: reservedRev) else {
            let (gone, said) = mintDeleteKey(ctx, kind: kind, target: target, keyID: kid, gen: k.gen, made: p)
            if gone == .yes { return failure("the new key couldn't be recorded, so it was deleted at the vendor again" + putBack()) }
            return failure("the new key couldn't be recorded, and deleting it failed: delete key \(kid) for \(target) at the vendor yourself (\(said)), then run `metacomputer secrets mint resolve \(name)`")
        }
        // The deliveries' own time starts now that the vendor has answered.
        let deadline = Moment().addingTimeInterval(captureDeliveryBudget)
        // Every destination takes each part in its form, now that the value is known (else the new key goes again).
        let items: [(String, [UInt8])] = [(name, value)] + (idName.map { [($0, Array(kid.utf8))] } ?? [])
        let fresh = (try? load()) ?? p
        if let why = plan.targets.lazy.compactMap({ t in items.lazy.compactMap { destProblem(fresh, t, name: $0.0, value: $0.1) }.first }).first {
            entry.given = []
            return failure("nothing was sent (\(why)), and " + mintUndo(ctx, name, &entry, old: old).said)
        }
        return mintFinish(ctx, name, entry, items: items, rec: rec, deadline: deadline, how: plan.how, old: old, retry: false)
    }

    /// `mint retry NS/NAME`: allowed like a mint (a live rule covering the entry's kind, target, names and destinations,
    /// its rotation, the requester), and through the required-sink gate, before anything is delivered or deleted. When no
    /// rule covers it any more, only the owner finishes it, at their own terminal.
    func opMintRetry(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        guard let name = req["name"] as? String, validCaptureName(name) else { return failed("bad request: the name is NS/NAME") }
        guard let lock = MintLock.take(paths, name, wait: 0) else {
            return denied("\(name) is being changed right now (a mint, or the owner's revoke or resolve): try again shortly")
        }
        defer { _ = lock }
        let p: Payload
        do { p = try load() } catch { return failed("cannot read the vault") }
        guard let e = p.minted?[name] else { return denied("nothing was minted as \(name)") }
        let ctx = mintCtx(who)
        var rec: [String: Any] = ["op": "mint_retry", "name": name, "kind": e.kind, "target": e.target, "requester": who.record]
        func refuse(_ why: String, ownerOnly: Bool = false) -> [String: Any] {
            rec["result"] = "denied"
            rec["reason"] = why
            record(rec)
            var out = denied(why)
            if ownerOnly { out["owner_only"] = true }
            return out
        }
        switch e.stateKnown {
        case "pending", "unknown":
            return refuse("\(name)'s mint got no usable answer from the vendor: the owner runs `metacomputer secrets mint resolve \(name)` in their own terminal, after looking at the vendor for a key for \(e.target) made at \(e.asked) (`mint --rules` names it)")
        case "revoked" where e.old_key_id == nil:
            return refuse("\(name) was revoked: mint a new one (with --rotate under a rule that allows it)")
        case "revoked":
            return refuse("\(name) was revoked, but its old key isn't deleted yet: the owner runs `metacomputer secrets mint revoke \(name)` again, in their own terminal")
        case "active" where e.old_key_id == nil:
            let lacking = e.targets.filter { !e.dests.contains($0) }        // (a rotation was given up)
            guard lacking.isEmpty else {
                return refuse("nothing says \(lacking.joined(separator: ", ")) has \(name)'s key, and the vault keeps no copy to send: \(mintAnewWords(name, e)) gives every destination a new one")
            }
            return ["ok": true, "status": "ok", "name": name, "note": "nothing to finish: every destination has it"]
        default: break
        }
        let names = [name] + (e.id_name.map { [$0] } ?? [])
        let (rule, miss) = coveringMintRule(p, kind: e.kind, target: e.target, names: names, asked: e.targets,
                                            rotate: e.rotate == true || e.old_key_id != nil, who: who)
        guard let ru = rule else {
            return refuse("only the owner can finish \(name) now (\(miss)): `metacomputer secrets mint retry \(name)` at their own terminal, with the passphrase", ownerOnly: true)
        }
        if let prob = ctx.sinkProblem(["name": name, "kind": e.kind, "op": "mint_retry"]) { return refuse(prob) }
        return mintRetryCore(ctx, p, name, e, how: "rule:\(ru.id)")
    }
}

// MARK: - commands

/// The owner's lifecycle context at their own terminal: records straight into the audit log (the unlock process
/// delivers them to the sinks), words on this terminal, events into the spool.
func ownerMintCtx(_ paths: Paths, _ key: VaultKey) -> MintCtx {
    let mac = vaultAuditKey(paths, key)
    return MintCtx(paths: paths, key: key, who: nil, record: { r in _ = audit(paths, r, macKey: mac) },
                   say: { s in oprint(clean(s, max: 1200)) },
                   event: { type, sev, msg, data in
                       dropSpoolEvent(family: "security", type: type, severity: sev, vm: "", message: msg,
                                      action: "metacomputer secrets mint --rules", project: nil, data: data)
                   },
                   sinkProblem: { _ in nil })
}

/// Waits for NAME's lock at the owner's terminal (a mint or a capture of it in the unlock process can take minutes), saying so.
func ownerMintLock(_ paths: Paths, _ name: String, _ what: String = "mint") throws -> MintLock {
    if let l = MintLock.take(paths, name, wait: 0) { return l }
    oprint("Waiting for the \(what) of \(name) in progress to finish (at most \(Int(mintLockWaitOwner / 60)) minutes)...")
    guard let l = MintLock.take(paths, name, wait: mintLockWaitOwner) else { throw VaultError("\(name) stayed busy: nothing was changed (try again)") }
    return l
}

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
    do { res = try request(paths, req, timeout: 900, cancellable: true) } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": false, "status": "locked", "reason": lockedHint(paths)])) } else { eprint("mcomp-vault: \(lockedHint(paths))") }
        return Exit.locked
    } catch let e as VaultError where e.code == Exit.unconfirmed {
        // Sent, and no answer: whether its vendor was asked isn't known here.
        let why = "the vault didn't say what became of \(name): a mint whose vendor was asked goes on to its end. Wait for it with `metacomputer secrets settle`, then look in `metacomputer secrets mint --rules`"
        if a.has("json") { oprint(jsonLine(["ok": false, "status": "unconfirmed", "name": name, "reason": why])) } else { eprint("mcomp-vault: \(why)") }
        return Exit.unconfirmed
    }
    printMintResult(res, json: a.has("json"))
    return exitFor(res)
}

func printMintResult(_ res: [String: Any], json: Bool) {
    let keys = ["ok", "status", "name", "id_name", "kind", "target", "key_id", "fingerprint", "chars", "expires", "rotate_by", "dests",
                "rotated", "asked", "rule", "mint_id", "note", "reason", "old_key_active", "owner_only"]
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
            eprint(clean("  \(x["name"] ?? "?"): " + ((x["ok"] as? Bool) == true ? "has it" : (x["may_hold"] == nil ? "failed" : "may have it") + ": \(x["reason"] ?? "?")"), max: 500))
        }
    }
    eprint(clean("mcomp-vault: \(name): \(res["reason"] ?? res["note"] ?? "no answer")", max: 1200))
}

/// `mint-retry NS/NAME [--json]`: what an earlier mint didn't finish (its destinations, a rotation's old key), allowed
/// like a mint. When no rule covers it any more, at the owner's own terminal, the passphrase lets the owner finish it.
func cmdMintRetry(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "mint-retry")
    guard a.positional.count == 1, validCaptureName(a.positional[0]) else { throw usageError("usage: mint-retry NS/NAME [--json]") }
    let name = a.positional[0]
    var res: [String: Any]
    do { res = try request(paths, ["op": "mint_retry", "name": name], timeout: 900) } catch ClientError.locked {
        if a.has("json") { oprint(jsonLine(["ok": false, "status": "locked", "reason": lockedHint(paths)])) } else { eprint("mcomp-vault: \(lockedHint(paths))") }
        return Exit.locked
    }
    if res["owner_only"] as? Bool == true && atUserTerminal() {
        oprint(clean("\(res["reason"] ?? "")", max: 600))
        oprint("You can finish it here: your vault passphrase confirms it.")
        installPromptSignalHandlers()
        let (key, _) = try unlockKey(paths)
        defer { key.wipeKey() }
        let lock = try ownerMintLock(paths, name)
        defer { _ = lock }
        let p = try loadPayload(paths, key)
        guard let e = p.minted?[name] else { throw VaultError("nothing was minted as \(name)") }
        guard e.stateKnown == "delivering" || e.old_key_id != nil else { throw VaultError("\(name) has nothing to finish (\(e.stateKnown))") }
        res = mintRetryCore(ownerMintCtx(paths, key), p, name, e, how: "owner")
    }
    if res["ok"] as? Bool == true && res["dests"] == nil {
        if a.has("json") { oprint(jsonLine(res)) } else { oprint(clean("\(name): \(res["note"] ?? "done")", max: 600)) }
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
        oprint(clean("  \(r["id"] ?? "")  \(r["what"] ?? ""), \(whom), until \(r["expires"] ?? "?")", max: maxRuleLine))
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
        let may = m["may_hold"] as? [String] ?? []
        let miss = (m["missing"] as? [String] ?? []).filter { !may.contains($0) }
        if !miss.isEmpty { line += m["state"] as? String == "active" ? "; not in \(miss.joined(separator: ", ")) (mint --rotate)" : "; not yet in \(miss.joined(separator: ", ")) (mint retry)" }
        if !may.isEmpty { line += "; may be in \(may.joined(separator: ", ")): nothing says whether it's stored there" + (m["state"] as? String == "delivering" ? " (mint retry)" : "") }
        if let o = m["old_key_id"] { line += "; old key \(o) still active, in \((m["old_dests"] as? [String] ?? []).joined(separator: ", ")) (mint \(m["state"] as? String == "revoked" ? "revoke" : "retry") deletes it)" }
        if m["state"] as? String == "revoked" {
            line += "; revoked \(m["revoked"] ?? "")" + ((m["dests"] as? [String] ?? []).isEmpty ? "" : ": its destinations still hold the deleted key's value")
        }
        for u in m["unknowns"] as? [[String: Any]] ?? [] {
            line += "; a mint got no usable answer at \(u["at"] ?? "?"): the vendor may hold a key for \(u["target"] ?? "?")"
                + ((u["key_id"] as? String).map { " (id \($0))" } ?? "") + " named \"\(u["vendor_name"] ?? "?")\" where the vendor names keys: look there, then mint resolve"
        }
        oprint(clean(line, max: 1200))
    }
    return Exit.ok
}

/// A line from the terminal with the echo off and the terminal's line editing off too (a canonical line is cut at
/// MAX_CANON, 1024 bytes on macOS, and a long token would be saved cut short): bytes until Return, Delete and Ctrl-U
/// handled here, at most MAX bytes. The caller wipes them.
func readHiddenLong(_ prompt: String, max: Int = 16384) throws -> [UInt8] {
    var old = termios()
    guard tcgetattr(0, &old) == 0 else { throw VaultError("cannot read the terminal settings") }
    var quiet = old
    quiet.c_lflag &= ~tcflag_t(ECHO | ECHONL | ICANON)
    quiet.c_lflag |= tcflag_t(ISIG)
    withUnsafeMutableBytes(of: &quiet.c_cc) { cc in
        cc[Int(VMIN)] = 1
        cc[Int(VTIME)] = 0
    }
    savedTermios = old
    termiosSaved = 1
    guard tcsetattr(0, TCSAFLUSH, &quiet) == 0 else { throw VaultError("cannot set the terminal") }
    defer {
        _ = tcsetattr(0, TCSAFLUSH, &old)
        termiosSaved = 0
        eprint("")
    }
    eprintRaw(prompt)
    var line = [UInt8]()
    var c: UInt8 = 0
    while true {
        let n = read(0, &c, 1)
        if n < 0 && errno == EINTR { continue }
        if n <= 0 { break }
        if c == 0x0A || c == 0x0D { break }
        if c == 0x7F || c == 0x08 { if !line.isEmpty { line[line.count - 1] = 0; line.removeLast() }; continue }
        if c == 0x15 { wipe(&line); line = []; continue }
        line.append(c)
        if line.count > max {
            wipe(&line)
            throw VaultError("that's longer than \(max) bytes")
        }
    }
    c = 0
    return line
}

/// `mint-setup KIND --adapter PATH --python PATH [--setting NAME=VALUE ...] [--template NAME=FILE ...] [--replace
/// [--keep-credential]]` (your own terminal, the passphrase): pin a kind's adapter and its Python (one only root can
/// change), check what it declares, and store the admin credential it asks for (typed hidden) inside the vault.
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
    guard clean(pyGiven, max: 4096) == pyGiven else { throw VaultError("--python \(pyGiven): not a program that runs") }
    // The Python: only root may change it (the program it leads to, and every folder and link on the way), checked before
    // it runs at all; then its installation (its whole tree), from where it says it is. That program is what's kept.
    let (found, whyNot) = mintPython(pyGiven, prefix: nil)
    guard let python = found else { throw VaultError("not set up: \(whyNot ?? pyGiven) (the Command Line Tools' Python is one: xcode-select --install)") }
    var probe = runProcess(python, ["-I", "-S", "-B", "-c", "import sys,json;print(json.dumps({'prefix': sys.prefix, 'v': list(sys.version_info[:2])}))"],
                           env: helperEnv(), stdin: [], timeout: 30, maxStdout: 4096, cwd: "/")
    defer { wipe(&probe.stdout); wipe(&probe.stderr) }
    guard probe.status == 0, let info = parseJSONObject(probe.stdout), let pre = info["prefix"] as? String, let prefix = realPath(pre),
          let v = info["v"] as? [NSNumber], v.count == 2, (v[0].intValue, v[1].intValue) >= (3, 9) else {
        throw VaultError("not set up: \(pyGiven) isn't a Python 3.9 or later that says where it's installed")
    }
    if let w = mintPython(python, prefix: prefix).why { throw VaultError("not set up: \(w) (without --python, the Command Line Tools' Python runs it)") }
    let bytes = try readFileBytes(adapter, max: maxAdapterBytes + 1)
    guard bytes.count <= maxAdapterBytes else { throw VaultError("not set up: the adapter is larger than \(maxAdapterBytes) bytes") }
    var k = MintKind(spec: MintSpec(label: "", target: "", target_pattern: "^$", key_id_pattern: "^$", credential: [], settings: [],
                                    templates: false, expiry: false, id_is_credential: false, max_lifetime_s: nil),
                     adapter: adapter, adapter_sha256: sha256Hex(bytes), python: python, credential: [:], settings: [:], created: isoTime())
    k.prefix = prefix
    // What it makes, as it says itself (the pinned bytes, run the way the vault will run them).
    let desc = runMintAdapter(kind, k, op: "describe", [:], timeout: 30)
    guard desc.outcome == "ok" else { throw VaultError("not set up: the adapter's describe failed: \(desc.words)") }
    let (specs, bad) = parseMintKinds(desc.fields)
    if let b = bad { throw VaultError("not set up: \(b)") }
    guard let spec = specs[kind] else { throw VaultError("not set up: \(adapter) doesn't make \(kind) (it makes \(specs.keys.sorted().joined(separator: ", ")))") }
    k.spec = spec
    for s in a.all("setting") {
        guard let eq = s.firstIndex(of: "=") else { throw usageError("--setting NAME=VALUE") }
        let n = String(s[..<eq]), val = String(s[s.index(after: eq)...])
        guard let f = spec.settings.first(where: { $0.name == n }) else {
            throw usageError("--setting \(n): \(kind) takes \(spec.settings.isEmpty ? "no settings" : spec.settings.map(\.name).joined(separator: ", "))")
        }
        guard matches(val, f.pattern), k.settings[n] == nil else { throw usageError("--setting \(n): \(f.label) (once)") }
        k.settings[n] = val
    }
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
            let chk = runMintAdapter(kind, k, op: "check-template", ["template": obj], timeout: 30)
            guard chk.outcome == "ok" else {
                // The adapter's words about the owner's own file, shown only here, at the owner's terminal.
                let why = (chk.fields["why"] as? String).flatMap { mintIDIsSafe($0, secrets: Array(k.credential.values)) ? clean($0, max: 300) : nil } ?? chk.words
                throw VaultError("--template \(n): \(why)")
            }
            let canon = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
            out[n] = String(decoding: canon, as: UTF8.self)
        }
        k.templates = out
    }
    oprint(clean("Set up \(kind): \(spec.label). Targets: \(spec.target). The adapter \(adapter) (SHA-256 \(String(k.adapter_sha256.prefix(16)))…), run with \(python)"
                 + (k.settings.isEmpty ? "" : "; settings " + k.settings.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " "))
                 + ((k.templates?.keys.sorted()).map { "; templates \($0.joined(separator: ", "))" } ?? "")
                 + ". Your vault passphrase confirms it.", max: 2000))
    let (key, existing) = try unlockKey(paths)
    defer { key.wipeKey() }
    /// Whether what's set up (BEFORE) may be changed as asked: looked at before anything is typed, and again when it's written.
    func mayReplace(_ before: MintKind?) throws {
        if before != nil && !a.has("replace") { throw VaultError("\(kind) is set up already: add --replace to change it (--keep-credential keeps its admin credential)") }
        guard a.has("keep-credential") else { return }
        guard let b = before else { throw VaultError("\(kind) isn't set up yet, so there's no credential to keep") }
        guard Set(b.credential.keys) == Set(spec.credential.map(\.name)) else { throw VaultError("the adapter now asks for other credential fields: set it up without --keep-credential") }
    }
    try mayReplace(existing.mint_kinds?[kind])
    if !a.has("keep-credential") {
        oprint(clean("The admin credential (each part typed hidden; it stays inside the vault and goes only to this adapter):", max: 300))
        for f in spec.credential {
            var v = try readHiddenLong("  \(f.label): ")
            defer { wipe(&v) }
            let s = String(decoding: v, as: UTF8.self).trimmingCharacters(in: .whitespaces)
            guard matches(s, f.pattern) else { throw VaultError("that isn't \(f.label): nothing was saved") }
            k.credential[f.name] = s
        }
    }
    // This setup's generation: the same credential and settings keep it; another starts a new one, and keys made with
    // the earlier one keep its credential and settings (retired) to be deleted with, until none is left. Worked out on the
    // vault as it is when it's written: a key may have been minted while the credential was typed.
    var before: MintKind? = nil
    var live: [String: MintedEntry] = [:]
    try updateVault(paths, key) { p in
        before = p.mint_kinds?[kind]
        try mayReplace(before)
        if a.has("keep-credential"), let b = before { k.credential = b.credential }
        live = (p.minted ?? [:]).filter { $0.value.kind == kind && mintEntryLive($0.value) }
        if let b = before, b.credential == k.credential, b.settings == k.settings {
            k.gen = b.gen
            k.retired = b.retired
        } else {
            k.gen = newMintGen()
            var retired = before?.retired ?? [:]
            if let b = before, let g = b.gen, !live.isEmpty { retired[g] = MintRetired(credential: b.credential, settings: b.settings, retired: isoTime()) }
            let usedGens = Set(live.values.flatMap { e in [e.kind_gen, e.old_kind_gen].compactMap { $0 } + (e.unknowns ?? []).compactMap(\.kind_gen) })
            retired = retired.filter { usedGens.contains($0.key) }
            k.retired = retired.isEmpty ? nil : retired
        }
        k.created = isoTime()
        var m = p.mint_kinds ?? [:]
        m[kind] = k
        p.mint_kinds = m
    }
    if before != nil && k.gen != before?.gen && !live.isEmpty {
        oprint(clean("Keys made with the earlier setup (\(live.keys.sorted().joined(separator: ", "))) keep its credential and settings, inside the vault, to be rotated or revoked with.", max: 800))
    }
    var rec: [String: Any] = ["op": before == nil ? "mint_setup" : "mint_replace", "result": "ok", "kind": kind, "adapter": adapter,
                              "adapter_sha256": k.adapter_sha256, "python": python, "settings": k.settings,
                              "credential_kept": a.has("keep-credential"), "new_generation": k.gen != before?.gen]
    if let t = k.templates { rec["templates"] = t.keys.sorted() }
    audit(paths, rec, macKey: vaultAuditKey(paths, key))
    oprint(clean("Saved \(kind). A mint rule names it: `metacomputer secrets rule add mint --kind \(kind) --targets PATTERN --names NS/PATTERN --to DEST`.", max: 600))
    return Exit.ok
}

/// `mint-remove KIND` (your own terminal, the passphrase): the kind's adapter and admin credential out of the vault, once
/// no key made with it is still live (they could no longer be rotated or revoked).
func cmdMintRemove(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "mint-remove")
    guard a.positional.count == 1, validMintKind(a.positional[0]) else { throw usageError("usage: mint-remove KIND") }
    let kind = a.positional[0]
    try requireTTY("mint remove")
    installPromptSignalHandlers()
    oprint("Remove \(kind): its admin credential leaves the vault, and its rules refuse until you set it up again. Your vault passphrase confirms it.")
    let (key, _) = try unlockKey(paths)
    defer { key.wipeKey() }
    // (Looked at in the write itself: a key may have been minted since the vault was opened.)
    try updateVault(paths, key) { p in
        guard p.mint_kinds?[kind] != nil else { throw VaultError("\(kind) isn't set up") }
        let live = (p.minted ?? [:]).filter { $0.value.kind == kind && mintEntryLive($0.value) }.keys.sorted()
        guard live.isEmpty else {
            throw VaultError("keys made with \(kind) are still live (\(live.joined(separator: ", "))): revoke them first (`metacomputer secrets mint revoke NS/NAME`), or resolve the unknown ones (`mint resolve`), then remove it")
        }
        p.mint_kinds?[kind] = nil
    }
    audit(paths, ["op": "mint_remove", "result": "ok", "kind": kind], macKey: vaultAuditKey(paths, key))
    oprint("Removed \(kind).")
    return Exit.ok
}

/// `mint-revoke NS/NAME` (your own terminal, the passphrase): the key deleted at the vendor (a rotation's old one, and
/// an unknown one whose id is known, too), each with the setup that made it and written down as it's done; the record
/// kept as revoked, with any key the vendor may still hold listed until `mint resolve`, and every destination that still
/// holds a deleted key's value named. It waits for a mint of the name in progress, and never writes over a newer record.
func cmdMintRevoke(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "mint-revoke")
    guard a.positional.count == 1, validCaptureName(a.positional[0]) else { throw usageError("usage: mint-revoke NS/NAME") }
    let name = a.positional[0]
    try requireTTY("mint revoke")
    installPromptSignalHandlers()
    oprint("Revoke \(name): the key is deleted at the vendor. Your vault passphrase confirms it.")
    let (key, _) = try unlockKey(paths)
    defer { key.wipeKey() }
    let lock = try ownerMintLock(paths, name)
    defer { _ = lock }
    let p = try loadPayload(paths, key)
    guard var e = p.minted?[name] else { throw VaultError("nothing was minted as \(name)") }
    guard e.stateKnown != "revoked" || e.old_key_id != nil || (e.unknowns ?? []).contains(where: { $0.key_id != nil }) else {
        throw VaultError("\(name) was revoked already (\(e.revoked ?? "?"))" + (e.hasUnknowns ? "; its unknown keys are cleared with `mint resolve \(name)`" : ""))
    }
    let ctx = ownerMintCtx(paths, key)
    let noKey = e.orphan
    // A key the vendor may hold (a mint cut off before its answer was recorded, another version's record) is written into the
    // list before the state that said so goes: only its deletion here, by its id, or `mint resolve` takes it off.
    let possible = e.possibleKeys(name)
    e.unknowns = possible.isEmpty ? nil : possible
    // (So is what the state said of the destinations that may hold it.)
    let may = e.mayHold
    e.given = may.isEmpty ? nil : may
    var said: [String] = []
    var failedWhy: [String] = []
    var unwritten = false
    /// Writes the entry; one that couldn't be written goes with the next write, or is said at the end.
    func write() {
        let r = e.rev
        unwritten = !ctx.save(name, &e, expect: r)
    }
    /// Deletes one key at the vendor and writes that down at once (CHANGE), so a revoke that stops halfway leaves no
    /// deleted key recorded as one to deliver, and the next one goes on from there.
    func delete(_ keyID: String, target: String, gen: String?, old: String = "", _ change: (inout MintedEntry) -> Void) -> Bool {
        let (gone, w) = mintDeleteKey(ctx, kind: e.kind, target: target, keyID: keyID, gen: gen)
        guard gone == .yes else { failedWhy.append(w); return false }
        said.append(old + w)
        change(&e)
        write()
        return true
    }
    func revoked(_ x: inout MintedEntry) {
        x.state = "revoked"
        x.isNew()
        x.revoked = isoTime()
        x.value = nil
        x.previous = nil
    }
    if let kid = e.key_id, e.stateKnown != "revoked" { _ = delete(kid, target: e.target, gen: e.kind_gen, revoked) }
    var heldOld: [String] = []
    if let kid = e.old_key_id {
        let held = e.old_dests ?? []
        if delete(kid, target: e.old_target ?? e.target, gen: e.old_kind_gen, old: "the old ", { x in
            x.old_key_id = nil
            x.old_target = nil
            x.old_kind_gen = nil
            x.old_dests = nil
            x.previous = nil
        }) { heldOld = held }
    }
    for u in possible {
        guard let kid = u.key_id else { continue }
        _ = delete(kid, target: u.target, gen: u.kind_gen) { x in
            let left = (x.unknowns ?? []).filter { !($0.key_id == kid && $0.target == u.target) }
            x.unknowns = left.isEmpty ? nil : left
            // The last one a record with no key of its own spoke of: its state goes in the same write, or it would speak of another.
            if noKey && left.isEmpty { revoked(&x) }
        }
    }
    if failedWhy.isEmpty && noKey && e.stateKnown != "revoked" {
        for u in possible where u.key_id == nil {
            said.append("its mint got no usable answer, so the vault has no key id: look at the vendor for a key for \(u.target) made at \(u.at) (named \"\(u.vendor_name)\" where the vendor names keys)")
        }
        revoked(&e)
        write()
    }
    if unwritten { failedWhy.append("the vault's record couldn't be written (or changed meanwhile)") }
    // Who holds a deleted key's value: the current key's destinations, once it's deleted, and those the old one was still in.
    var holders = e.stateKnown == "revoked" ? e.dests + (e.reached ?? [:]).keys.sorted() : []
    holders += heldOld.filter { !holders.contains($0) && !e.dests.contains($0) }
    let maybe = e.stateKnown == "revoked" ? may.filter { !holders.contains($0) } : []
    audit(paths, ["op": "mint_revoke", "result": failedWhy.isEmpty ? "ok" : "error", "name": name, "kind": e.kind, "target": e.target,
                  "key_id": e.key_id ?? "", "holders": holders, "may_hold": maybe, "failed": failedWhy], macKey: vaultAuditKey(paths, key))
    let parts = [name] + (e.id_name.map { [$0] } ?? [])
    if failedWhy.isEmpty {
        oprint(clean("Revoked \(name): \(said.joined(separator: "; ")).", max: 1500))
    } else {
        eprint(clean("mcomp-vault: revoke of \(name) didn't finish: \(failedWhy.joined(separator: "; "))."
                     + (said.isEmpty ? "" : " Done so far: \(said.joined(separator: "; ")).") + " Run it again.", max: 1500))
    }
    if !holders.isEmpty {
        oprint(clean("These destinations still hold \(parts.joined(separator: " and ")) from a key that's deleted now, which no longer works: \(holders.joined(separator: ", ")). "
                     + "Remove it from each with that store's own command (its value is dead, but a program reading it will fail)"
                     + (failedWhy.isEmpty ? ", or mint a new one into the same name: `metacomputer secrets mint \(e.kind) --for \(e.target) --as \(name)"
                        + (e.id_name.map { " --id-as \($0)" } ?? "") + " --rotate` (a rule with --rotate)." : "."), max: 1500))
    }
    if !maybe.isEmpty {
        oprint(clean("These may hold it too (they got it and didn't say it's stored, or the mint was stopped first): \(maybe.joined(separator: ", ")). Look there for \(parts.joined(separator: " and ")), and remove it if it's that key.", max: 1000))
    }
    if e.hasUnknowns {
        oprint(clean("A mint of \(name) got no usable answer, so the vendor may still hold a key the vault can't name: look there, then `metacomputer secrets mint resolve \(name)`.", max: 600))
    }
    return failedWhy.isEmpty ? Exit.ok : Exit.error
}

/// The command that gives every destination of NAME a new key in place of the one it has.
func mintAnewWords(_ name: String, _ e: MintedEntry) -> String {
    "`metacomputer secrets mint \(e.kind) --for \(e.target) --as \(name)" + (e.id_name.map { " --id-as \($0)" } ?? "") + " --rotate`"
}

/// A rotation that a destination never took (E), given up once the owner says yes: the new key is deleted at the vendor, and OLD is
/// NAME's again. The vault keeps no copy of that key, so it can't send it to a destination that has the new one, or may: those are
/// named, and the record doesn't say that they have the earlier one.
func mintGiveUp(_ ctx: MintCtx, _ name: String, _ start: MintedEntry, _ old: MintedEntry) throws -> Int32 {
    var e = start, back = old
    let has = e.targets.filter { e.dests.contains($0) || e.reached?[$0] != nil }, may = e.mayHold.filter { !has.contains($0) }
    back.dests = old.dests.filter { !has.contains($0) && !may.contains($0) }
    let unsure = old.targets.filter { old.mayHold.contains($0) && !has.contains($0) || old.dests.contains($0) && may.contains($0) }
    back.given = unsure.isEmpty ? nil : unsure
    let was = old.key_id ?? "?"
    oprint(clean("  a rotation that isn't finished: the new key, \(e.key_id ?? "?"), is deleted at the vendor, and the earlier one, \(was), is \(name)'s again"
                 + (back.dests.isEmpty ? "." : " (in \(back.dests.joined(separator: ", ")))."), max: 800))
    let holding = [has.isEmpty ? nil : "\(has.joined(separator: ", ")) has the new one", may.isEmpty ? nil : "\(may.joined(separator: ", ")) may have the new one"].compactMap { $0 }
    if !holding.isEmpty {
        oprint(clean("  \(holding.joined(separator: ", and ")), which won't work any more. Put the earlier one back there yourself (the vault keeps no copy of it), or, "
                     + "once that store works, \(mintAnewWords(name, e)) gives every destination a new key.", max: 1200))
    }
    guard readVisible("Delete the new key and keep the earlier one? Type yes: ") == "yes" else { throw VaultError("not confirmed: nothing was changed") }
    let (gone, said) = mintUndo(ctx, name, &e, old: back)
    let done = gone && (try? ctx.load())?.minted?[name]?.key_id == old.key_id && (try? ctx.load())?.minted?[name]?.hasUnknowns == false
    ctx.record(["op": "mint_resolve", "result": done ? "ok" : "error", "name": name, "kind": e.kind, "target": e.target, "key_id": e.key_id ?? "",
                "holders": has, "may_hold": may, "previous_restored": done, "note": said])
    guard done else { throw VaultError("\(name): \(said)") }
    oprint(clean("Resolved \(name): \(said), and the earlier one, \(was), is \(name)'s again.", max: 800))
    return Exit.ok
}

/// `mint-resolve NS/NAME` (your own terminal, the passphrase): after you've looked at the vendor for the keys a mint that
/// got no usable answer may have made (and deleted any there), the vault forgets them, and the name can be minted again. For a
/// rotation that a destination never took, it's the way back to the earlier key (mintGiveUp).
func cmdMintResolve(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "mint-resolve")
    guard a.positional.count == 1, validCaptureName(a.positional[0]) else { throw usageError("usage: mint-resolve NS/NAME") }
    let name = a.positional[0]
    try requireTTY("mint resolve")
    installPromptSignalHandlers()
    oprint("Resolve \(name): keys that got no usable answer, or a rotation that isn't finished. Your vault passphrase opens the vault.")
    let (key, _) = try unlockKey(paths)
    defer { key.wipeKey() }
    let lock = try ownerMintLock(paths, name)
    defer { _ = lock }
    let p = try loadPayload(paths, key)
    guard let e = p.minted?[name] else { throw VaultError("nothing was minted as \(name)") }
    let unknowns = e.possibleKeys(name)
    let orphanRecord = e.orphan
    if unknowns.isEmpty, e.stateKnown == "delivering", e.old_key_id != nil, let old = e.earlier {
        return try mintGiveUp(ownerMintCtx(paths, key), name, e, old)
    }
    guard !unknowns.isEmpty else { throw VaultError("\(name) has nothing to resolve") }
    for u in unknowns {
        oprint(clean("  a mint at \(u.at) for \(u.target)" + (u.key_id.map { ", key \($0)" } ?? "") + (mintStates.contains(e.state) ? "" : " (a record this version doesn't know)")
                     + ": the vendor may hold a key named \"\(u.vendor_name)\" where it names keys", max: 600))
    }
    // A rotation cut off before the vendor's answer was recorded: the key it would have replaced is put back as it was,
    // with its destinations (it's still live, and they still hold it).
    let restored = orphanRecord ? e.earlier : nil
    if let pe = restored {
        oprint(clean("  the key it was replacing, \(pe.key_id ?? "?") (in \(pe.dests.joined(separator: ", "))), is put back as \(name)'s.", max: 600))
    }
    let answer = readVisible("Have you looked at the vendor and deleted any such key? Type yes: ")
    guard answer == "yes" else { throw VaultError("not confirmed: nothing was changed") }
    var after: MintedEntry? = e
    if orphanRecord {
        after = restored
        if after != nil { after!.unknowns = nil; after!.interrupted = nil; after!.previous = nil }
    } else {
        after!.unknowns = nil
        after!.interrupted = nil
        if !mintStates.contains(after!.state) { after!.state = after!.key_id == nil ? "revoked" : "active" }
    }
    let ctx = ownerMintCtx(paths, key)
    guard ctx.save(name, &after, expect: e.rev) else { throw VaultError("\(name)'s record changed meanwhile: nothing was written (run it again)") }
    audit(paths, ["op": "mint_resolve", "result": "ok", "name": name, "kind": e.kind, "target": e.target, "cleared": unknowns.count,
                  "record_removed": orphanRecord && restored == nil, "previous_restored": restored != nil], macKey: vaultAuditKey(paths, key))
    oprint(restored != nil ? "Resolved \(name): the key it was replacing is \(name)'s again." :
           (orphanRecord ? "Resolved \(name): its record is gone, and the name can be minted again." : "Resolved \(name): the vault no longer lists those keys."))
    return Exit.ok
}

/// `rule add mint --kind KIND --targets PATTERN ... --names NS/PATTERN ... --to DEST ... [--rotate | --allow-unchecked]
/// [--lifetime 90d] [--project DIR] [--expires 90d]`: keys of that kind may be made for those targets and stored under
/// those names into those destinations without asking. Only at your own terminal (never from inside an agent session;
/// the unlock process checks that too), and confirmed like every rule: macOS's Touch ID / password dialog (shown by the
/// unlock process) or the passphrase.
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
        project = realPath(absolutePath(pr)) ?? ""
        if let why = ruleFolderProblem(project) { throw usageError("--project \(pr): \(why)") }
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
        // exactly that; a kind whose keys can't last the default 90 days gets its own longest, shown and confirmed again.
        let exp = Date().addingTimeInterval(TimeInterval(seconds))
        var shown = mintRuleConfirmText(kind: kind, targets: targets, names: names, dests: dests, rotate: rotate, unchecked: unchecked,
                                        lifetime: lifetime ?? defaultMintLifetime, project: project, expires: isoTime(exp))
        oprint(clean("Make a mint rule: " + shown.dropFirst("make a mint rule: ".count) + ". Your vault passphrase confirms it.", max: maxRuleLine))
        let (key, existing) = try unlockKey(paths)
        defer { key.wipeKey() }
        let (rule, why) = buildMintRule(existing, kind: kind, targets: targets, names: names, dests: dests, rotate: rotate, unchecked: unchecked,
                                        lifetime: lifetime, project: project, expires: exp, confirmed: "passphrase")
        guard let rule else { throw VaultError(why ?? "can't make that rule") }
        if rule.confirmText != shown {
            guard lifetime == nil else { throw VaultError("the rule to be stored isn't the one shown; nothing was saved") }
            shown = rule.confirmText
            oprint(clean("\(kind)'s keys can't last 90 days, so its longest instead: " + shown.dropFirst("make a mint rule: ".count) + ".", max: maxRuleLine))
            guard readVisible("Store this rule? Type yes: ") == "yes" else { throw VaultError("not confirmed: nothing was saved") }
        }
        guard rule.confirmText == shown else { throw VaultError("the rule to be stored isn't the one shown; nothing was saved") }
        try updateVault(paths, key) { p in p.rules = (p.rules ?? []).filter { $0.live } + [rule] }
        var rec = rule.record
        rec["op"] = "rule_add"
        rec["result"] = "ok"
        audit(paths, rec, macKey: vaultAuditKey(paths, key))
        oprint(clean("Rule \(rule.id): \(rule.what), \(project.isEmpty ? "for any program that asks" : "for agent sessions in \(tildePath(project))"), until \(rule.expires).", max: maxRuleLine))
        return Exit.ok
    }
    var req: [String: Any] = ["op": "rule_add", "use": "mint", "mint_kind": kind, "targets": targets, "names": names, "dests": dests,
                              "rotate": rotate, "unchecked": unchecked, "for_s": seconds, "project": project]
    if let l = lifetime { req["lifetime_s"] = l }
    let res = try requestRule(paths, req)
    if res["ok"] as? Bool == true {
        oprint(clean("Rule \(res["id"] ?? "?"): \(res["what"] ?? ""), \(project.isEmpty ? "for any program that asks" : "for agent sessions in \(tildePath(project))"), until \(res["expires"] ?? "?").", max: maxRuleLine))
        return Exit.ok
    }
    eprint(clean("mcomp-vault: no rule made: \(res["reason"] as? String ?? "no answer")", max: 600))
    return exitFor(res)
}

/// Whether the program at the other end of a request is at the owner's own terminal: the foreground of a terminal, with
/// no agent session above it, and not one itself. The unlock process checks this before it asks macOS about a capture or
/// mint rule, as the command line itself does (requireTTY): an agent's script reaching the socket directly is refused
/// before any dialog, and so is an agent that opens the socket itself (agentAbove looks only above the pid it's given).
func ownerTerminalPeer(_ pid: pid_t) -> Bool {
    guard inTerminalForeground(pid) else { return false }
    #if MCOMP_VAULT_TESTING
    if ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_IGNORE_AGENT"] == "1" { return true }
    #endif
    guard let e = procEntry(pid), agentKind(pid, e) == nil else { return false }
    return agentAbove(pid) == false
}
