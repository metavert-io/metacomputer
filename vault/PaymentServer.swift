// mcomp-vault: purchases, served by the unlock process (Payments.swift; SECURITY.md, "Paying for things").
//
// `pay` starts one: the merchant's published agent rules (a ban, or rules it can't read whole for an agent card, stops it,
// and the agent hands payment to the user), the total the page shows (read in the tab on the merchant's site from a shown
// element, right after its label, reduced to an amount and a currency), the card's caps (what it has spent in each
// period, plus the purchases still open), then the user's approval (Touch ID or the typed name, for this purchase only)
// unless the card is an agent card. The approval names every site that will get a card part (the shop, and any payment
// form's frame) and binds them. Then, for a few minutes, the card's parts go one at a time into the tab on that same site,
// each part at most once: the total is read again, the tab checked, the purchase counted in the spending record (before
// any part leaves the vault, never undone), then the part is typed (the fill account's secret-fill in page mode, held to
// the shop as the tab's own site; the desktop account's human-mode script in Firefox). Every step is in the audit log,
// never a part's value. Approval gates disclosure, not the charge: once a reusable card reaches a site, that site can
// charge it again (SECURITY.md).
import Darwin
import Foundation

func newAckID() -> String { randomBytes(8).map { String(format: "%02x", $0) }.joined() }

/// An approved purchase: in this process's memory only, gone when it ends, expires or the vault locks.
final class Purchase {
    let key: String                 // the capability the requester gives back (32 hex digits); never recorded
    let id: String                  // what's shown and recorded: the first 8 hex digits of the key's SHA-256
    let name: String
    let cardID: String
    let gen: String                 // the card's generation at approval: a new value or policy ends the purchase
    let label: String
    let vm: String
    let origin: String
    let frameOrigins: [String]
    let human: Bool
    let profile: String?
    let browserPID: Int?
    let windowID: Int?
    let money: Money?
    let approval: String
    let requestID: String?
    let claudePID: pid_t?           // whom it's bound to: the agent session that started it,
    let claudeStart: Double?
    let agentName: String?
    let hostPID: pid_t?             // or the shared agent process it came from (Codex's app server, an OpenClaw or Hermes
                                    // Agent gateway); with neither it can't be resumed (ownPurchase)
    let hostStart: Double?
    let route: String               // card, or the rail's route (its manifest's): what the audit log and spending record say
    let singleUse: Bool
    var totalSelector: String?      // where the page shows the total (page mode), read again before each part
    var totalLabel = "Total"        // the words right before it
    let created = Date()
    let expires: Moment
    var filled: [String] = []
    var tries: [String: Int] = [:]
    var counted = false             // in the spending record: from before the first part left the vault
    var masks: [String: Any] = [:]  // what the hub masks while it's open (shapes and a fingerprint, never a value)
    var ackID = newAckID()          // what the hub says it has seen (hubAckProblem): a new one for each fill's masks
    var maskUntil = Moment.distantPast  // the hub masks it until then even after it ends: each fill and a settle margin after
    var reservation: String?        // a completion's own reservation id (settled afterwards): what settles it, and nothing else

    init(name: String, s: Secret, vm: String, origin: String, frameOrigins: [String], human: Bool, profile: String?,
         browserPID: Int?, windowID: Int?, money: Money?, approval: String, requestID: String?, who: Requester, route: String, expires: Moment) {
        key = randomBytes(16).map { String(format: "%02x", $0) }.joined()
        id = String(sha256Hex(Array(key.utf8)).prefix(8))
        self.name = name
        self.cardID = s.id ?? name
        self.gen = secretGen(s)
        self.label = s.card_label ?? name
        self.vm = vm
        self.origin = origin
        self.frameOrigins = frameOrigins
        self.human = human
        self.profile = profile
        self.browserPID = browserPID
        self.windowID = windowID
        self.money = money
        self.approval = approval
        self.requestID = requestID
        self.claudePID = who.claudePID
        self.claudeStart = who.claudeStart
        self.agentName = who.agent
        self.hostPID = who.claudePID == nil ? who.hostPID : nil
        self.hostStart = who.claudePID == nil ? who.hostStart : nil
        self.route = route
        self.singleUse = s.single_use == true
        self.expires = expires
    }

    var total: String { money.map { formatMoney($0.minor, $0.currency) } ?? "unknown" }
}

/// What authorizing a purchase decided.
struct PurchaseAuth {
    let ok: Bool
    let how: String
    let requestID: String?
    let why: String
}

/// The most entries the spending record keeps within the longest period a cap can have; past it, purchases are refused
/// (nothing that still counts is ever dropped).
func ledgerLimit() -> Int {
    #if MCOMP_VAULT_TESTING
    if let s = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_LEDGER_MAX"], let n = Int(s), n > 0 { return n }
    #endif
    return 20000
}

/// A purchase's key, as a requester gives it back: 32 hex digits.
func validPurchaseKey(_ s: String) -> Bool { matches(s, "^[0-9a-f]{32}$") }

extension UnlockServer {
    // MARK: results

    /// Like finish(): the answer for the client and one audit record (op, result, the card's label, never a value), a line
    /// on the unlock terminal, the sinks flushed. `event`: the record's audit event where the op and the result don't say it
    /// (a rail's checkout that has ended is recorded as `pay`, like a purchase that has started).
    func payFinish(_ op: String, _ fields: [String: Any], _ res: [String: Any], _ who: Requester, approval: String,
                   requestID: String? = nil, event: String? = nil) -> [String: Any] {
        var out = fields
        for k in ["ok", "status", "reason", "route"] { if let v = res[k] { out[k] = v } }
        if let id = requestID { out["request_id"] = id }
        let left = requesterFD >= 0 && requesterGone()
        if left && out["status"] as? String != "ok" {
            out["ok"] = false
            out["status"] = "cancelled"
            out["reason"] = requesterLeftReason
        }
        if out["ok"] == nil { out["ok"] = false }
        out = (cleanAll(out) as? [String: Any]) ?? fields
        let status = out["status"] as? String ?? "error"
        var rec = out
        rec["ok"] = nil
        rec["status"] = nil
        rec["handoff"] = nil
        if left { rec["requester_left"] = true }
        rec["op"] = op
        rec["result"] = status
        rec["approval"] = approval
        rec["requester"] = who.record
        if let event {
            rec["event"] = event
        } else if status == "ok" {
            rec["event"] = op == "pay_fill" ? "payment.fill" : railSuccessEvent(op)
        } else if status == "denied" || status == "locked" {
            rec["event"] = "payment.denied"
        }
        record(rec)
        var line = "          -> \(status)"
        if let o = out["origin"] as? String { line += ": \(o)" }
        if let t = out["total"] as? String { line += ", \(t)" }
        if let r = out["reason"] as? String { line += " (\(r))" }
        say(line)
        flushSinks(force: true)
        return out
    }

    // MARK: caps and the spending record

    /// Entries the spending record holds within the longest period a cap can have.
    func ledgerCount(_ p: Payload) -> Int {
        let since = Date().timeIntervalSince1970 - Double(maxCapPeriod)
        return (p.spend ?? []).filter { $0.t >= since }.count
    }

    /// Why a purchase of `money` at `origin` is over one of the card's caps (counting what it spent in each period and
    /// the purchases still open), or nil.
    func capsProblem(_ s: Secret, _ p: Payload, name: String, origin: String, money: Money?, excluding: String? = nil) -> String? {
        if ledgerCount(p) + purchases.values.filter({ !$0.counted && $0.key != excluding }).count >= ledgerLimit() {
            return "the spending record is full (\(ledgerLimit()) purchases within a year): no purchase is allowed until older ones age out"
        }
        if let why = pendingSpendProblem(s, name: name, p) { return why }
        guard let caps = s.caps, !caps.isEmpty else { return nil }
        let label = s.card_label ?? name
        guard let m = money else { return "the total couldn't be read, and \(label) has caps" }
        guard m.currency == caps.currency else {
            return "the total is in \(m.currency ?? "no currency the page shows"), and \(label)'s caps are in \(caps.currency): they can't be checked"
        }
        if let pp = caps.per_purchase, m.minor > pp {
            return "\(formatMoney(m.minor, m.currency)) is over \(label)'s cap of \(formatMoney(pp, caps.currency)) a purchase"
        }
        let now = Date().timeIntervalSince1970
        let id = s.id ?? name
        func used(_ period: Int, _ site: String?) -> Int {
            let past = (p.spend ?? []).filter { $0.card == id && $0.currency == caps.currency && $0.t >= now - Double(period) && (site == nil || $0.origin == site) }
                .reduce(0) { $0 + $1.amount }
            let open = purchases.values.filter { $0.cardID == id && !$0.counted && $0.key != excluding && $0.money?.currency == caps.currency && (site == nil || $0.origin == site) }
                .reduce(0) { $0 + ($1.money?.minor ?? 0) }
            return past + open
        }
        // Spending this vault knows of but the caps can't count, in another currency than theirs: they can't be checked
        // until it's older than they look back.
        if let odd = caps.uncounted(p.spend ?? [], card: id, at: origin, now: now).first?.entry {
            return "\(label) has spending \(odd.currency == "-" ? "with no currency" : "in \(odd.currency)") its caps (in \(caps.currency)) can't count: "
                + "no purchase until it ages out of the caps' period"
        }
        if let per = caps.per_period, let ps = caps.period_s {
            let u = used(ps, nil)
            if u + m.minor > per {
                return "\(formatMoney(m.minor, m.currency)) would take \(label) over its cap of \(formatMoney(per, caps.currency)) per \(periodWords(ps)) (\(formatMoney(u, caps.currency)) used or held by open purchases)"
            }
        }
        for mc in caps.merchants ?? [] where mc.origin == origin {
            let u = used(mc.period_s, origin)
            if u + m.minor > mc.amount {
                return "\(formatMoney(m.minor, m.currency)) would take \(label) over its cap of \(formatMoney(mc.amount, caps.currency)) per \(periodWords(mc.period_s)) at \(origin) (\(formatMoney(u, caps.currency)) used or held)"
            }
        }
        return nil
    }

    /// The purchase goes in the spending record before any part of the card leaves the vault, and stays there: a fill that
    /// fails afterwards may still have handed a part over. A single-use card is spent from then on. nil when it's recorded
    /// (or was already); otherwise why not, and nothing may be sent. Only entries older than the longest period a cap can
    /// have are dropped.
    /// `entryNow` finds the entry the purchase is held to as the vault has it now, when that isn't the secret of its name
    /// (accountEntry's defaults: reserveAccountCompletion); nil from it refuses.
    func reserveSpend(_ pu: Purchase, tag: String? = nil, entryNow: ((Payload) -> Secret?)? = nil) -> String? {
        // Nothing is counted (and so nothing signed or sent) once the vault is locking: a lock answered while an earlier
        // step ran (Server.swift lockDuringStep) ends the purchase here.
        if let why = lockingProblem() { return why }
        // The card (or shop entry) and its policy as they are now, read under the vault's lock with the reservation: a
        // policy changed since the approval, a single-use card spent meanwhile, or caps it would now exceed refuse here.
        func stillAuthorized(_ p: Payload) -> String? {
            guard let s = entryNow.map({ $0(p) }) ?? p.secrets[pu.name], (s.id ?? pu.name) == pu.cardID, secretGen(s) == pu.gen else {
                return "\(pu.name) or its policy changed after the purchase was approved: nothing was sent; start another"
            }
            if !pu.counted, pu.singleUse, s.spent == true { return "\(pu.name) is a single-use card and was spent meanwhile" }
            if !pu.counted, let why = capsProblem(s, p, name: pu.name, origin: pu.origin, money: pu.money, excluding: pu.key) { return why + "; nothing was sent" }
            return nil
        }
        if pu.counted {
            guard let p = try? load() else { return "cannot read the vault; nothing was sent" }
            return stillAuthorized(p)
        }
        let now = Date().timeIntervalSince1970
        var refused: String?
        do {
            try updateVault(paths, key) { p in
                if let why = stillAuthorized(p) { refused = why; throw VaultError(why) }
                var l = (p.spend ?? []).filter { $0.t >= now - Double(maxCapPeriod) }
                guard l.count < ledgerLimit() else { throw VaultError("the spending record is full (\(ledgerLimit()) purchases within a year)") }
                l.append(SpendEntry(card: pu.cardID, origin: pu.origin, amount: pu.money?.minor ?? 0, currency: pu.money?.currency ?? "-", t: now,
                                    purchase: tag ?? pu.id))
                // A Shop completion is settled only once what Shop charged is known and recorded: until then its entry
                // buys nothing, and that holds across a lock or a restart (it's in the vault, sealed, from now on).
                if pu.route == "shop" {
                    // Its own id, fresh and sealed with it: only a settlement naming exactly this reservation ends it.
                    let rid = "res:" + randomBytes(16).map { String(format: "%02x", $0) }.joined()
                    pu.reservation = rid
                    p.unresolved = (p.unresolved ?? []) + [UnresolvedSpend(card: pu.cardID, origin: pu.origin, purchase: rid,
                                                                           amount: pu.money?.minor ?? 0, currency: pu.money?.currency ?? "-", t: now)]
                    if p.spend_key == nil { p.spend_key = Data(randomBytes(32)).base64EncodedString() }
                }
                p.spend = l
                if pu.singleUse, let s = p.secrets[pu.name], (s.id ?? pu.name) == pu.cardID { p.secrets[pu.name]?.spent = true }
            }
        } catch let e as VaultError {
            return refused ?? "the purchase couldn't be recorded (\(e.message)); nothing was sent"
        } catch {
            return "the purchase couldn't be recorded in the vault; nothing was sent"
        }
        pu.counted = true
        return nil
    }

    /// Spending found after the fact (Shop charged more than approved, or in another currency): recorded too, so the caps
    /// count it. `unaccounted` marks spending the caps' currency can't count (it then blocks the caps' period). nil when
    /// recorded, else why not (it's said, not hidden).
    var pendingSpendPath: String { paths.dir + "/spend-pending.jsonl" }

    /// The MAC on a pending record: HMAC-SHA256 under the vault's spend_key over the record with an empty mac, its keys sorted.
    func pendingMAC(_ r: PendingSpendRecord, key k: [UInt8]) -> String {
        var c = r
        c.mac = ""
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return hmacSHA256Hex(key: k, data: Array((try? enc.encode(c)) ?? Data()))
    }

    /// spend-pending.jsonl as the vault reads it, against the vault's own state: records that settle an unresolved
    /// completion (their MAC checks out under spend_key, and they fit it: the same card, each extra positive and at most
    /// 1e9, a currency code, times from that completion to now), and every other line, which counts as damaged. A record
    /// whose completion is settled already is dropped quietly (it changes nothing). nil file: (nothing, nothing).
    func pendingJournal(_ p: Payload) -> ([PendingSpendRecord], [String]) {
        guard fileExists(pendingSpendPath) else { return ([], []) }
        guard let b = try? readFileBytes(pendingSpendPath, max: 1 << 20) else { return ([], ["(the file can't be read)"]) }
        let k = p.spend_key.flatMap { Data(base64Encoded: $0) }.map { Array($0) }
        let now = Date().timeIntervalSince1970
        var good: [PendingSpendRecord] = [], bad: [String] = []
        for l in String(decoding: b, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: true) {
            guard let r = try? JSONDecoder().decode(PendingSpendRecord.self, from: Data(l.utf8)), let key = k, r.v == 1,
                  r.mac.count == 64, constantTimeEqual(r.mac, pendingMAC(r, key: key)) else { bad.append(String(l.prefix(200))); continue }
            guard let m = (p.unresolved ?? []).first(where: { $0.purchase == r.purchase }) else { continue }      // settled already
            let inTime = { (t: Double) in t >= m.t - 60 && t <= now + 300 }
            guard m.card == r.card, inTime(r.t), r.extras.count <= 4, r.extras.allSatisfy({ e in
                e.card == r.card && e.amount > 0 && e.amount <= 1_000_000_000 && matches(e.currency, "^[A-Z]{3}(/[A-Z]{3}){0,3}$")
                    && e.purchase.hasPrefix(r.purchase) && inTime(e.t) }) else { bad.append(String(l.prefix(200))); continue }
            good.append(r)
        }
        return (good, bad)
    }

    /// Settles a Shop completion: what it charged beyond its reservation (extras, each positive; none when it charged what
    /// was approved, or nobody can tell) goes in the spending record and its unresolved marker goes, in one write. When the
    /// vault can't be written, the outcome is kept, MAC'd, in memory and in spend-pending.jsonl for the next purchase or
    /// unlock to record; the marker, sealed in the vault since the reservation, keeps the entry blocked meanwhile, across a
    /// lock or a restart. nil when recorded, else what to tell the user.
    /// Once per reservation: the extras go in only in the write that ends its marker, so an outcome that arrives after the
    /// user settled it by hand (spend-resolve), or the other way round, adds nothing more.
    func settleCompletion(_ pu: Purchase, extras: [SpendEntry]) -> String? {
        guard let tag = pu.reservation else { return nil }
        let now = Date().timeIntervalSince1970
        do {
            try updateVault(paths, key) { p in
                guard (p.unresolved ?? []).contains(where: { $0.purchase == tag }) else { return }      // settled already
                p.unresolved = (p.unresolved ?? []).filter { $0.purchase != tag }
                p.spend = (p.spend ?? []).filter { $0.t >= now - Double(maxCapPeriod) } + extras
            }
            return nil
        } catch {}
        var rec = PendingSpendRecord(v: 1, purchase: tag, card: pu.cardID, extras: extras, t: now, mac: "")
        if let p = try? load(), let k = p.spend_key.flatMap({ Data(base64Encoded: $0) }) { rec.mac = pendingMAC(rec, key: Array(k)) }
        pendingSettle.append(rec)
        var kept = false
        if !rec.mac.isEmpty, let line = try? JSONEncoder().encode(rec) {
            let fd = open(pendingSpendPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0o600)
            if fd >= 0 { kept = writeAll(fd, Array(line) + [0x0A]) && fsync(fd) == 0; close(fd) }
        }
        say("          WARNING: what Shop charged couldn't be recorded in the vault yet" + (kept ? " (kept in spend-pending.jsonl)" : "") + ": \(pu.label) buys nothing until it is")
        return "couldn't be recorded in the vault yet, so \(pu.label)'s purchases are refused until it is (the vault retries with every purchase and unlock; `\(UnlockServer.accountResolveCommand(entryID: pu.cardID, name: pu.name))` in your own terminal settles it by hand)"
    }

    /// Records what's waiting (this process's settlements, and verified records in spend-pending.jsonl), once each; the file
    /// keeps only lines the vault couldn't verify, which block every purchase until the user checks them
    /// (`spend-resolve --discard-pending`), and are reported when first seen.
    func reconcilePendingSpend() {
        guard let p = try? load() else { return }
        let (good, bad) = pendingJournal(p)
        let open = Set((p.unresolved ?? []).map { $0.purchase })
        var apply: [PendingSpendRecord] = []
        for r in pendingSettle + good where open.contains(r.purchase) && !apply.contains(where: { $0.purchase == r.purchase }) { apply.append(r) }
        if !apply.isEmpty {
            let now = Date().timeIntervalSince1970
            do {
                try updateVault(paths, key) { q in
                    for r in apply where (q.unresolved ?? []).contains(where: { $0.purchase == r.purchase }) {
                        q.unresolved = (q.unresolved ?? []).filter { $0.purchase != r.purchase }
                        q.spend = (q.spend ?? []).filter { $0.t >= now - Double(maxCapPeriod) } + r.extras
                    }
                }
            } catch { return }
        }
        pendingSettle.removeAll { r in apply.contains { $0.purchase == r.purchase } || !open.contains(r.purchase) }
        if bad.isEmpty {
            if fileExists(pendingSpendPath) { unlink(pendingSpendPath) }
        } else {
            let sig = sha256Hex(Array(bad.joined(separator: "\n").utf8))
            if sig != pendingBadSeen {
                pendingBadSeen = sig
                record(["op": "spend_pending", "result": "rejected", "lines": bad.count, "event": "payment.pending_rejected"])
                say("          WARNING: spend-pending.jsonl holds \(bad.count) record(s) the vault can't verify: no purchase until you check (`metacomputer secrets spend-resolve`, your own terminal)")
            }
            let keep = Array((bad.joined(separator: "\n") + "\n").utf8)
            if good.contains(where: { r in apply.contains { $0.purchase == r.purchase } }) { try? writeFileAtomic(pendingSpendPath, keep) }
        }
    }

    /// Why a card or shop entry can't be used now: a completion that isn't settled (sealed in the vault) of its own, or,
    /// for a purchase through the user's own account, any that may have charged that account (accountMarkers: the
    /// defaults', an entry's that's gone); or a spend-pending.jsonl the vault can't verify (it blocks every purchase). nil
    /// when none.
    func pendingSpendProblem(_ s: Secret, name: String, _ p: Payload) -> String? {
        let id = s.id ?? name
        let open = s.kind == "shop" ? UnlockServer.accountMarkers(p, entryID: id) : (p.unresolved ?? []).filter { $0.card == id }
        if let m = open.first(where: { $0.card == id }) ?? open.first {
            let whose = m.card == id ? (s.card_label ?? name) : UnlockServer.accountMarkerOwner(p, m), until = m.card == id ? "it" : (s.card_label ?? name)
            return "a Shop completion with \(whose) (reserved \(formatMoney(m.amount, m.currency))) isn't settled yet (what Shop charged isn't recorded): no purchase with \(until) until it is (the vault retries with every purchase; `\(UnlockServer.accountResolveCommand(p, m))` in your own terminal settles it by hand)"
        }
        if !pendingJournal(p).1.isEmpty {
            return "spend-pending.jsonl holds records the vault can't verify, so no purchase is allowed until you check it (`metacomputer secrets spend-resolve`, your own terminal)"
        }
        return nil
    }

    // MARK: what the hub masks while a purchase is open

    /// Shapes and a fingerprint of a card's parts for the hub (lib/cardmask.py): the security code's length, the postal
    /// code's shape, whether an expiry is in play, and a salted SHA-256 of the name (which confirms a guess, never reveals
    /// it). Never a part itself.
    func maskHints(_ card: CardValue) -> [String: Any] {
        var h: [String: Any] = ["cvc_len": card.cvc.count, "exp": true]
        if let z = card.zip, !z.isEmpty {
            h["zip_shape"] = String(z.map { $0.isNumber ? "9" : ($0.isLetter ? "A" : ($0 == " " ? " " : "-")) })
        }
        // The name's words as the hub's masker reads them (lib/cardmask.py, _WORD): letters, with apostrophes and hyphens
        // inside a word; punctuation and initials' dots between words don't count ("J. Example" is "j example").
        let ns = card.name as NSString
        let words = (try? NSRegularExpression(pattern: "[^\\W\\d_]+(?:['\u{2019}-][^\\W\\d_]+)*"))?
            .matches(in: card.name, range: NSRange(location: 0, length: ns.length)).map { ns.substring(with: $0.range).lowercased() } ?? []
        let norm = words.joined(separator: " ")
        if !norm.isEmpty {
            let salt = randomBytes(16).map { String(format: "%02x", $0) }.joined()
            h["name"] = ["salt": salt, "sha256": sha256Hex(Array((salt + norm).utf8)), "words": norm.split(separator: " ").count]
        }
        return h
    }

    /// The purchases whose card details the hub masks: <vault folder>/purchases-active.json (0600). An open purchase counts
    /// until it expires; any purchase also until its maskUntil: through each fill and a settle margin after it, and after it
    /// ends (endedPurchases), so what a fill made the page show has passed through the hub. Removed when none counts.
    /// At unlock: an earlier unlock's entries (ended or locked since, or a crash) whose window hasn't passed are kept, and
    /// written with every later version of the file until it passes: a new unlock never drops or removes them.
    /// Every entry still in its window, however many; a file that's there but can't be read stops new purchases and is
    /// never rewritten (the hub masks for every shape while it can't read it), rather than lose what it holds.
    func importActivePurchases() {
        let path = paths.dir + "/purchases-active.json"
        guard access(path, F_OK) == 0 else { return }
        guard let b = try? readFileBytes(path, max: 64 << 20), let o = parseJSONObject(b), let list = o["purchases"] as? [Any] else {
            activeFileProblem = "the hub's masking file (purchases-active.json in the vault folder) can't be read, so it isn't "
                + "rewritten and no purchase starts: once no purchase can still be in its window (an hour after the last), remove "
                + "it and unlock again"
            return
        }
        let now = Date().timeIntervalSince1970
        inheritedMasks = list.compactMap { $0 as? [String: Any] }.filter { (($0["until"] as? NSNumber)?.doubleValue ?? 0) > now }   // all of them
    }

    /// Why a new purchase can't start now: the hub's file can't be read, or holds activePurchasesMax purchases still in
    /// their window (none is dropped to make room).
    func activeFileCapacityProblem() -> String? {
        if let why = activeFileProblem { return why }
        let now = Date().timeIntervalSince1970
        let n = inheritedMasks.filter { (($0["until"] as? NSNumber)?.doubleValue ?? 0) > now }.count
            + endedPurchases.filter { $0.maskUntil > Moment() }.count + purchases.values.filter { $0.route == "card" }.count
        guard n < activePurchasesMax else {
            return "the hub's masking file already holds \(n) purchases still in their window (at most \(activePurchasesMax)): "
                + "start this one once the oldest have passed (a minute after their last fill)"
        }
        return nil
    }

    @discardableResult
    func writeActivePurchases() -> Bool {
        if activeFileProblem != nil { return false }           // never over what can't be read
        let path = paths.dir + "/purchases-active.json"
        let now = Moment(), date = Date().timeIntervalSince1970      // (the file's times are dates: the hub is another program)
        endedPurchases.removeAll { $0.maskUntil <= now }
        inheritedMasks.removeAll { (($0["until"] as? NSNumber)?.doubleValue ?? 0) <= date }
        let open = purchases.values.filter { $0.route == "card" && now < max($0.expires, $0.maskUntil) }
        let all = open.map { ($0, max($0.expires, $0.maskUntil)) } + endedPurchases.map { ($0, $0.maskUntil) }
        guard !all.isEmpty || !inheritedMasks.isEmpty else { unlink(path); return true }
        let list: [[String: Any]] = inheritedMasks + all.map { pu, until in
            var d = pu.masks
            d["vm"] = pu.vm
            d["ack"] = pu.ackID
            d["until"] = Int(until.date.timeIntervalSince1970.rounded(.up))
            d["filled"] = pu.filled
            return d
        }
        return (try? writeFileAtomic(path, Array(jsonLine(["v": 1, "purchases": list]).utf8) + [0x0A])) != nil
    }

    // MARK: authorizing

    /// The card's caps, then its policy: an agent card's purchase within its caps doesn't ask (unless this unlock asks
    /// for every use); anything else asks the user, for this one purchase (never a grant or an unattended rule). The
    /// question and the summary that Touch ID's dialog and a passphrase approval sign name every site that gets a part.
    func authorizePurchase(_ s: Secret, _ p: Payload, name: String, origin: String, frames: [String] = [], money: Money?, vm: String,
                           who: Requester, route: String, lines: [String], notes: [String] = [], proposedID: String?) -> PurchaseAuth {
        let label = s.card_label ?? name
        if let why = capsProblem(s, p, name: name, origin: origin, money: money) { return PurchaseAuth(ok: false, how: "-", requestID: nil, why: why) }
        let total = money.map { formatMoney($0.minor, $0.currency) } ?? "unknown"
        let what = s.kind == "shop" ? "through your Shop account (\(label))" : "with \(label) (card \(name))"
        // What Touch ID's dialog, `requests` and a passphrase approval show and sign: every site that gets a part, in
        // full, then what approving means and what's uncertain. If it can't all be shown, nothing is asked.
        var summary = "pay \(total) \(what) at \(origin)" + (frames.isEmpty ? "" : "; card parts also to \(frames.joined(separator: ", "))") + "."
        if route == "card" && s.single_use != true && s.merchant_locked != true {
            summary += " Approves giving the card, not the charge: a reusable card can be charged again by " + (frames.isEmpty ? "this site." : "these sites.")
        }
        for n in notes { summary += " " + n + "." }
        let dialogPrefix = "approve request 00000000, \(scopeWords(.use, name: name)): "
        guard dialogPrefix.count + summary.count <= maxConfirmText, clean(summary, max: maxConfirmText) == summary else {
            return PurchaseAuth(ok: false, how: "-", requestID: nil,
                                why: "the approval can't show every site that would get the card, in full (\(summary.count) characters): use fewer or shorter payment-form sites, a shorter label, or hand payment to the user")
        }
        if s.pay == "agent" && !confirmEach {
            var rec: [String: Any] = ["op": "authorize", "result": "ok", "use": "pay", "name": name, "label": label, "vm": vm, "origin": origin,
                                      "total": total, "approval": "policy:agent", "route": route, "requester": who.record, "event": "payment.authorize"]
            if !frames.isEmpty { rec["frame_origins"] = frames }
            if let c = s.caps, !c.isEmpty { rec["caps"] = c.words }
            record(rec)
            say("          an agent card: allowed by its policy (\(s.caps?.words ?? "no caps"))")
            return PurchaseAuth(ok: true, how: "policy:agent", requestID: nil, why: "")
        }
        let qlines = ["  Pay \(total) \(what) on VM \(vm)?",
                      "  " + (s.kind == "shop" ? "The store" : "Card parts go to") + ": \(origin)" + (frames.isEmpty ? "" : " (the shop), \(frames.joined(separator: ", ")) (payment forms)")]
            + lines + ["  Asked by \(who.describe)."]
        guard qlines.count <= payQuestionLines, qlines.allSatisfy({ $0.count <= 500 }) else {
            return PurchaseAuth(ok: false, how: "-", requestID: nil, why: "the question can't show everything in full: hand payment to the user")
        }
        let o = approve("pay", name, qlines.joined(separator: "\n"), who, vm: vm, site: origin, use: "pay", summary: summary,
                        proposedID: proposedID, singleUse: true)
        return PurchaseAuth(ok: o.yes, how: o.how, requestID: o.requestID, why: o.why)
    }

    // MARK: what a rail's purchase is held to

    /// Which cards may sign a mandate for a checkout whose merchant signature this vault can't verify (a mandate for a
    /// signed checkout, made for a rail): nil when this one may, else why not. No merchant key is known here, so only a
    /// person approves one: an agent card, which nobody would see, refuses (the mandate says it wasn't verified, in its
    /// risk_data). A card limited to other sites refuses, and so does a single-use card (it's for a card form).
    func mandateCardProblem(_ name: String, _ s: Secret, origin: String) -> String? {
        if s.pay == "agent" && !confirmEach {
            return "\(name) is an agent card: it signs AP2 mandates only for a checkout whose merchant signature is verified, which this vault can't do yet. Use a card that asks"
        }
        if !s.origins.isEmpty && !s.origins.contains(origin) {
            return "\(name) pays only at \(s.origins.joined(separator: ", ")), not \(origin)"
        }
        if s.single_use == true { return "\(name) is a single-use card for a card form, not for AP2" }
        return nil
    }

    /// Why a purchase's next step may not start now: the vault is locking (`lock`, a signal, or its unlock's time is up).
    /// A rail asks before each step that decides or runs something (its approval, its reservation, each program it runs)
    /// and right before a purchase's input leaves for that program (its release): nothing of a purchase starts once the
    /// vault is locking. nil while it's unlocked.
    func lockingProblem() -> String? {
        stopping ? "the vault is locking (it was locked, or its unlock ran out): nothing more was done for this purchase; unlock again and start it again" : nil
    }

    /// The end every program a purchase's step runs is held to, at the latest: the unlock's own, an absolute time
    /// (runProcess's deadline, fixed before the program starts: never time left, counted again after the spawn), and
    /// lockingProblem watched on every turn of its wait: nothing a purchase runs outlives the unlock or a lock.
    var lockDeadline: Moment { expires }

    /// A checkout's mandates are signed once: refused when the spending record holds its tag already (the rail's id for
    /// what the checkout is: its merchant, its site, its id), else nil.
    func signedOnceProblem(_ p: Payload, tag: String) -> String? {
        if (p.spend ?? []).contains(where: { $0.purchase == tag }) {
            return "mandates for this checkout were signed already: one checkout, one signature"
        }
        return nil
    }

    /// The entry a purchase through the user's own account is held to (`--kind shop`: its policy and caps): the one
    /// named, which must be of that kind; else the first; else the defaults (every purchase asks, no caps), which are
    /// counted, marked and settled like a stored entry, by their own id (reserveAccountCompletion, settleAccountCompletion,
    /// pendingSpendProblem). ((name, entry), nil) or (nil, the refusal).
    func accountEntry(_ p: Payload, named: String) -> ((name: String, s: Secret)?, String?) {
        if !named.isEmpty {
            guard let x = p.secrets[named], x.kind == "shop" else { return (nil, "\(named) isn't a shop entry (secrets set NAME --kind shop)") }
            return ((named, x), nil)
        }
        if let first = p.secrets.keys.sorted().first(where: { p.secrets[$0]?.kind == "shop" }) {
            return ((first, p.secrets[first]!), nil)
        }
        var s = Secret(kind: "shop", value: "", username: nil, origins: [], approval: "each", created: isoTime(), rotated: nil, last_used: nil, uses: 0,
                       projects: nil, api_host: nil, api_header: nil, api_path_prefix: nil, id: UnlockServer.accountDefaultsID)
        s.card_label = "your Shop account"
        return (("shop", s), nil)
    }

    /// The defaults' own id: what a purchase through the user's own account with no entry stored is counted, marked and
    /// settled under (accountEntry).
    static let accountDefaultsID = "shop-default"
    /// What the defaults are called where their completions are listed and settled.
    static let accountDefaultsOwner = "your Shop account (no shop entry)"

    /// The open completion markers that hold a purchase through the user's own account under `entryID` (a stored entry's
    /// id, or the defaults'): its own; the defaults', whichever entry holds the purchase now (what a completion through
    /// them charged isn't known, and it's the same account); and those of entries no longer stored (removed or replaced
    /// since: the same reason). Another stored entry's markers hold only that entry. The core's decision (pendingSpendProblem,
    /// and so the caps and the reservation of every purchase through that account); a rail only asks.
    static func accountMarkers(_ p: Payload, entryID: String) -> [UnresolvedSpend] {
        let stored = Set(p.secrets.map { $0.value.id ?? $0.key })
        return (p.unresolved ?? []).filter { $0.card == entryID || $0.card == accountDefaultsID || !stored.contains($0.card) }
    }

    /// Whose an open marker is, in words: a stored entry's name, the defaults', or an entry that's gone.
    static func accountMarkerOwner(_ p: Payload, _ m: UnresolvedSpend) -> String {
        if m.card == accountDefaultsID { return accountDefaultsOwner }
        if let n = p.secrets.keys.sorted().first(where: { (p.secrets[$0]?.id ?? $0) == m.card }) { return n }
        return "a shop entry that has been removed"
    }

    /// The exact command that settles one open marker, after the user checked the order: a stored entry's by its name,
    /// the defaults' by `--shop-defaults`, any other (an entry that's gone) by its reservation's own id.
    static func accountResolveCommand(_ p: Payload, _ m: UnresolvedSpend) -> String {
        if let n = p.secrets.keys.sorted().first(where: { (p.secrets[$0]?.id ?? $0) == m.card }) { return accountResolveCommand(entryID: m.card, name: n) }
        return m.card == accountDefaultsID ? accountResolveCommand(entryID: m.card, name: "") : "metacomputer secrets spend-resolve --reservation \(m.purchase)"
    }

    /// The command that settles an entry's own completions (the defaults' by `--shop-defaults`).
    static func accountResolveCommand(entryID: String, name: String) -> String {
        entryID == accountDefaultsID ? "metacomputer secrets spend-resolve --shop-defaults" : "metacomputer secrets spend-resolve \(name)"
    }

    /// What `spend-resolve` settles (the user, at their own terminal, after checking the order), decided here: NAME, a
    /// stored entry's own markers; `--shop-defaults`, the defaults'; `--reservation ID`, that one marker, whoever's it is
    /// (an entry that's gone included). Exactly one of them. (the markers' reservation ids, what to call them, the
    /// currency an extra amount is in) or (nil, nil, nil, why not).
    static func accountMarkerSelection(_ p: Payload, name: String?, defaults: Bool, reservation: String?)
        -> (ids: [String]?, label: String?, currency: String?, why: String?) {
        let open = p.unresolved ?? []
        if let r = reservation {
            guard name == nil, !defaults else { return (nil, nil, nil, "name one of NAME, --shop-defaults or --reservation ID") }
            guard let m = open.first(where: { $0.purchase == r }) else { return ([], r, nil, nil) }
            let s = p.secrets.values.first(where: { ($0.id ?? "") == m.card })
            return ([r], "reservation \(r) (\(accountMarkerOwner(p, m)))", s?.caps?.currency ?? m.currency, nil)
        }
        if defaults {
            guard name == nil else { return (nil, nil, nil, "name one of NAME, --shop-defaults or --reservation ID") }
            let mine = open.filter { $0.card == accountDefaultsID }
            return (mine.map { $0.purchase }, accountDefaultsOwner, mine.first?.currency, nil)
        }
        guard let n = name else { return (nil, nil, nil, "name one of NAME, --shop-defaults or --reservation ID") }
        guard let s = p.secrets[n] else {
            return (nil, nil, nil, "no secret named \(n) (the defaults, with no shop entry, are --shop-defaults; a removed entry's completion is --reservation ID: `spend-resolve` lists them)")
        }
        let mine = open.filter { $0.card == (s.id ?? n) }
        return (mine.map { $0.purchase }, n, s.caps?.currency ?? mine.first?.currency, nil)
    }

    /// A completion through the user's own account is counted before it runs (reserveSpend, under its entry's caps,
    /// with its unresolved marker sealed in the vault), the defaults' too: they hold it while no entry is stored (one
    /// stored meanwhile would hold it to another policy, so the reservation is refused). nil when it may go on.
    func reserveAccountCompletion(_ pu: Purchase, _ s: Secret, tag: String) -> String? {
        guard s.id == UnlockServer.accountDefaultsID else { return reserveSpend(pu, tag: tag) }
        return reserveSpend(pu, tag: tag, entryNow: { [self] p in accountEntry(p, named: "").0?.s.id == UnlockServer.accountDefaultsID ? s : nil })
    }

    /// What a completion's outcome does to the spending record, settled now whatever it is: the reservation stays
    /// counted, anything beyond it is added, and the entry's marker goes; if the vault can't be written, the entry stays
    /// blocked (durably) until it is. A definite outcome only: the completion finished and the answer says plainly what
    /// it charged, or says plainly it failed. A timeout, an answer that can't be read or one that doesn't say what was
    /// charged settles nothing: the entry stays blocked until a definite outcome is recorded or the user settles it
    /// (spend-resolve, after checking the order). The defaults' completions too (by their own id). Adds to the record's
    /// fields and the warning.
    func settleAccountCompletion(_ pu: Purchase, _ s: Secret, name: String, outcome: String, extras: [SpendEntry],
                                 fields: inout [String: Any], warning: inout String?) {
        let definite = ["completed", "completed_with_a_higher_total", "completed_in_another_currency", "failed"].contains(outcome)
        if !definite {
            fields["settled"] = false
            warning = (warning.map { $0 + "; " } ?? "") + "what Shop charged isn't known, so \(s.card_label ?? name) buys nothing until you settle it (`\(UnlockServer.accountResolveCommand(entryID: s.id ?? name, name: name))`, your own terminal, after checking the order in Shop)"
        } else if let nr = settleCompletion(pu, extras: extras) {
            fields["spending_recorded"] = false
            warning = (warning.map { $0 + "; " } ?? "") + "the outcome " + nr
        }
    }

    // MARK: reading the total

    /// The page's total, from the tab on `origin`: in page mode the shown element `selector` names (its rendered text, held
    /// to the shop as the tab's own site); in human mode the browser's text after each place `label` is. (money, why not)
    func readTotal(_ t: GuestTarget, origin: String, human: Bool, selector: String?, label: String, profile: String?, browserPID: Int?,
                   windowID: Int?, currency: String?) -> (Money?, String?) {
        let to = TimeInterval(min(60, remaining()))
        if human {
            let h = runner.humanTotal(t, origins: [origin], label: label, windowID: windowID, timeout: to)
            guard h.origin == origin, let tx = h.texts, let bs = h.befores else { return (nil, h.why ?? "the page isn't on \(origin)") }
            return parsePageTotal(tx, befores: bs, cardCurrency: currency, label: label, cut: h.cut, cuts: h.cuts)
        }
        var rq: [String: Any] = ["mode": "read", "what": "total", "origins": [origin], "top_origins": [origin], "selector": selector ?? "", "field": "text"]
        if let pr = profile { rq["profile"] = pr }
        if let bp = browserPID { rq["browser_pid"] = bp }
        let read: GuestRead
        do { read = try runner.read(t, request: rq, timeout: to) } catch let e as VaultError { return (nil, e.message) } catch {
            return (nil, "reading the page failed")
        }
        guard read.ok, read.origin == origin else { return (nil, read.reason ?? "the tab isn't on \(origin)") }
        guard read.topChecked, read.visible != nil else {
            return (nil, "this VM's fill helper is older than purchases need (it can't hold the tab to the shop or tell a shown total): rebuild the VM")
        }
        guard read.visible == true else { return (nil, "the element --total-selector names isn't shown on the page") }
        return parsePageTotal([read.text], cardCurrency: currency, label: label, cut: read.cut)
    }

    // MARK: pay: start a purchase

    func opPay(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        var fields = echo(req, ["name", "vm", "origin"])
        guard let name = req["name"] as? String, let vm = req["vm"] as? String, let origin = req["origin"] as? String,
              validName(name), validName(vm), canonicalOrigin(origin) == origin else {
            return payFinish("pay", fields, failed("bad request"), who, approval: "-")
        }
        let human = req["human"] as? Bool == true
        let totalSel = req["total_selector"] as? String
        let totalLabel = (req["total_label"] as? String) ?? "Total"
        let frames = (req["frame_origins"] as? [Any] ?? []).compactMap { $0 as? String }
        let profile = req["profile"] as? String
        let browserPID = (req["browser_pid"] as? NSNumber)?.intValue
        let windowID = (req["window_id"] as? NSNumber)?.intValue
        let fills = (req["fills"] as? [Any] ?? []).compactMap { $0 as? [String] }
        guard frames.count <= payFramesMax, Set(frames).count == frames.count, frames.allSatisfy({ canonicalOrigin($0) == $0 && $0 != origin && $0.hasPrefix("https://") }), profile.map(validName) ?? true,
              fills.count <= cardParts.count, fills.allSatisfy({ $0.count == 2 && cardParts.contains($0[0]) && !$0[1].isEmpty && $0[1].count <= 300 }),
              !totalLabel.isEmpty, totalLabel.count <= 40, clean(totalLabel, max: 40) == totalLabel, windowID.map({ $0 > 0 }) ?? true,
              human ? (totalSel == nil && fills.isEmpty && frames.isEmpty && profile == nil && browserPID == nil)
                    : (totalSel.map { !$0.isEmpty && $0.count <= 300 } ?? false) && windowID == nil else {
            return payFinish("pay", fields, failed("bad request"), who, approval: "-")
        }
        if let w = payableLabelProblem(totalLabel) { return payFinish("pay", fields, denied(w), who, approval: "-") }
        reconcilePendingSpend()
        if let long = ([origin] + frames).first(where: { $0.count > payOriginMax }) {
            return payFinish("pay", fields, denied("\(long) is longer than an approval can show in full (\(payOriginMax) characters): hand payment to the user"), who, approval: "-")
        }
        if let why = browserBindingProblem(req, profile: profile, who) { return payFinish("pay", fields, denied(why), who, approval: "-") }
        if let why = activeFileCapacityProblem() { return payFinish("pay", fields, denied(why), who, approval: "-") }
        if who.claudePID == nil && who.hostPID == nil && (human || fills.isEmpty) {
            // Nothing to bind a later part to: such a purchase would be anyone's who learns its key.
            return payFinish("pay", fields, denied("this request doesn't come from an agent session (or an agent's shared process, like Codex's app server), so a purchase it starts can't be resumed: name every part with --fill in this pay call, or run it from the agent's session"), who, approval: "-")
        }
        if human { fields["mode"] = "human" }
        if !frames.isEmpty { fields["frame_origins"] = frames }
        say("\(clockTime())  pay with \(name) at \(origin) on VM \(vm)" + (human ? ", human-mode browser" : "")
            + (frames.isEmpty ? "" : ", card fields in frames from \(frames.joined(separator: ", "))") + ", asked by \(who.describe)")
        let p: Payload
        do { p = try load() } catch let e as VaultError {
            return payFinish("pay", fields, e.code == Exit.locked ? lockedResult(e.message) : failed(e.message), who, approval: "-")
        } catch { return payFinish("pay", fields, failed("cannot read the vault"), who, approval: "-") }
        guard let s = p.secrets[name] else { return payFinish("pay", fields, failed("no card named \(name) (metacomputer secrets list)"), who, approval: "-") }
        guard s.kind == "card", let card = decodeCard(s) else {
            return payFinish("pay", fields, denied("\(name) is a \(s.kind) secret, not a card" + (s.kind == "shop" ? ": purchases through your Shop account go through `metacomputer shop complete`" : "")), who, approval: "-")
        }
        fields["label"] = s.card_label ?? name
        if s.single_use == true && (s.spent == true || purchases.values.contains { $0.cardID == (s.id ?? name) && $0.gen == secretGen(s) }) {
            return payFinish("pay", fields, denied("\(name) is a single-use card and its one purchase has started already"), who, approval: "-")
        }
        if !s.origins.isEmpty && !s.origins.contains(origin) {
            return payFinish("pay", fields, denied("\(name) pays only at \(s.origins.joined(separator: ", ")), not \(origin)"), who, approval: "-")
        }
        let agent = s.pay == "agent" && !confirmEach
        if agent, let bad = frames.first(where: { !(s.allowed_frames ?? []).contains($0) }) {
            return payFinish("pay", fields, denied("\(name) is an agent card and nobody is asked, so it gives card parts to a payment form's site only when you allowed it: \(bad) isn't (metacomputer secrets policy \(name) --allow-frame URL, in your own terminal)"), who, approval: "-")
        }
        if let why = projectProblem(name, s, who) { return payFinish("pay", fields, denied(why), who, approval: "-") }
        for (part, _) in fills.map({ ($0[0], $0[1]) }) where card.part(part) == nil {
            return payFinish("pay", fields, denied("\(name) has no \(cardPartWords[part] ?? part) stored; leave out --fill \(part)"), who, approval: "-")
        }
        guard let t = target(p, vm) else { return payFinish("pay", fields, failed("VM \(vm) isn't bound to the vault (metacomputer secrets bind)"), who, approval: "-") }
        if let why = requiredSinkProblem("pay", fields, who) { return payFinish("pay", fields, denied(why), who, approval: "-") }
        if let problem = runner.listenerProblem(t) {
            return payFinish("pay", fields, problem.denied ? denied(problem.reason) : failed(problem.reason), who, approval: "-")
        }

        // 1. The merchant's own rules for agents, read from this Mac.
        let rules = merchantRules(origin, wba: p.wba)
        fields["rules"] = rules.record
        say("          merchant's agent rules: \(rules.summary)")
        if rules.forbidden {
            fields["handoff"] = "metacomputer handoff --why payment --say \"Please enter the payment details and place the order\""
            return payFinish("pay", fields, denied("\(origin): \(rules.summary). Stop at the review step and hand payment to the user (metacomputer handoff --why payment)"
                                                   + (rules.shopify ? "; or check out through their own Shop account (metacomputer shop)" : "")), who, approval: "-")
        }
        if !rules.known && agent {
            fields["handoff"] = "metacomputer handoff --why payment --say \"Please enter the payment details and place the order\""
            return payFinish("pay", fields, denied("\(origin)'s agent rules: \(rules.summary), and an agent card doesn't ask you: refused. Hand payment to the user"), who, approval: "-")
        }
        if requesterGone() { return payFinish("pay", fields, ["ok": false, "status": "cancelled", "reason": requesterLeftReason], who, approval: "-") }

        // 2. The total, as the page shows it in the tab on that site (the page's own claim).
        let cur = s.caps?.currency
        let (moneyOpt, mwhy) = readTotal(t, origin: origin, human: human, selector: totalSel, label: totalLabel, profile: profile,
                                         browserPID: browserPID, windowID: windowID, currency: cur)
        guard let money = moneyOpt else {
            fields["handoff"] = "metacomputer handoff --why payment --say \"Please check the total and pay\""
            return payFinish("pay", fields, denied("the total couldn't be read: \(mwhy ?? "unclear"). When it's unclear, hand payment to the user"), who, approval: "-")
        }
        let total = formatMoney(money.minor, money.currency)
        fields["total"] = total
        say("          the page says the total is \(total)")

        // 3. Caps and the card's policy (the user's approval, by default).
        var lines = ["  The page says the total is \(total) (after \"\(totalLabel)\"): the page's own claim (check it in the live view, metacomputer view, if unsure)."]
        if s.single_use != true && s.merchant_locked != true {
            lines.append("  This approves giving the card to these sites, not the charge: a reusable card can be charged again by this site, for any amount.")
        }
        lines.append("  Merchant's agent rules: \(rules.summary)." + (s.caps.map { "  Caps: \($0.words)." } ?? ""))
        let auth = authorizePurchase(s, p, name: name, origin: origin, frames: frames, money: money, vm: vm, who: who, route: "card", lines: lines,
                                     notes: rules.known ? [] : ["Store's agent rules: can't tell"], proposedID: req["request_id"] as? String)
        if let c = s.caps, !c.isEmpty { fields["caps"] = c.words }
        guard auth.ok else { return payFinish("pay", fields, denied(auth.why), who, approval: auth.how, requestID: auth.requestID) }
        guard !stopping else {
            return payFinish("pay", fields, lockedResult("the vault locked before the purchase started"), who, approval: auth.how, requestID: auth.requestID)
        }
        // The card and its policy as they are now: a change while it asked (a new value, a tighter policy) ends it here.
        guard let p2 = try? load(), let s2 = p2.secrets[name], (s2.id ?? name) == (s.id ?? name), secretGen(s2) == secretGen(s) else {
            return payFinish("pay", fields, denied("\(name) or its policy changed while it asked: start another purchase"), who, approval: auth.how, requestID: auth.requestID)
        }
        if let why = capsProblem(s2, p2, name: name, origin: origin, money: money) {
            return payFinish("pay", fields, denied(why), who, approval: auth.how, requestID: auth.requestID)
        }
        let pu = Purchase(name: name, s: s2, vm: vm, origin: origin, frameOrigins: frames, human: human, profile: profile, browserPID: browserPID,
                          windowID: windowID, money: money, approval: auth.how, requestID: auth.requestID, who: who, route: "card",
                          expires: min(Moment().addingTimeInterval(TimeInterval(purchaseLifetime())), expires))
        pu.totalSelector = human ? nil : totalSel
        pu.totalLabel = totalLabel
        pu.masks = maskHints(card)
        purchases[pu.key] = pu
        writeActivePurchases()
        fields["purchase"] = pu.id
        fields["approval"] = auth.how
        fields["expires_in_s"] = Int(pu.expires.timeIntervalSinceNow)
        var started = payFinish("pay", fields, ["ok": true, "status": "ok"], who, approval: auth.how, requestID: auth.requestID)
        started["purchase_id"] = pu.key                 // the capability goes to the requester only, never to a record
        guard !fills.isEmpty else { return started }
        // 4. The parts named with --fill, in order, into the tab on that site; it stops at the first that fails.
        var out = started
        var failedPart: [String: Any]? = nil
        for f in fills {
            let r = payPartFill(pu, part: f[0], selector: f[1], who)
            if r["ok"] as? Bool != true {
                failedPart = ["field": f[0], "reason": r["reason"] ?? "it failed"]
                out["ok"] = false
                out["status"] = r["status"] ?? "error"
                out["reason"] = "\(f[0]): \(r["reason"] as? String ?? "it failed")"
                break
            }
        }
        out["filled"] = pu.filled
        if let fp = failedPart { out["failed"] = fp }
        return out
    }

    // MARK: pay --purchase KEY --field PART

    /// Why the page's total is now over the one approved (or can't be read again), or nil.
    func totalRaised(_ pu: Purchase, _ t: GuestTarget) -> String? {
        guard let approved = pu.money else { return nil }
        let (m, why) = readTotal(t, origin: pu.origin, human: pu.human, selector: pu.totalSelector, label: pu.totalLabel, profile: pu.profile,
                                 browserPID: pu.browserPID, windowID: pu.windowID, currency: approved.currency)
        guard let now = m else { return "the total couldn't be read again before this part (\(why ?? "unclear")); nothing was typed" }
        if now.currency != approved.currency || now.minor > approved.minor {
            return "the page's total is now \(formatMoney(now.minor, now.currency)), over the \(pu.total) you approved: nothing was typed. Start another purchase (it asks again)"
        }
        return nil
    }

    /// One part into the tab on the purchase's site: every required audit sink has this part's record, the card and its
    /// policy still the approved ones, the total read again, the tab checked without the value (the shop as the tab's own
    /// site, a frame only from the sites approved), the purchase in the spending record, then the part. Each part once.
    func payPartFill(_ pu: Purchase, part: String, selector: String?, _ who: Requester) -> [String: Any] {
        var fields: [String: Any] = ["purchase": pu.id, "name": pu.name, "label": pu.label, "vm": pu.vm, "field": part]
        if pu.human { fields["mode"] = "human" }
        guard Moment() < pu.expires else { return payFinish("pay_fill", fields, denied("purchase \(pu.id) has expired: start another (it asks again)"), who, approval: pu.approval) }
        guard !pu.filled.contains(part) else {
            return payFinish("pay_fill", fields, denied("\(part) was filled already in this purchase (each part goes in once; start another purchase to fill it again)"), who, approval: pu.approval)
        }
        guard (pu.tries[part] ?? 0) < purchasePartTries else {
            return payFinish("pay_fill", fields, denied("\(part) was tried \(purchasePartTries) times in this purchase: hand payment to the user"), who, approval: pu.approval)
        }
        // The sinks had the purchase's record before it was approved: one may have gone down since. Not counted as a try,
        // since nothing reaches the page. What was filled already comes first: a long reason is cut at its end.
        if let why = requiredSinkProblem("pay_fill", fields, who) {
            let before = pu.filled.isEmpty ? "" : " (filled before: \(pu.filled.joined(separator: ", ")))"
            let open = pu.claudePID == nil && pu.hostPID == nil ? "" : "; the purchase stays open until it expires, so try this part again once that's fixed"
            return payFinish("pay_fill", fields, denied("nothing was typed this time\(before)\(open): \(why)"), who, approval: pu.approval)
        }
        pu.tries[part, default: 0] += 1
        let p: Payload
        do { p = try load() } catch { return payFinish("pay_fill", fields, failed("cannot read the vault"), who, approval: pu.approval) }
        guard let s = p.secrets[pu.name], s.kind == "card", (s.id ?? pu.name) == pu.cardID, secretGen(s) == pu.gen, let card = decodeCard(s) else {
            purchases[pu.key] = nil
            endPurchase(pu, outcome: "card_changed", who)
            return payFinish("pay_fill", fields, denied("the card, or its policy, changed after the purchase was approved: this purchase has ended; start another"), who, approval: pu.approval)
        }
        guard let v = card.part(part) else { return payFinish("pay_fill", fields, denied("\(pu.name) has no \(cardPartWords[part] ?? part) stored"), who, approval: pu.approval) }
        guard let t = target(p, pu.vm) else { return payFinish("pay_fill", fields, failed("VM \(pu.vm) isn't bound to the vault"), who, approval: pu.approval) }
        if let problem = runner.listenerProblem(t) {
            return payFinish("pay_fill", fields, problem.denied ? denied(problem.reason) : failed(problem.reason), who, approval: pu.approval)
        }
        say("\(clockTime())  purchase \(pu.id): \(cardPartWords[part] ?? part) into \(pu.origin) on VM \(pu.vm)" + (selector.map { ", selector '\(promptText($0, max: 80))'" } ?? ", the focused field"))
        // The total again: a page whose total went up since you approved gets nothing more (a lower one is fine).
        if let why = totalRaised(pu, t) {
            return payFinish("pay_fill", fields, denied(why), who, approval: pu.approval)
        }
        // Page mode: the tab itself must be on the shop (top_origins); a payment form's site is allowed only for a frame.
        var base: [String: Any] = pu.human ? ["field": "card", "origins": [pu.origin]]
            : ["field": "text", "origins": [pu.origin] + pu.frameOrigins, "top_origins": [pu.origin]]
        if let pr = pu.profile { base["profile"] = pr }
        if let bp = pu.browserPID { base["browser_pid"] = bp }
        if let w = pu.windowID { base["window_id"] = w }
        if let sel = selector { base["selector"] = sel }
        let to = TimeInterval(min(60, remaining()))
        // A part's bytes go to ssh only while the purchase is still open: checked last, after every slow step on the way
        // (the provider's check of a computer elsewhere included), right before they're written (Guest.ssh's release).
        let release: () -> String? = { [self] in
            if Moment() >= pu.expires { return "purchase \(pu.id) expired before its part was sent: nothing was typed; start another (it asks again)" }
            if stopping { return "the vault locked before the value was sent: nothing was typed" }
            return nil
        }
        func guest(_ rq: [String: Any], _ value: [UInt8]?) -> [String: Any] {
            do {
                let rel = value == nil ? nil : release
                return pu.human ? try runner.human(t, request: rq, value: value, timeout: to, minWithhold: 6, release: rel)
                                : try runner.fill(t, request: rq, value: value, timeout: to, minWithhold: 6, release: rel)
            } catch let e as VaultError { return e.code == Exit.denied ? denied(e.message) : failed(e.message) } catch { return failed("the fill failed") }
        }
        var chk = base
        chk["mode"] = "check"
        let c = guest(chk, nil)
        guard c["ok"] as? Bool == true else { return payFinish("pay_fill", fields, c, who, approval: pu.approval) }
        guard c["origin"] as? String == pu.origin else {
            return payFinish("pay_fill", fields, denied("the tab isn't on \(pu.origin) (the site this purchase was approved for); nothing was typed"), who, approval: pu.approval)
        }
        if !pu.human && c["top_checked"] as? Bool != true {
            return payFinish("pay_fill", fields, denied("this VM's fill helper is older than purchases need (it can't hold the tab to the shop): rebuild the VM; nothing was typed"), who, approval: pu.approval)
        }
        guard !stopping, !requesterGone() else {
            return payFinish("pay_fill", fields, lockedResult("the vault locked (or the request was withdrawn) before the value was sent"), who, approval: pu.approval)
        }
        // The hub's masks cover the whole fill and a settle margin after it, whenever the purchase ends meanwhile: the ack
        // wait, the fill's own time limit and the margin. A new ack id for this window: the hub for that VM must say it
        // has seen it (so its masks are on, for this long) before anything of the card leaves.
        pu.maskUntil = max(pu.maskUntil, Moment().addingTimeInterval(5 + to + TimeInterval(purchaseSettleSeconds)))
        pu.ackID = newAckID()
        guard writeActivePurchases() else {
            return payFinish("pay_fill", fields, denied("the hub's masks for this fill couldn't be written (purchases-active.json in the vault folder): nothing was typed"), who, approval: pu.approval)
        }
        // However this attempt ends (sent, refused, failed), the window then runs a settle margin from that moment.
        defer {
            pu.maskUntil = Moment().addingTimeInterval(TimeInterval(purchaseSettleSeconds))
            writeActivePurchases()
        }
        if let why = hubAckProblem(pu) {
            return payFinish("pay_fill", fields, denied(why), who, approval: pu.approval)
        }
        // The purchase's own time again, right before anything leaves (the checks above take a while).
        guard Moment() < pu.expires else {
            return payFinish("pay_fill", fields, denied("purchase \(pu.id) expired while its page was checked: nothing was typed; start another (it asks again)"), who, approval: pu.approval)
        }
        // Counted before anything leaves the vault, and never undone: a fill that fails may still have handed it over.
        if let why = reserveSpend(pu) {
            return payFinish("pay_fill", fields, denied(why), who, approval: pu.approval)
        }
        var value = Array(v.utf8)
        defer { wipe(&value) }
        var rq = base
        rq["mode"] = "fill"
        var r = guest(rq, value)
        if r["ok"] as? Bool == true && (r["origin"] as? String != pu.origin || (!pu.human && r["top_checked"] as? Bool != true)) {
            r = failed("the VM reported another site than \(pu.origin) after typing; check the page")
        }
        if r["ok"] as? Bool == true { pu.filled.append(part) }
        fields["origin"] = pu.origin
        var res = r
        res["chars"] = nil                       // a card number's length says too much
        var out = payFinish("pay_fill", fields, res, who, approval: pu.approval)
        out["filled"] = pu.filled
        return out
    }

    /// Why a part may not leave yet: the hub for the purchase's VM hasn't said it has seen this purchase, within 5 s. The
    /// hub reads the open purchases fresh for every result; this makes sure it's running and has read this one before the
    /// card can show up in anything it passes on. What it says (hubAckCheck) has to come from the hub: the 0700 ack folder
    /// of this user's, a private file naming the purchase's ack id, a process of this user's that started when it says, and
    /// the hub's lock (RUN_DIR/hub/hub.pid), held now and naming that same process. Another process running as this user
    /// could still forge all of it (SECURITY.md, "Accepted limits"): this is against mistakes and stale state, not that.
    func hubAckProblem(_ pu: Purchase) -> String? {
        let safeVM = String(pu.vm.map { $0.isLetter || $0.isNumber || "._-".contains($0) ? $0 : "_" })
        let dir = paths.dir + "/hub-acks"
        let deadline = Moment().addingTimeInterval(5)
        var why = "no word from it"
        while true {
            guard let w = hubAckCheck(dir: dir, path: dir + "/" + safeVM + ".json", pu) else { return nil }
            why = w
            if Moment() >= deadline || requesterGone() { break }
            usleep(50_000)
        }
        return "the hub for VM \(pu.vm) hasn't confirmed it hides card details for this purchase (\(why); payments need the hub: MCP_HUB=on, and it running): nothing was typed"
    }

    /// nil when the ack for `pu` holds (hubAckProblem), else what's wrong with it.
    func hubAckCheck(dir: String, path: String, _ pu: Purchase) -> String? {
        guard privatePath(dir, folder: true) else { return "its ack folder isn't a private folder of this user's" }
        guard privatePath(path, folder: false), let b = try? readFileBytes(path, max: 64 << 10), let o = parseJSONObject(b) else { return "no word from it" }
        guard o["vm"] as? String == pu.vm, let seen = o["seen"] as? [Any], seen.contains(where: { $0 as? String == pu.ackID }) else {
            return "it hasn't said it has seen this purchase"
        }
        guard let pid = (o["pid"] as? NSNumber)?.int32Value, pid > 1, let st = o["start"] as? [Any], st.count == 2,
              let s0 = (st[0] as? NSNumber)?.uint64Value, let s1 = (st[1] as? NSNumber)?.uint64Value,
              let lock = o["lock"] as? String, lock.hasPrefix("/") else { return "its word doesn't name its process and lock" }
        guard let p = procStartUID(pid), p.uid == getuid(), p.sec == s0, p.usec == s1 else { return "the process it names isn't running (or is another one now)" }
        guard privatePath((lock as NSString).deletingLastPathComponent, folder: true), privatePath(lock, folder: false) else {
            return "its lock isn't a private file of this user's"
        }
        let fd = open(lock, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { return "its lock can't be read" }
        defer { close(fd) }
        if flock(fd, LOCK_SH | LOCK_NB) == 0 {
            _ = flock(fd, LOCK_UN)
            return "nothing holds its lock"
        }
        guard errno == EWOULDBLOCK else { return "its lock can't be checked" }
        var buf = [UInt8](repeating: 0, count: 4096)
        let n = read(fd, &buf, buf.count)
        guard n > 0, let rec = parseJSONObject(Array(buf[0..<n])), (rec["pid"] as? NSNumber)?.int32Value == pid,
              let rs = rec["start"] as? [Any], rs.count == 2, (rs[0] as? NSNumber)?.uint64Value == s0, (rs[1] as? NSNumber)?.uint64Value == s1 else {
            return "the hub's lock names another process"
        }
        return nil
    }

    /// The purchase a requester names by its key, if it's theirs: a purchase started from a Claude Code (or Codex) session
    /// belongs to that session; any other is held by its key alone, which only its requester was given.
    /// The open purchase a request's key names, if the requester is whom it's bound to: the agent session that started
    /// it, or the shared agent process it came from (Codex's app server, an OpenClaw or Hermes Agent gateway: their
    /// conversations aren't told apart). One started outside both can't be resumed (its own pay call filled what it
    /// named); the key still ends it (`ending`).
    func ownPurchase(_ req: [String: Any], _ who: Requester, ending: Bool = false) -> (Purchase?, String?) {
        guard let key = req["purchase"] as? String, validPurchaseKey(key) else { return (nil, "bad request: --purchase takes the purchase_id pay printed (32 hex digits)") }
        guard let pu = purchases[key] else { return (nil, "no such purchase is open (it ended, expired or the vault locked since): start another") }
        if let cp = pu.claudePID {
            guard who.claudePID == cp && abs((who.claudeStart ?? -1) - (pu.claudeStart ?? -2)) < 0.001 else {
                return (nil, "purchase \(pu.id) belongs to another \(pu.agentName ?? "agent") session")
            }
        } else if let hp = pu.hostPID {
            guard who.claudePID == nil, who.hostPID == hp, abs((who.hostStart ?? -1) - (pu.hostStart ?? -2)) < 0.001 else {
                return (nil, "purchase \(pu.id) belongs to another \(pu.agentName ?? "agent process")")
            }
        } else if !ending {
            return (nil, "purchase \(pu.id) was started outside an agent session, so it can't be resumed: only its own pay call fills it (--fill)")
        }
        return (pu, nil)
    }

    func opPayFill(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        var fields = echo(req, ["vm", "field"])
        guard let vm = req["vm"] as? String, validName(vm), let part = req["field"] as? String, cardParts.contains(part),
              (req["selector"] as? String).map({ !$0.isEmpty && $0.count <= 300 }) ?? (req["selector"] == nil) else {
            return payFinish("pay_fill", fields, failed("bad request"), who, approval: "-")
        }
        let (puOpt, why) = ownPurchase(req, who)
        guard let pu = puOpt else { return payFinish("pay_fill", fields, denied(why ?? "no such purchase"), who, approval: "-") }
        fields["purchase"] = pu.id
        fields["name"] = pu.name
        fields["label"] = pu.label
        guard vm == pu.vm else { return payFinish("pay_fill", fields, denied("purchase \(pu.id) is for VM \(pu.vm)"), who, approval: pu.approval) }
        let human = req["human"] as? Bool == true
        guard human == pu.human else {
            return payFinish("pay_fill", fields, denied("purchase \(pu.id) was started for " + (pu.human ? "a human-mode browser: add --human" : "page-mode Chrome: leave out --human")), who, approval: pu.approval)
        }
        if pu.human && req["selector"] != nil {
            return payFinish("pay_fill", fields, failed("bad request: a human-mode fill types into the focused field, without --selector"), who, approval: pu.approval)
        }
        return payPartFill(pu, part: part, selector: req["selector"] as? String, who)
    }

    // MARK: ending one

    /// The purchase ends: its record (the parts it filled, whether it counts against the caps); a single-use card that
    /// gave out any part is deleted from the vault, unless it has a new number by then (one that's unused, or that another
    /// purchase holds).
    @discardableResult
    func endPurchase(_ pu: Purchase, outcome: String, _ who: Requester?) -> [String: Any] {
        purchases[pu.key] = nil
        // A card purchase that tried any part stays masked a settle margin longer (and through any fill's window).
        if pu.route == "card" && (pu.counted || !pu.tries.isEmpty) && !endedPurchases.contains(where: { $0 === pu }) {
            pu.maskUntil = max(pu.maskUntil, Moment().addingTimeInterval(TimeInterval(purchaseSettleSeconds)))
            endedPurchases.append(pu)
        }
        writeActivePurchases()
        var rec: [String: Any] = ["op": "pay_end", "result": "ok", "purchase": pu.id, "name": pu.name, "label": pu.label, "vm": pu.vm,
                                  "origin": pu.origin, "total": pu.total, "outcome": outcome, "filled": pu.filled, "counted": pu.counted,
                                  "route": pu.route, "event": "payment.end"]
        if let w = who { rec["requester"] = w.record }
        if pu.singleUse && pu.counted {
            do {
                var deleted = false
                try updateVault(paths, key) { p in
                    guard let s = p.secrets[pu.name], (s.id ?? pu.name) == pu.cardID, s.spent == true,
                          !purchases.values.contains(where: { $0.cardID == pu.cardID && $0.gen == secretGen(s) }) else { return }
                    p.secrets[pu.name] = nil
                    deleted = true
                }
                if deleted { rec["single_use_deleted"] = true }
            } catch { say("          (couldn't delete the single-use card \(pu.name))") }
        }
        record(rec)
        say("\(clockTime())  purchase \(pu.id) (\(pu.label) at \(pu.origin)) ended: \(outcome)" + (pu.filled.isEmpty ? "" : ", filled \(pu.filled.joined(separator: ", "))")
            + ((rec["single_use_deleted"] as? Bool) == true ? "; the single-use card is deleted" : ""))
        var out = rec
        out["ok"] = true
        out["status"] = "ok"
        out["op"] = nil
        out["event"] = nil
        out["result"] = nil
        out["requester"] = nil
        return out
    }

    func opPayEnd(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        let (puOpt, why) = ownPurchase(req, who, ending: true)
        guard let pu = puOpt else { return denied(why ?? "no such purchase") }
        // --vm, when given, must be the purchase's own VM (`pay --purchase KEY --done --vm VM`; it takes nothing else).
        if let vm = req["vm"] as? String, vm != pu.vm {
            return denied("purchase \(pu.id) is on VM \(pu.vm), not \(clean(vm, max: 64)): nothing was ended")
        }
        let r = endPurchase(pu, outcome: "done", who)
        flushSinks(force: true)
        return r
    }

    /// Purchases past their time end (from the main loop and while a question waits).
    func purchaseSweep() {
        for pu in purchases.values where Moment() >= pu.expires { endPurchase(pu, outcome: "expired", nil) }
        let now = Date().timeIntervalSince1970
        if endedPurchases.contains(where: { $0.maskUntil <= Moment() })
            || inheritedMasks.contains(where: { (($0["until"] as? NSNumber)?.doubleValue ?? 0) <= now }) {
            writeActivePurchases()
        }
    }

    /// The vault is locking: every open purchase ends.
    func purchaseLockdown() {
        for pu in purchases.values { endPurchase(pu, outcome: "locked", nil) }
        writeActivePurchases()              // what's still masked stays listed (its time is in it); nothing else
    }
}
