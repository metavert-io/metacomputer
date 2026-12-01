// mcomp-vault, the AP2 rail (payments/ap2/; README.md there): the unlock process's AP2 requests, the rail's type and
// its selftest checks. The mandates themselves are AP2.swift's.
import CryptoKit
import Darwin
import Foundation

// MARK: - while unlocked

extension UnlockServer {
    func opAP2Key() -> [String: Any] {
        guard let p = try? load() else { return failed("cannot read the vault") }
        guard let k = ap2SigningKey(p) else { return failed("no AP2 key yet: the user makes one with `metacomputer secrets ap2 init`, in their own terminal") }
        var out = ap2PublicJWK(k.publicKey)
        out["ok"] = true
        out["status"] = "ok"
        return out
    }

    func opAP2Sign(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        var fields = echo(req, ["name", "vm", "origin"])
        guard let name = req["name"] as? String, let vm = req["vm"] as? String, let origin = req["origin"] as? String, validName(name), validName(vm),
              canonicalOrigin(origin) == origin, let jwt = req["checkout_jwt"] as? String, let ttl = (req["ttl_s"] as? NSNumber)?.intValue, ttl >= 60, ttl <= 3600 else {
            return payFinish("ap2_sign", fields, failed("bad request"), who, approval: "-")
        }
        say("\(clockTime())  AP2 mandates for a checkout at \(origin) with \(name), asked by \(who.describe)")
        reconcilePendingSpend()
        let p: Payload
        do { p = try load() } catch { return payFinish("ap2_sign", fields, failed("cannot read the vault"), who, approval: "-") }
        guard let s = p.secrets[name], s.kind == "card" else { return payFinish("ap2_sign", fields, failed("no card named \(name)"), who, approval: "-") }
        fields["label"] = s.card_label ?? name
        guard let key = ap2SigningKey(p) else {
            return payFinish("ap2_sign", fields, failed("no AP2 key yet: the user makes one with `metacomputer secrets ap2 init`, in their own terminal"), who, approval: "-")
        }
        let (claimOpt, why) = parseCheckoutJWT(jwt, audience: ap2PublicJWK(key.publicKey)["kid"] as? String)
        guard let claim = claimOpt else { return payFinish("ap2_sign", fields, denied(why ?? "the checkout JWT can't be read"), who, approval: "-") }
        guard claim.website == origin else {
            return payFinish("ap2_sign", fields, denied("the checkout names the merchant site \(claim.website), not \(origin): refused"), who, approval: "-")
        }
        // The merchant's signature on the checkout can't be verified here (no merchant key is known), so only a person
        // approves one: an agent card, which nobody would see, refuses. The mandate says it wasn't verified (risk_data).
        if s.pay == "agent" && !confirmEach {
            return payFinish("ap2_sign", fields, denied("\(name) is an agent card: it signs AP2 mandates only for a checkout whose merchant signature is verified, which this vault can't do yet. Use a card that asks"), who, approval: "-")
        }
        if !s.origins.isEmpty && !s.origins.contains(origin) {
            return payFinish("ap2_sign", fields, denied("\(name) pays only at \(s.origins.joined(separator: ", ")), not \(origin)"), who, approval: "-")
        }
        if s.single_use == true { return payFinish("ap2_sign", fields, denied("\(name) is a single-use card for a card form, not for AP2"), who, approval: "-") }
        if let why = projectProblem(name, s, who) { return payFinish("ap2_sign", fields, denied(why), who, approval: "-") }
        if let why = requiredSinkProblem("ap2_sign", fields, who) { return payFinish("ap2_sign", fields, denied(why), who, approval: "-") }
        // One signature per checkout, by what it is (the merchant, its site, the checkout's id), not by how it's written.
        let tag = "ap2:" + String(sha256Hex(Array((claim.merchantID + "\u{0}" + claim.website + "\u{0}" + claim.checkoutID).utf8)).prefix(16))
        if (p.spend ?? []).contains(where: { $0.purchase == tag }) {
            return payFinish("ap2_sign", fields, denied("mandates for this checkout were signed already: one checkout, one signature"), who, approval: "-")
        }
        let money = Money(minor: claim.minor, currency: claim.currency)
        let total = formatMoney(claim.minor, claim.currency)
        fields["total"] = total
        let auth = authorizePurchase(s, p, name: name, origin: origin, money: money, vm: vm, who: who, route: "ap2",
                                     lines: ["  Sign AP2 checkout and payment mandates for \(total) to \(claim.merchantName) (checkout \(clean(claim.checkoutID, max: 60))): the merchant's own claim; its signature isn't verified here, and the mandate says so."],
                                     notes: ["AP2 mandates; the merchant's signature on the checkout isn't verified"], proposedID: req["request_id"] as? String)
        guard auth.ok else { return payFinish("ap2_sign", fields, denied(auth.why), who, approval: auth.how, requestID: auth.requestID) }
        guard let p2 = try? load(), let s2 = p2.secrets[name], secretGen(s2) == secretGen(s) else {
            return payFinish("ap2_sign", fields, denied("\(name) or its policy changed while it asked"), who, approval: auth.how, requestID: auth.requestID)
        }
        // Still valid now (exp, nbf), after however long the approval took.
        if parseCheckoutJWT(jwt, audience: ap2PublicJWK(key.publicKey)["kid"] as? String, now: Date()).0 == nil {
            return payFinish("ap2_sign", fields, denied("the checkout is no longer valid (it expired while it asked): nothing was signed"), who, approval: auth.how, requestID: auth.requestID)
        }
        // Counted against the caps before it's signed: a signed mandate authorizes the payment.
        let pu = Purchase(name: name, s: s, vm: vm, origin: origin, frameOrigins: [], human: false, profile: nil, browserPID: nil, windowID: nil,
                          money: money, approval: auth.how, requestID: auth.requestID, who: who, route: "ap2", expires: Date())
        if let why = reserveSpend(pu, tag: tag) { return payFinish("ap2_sign", fields, denied(why), who, approval: auth.how, requestID: auth.requestID) }
        guard let (cm, pm, h2, kid) = ap2ClosedMandates(checkoutJWT: jwt, claim: claim, payeeID: claim.merchantID, payeeName: claim.merchantName,
                                                         website: origin, instrumentID: "card-" + (s.id ?? name), instrumentLabel: s.card_label ?? name,
                                                         key: key, ttl: ttl, approvedBy: "user") else {
            return payFinish("ap2_sign", fields, failed("signing failed"), who, approval: auth.how, requestID: auth.requestID)
        }
        fields["checkout_hash"] = h2
        fields["kid"] = kid
        fields["approval"] = auth.how
        fields["checkout_signature_verified"] = false
        fields["expires"] = isoTime(Date().addingTimeInterval(TimeInterval(ttl)))
        var out = payFinish("ap2_sign", fields, ["ok": true, "status": "ok"], who, approval: auth.how, requestID: auth.requestID)
        if out["ok"] as? Bool == true {
            out["checkout_mandate"] = cm
            out["payment_mandate"] = pm
        }
        return out
    }
}

// MARK: - the rail

enum AP2Rail: PaymentRail {
    static var name: String { "ap2" }
    static var argSpecs: [String: ArgSpec] {
        ["ap2 init": ArgSpec(flags: ["replace"]),
         "ap2 key": ArgSpec(flags: ["json"]),
         "ap2 sign": ArgSpec(values: Set(["vm", "origin", "checkout-jwt", "ttl"]).union(useOpts), words: 1...1)]
    }
    static var subcommandCommands: Set<String> { ["ap2"] }
    static func run(_ cmd: String, _ paths: Paths, _ argv: [String]) throws -> Int32? {
        cmd == "ap2" ? try cmdAP2(paths, argv) : nil
    }
    static var ops: Set<String> { ["ap2_key", "ap2_sign"] }
    static func serve(_ server: UnlockServer, _ op: String, _ req: [String: Any], _ who: Requester) -> [String: Any]? {
        switch op {
        case "ap2_key": return server.opAP2Key()
        case "ap2_sign": return server.opAP2Sign(req, who)
        default: return nil
        }
    }
    static var withdrawableOps: Set<String> { ["ap2_sign"] }
    static var successEvents: [String: String] { ["ap2_sign": "payment.mandate"] }
    static var help: [RailHelp] {
        [RailHelp(section: .yourTerminal, order: 10,
                  text: "  ap2 init [--replace]                   make the key that signs AP2 mandates (prints its public half)\n"),
         RailHelp(section: .anywhere, order: 20,
                  text: "  ap2 key [--json] | ap2 sign CARD --vm VM --origin https://shop --checkout-jwt FILE|- [--ttl 15m]\n"
                      + "                                         AP2 checkout and payment mandates for an approved checkout (the card's policy)\n")]
    }
    static var selftests: [(order: Int, run: (RailCheck) -> Void)] { [(300, ap2Selftest), (600, ap2RefusalsSelftest)] }
}

/// An AP2 mandate's form, and the checkouts refused.
private func ap2Selftest(_ check: RailCheck) {
    // An AP2 checkout mandate: its signature checks with the key, and its disclosures hash to what the JWT names.
    let k = P256.Signing.PrivateKey()
    let jwt = "eyJhbGciOiJFUzI1NiJ9." + base64url(Array(#"{"id":"co-1","merchant":{"id":"m1","name":"Demo","website":"https://demo.example"},"totals":[{"type":"total","amount":19900}],"currency":"USD"}"#.utf8)) + ".c2ln"
    let (claim, _) = parseCheckoutJWT(jwt)
    var formOK = false
    if let c = claim, c.minor == 19900, c.currency == "USD", c.website == "https://demo.example",
       let (cm, pm, hash, _) = ap2ClosedMandates(checkoutJWT: jwt, claim: c, payeeID: "m1", payeeName: "Demo", website: "https://demo.example",
                                                  instrumentID: "card-x", instrumentLabel: "Test", key: k, ttl: 600) {
        let parts = cm.split(separator: "~").map(String.init)
        let jws = parts[0].split(separator: ".").map(String.init)
        let sigOK = jws.count == 3 && (base64urlDecode(jws[2]).flatMap { try? P256.Signing.ECDSASignature(rawRepresentation: $0) })
            .map { k.publicKey.isValidSignature($0, for: Array((jws[0] + "." + jws[1]).utf8)) } == true
        let payload = base64urlDecode(jws.count == 3 ? jws[1] : "").flatMap { parseJSONObject($0) }
        let named = ((payload?["delegate_payload"] as? [Any])?.first as? [String: Any])?["..."] as? String
        let digests = parts.dropFirst().map { base64url(Array(SHA256.hash(data: Array($0.utf8)))) }
        formOK = sigOK && named != nil && digests.contains(named!) && cm.hasSuffix("~") && pm.hasSuffix("~")
            && hash == base64url(Array(SHA256.hash(data: Array(jwt.utf8))))
    }
    check("AP2 closed mandates: ES256 signature, disclosures, checkout hash", formOK)
    let none = base64url(Array(#"{"alg":"none"}"#.utf8)) + "." + jwt.split(separator: ".")[1] + ".c2ln"
    let twice = "eyJhbGciOiJFUzI1NiJ9." + base64url(Array(#"{"id":"co-1","currency":"USD","currency":"EUR","merchant":{"id":"m1","name":"Demo","website":"https://demo.example"},"totals":[{"type":"total","amount":100}]}"#.utf8)) + ".c2ln"
    let two = "eyJhbGciOiJFUzI1NiJ9." + base64url(Array(#"{"id":"co-1","currency":"USD","merchant":{"id":"m1","name":"Demo","website":"https://demo.example"},"totals":[{"type":"total","amount":100},{"type":"total","amount":1}]}"#.utf8)) + ".c2ln"
    let anon = "eyJhbGciOiJFUzI1NiJ9." + base64url(Array(#"{"id":"co-1","currency":"USD","totals":[{"type":"total","amount":100}]}"#.utf8)) + ".c2ln"
    check("AP2 checkouts refused: alg none, a field twice, two totals, no merchant",
          parseCheckoutJWT(none).0 == nil && parseCheckoutJWT(twice).0 == nil && parseCheckoutJWT(two).0 == nil && parseCheckoutJWT(anon).0 == nil)
    func co(_ json: String) -> String { "eyJhbGciOiJFUzI1NiJ9." + base64url(Array(json.utf8)) + ".c2ln" }
    let mixed = co(#"{"id":"co-1","currency":"USD","merchant":{"id":"m1","name":"Demo","website":"https://demo.example"},"totals":[{"type":"total","amount":1000,"currency":"EUR"}]}"#)
    check("AP2 checkouts refused: the payable total names another currency (EUR) than the checkout (USD)", parseCheckoutJWT(mixed).0 == nil)
}

/// More checkouts refused: a field twice deeper in, expired, addressed to another key.
private func ap2RefusalsSelftest(_ check: RailCheck) {
    func co(_ json: String) -> String { "eyJhbGciOiJFUzI1NiJ9." + base64url(Array(json.utf8)) + ".c2ln" }
    let coBase = #""id":"co-1","currency":"USD","totals":[{"type":"total","amount":100}]"#
    let nestedTwice = co(#"{"#+coBase+#","merchant":{"id":"m1","name":"Demo","website":"https://demo.example","website":"https://evil.example"}}"#)
    let totalTwice = co(#"{"id":"co-1","currency":"USD","merchant":{"id":"m1","name":"Demo","website":"https://demo.example"},"totals":[{"type":"total","amount":100,"amount":1}]}"#)
    let expired = co(#"{"#+coBase+#","exp":1000,"merchant":{"id":"m1","name":"Demo","website":"https://demo.example"}}"#)
    let other = co(#"{"#+coBase+#","aud":"someone-else","merchant":{"id":"m1","name":"Demo","website":"https://demo.example"}}"#)
    let forMe = co(#"{"#+coBase+#","aud":["kid-1"],"exp":4102444800,"merchant":{"id":"m1","name":"Demo","website":"https://demo.example"}}"#)
    check("AP2 checkouts refused: a field twice deeper in (merchant.website, a total's amount), expired, addressed to another key; "
          + "one addressed to this key and not expired is read", parseCheckoutJWT(nestedTwice).0 == nil && parseCheckoutJWT(totalTwice).0 == nil
          && parseCheckoutJWT(expired).0 == nil && parseCheckoutJWT(other, audience: "kid-1").0 == nil && parseCheckoutJWT(forMe, audience: "kid-1").0 != nil
          && jsonKeysUnique(Array(#"{"a":{"b":1},"c":[{"b":2},{"b":3}]}"#.utf8)) == true)
}
