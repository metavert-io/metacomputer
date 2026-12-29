// mcomp-vault, the Shop rail (payments/shop/; README.md there): the unlock process's side. It runs only the Shop CLI
// the user pinned (ShopCommands.swift), confined, with this run's own network proxy (ShopProxy.swift): a spend
// request's card straight into the vault (shop_card), and a checkout completed only if it's still the one approved
// (shop_complete), under the shop entry's policy and caps and the spending record, which are the core's
// (PaymentServer.swift: authorizePurchase, reserveSpend, settleCompletion).
import CryptoKit
import Darwin
import Foundation

/// Shop CLI error codes that mean nothing was done: its own refusals of the arguments before sending (usage,
/// invalid_input), or Shop refusing the request for want of a valid sign-in (auth_required). UnlockServer.shopNothingSent.
let shopNothingSentCodes: Set<String> = ["usage", "invalid_input", "auth_required"]

extension UnlockServer {
    /// The pinned Shop CLI's last answer, as it wrote it (exact comparisons): kept with the unlock process's rail state.
    var lastShopRaw: [UInt8] {
        get { railState["shop.last-raw"] as? [UInt8] ?? [] }
        set { railState["shop.last-raw"] = newValue }
    }

    // MARK: Shop's CLI: only the one the user set, checked, with a fixed command and a clean environment

    /// Run the pinned `shop` CLI, confined: (exit status, its JSON answer, why not, whether nothing of its standard input
    /// can have reached it: it was never started, or the vault's own word stopped it before a byte was written). The runtime, the libraries it loads
    /// and every file of the package must still be the ones `shop-cli set` pinned. It runs in a fresh folder of the
    /// vault's own (its home, its temporary folder and its working folder, removed afterwards) with a fixed command and
    /// environment: PATH=/usr/bin:/bin, no NODE_OPTIONS, NODE_PATH or npm settings, OpenSSL's configuration off, and of
    /// your home only the sign-in file the user pinned (SHOP_AUTH_FILE). Node's module hooks hold every module it loads to
    /// the package (shopConfinementArgs); `prepare` puts files in the folder first (the output file's name, say).
    /// Nothing runs once the vault is locking, and no run outlives the unlock: it ends with it at the latest (an absolute
    /// end, fixed before it starts), it's stopped as soon as the vault starts locking (a `lock` is served while it runs),
    /// and `release` is asked right before its standard input is written (the core's lockingProblem, lockDeadline).
    func runShop(_ args: [String], stdin: [UInt8] = [], timeout: TimeInterval, prepare: ((String) -> [String])? = nil,
                 collect: ((String) -> Void)? = nil, release: (() -> String?)? = nil) -> (Int32, [String: Any]?, String?, Bool) {
        if let why = lockingProblem() { return (-1, nil, why, true) }
        guard let p = try? load() else { return (-1, nil, "cannot read the vault", true) }
        guard let pin = p.shop_cli else {
            return (-1, nil, "Shop's CLI isn't set up for the vault: the user runs `metacomputer secrets shop-cli set` in their own terminal", true)
        }
        if let why = verifyShopPin(pin) { return (-1, nil, why, true) }
        let run = paths.dir + "/shop-run-" + randomBytes(8).map { String(format: "%02x", $0) }.joined()
        do { try ensurePrivateDir(run) } catch { return (-1, nil, "cannot make a folder for Shop's CLI", true) }
        defer { removeTree(run) }
        let extra = prepare?(run) ?? []
        var env = ["PATH=/usr/bin:/bin", "HOME=\(run)", "TMPDIR=\(run)/", "LANG=C.UTF-8", "NO_COLOR=1", "OPENSSL_CONF=/dev/null",
                   "SHOP_AUTH_FILE=\(pin.auth_file ?? "")"]
        // The OS confines it (a Seatbelt profile, sandbox-exec), and Node's module hooks besides; without the sandbox it
        // doesn't run at all.
        let sbx = sandboxExecPath()
        var sbxOK = access(sbx, X_OK) == 0
        #if !MCOMP_VAULT_TESTING
        sbxOK = sbxOK && sbx == "/usr/bin/sandbox-exec" && runPathProblem(sbx) == nil
        #endif
        guard sbxOK else {
            return (-1, nil, "Shop's CLI wasn't run: macOS's sandbox-exec isn't available here, and the vault doesn't run it unconfined", true)
        }
        var spy: [String] = []
        var testAllow = Set<String>()
        var testOwn = Set<[UInt8]>()
        #if MCOMP_VAULT_TESTING
        if let d = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_SHOP_SPY"] {
            spy = [d]                                                         // the stand-in CLI's records
            if let a = try? String(contentsOfFile: d + "/proxy-allow", encoding: .utf8) {            // a stand-in merchant on loopback
                testAllow = Set(a.split(whereSeparator: { $0.isWhitespace }).map(String.init))
            }
            if let o = try? String(contentsOfFile: d + "/proxy-own", encoding: .utf8) {               // stand-in own addresses
                for w in o.split(whereSeparator: { $0.isWhitespace }) {
                    var a4 = in_addr(), a6 = in6_addr()
                    if inet_pton(AF_INET, String(w), &a4) == 1 { testOwn.insert(withUnsafeBytes(of: a4) { Array($0) }) }
                    else if inet_pton(AF_INET6, String(w), &a6) == 1 { testOwn.insert(withUnsafeBytes(of: a6) { Array($0) }) }
                }
            }
        }
        #endif
        // Its only network: a proxy of this run's own that reaches public hosts on 443, nothing local.
        guard let proxy = ShopProxy(testAllow: testAllow, testOwn: testOwn) else { return (-1, nil, "Shop's CLI wasn't run: its network proxy couldn't be opened", true) }
        proxy.start()
        defer { proxy.stop() }
        env += ["HTTPS_PROXY=\(proxy.url)", "HTTP_PROXY=\(proxy.url)"]
        guard var profile = shopSandboxProfile(pin, run: run, proxyPort: proxy.port, extraRW: spy) else {
            return (-1, nil, "Shop's CLI wasn't run: a pinned path can't be named in the sandbox's profile (a quote or a control character in it)", true)
        }
        var rel = release
        #if MCOMP_VAULT_TESTING
        if let d = spy.first, fileExists(d + "/sandbox-break") { profile += "(this is not a rule" }      // a profile that fails to apply
        // A stand-in for the vault starting to lock just as the input is about to go (a file there): only the release's
        // own check is left to stop it.
        if let given = release, let f = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_LOCK_AT_RELEASE"], fileExists(f) {
            rel = { [self] in
                if stopReason == nil { stopReason = "locked (the test build's MCOMP_VAULT_TEST_LOCK_AT_RELEASE)" }
                return given()
            }
        }
        #endif
        let r = runProcess(sbx, ["-p", profile, pin.runtime] + shopConfinementArgs(root: pin.root) + [pin.script] + args + extra, env: env,
                           stdin: stdin, timeout: timeout, deadline: lockDeadline, maxStdout: 1 << 20, cwd: run, release: rel,
                           stop: { [self] in lockingProblem() })
        collect?(run)
        // Certain that nothing of its input reached it: never started, or stopped by the vault's own word before a byte.
        let unsent = !r.spawned || (r.refused != nil && r.written == 0)
        if r.cancelled { return (-1, nil, requesterLeftReason, unsent) }
        if let why = r.refused { return (-1, nil, why, unsent) }
        if r.timedOut { return (-1, nil, lockingProblem() == nil ? "Shop's CLI didn't answer in time" : "Shop's CLI was stopped when the vault's unlock ran out", unsent) }
        let err = String(decoding: r.stderr.suffix(4096), as: UTF8.self)
        if r.status != 0 && String(decoding: r.stderr.prefix(64), as: UTF8.self).hasPrefix("sandbox-exec:") {
            return (-1, nil, "Shop's CLI wasn't run: its sandbox couldn't be applied, and the vault doesn't run it unconfined", false)
        }
        if r.status == 97 && err.contains("metacomputer-confinement: no module.registerHooks") {
            return (-1, nil, "Shop's CLI wasn't run: its Node can't be confined (it needs module.registerHooks, Node 22.15 or newer); update Node, then run `metacomputer secrets shop-cli set` again, in your own terminal", false)
        }
        if r.status == 98 && err.contains("metacomputer-confinement: a module outside the pinned package") {
            return (-1, nil, "Shop's CLI tried to load code from outside its pinned package, and was stopped: nothing it would have done happened. Check the package (and any package.json or node_modules above it)", false)
        }
        let last = String(decoding: r.stdout, as: UTF8.self).split(separator: "\n").last.map { Array($0.utf8) } ?? []
        lastShopRaw = last
        return (r.status, parseJSONObject(last), nil, false)
    }

    // MARK: shop-card: a Shop spend request's single-use card, straight into the vault

    func opShopCard(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        var fields = echo(req, ["name"])
        guard let name = req["name"] as? String, validName(name), let sr = req["spend_request"] as? String, matches(sr, "^[A-Za-z0-9_-]{8,80}$"),
              let wait = (req["wait"] as? NSNumber)?.intValue, wait >= 0, wait <= 120, req["shop_cli"] == nil, req["path"] == nil else {
            return payFinish("shop_card", fields, failed("bad request"), who, approval: "-")
        }
        fields["spend_request"] = sr
        let p: Payload
        do { p = try load() } catch { return payFinish("shop_card", fields, failed("cannot read the vault"), who, approval: "-") }
        guard p.secrets[name] == nil else { return payFinish("shop_card", fields, denied("a secret named \(name) exists already: choose another name"), who, approval: "-") }
        // Every required audit sink has this use's record before the CLI runs (the core's: vault/Server.swift).
        if let why = requiredSinkProblem("shop_card", fields, who) { return payFinish("shop_card", fields, denied(why), who, approval: "-") }
        // Into the CLI's own folder (the vault's, removed afterwards): the CLI writes the card there (0600, never over a
        // file) and this process reads it before the folder goes. Its standard output names the file instead of the card.
        say("\(clockTime())  shop-card \(name): Shop's single-use card for spend request \(sr), waiting up to \(wait) s for your approval in Shop; asked by \(who.describe)")
        var cardBytes: [UInt8]? = nil
        var file = ""
        var real: String? = nil                                 // (taken while the file is there: afterwards nothing has one)
        let (status, answer, why, _) = runShop(["spend-request", "get", sr, "--include", "card", "--wait", String(wait)], timeout: TimeInterval(wait + 60),
                                            prepare: { dir in file = dir + "/card.json"; return ["--output-file", file] },
                                            collect: { _ in real = realPath(file); cardBytes = try? readFileBytes(file, max: 64 << 10); scrubFile(file) })
        defer { if var b = cardBytes { wipe(&b) } }
        if let why { return payFinish("shop_card", fields, why == requesterLeftReason ? ["ok": false, "status": "cancelled", "reason": why] : denied(why), who, approval: "-") }
        // Its own words aren't passed on: only fields of fixed shapes from its JSON answer.
        let data = answer?["data"] as? [String: Any] ?? [:]
        guard status == 0, answer?["ok"] as? Bool == true, let named = data["credential_output_file"] as? String, named == file || named == real else {
            let code = ((answer?["error"] as? [String: Any])?["code"] as? String).flatMap { matches($0, "^[a-z_]{1,40}$") ? $0 : nil }
            return payFinish("shop_card", fields, failed("Shop's CLI gave no card" + (code.map { " (\($0))" } ?? "")
                                                       + ": is the spend request approved in Shop? (`shop spend-request get \(sr)` shows its status)"), who, approval: "-")
        }
        // Every restriction the card comes with must be there, and match: the request, its state, the store, the limit.
        guard data["status"] as? String == "consumed" else { return payFinish("shop_card", fields, failed("Shop says the spend request isn't consumed (approved and issued): nothing imported"), who, approval: "-") }
        var siteOK: (String) -> Bool = { $0.hasPrefix("https://") }
        #if MCOMP_VAULT_TESTING
        siteOK = { $0.hasPrefix("https://") || isLoopbackOrigin($0) }      // test builds: a stand-in store on this Mac
        #endif
        guard let origin = (data["business_url"] as? String).flatMap(canonicalOriginOfURL), siteOK(origin) else {
            return payFinish("shop_card", fields, failed("Shop's answer names no store site (business_url): nothing imported"), who, approval: "-")
        }
        guard let limN = data["approval_limit"] as? NSNumber, CFGetTypeID(limN) != CFBooleanGetTypeID(), limN.doubleValue == limN.doubleValue.rounded(),
              limN.intValue > 0, limN.intValue <= 1_000_000_000, let cur = (data["currency"] as? String)?.uppercased(), knownCurrencies.contains(cur) else {
            return payFinish("shop_card", fields, failed("Shop's answer has no approved limit and supported currency: nothing imported"), who, approval: "-")
        }
        guard let bytes = cardBytes, let doc = parseJSONObject(bytes), doc["spend_request_id"] as? String == sr,
              let c = doc["card"] as? [String: Any], let cred = c["credential"] as? [String: Any], cred["type"] as? String == "pan",
              let number = (cred["number"] as? String).flatMap(cardNumber),
              let em = cred["expiry_month"].map({ "\($0)" }), let ey = cred["expiry_year"].map({ "\($0)" }), let (m, y) = cardExpiry(em + "/" + ey),
              let cvv = cred["cvv"] as? String, (3...4).contains(cvv.count), cvv.allSatisfy({ $0.isASCII && $0.isNumber }) else {
            return payFinish("shop_card", fields, failed("Shop's card file isn't for this spend request, or isn't in the form this reads (a card with a number, expiry and security code): nothing imported"), who, approval: "-")
        }
        let holder = (cred["name"] as? String).flatMap { $0.count <= 100 && clean($0, max: 100) == $0 ? $0 : nil } ?? ""
        let zip = ((c["billing_address"] as? [String: Any])?["postal_code"] as? String).flatMap { $0.count <= 12 && matches($0, "^[A-Za-z0-9 -]*$") ? $0 : nil }
        let card = CardValue(number: number, exp_month: m, exp_year: y, cvc: cvv, name: holder, zip: zip)
        let caps = CardCaps(currency: cur, per_purchase: limN.intValue)
        let business = (data["business_name"] as? String).flatMap { $0.count <= 40 && clean($0, max: 40) == $0 ? $0 : nil }
        let label = "Shop single-use card" + (business.map { " for \($0)" } ?? "")
        do {
            try updateVault(paths, key) { p in
                guard p.secrets[name] == nil else { throw VaultError("a secret named \(name) exists already") }
                var s = Secret(kind: "card", value: card.encoded(), username: nil, origins: [origin], approval: "each",
                               created: isoTime(), rotated: nil, last_used: nil, uses: 0, projects: nil, api_host: nil, api_header: nil,
                               api_path_prefix: nil, gen: randomBytes(8).map { String(format: "%02x", $0) }.joined(), id: newSecretID())
                s.card_label = label
                s.caps = caps
                s.single_use = true
                s.merchant_locked = true
                s.source = "shop-spend-request"
                p.secrets[name] = s
            }
        } catch let e as VaultError { return payFinish("shop_card", fields, failed(e.message), who, approval: "-") } catch {
            return payFinish("shop_card", fields, failed("cannot write the vault"), who, approval: "-")
        }
        fields["label"] = label
        fields["single_use"] = true
        fields["origin"] = origin
        fields["caps"] = caps.words
        return payFinish("shop_card", fields, ["ok": true, "status": "ok"], who, approval: "-")
    }

    // MARK: shop-complete: a Shop checkout, bound to the checkout that was approved

    /// What an approval of a Shop checkout is bound to: the whole checkout as Shop's CLI wrote it (its id, version,
    /// status, currency, totals, line items and every other field; numbers by their exact text, never converted), except
    /// fields that only describe the read itself or the buyer's link. A different answer, or one that can't be read that
    /// way, never matches.
    func checkoutFingerprint(raw: [UInt8]) -> String {
        guard let v = parseLexJSON(raw), case .obj(let top) = v, let data = top.first(where: { $0.0 == "data" })?.1, case .obj(let fields) = data else {
            return "unreadable:" + randomBytes(16).map { String(format: "%02x", $0) }.joined()
        }
        let drop: Set<String> = ["continue_url", "expires_at", "updated_at", "fetched_at", "request_id", "trace_id", "messages"]
        return sha256Hex(Array(lexCanonical(.obj(fields.filter { !drop.contains($0.0) })).utf8))
    }

    /// A Shop checkout's terms, checked the same way at every read: ready to complete, exactly one total (type total) in
    /// whole minor units, a supported currency of its own, and every currency its totals name that same one, as text (as
    /// the completion's answer and an AP2 checkout are held to): a total in another currency, or a currency that isn't
    /// text, makes it unclear what would be charged. (money, why not)
    func checkoutTerms(_ co: [String: Any]) -> (Money?, String?) {
        guard co["status"] as? String == "ready_for_complete" else { return (nil, "the checkout isn't ready to complete") }
        let totals = (co["totals"] as? [Any] ?? []).compactMap { $0 as? [String: Any] }.filter { $0["type"] as? String == "total" }
        guard totals.count == 1, let an = totals[0]["amount"] as? NSNumber, CFGetTypeID(an) != CFBooleanGetTypeID(), !CFNumberIsFloatType(an),
              an.int64Value > 0, an.int64Value <= 1_000_000_000, let cur = (co["currency"] as? String)?.uppercased(), knownCurrencies.contains(cur) else {
            return (nil, "the checkout has no single total in whole minor units of a supported currency")
        }
        guard shopCurrencies(co).agree else {
            return (nil, "the checkout names conflicting currencies (its own \(cur), and another or one that isn't text on its totals): it's unclear what would be charged")
        }
        return (Money(minor: Int(an.int64Value), currency: cur), nil)
    }

    /// A Shop answer's currencies, held to one rule wherever the vault reads one (both reads of a checkout, and what a
    /// completion says it charged): its own currency (upper-cased, nil when it names none as text), and whether every
    /// currency it and its totals name, every kind of total, is text and that same one. For what the vault says about
    /// them: only those shaped like a currency code (three letters), upper-cased, and whether any other was there (never
    /// its value: a field Shop's CLI fills could hold anything, a card number too).
    func shopCurrencies(_ d: [String: Any]) -> (own: String?, agree: Bool, named: [String], invalid: Bool) {
        let own = (d["currency"] as? String)?.uppercased()
        let all = (d["totals"] as? [Any] ?? []).compactMap { $0 as? [String: Any] }
        let given = ([d["currency"]] + all.map { $0["currency"] }).compactMap { $0 }
        let agree = own != nil && given.allSatisfy { ($0 as? String)?.uppercased() == own }
        let codes = given.compactMap { ($0 as? String).flatMap { matches($0, "^[A-Za-z]{3}$") ? $0.uppercased() : nil } }
        return (own, agree, Array(Set(codes)).sorted(), codes.count != given.count)
    }

    func opShopComplete(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        var fields = echo(req, ["vm"])
        fields["route"] = "shop"
        guard let vm = req["vm"] as? String, validName(vm), let checkout = req["checkout"] as? String, matches(checkout, "^[A-Za-z0-9:/._?=&-]{1,300}$"),
              let domain = req["shop"] as? String, matches(domain, "^[a-z0-9]([a-z0-9-]{0,62}\\.)+[a-z]{2,24}$"),
              let instText = req["instrument_text"] as? String, instText.utf8.count <= 64 << 10,
              let instLex = parseLexJSON(Array(instText.utf8)), case .obj = instLex, (req["name"] as? String).map(validName) ?? true else {
            return payFinish("pay", fields, failed("bad request"), who, approval: "-")
        }
        let origin = "https://" + domain
        fields["origin"] = origin
        fields["checkout"] = "checkout:" + String(sha256Hex(Array(checkout.utf8)).prefix(16))
        reconcilePendingSpend()
        let p: Payload
        do { p = try load() } catch { return payFinish("pay", fields, failed("cannot read the vault"), who, approval: "-") }
        // The entry whose policy and caps hold it: the core's (vault/PaymentServer.swift accountEntry).
        let (entry, refusal) = accountEntry(p, named: req["name"] as? String ?? "")
        guard let e = entry else { return payFinish("pay", fields, denied(refusal ?? "no shop entry"), who, approval: "-") }
        let name = e.name, s = e.s
        fields["name"] = name
        fields["label"] = s.card_label ?? name
        if let why = projectProblem(name, s, who) { return payFinish("pay", fields, denied(why), who, approval: "-") }
        if let why = pendingSpendProblem(s, name: name, p) { return payFinish("pay", fields, denied(why), who, approval: "-") }
        // 1. The checkout as Shop has it: ready, exactly one total, the instrument one it offers.
        func readCheckout() -> ([String: Any]?, String?, [UInt8]) {
            let (st, ans, why, _) = runShop(["checkout", "get", checkout, "--shop", domain], timeout: 120)
            if let why { return (nil, why, []) }
            guard st == 0, let co = ans?["data"] as? [String: Any], co["id"] as? String == checkout else { return (nil, "Shop didn't return this checkout", []) }
            return (co, nil, lastShopRaw)
        }
        let (coOpt, cwhy, raw1) = readCheckout()
        guard let co = coOpt else { return payFinish("pay", fields, denied(cwhy ?? "no checkout"), who, approval: "-") }
        guard co["status"] as? String == "ready_for_complete" else {
            fields["handoff"] = "metacomputer handoff --why payment --say \"Please finish the checkout at the link\""
            if let u = co["continue_url"] as? String, u.hasPrefix("https://"), u.count < 2048 { fields["continue_url"] = u }
            return payFinish("pay", fields, denied("the checkout isn't ready to complete: give the user its link"), who, approval: "-")
        }
        let (moneyOpt, twhy) = checkoutTerms(co)
        guard let money = moneyOpt, let cur = money.currency else {
            return payFinish("pay", fields, denied("\(twhy ?? "unclear"): give the user its link"), who, approval: "-")
        }
        // The instrument is one the checkout offers, compared as written (numbers by their text, like the checkout itself).
        let wanted = lexCanonical(instLex)
        func offers(_ raw: [UInt8]) -> Bool {
            guard let v = parseLexJSON(raw), case .obj(let top) = v, case .obj(let data)? = top.first(where: { $0.0 == "data" })?.1,
                  case .obj(let pay)? = data.first(where: { $0.0 == "payment" })?.1,
                  case .arr(let list)? = pay.first(where: { $0.0 == "instruments" })?.1 else { return false }
            return list.contains { lexCanonical($0) == wanted }
        }
        guard offers(raw1) else {
            return payFinish("pay", fields, denied("that instrument isn't one this checkout offers (pass one of its payment.instruments exactly)"), who, approval: "-")
        }
        let fp = checkoutFingerprint(raw: raw1)
        let total = formatMoney(money.minor, cur)
        fields["total"] = total
        say("\(clockTime())  a Shop checkout at \(origin) for \(total), asked by \(who.describe)")
        // Every required audit sink has this purchase's record before it's approved, and again before it's counted and
        // completed (the core's: vault/Server.swift requiredSinkProblem, as for a card purchase and an AP2 signature).
        if let why = requiredSinkProblem("shop_complete", fields, who) { return payFinish("pay", fields, denied(why), who, approval: "-") }
        // Nothing is approved once the vault is locking (a read that ran into the unlock's end, say): the core's lockingProblem.
        if let why = lockingProblem() { return payFinish("pay", fields, lockedResult(why), who, approval: "-") }
        // 2. metacomputer's approval (the shop entry's policy and caps).
        let auth = authorizePurchase(s, p, name: name, origin: origin, money: money, vm: vm, who: who, route: "shop",
                                     lines: ["  The total is \(total), as Shop's checkout gives it; the checkout is completed only if it's still exactly this one.",
                                             "  Shop Pay pays from your own Shop account; Shop's approval and spending limits apply too."],
                                     proposedID: req["request_id"] as? String)
        if let c = s.caps, !c.isEmpty { fields["caps"] = c.words }
        guard auth.ok else { return payFinish("pay", fields, denied(auth.why), who, approval: auth.how, requestID: auth.requestID) }
        fields["approval"] = auth.how
        // 3. The same checkout, read again right before it's completed: anything different is refused.
        // Checked on its own as well as compared: the same terms, read the same way, and the instrument still offered.
        var (co2, why2, raw2) = readCheckout()
        #if MCOMP_VAULT_TESTING
        // A stand-in for a second read whose subtotal alone names another currency (its parsed terms only: never its own
        // currency, its payable total or the bytes compared below), so a test reaches the shared currency rule
        // (shopCurrencies, in checkoutTerms) at this read: the code, from a file.
        if let f = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_SECOND_READ_CURRENCY"], let b = try? readFileBytes(f, max: 16), var c = co2 {
            let code = String(decoding: b, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            c["totals"] = (c["totals"] as? [Any] ?? []).map { t -> Any in
                guard var d = t as? [String: Any], d["type"] as? String != "total" else { return t }
                d["currency"] = code
                return d
            }
            co2 = c
        }
        #endif
        let m2 = co2.flatMap { checkoutTerms($0).0 }
        guard let again = co2, checkoutFingerprint(raw: raw2) == fp, m2?.minor == money.minor, m2?.currency == cur, offers(raw2) else {
            return payFinish("pay", fields, denied("the checkout changed (or couldn't be read again) after it was approved: nothing was completed. \(why2 ?? "")"), who, approval: auth.how, requestID: auth.requestID)
        }
        // The required audit sinks again, right before the spending record and the completion (nothing slow between them).
        if let why = requiredSinkProblem("shop_complete", fields, who) {
            return payFinish("pay", fields, denied(why), who, approval: auth.how, requestID: auth.requestID)
        }
        // ...and nothing is counted or completed once the vault is locking (an approval or a read that ran into its end).
        if let why = lockingProblem() { return payFinish("pay", fields, lockedResult(why), who, approval: auth.how, requestID: auth.requestID) }
        let pu = Purchase(name: name, s: s, vm: vm, origin: origin, frameOrigins: [], human: false, profile: nil, browserPID: nil, windowID: nil,
                          money: money, approval: auth.how, requestID: auth.requestID, who: who, route: "shop", expires: Moment())
        if let why = reserveAccountCompletion(pu, s, tag: fields["checkout"] as? String ?? "shop") {
            return payFinish("pay", fields, denied(why), who, approval: auth.how, requestID: auth.requestID)
        }
        // 4. Completed once, the instrument on the CLI's standard input: written only while the vault is still unlocked
        // (asked right before it goes), the run ending with the unlock at the latest. Stopped once any of it was written,
        // it isn't known whether anything was done: not_confirmed, and the entry waits to be settled. Refused before the
        // CLI started, or before a byte of the instrument went, nothing was sent: failed.
        let (st3, ans3, why3, unsent3) = runShop(["checkout", "complete", checkout, "--shop", domain, "--instrument", "-"], stdin: Array(instText.utf8), timeout: 180,
                                                 release: { [self] in lockingProblem() })
        let d3 = ans3?["data"] as? [String: Any] ?? [:]
        let order = d3["order"] as? [String: Any]
        var outcome = why3 == nil && st3 == 0 && d3["status"] as? String == "completed" && order != nil ? "completed"
            : ((why3 == nil && shopNothingSent(ans3)) || (why3 != nil && unsent3) ? "failed" : "not_confirmed")
        if let l = order?["label"] as? String, l.count <= 40, clean(l, max: 40) == l { fields["order"] = l }
        // What Shop says it charged: one total, its currency. The completion itself can't carry the approved amount (Shop's
        // own approval and spending limits are what hold it), so this is checked afterwards: anything else is reported as
        // unverified, and spending over the approved amount goes in the spending record too.
        var warning: String?
        var extras: [SpendEntry] = []          // spending beyond the reservation, recorded as the completion is settled
        let tagBase = pu.reservation ?? (fields["checkout"] as? String ?? "shop")   // extras name the reservation they settle
        func extra(_ amount: Int, _ currency: String, _ suffix: String, unaccounted: Bool) {
            var e = SpendEntry(card: pu.cardID, origin: pu.origin, amount: amount, currency: currency, t: Date().timeIntervalSince1970, purchase: tagBase + suffix)
            if unaccounted { e.unaccounted = true }
            extras.append(e)
        }
        if outcome == "completed" {
            let t3 = (d3["totals"] as? [Any] ?? []).compactMap { $0 as? [String: Any] }.filter { $0["type"] as? String == "total" }
            let a3 = t3.count == 1 ? (t3[0]["amount"] as? NSNumber).flatMap { CFGetTypeID($0) != CFBooleanGetTypeID() && !CFNumberIsFloatType($0) && $0.int64Value > 0 && $0.int64Value <= 1_000_000_000 ? Int($0.int64Value) : nil } : nil
            // Every currency the answer names (its own, and every total's, of any kind) must be text and the same one,
            // the rule both checkout reads hold (shopCurrencies): before the charge counts as known and its marker goes.
            let cur3 = shopCurrencies(d3)
            let c3: String? = cur3.agree ? cur3.own : nil
            fields["verified"] = false
            if let a = a3, let c = c3, iso4217Codes.contains(c) {
                fields["charged"] = formatMoney(a, c)
                if c != cur {
                    outcome = "completed_in_another_currency"
                    warning = "Shop reports a charge of \(formatMoney(a, c)), not in the approved \(cur)"
                    extra(a, c, ":charged", unaccounted: true)
                } else if a > money.minor {
                    outcome = "completed_with_a_higher_total"
                    warning = "Shop reports a charge of \(formatMoney(a, c)), over the \(total) approved"
                    extra(a - money.minor, c, ":extra", unaccounted: false)
                } else {
                    fields["verified"] = true
                }
            } else if cur3.own != nil && !cur3.agree {
                outcome = "completed_unverified"
                // Only currency codes are named: anything else is "an invalid currency", never its value.
                let named = cur3.named + (cur3.invalid ? ["an invalid currency"] : [])
                warning = "Shop's answer names conflicting currencies for what it charged (\(named.joined(separator: ", ")))"
            } else {
                outcome = "completed_unverified"
                warning = "Shop's answer doesn't say plainly what it charged (one total and its currency)"
            }
        }
        // What the outcome does to the spending record: the core's (vault/PaymentServer.swift settleAccountCompletion).
        settleAccountCompletion(pu, s, name: name, outcome: outcome, extras: extras, fields: &fields, warning: &warning)
        fields["outcome"] = outcome
        if let w = warning {
            fields["warning"] = w + ": check the order in Shop and tell the user"
            say("          WARNING: \(w)")
        }
        let res: [String: Any] = outcome.hasPrefix("completed") ? ["ok": true, "status": "ok"]
            : (why3 != nil && unsent3 ? ["ok": false, "status": "error",
                                          "reason": "\(why3 ?? ""): nothing reached Shop's CLI, so the checkout wasn't completed (start it again)"]
               : ["ok": false, "status": "error", "reason": "Shop's checkout outcome: \(outcome); never complete it again: read it with `shop checkout get` and tell the user"])
        return payFinish("pay", fields, res, who, approval: auth.how, requestID: auth.requestID, event: "payment.end")
    }

    /// Shop's CLI said plainly that nothing was done: its own refusal before sending (a usage or input error) or Shop's
    /// refusal for want of a valid sign-in, as `{"ok": false, "error": {"code": ...}}` with no data. Only that settles a
    /// completion as failed.
    /// Any other failure (a transport error, an upstream or merchant error, a checkout that isn't completed, a bare
    /// `{"ok": false}`, a code it doesn't know) leaves what was charged unknown: the entry stays blocked (spend-resolve).
    func shopNothingSent(_ ans: [String: Any]?) -> Bool {
        guard let a = ans, let ok = a["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(), !ok.boolValue, a["data"] == nil,
              let e = a["error"] as? [String: Any], let code = e["code"] as? String else { return false }
        return shopNothingSentCodes.contains(code)
    }
}

/// A file Shop's CLI wrote with a card in it: overwritten with zeros, then removed.
func scrubFile(_ path: String) {
    var st = stat()
    guard lstat(path, &st) == 0 else { return }
    if (st.st_mode & S_IFMT) == S_IFREG {
        let fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd >= 0 {
            let zeros = [UInt8](repeating: 0, count: Int(min(st.st_size, 1 << 20)))
            _ = writeAll(fd, zeros)
            _ = fsync(fd)
            close(fd)
        }
    }
    unlink(path)
}
