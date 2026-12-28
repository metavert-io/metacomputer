// mcomp-vault, the merchants' rules rail (payments/merchant-rules/; README.md there): a merchant's published rules for
// agents (SECURITY.md, "Paying for things").
//
// Before a card goes into a checkout, the unlock process reads the merchant's /agents.md and its UCP profile
// (/.well-known/ucp) from this Mac. Where /agents.md says not to script checkout forms or enter card details (Shopify's
// stores say so, for one), the purchase is refused and the agent hands payment to the user (`metacomputer handoff`).
// What's read is untrusted: only fixed rule names, a few payment-handler ids of a fixed shape and yes/no answers come
// out of it, never its words. The purchase's own decision on them stays in the core (PaymentServer.swift opPay); with
// Web Bot Auth on (payments/web-bot-auth/), these requests carry its signature.
import CryptoKit
import Darwin
import Foundation


// MARK: - the rules

struct MerchantRules {
    var agentsMD = "skipped"            // found | none | unclear (truncated, not text, a web page, an odd answer) | error | skipped
    var ucp = "skipped"                 // found | none | error | skipped
    var forbids: [String] = []          // no-scripted-checkout | no-card-entry
    var buyerContinues = false          // it asks agents to hand checkout to the buyer
    var shopify = false
    var handlers: [String] = []         // UCP payment handler ids (reverse-DNS names only)
    var ap2 = false                     // the UCP profile mentions AP2
    var note: String?                   // why it wasn't read, in this program's words
    var signed = false                  // the requests carried a Web Bot Auth signature
    var understood = true               // /agents.md was read whole and every rule in it about checkout or agents understood

    /// A ban, or the store asking agents to have the buyer complete checkout (a handoff, not a card fill).
    var forbidden: Bool { !forbids.isEmpty || buyerContinues }
    /// Whether the rules are known: read whole and understood (parseAgentsMD), or plainly absent. Anything else is "can't
    /// tell", which an agent card refuses and an approval shows; it's never taken as permission. A file that was read is
    /// told apart from one that was understood: a rule about checkout or agents it can't read makes it "can't tell" too.
    var known: Bool { (agentsMD == "found" && understood) || agentsMD == "none" }

    /// One line for the approval, the output and the terminal.
    var summary: String {
        if forbidden {
            var parts = forbids.map { $0 == "no-card-entry" ? "entering card details" : "scripted checkout" }
            if buyerContinues { parts.append("anything but the buyer completing checkout") }
            return "its /agents.md forbids " + parts.joined(separator: " and ")
        }
        switch agentsMD {
        case "found" where !understood:     // (a ban or a handoff is said above: it decides first)
            return "can't tell (its /agents.md has a rule about checkout, payment or agents that this can't read)" + (shopify ? " (a Shopify store)" : "")
        case "found": return "/agents.md published, nothing in it against card entry" + (shopify ? " (a Shopify store)" : "")
        case "none": return "no /agents.md published" + (shopify ? " (a Shopify store)" : "")
        case "error", "unclear": return "can't tell (\(note ?? "unreadable"))"
        default: return "can't tell (\(note ?? "not checked"))"
        }
    }

    var record: [String: Any] {
        var d: [String: Any] = ["agents_md": agentsMD, "ucp": ucp, "forbids": forbids, "buyer_continues": buyerContinues,
                                "shopify": shopify, "payment_handlers": handlers, "ap2_advertised": ap2, "summary": summary]
        if signed { d["web_bot_auth"] = true }
        // Only where it decides (the rules aren't a ban or a handoff already): every other record stays as it was.
        if agentsMD == "found" && !understood && !forbidden { d["agents_md_understood"] = false }
        return d
    }
}

/// Lower-cased, Markdown emphasis and code marks dropped, whitespace folded: what the patterns read.
func normalizeRulesText(_ s: String) -> String {
    var t = String(s.prefix(256 << 10)).lowercased()
    for ch in ["*", "`", "_", "\u{2019}"] { t = t.replacingOccurrences(of: ch, with: ch == "\u{2019}" ? "'" : "") }
    return t.split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
}

/// How much of an /agents.md is read. A store writes it, and the unlock process does nothing else while its patterns run:
/// what's past these is unread, so the file is "can't tell" (a ban or a handoff found before them still counts).
let rulesMaxLines = 2000
let rulesMaxSentences = 2000
/// The longest sentence read as a permission: its forms take any number of verbs ("browse, compare, buy, ...").
let rulesMaxPermission = 300

/// The blocks of an /agents.md and their sentences, as the understood check reads them: lower-cased, emphasis and code
/// marks dropped, a web address as the word "url". A block ends at a blank line, and a heading or a list item is a block
/// of its own (its marker taken off); the lines of a paragraph or a list item wrapped onto the next line are joined
/// first, so a sentence carried over a line break stays one sentence ("Agents may complete checkout" then "only if a
/// human confirms."). Within a block, sentences end at a . ! ? or ; followed by a space or the end (never inside a web
/// address, a domain or "e.g."); spaces folded, the closing mark taken off. `whole`: there was no more than is read.
func rulesBlocks(_ s: String) -> (blocks: [(heading: Bool, sentences: [String])], whole: Bool) {
    var t = String(s.prefix(256 << 10)).lowercased().replacingOccurrences(of: "\r\n", with: "\n")
    t = t.replacingOccurrences(of: "\\bhttps?://[^\\s<>()\\[\\]]+", with: "url", options: .regularExpression)
    t = t.replacingOccurrences(of: "\\b(e\\.g|i\\.e)\\.", with: "$1", options: .regularExpression)
    var blocks: [(heading: Bool, text: String)] = []
    var open = false                    // a paragraph or a list item that the next plain line carries on
    let lines = t.components(separatedBy: CharacterSet.newlines)
    for raw in lines.prefix(rulesMaxLines) {
        var line = raw.replacingOccurrences(of: "^\\s*(?:>\\s?)*", with: "", options: .regularExpression)
        if line.trimmingCharacters(in: .whitespaces).isEmpty { open = false; continue }
        let heading = matches(line, "^#{1,6}(?:\\s|$)")
        let item = !heading && matches(line, "^(?:[-+*\u{2022}]|\\d{1,3}[.)])\\s+")
        if heading || item { line = line.replacingOccurrences(of: "^(?:#{1,6}|[-+*\u{2022}]|\\d{1,3}[.)])\\s*", with: "", options: .regularExpression) }
        if heading {
            blocks.append((true, line))
            open = false
        } else if item || !open {
            blocks.append((false, line))
            open = true
        } else {
            blocks[blocks.count - 1].text += " " + line
        }
    }
    var left = rulesMaxSentences
    let out = blocks.map { b -> (heading: Bool, sentences: [String]) in
        var x = b.text
        for ch in ["*", "`", "_", "\u{2019}"] { x = x.replacingOccurrences(of: ch, with: ch == "\u{2019}" ? "'" : "") }
        x = x.replacingOccurrences(of: "([.!?;])(?=\\s|$)", with: "$1\n", options: .regularExpression)
        let parts = x.split(separator: "\n").map { $0.split(whereSeparator: { $0.isWhitespace }).joined(separator: " ") }
            .filter { !$0.isEmpty }
        let sentences = parts.enumerated().prefix(max(0, left)).compactMap { k, words -> String? in
            // One closing full stop or exclamation mark goes, and a ";" only where the block went on after it (it split the
            // block). Everything else stays, so the sentence is never a permission (permissiveClauses are anchored), nor
            // any other rule this recognises as a whole: a question's "?", a lead-in's ":" or ",", an ellipsis ("..." or
            // "…"), or a ";" that ends a block or a heading.
            var bare = words
            if bare.hasSuffix(";") && k < parts.count - 1 {
                bare.removeLast()
            } else if (bare.hasSuffix(".") && !bare.hasSuffix("..")) || bare.hasSuffix("!") {
                bare.removeLast()
            }
            bare = bare.trimmingCharacters(in: .whitespaces)
            // A part that is empty once its mark is off, or only punctuation ("Agents may buy. . .", "Agents may buy; ."),
            // is kept as it was: it's no rule this knows, so the file is "can't tell", never read as the sentence before.
            if bare.isEmpty || !bare.contains(where: { $0.isLetter || $0.isNumber }) { return words }
            return bare
        }
        left -= parts.count
        return (b.heading, sentences)
    }
    return (out, lines.count <= rulesMaxLines && left >= 0)
}

/// What agents.md's understood check takes as plainly permissive: a whole sentence (anchored, nothing after it) in one of
/// a few fixed forms: someone acting for the buyer may, can or is welcome to browse, buy or check out ("You may browse,
/// compare and buy for a buyer who asked you to."); "check out" only on its own, never "check out" a thing (that's
/// looking at it: "Agents may check out our catalog."); checkout or purchasing is open to agents, welcome or allowed ("Checkout
/// is open to agents acting for a buyer.", "Automated purchasing is welcome."); agents are welcome. A condition, a limit, a
/// channel, a contrast or any other words after it ("Agents may complete checkout if the buyer is present.", "Agents can
/// purchase up to $50.", "Agents may browse, but checkout is reserved for customers.") isn't one of them.
let permissiveClauses: [String] = {
    let actor = "(?:(?:ai |shopping |automated |autonomous |software )?(?:agents?|assistants?|bots?)|llms?)"
    let who = "(?:you|\(actor))"
    let verb = "(?:browse|compare|search|shop|buy|purchase|order|pay|complete (?:the |a |your )?(?:checkout|purchases?|orders?)"
        + "|place (?:an? |your )?orders?|make (?:a )?purchases?|add (?:items|products) to (?:the |a |your )?cart|use (?:the |our )?checkout)"
    let thing = "(?: (?:(?:the|our|this) )?(?:products?|items?|catalog(?:ue)?|store|shop|site|prices?))?"
    // "check out" takes no thing: "check out our catalog" is looking. Nothing here may read the same words two ways: each
    // of the many verbs a sentence may hold would double the time a sentence that isn't a permission takes.
    let one = "(?:\(verb)\(thing)|check ?out)"
    let verbs = "\(one)(?:(?:,| and|, and| or|, or) \(one))*"
    let buyer = "(?:a|the|your|their) (?:buyer|user|customer|shopper|person)"
    let forWhom = "(?: (?:for|on behalf of) \(buyer)(?: who (?:asked|asks) (?:you|them|it)(?: to)?)?)?"
    let here = "(?: (?:here|on this (?:site|store|shop)|in this (?:store|shop)))?"
    let act = "(?:(?:automated|agentic|ai|agent|bot|scripted|programmatic) )?(?:check ?out|checkouts|purchasing|purchases|ordering|orders|buying|shopping)"
    return ["^\(who) (?:may|can|(?:is|are) (?:welcome|allowed|permitted|free|invited|encouraged) to) (?:also )?\(verbs)\(here)\(forWhom)\(here)$",
            "^\(act) (?:is|are) (?:open to \(actor)(?: acting (?:for|on behalf of) \(buyer))?|welcome|allowed|permitted)\(here)$",
            "^\(actor) (?:is|are) (?:welcome|allowed|permitted)\(here)$"]
}()

/// A heading or label made only of these words names a topic, not a rule ("# Agents", "## Checkout for AI agents").
let rulesTitleWords: Set<String> = ["agents", "agent", "ai", "bots", "bot", "llm", "llms", "robots", "automated", "automation", "agentic",
                                    "assistants", "checkout", "checkouts", "check-out", "purchasing", "purchases", "payments", "payment",
                                    "orders", "ordering", "shopping", "commerce", "for", "and", "&", "the", "a", "an", "of", "to", "about",
                                    "rules", "rule", "policy", "policies", "guidelines", "guide", "instructions", "notes", "information"]

/// The few lines besides rules that a file granting permission may hold (read lower-cased, a web address as "url"): a
/// title that only names the topic (rulesTitleWords), a thank-you, or a contact line that's only a web address or an
/// email address, with at most a one-word label ("Contact: support@shop.example", "Help: https://...").
let rulesNeutralLines = ["^(?:thank you|thanks)(?: for (?:shopping|visiting|reading))?(?: with us)?$",
                         "^(?:(?:contact|questions|support|help|email|e-mail|docs|documentation)(?: us)?:? )?(?:url|[a-z0-9._%+-]+@[a-z0-9-]+(?:\\.[a-z0-9-]+)+)$"]

func rulesNeutral(_ x: String) -> Bool {
    x.split(separator: " ").allSatisfy({ rulesTitleWords.contains(String($0)) }) || rulesNeutralLines.contains(where: { matches(x, $0) })
}

/// What makes a permissive form permission for checkout itself: buying, ordering, paying or checkout.
let rulesCheckoutWords = "\\b(?:buy|buying|purchas\\w*|order|orders|ordering|pay|check ?outs?|checkout|place (?:an? |your )?orders?)\\b"

/// Words that restrict or qualify: any of them outside a rule the vault knows or a permissive form makes the rules "can't
/// tell" (parseAgentsMD), wherever it is in the file. Whole words, case already folded.
let rulesRestrictiveWords = "\\b(?:only|unless|if|except\\w*|provided|subject|but|however|must|requir\\w*|prior|consent\\w*|"
    + "approv\\w*|confirm\\w*|humans?|buyers?|customers?|present|not|no|never|cannot|disabled?|disallow\\w*|prohibit\\w*|"
    + "forbid\\w*|reserved|restrict\\w*|limit\\w*|up to|max|maximum|may lead|closures?|suspen\\w*|bans?|banned|block\\w*)\\b|n't\\b"

/// The rules in a merchant's /agents.md that matter for a card fill. Patterns stay within one sentence; one that reads a
/// sentence as a ban when it isn't errs toward handing payment to the user. `understood`: every sentence about checkout,
/// payment, purchases, orders, agents, bots, scripts or automation is one of those rules, or plainly permissive as a whole
/// (permissiveClauses); any other ("Do not automate checkout.", "Agents may browse, but leave checkout to the buyer") leaves
/// the rules unknown, never taken as permission.
func parseAgentsMD(_ text: String) -> (forbids: [String], buyerContinues: Bool, shopify: Bool, understood: Bool) {
    let t = normalizeRulesText(text)
    let neg = "(?:do not|don't|never|must not|may not|should not|cannot|can't|are not (?:allowed|permitted) to|is not (?:allowed|permitted))"
    let s = "[^.!?;]"
    let scripted = [
        "\(neg)\\b\(s){0,80}\\bscript(?:ed|ing|s)?\\b\(s){0,60}\\b(?:checkout|check-out|forms?|payments?|page controls)",
        "\(neg)\\b\(s){0,40}\\bfall ?back\\b\(s){0,40}\\bscript",
        "\\b(?:automated|scripted|bot|headless)[- ]?(?:checkouts?|purchases?|purchasing)\\b\(s){0,40}\\b(?:not (?:allowed|permitted)|prohibited|forbidden|disallowed)",
        "\\b(?:no|disallow:?)\\s+(?:automated|scripted|bot|headless)[- ]?(?:checkouts?|purchases?|purchasing)\\b",
    ]
    let cardEntry = [
        "\(neg)\\b\(s){0,60}\\b(?:enter|entering|type|typing|fill|filling|input|submit|submitting|paste|pasting)\\b\(s){0,40}\\b(?:card|payment|credit card) (?:details|information|info|numbers?|data|credentials?|forms?|fields?)",
    ]
    let handoff = [
        "\\bask the (?:buyer|user|customer|shopper|human) to (?:continue|complete|finish|pay)\\b",
        "\\bhand (?:off|over)\\b\(s){0,40}\\b(?:buyer|user|customer|shopper|human)\\b",
    ]
    // One parse decides everything: bans and handoffs are found in the same blocks and sentences the understood check
    // reads (rulesBlocks: blockquote markers stripped, wrapped lines joined), so a rule it recognises is always enforced.
    let (blocks, whole) = rulesBlocks(text)
    // What each sentence is, found once however often the checks below ask.
    var seen: [String: (scripted: Bool, cardEntry: Bool, handoff: Bool, permissive: Bool)] = [:]
    func kind(_ x: String) -> (scripted: Bool, cardEntry: Bool, handoff: Bool, permissive: Bool) {
        if let k = seen[x] { return k }
        func any(_ ps: [String]) -> Bool { ps.contains { matches(x, $0) } }
        let k = (any(scripted), any(cardEntry), any(handoff), x.utf8.count <= rulesMaxPermission && any(permissiveClauses))
        seen[x] = k
        return k
    }
    var forbids: [String] = []
    if blocks.contains(where: { $0.sentences.contains { kind($0).scripted } }) { forbids.append("no-scripted-checkout") }
    if blocks.contains(where: { $0.sentences.contains { kind($0).cardEntry } }) { forbids.append("no-card-entry") }
    // Understood: every sentence that speaks of checkout, payment, purchases, orders, agents, bots, scripts or automation
    // is one of the rules above (a ban, a handoff: those decide first), a heading or label that only names the topic, or
    // plainly permissive as a whole (permissiveClauses); and a permissive sentence counts only when nothing in its block
    // qualifies it: every other sentence there, on the topic or not, is one of those rules or permissive too ("Agents may
    // check out; only with prior written consent." isn't). Any other sentence about them, a mixed or qualified one, a
    // mixed block ("Do not automate checkout.", "Agents can purchase up to $50.") leaves the rules "can't tell": an agent
    // card refuses there, and an asking card's question says so. Blocks and sentences: rulesBlocks (a soft-wrapped line
    // carries its sentence on); the block right after a heading or label that names the topic speaks of it too
    // ("## Automated checkout" then "Disabled.").
    let topic = "\\b(?:check[- ]?outs?|checking out|purchas\\w*|buy\\w*|pay\\w*|cards?|(?<!in )orders?|carts?|transactions?|billing|forms?|"
        + "agents?|ai|llms?|bots?|robots?|script\\w*|automat\\w*|headless|programmatic\\w*)\\b"
    func rule(_ x: String) -> Bool { let k = kind(x); return k.scripted || k.cardEntry || k.handoff }
    func permissive(_ x: String) -> Bool { kind(x).permissive }
    var understood = true, titled = false
    for block in blocks {
        let onTopic = block.sentences.contains { matches($0, topic) }
        if block.sentences.count == 1, block.sentences[0].split(separator: " ").allSatisfy({ rulesTitleWords.contains(String($0)) }) {
            titled = onTopic                // a heading or label: what comes next speaks of its topic
            continue
        }
        if block.heading && !onTopic && !titled { continue }
        if block.sentences.contains(where: { (titled || matches($0, topic)) && !rule($0) && !permissive($0) && !rulesNeutral($0) }) { understood = false }
        // A permission with anything else beside it in its block (a condition carried on, a fragment after a ";") is mixed.
        if block.sentences.contains(where: permissive) && !block.sentences.allSatisfy({ rule($0) || permissive($0) }) {
            understood = false
        }
        titled = false
    }
    // Conservative by construction, across the whole file: a word that restricts or qualifies (rulesRestrictiveWords)
    // anywhere outside a ban, a handoff or a permissive form the vault knows, in any block, heading or list item, with a
    // topic word or without, leaves the rules "can't tell" ("Agents may buy." then "Only with prior written consent.", or
    // "## Automated checkout" then "### Disabled"): a permission survives only with nothing restrictive left over.
    for block in blocks {
        if block.sentences.contains(where: { !rule($0) && !permissive($0) && matches($0, rulesRestrictiveWords) }) { understood = false }
    }
    // An allow-list, always: every sentence, fragment and heading in the file must be recognised (a ban, a handoff, a
    // permissive form, a title that only names the topic, or one of a few neutral lines: rulesNeutralLines), whether or
    // not it grants anything. Anything else ("Exclusively via our API.", "After obtaining written authorization.", pages
    // of API documentation, a rule in another language) leaves the rules "can't tell": a file is understood only when the
    // vault can read all of it.
    for block in blocks {
        for x in block.sentences where !rule(x) && !permissive(x) && !rulesNeutral(x) { understood = false }
    }
    // Only text this reads: an invisible or default-ignorable character, or a letter or mark outside ASCII (a language it
    // doesn't read, a word split by a zero-width space), leaves it "can't tell".
    if text.unicodeScalars.contains(where: { c in
        let cat = c.properties.generalCategory
        return cat == .format || c.properties.isDefaultIgnorableCodePoint
            || (!c.isASCII && (c.properties.isAlphabetic || cat == .nonspacingMark || cat == .spacingMark || cat == .enclosingMark))
    }) {
        understood = false
    }
    // Browsing, comparing, searching or filling a cart isn't checkout: permission for card entry needs a permissive form
    // that names buying, ordering, paying or checkout ("Agents may browse products and compare prices." alone isn't).
    let permissions = blocks.flatMap { $0.sentences.filter(permissive) }
    if !permissions.isEmpty && !permissions.contains(where: { matches($0, rulesCheckoutWords) }) { understood = false }
    // A found, non-empty file reads as allowing card entry only with an explicit checkout permission: one with only titles,
    // documentation links or contact lines ("# Checkout Policy for AI Agents" then "Docs: https://...") is "can't tell".
    // (A ban or a handoff decides first; an empty file reads as before.)
    let empty = text.unicodeScalars.allSatisfy { CharacterSet.whitespacesAndNewlines.contains($0) }
    if !empty && !permissions.contains(where: { matches($0, rulesCheckoutWords) }) { understood = false }
    // Only what's read: past 256 KiB (what the patterns read), or rulesBlocks' limits, the rest is unread, so the file is
    // "can't tell".
    if text.utf8.count > 256 << 10 || !whole { understood = false }
    return (forbids, blocks.contains { $0.sentences.contains { kind($0).handoff } }, t.contains("shopify"), understood)
}

/// A UCP profile's payment handler ids (reverse-DNS names, at most 16) and whether it names AP2 anywhere.
func parseUCPProfile(_ bytes: [UInt8]) -> (handlers: [String], ap2: Bool, shopify: Bool)? {
    guard let obj = try? JSONSerialization.jsonObject(with: Data(bytes.prefix(1 << 20))) else { return nil }
    var handlers: [String] = []
    var ap2 = false
    var seen = 0
    func walk(_ v: Any, _ key: String, _ depth: Int) {
        seen += 1
        guard depth < 12, seen < 20000 else { return }
        if let s = v as? String {
            let l = s.lowercased()
            if l.contains("ap2") { ap2 = true }
            if key.contains("handler") || key.contains("payment") || key == "id" || key == "name",
               matches(l, "^[a-z][a-z0-9-]{0,40}(\\.[a-z0-9_-]{1,40}){1,6}$"), key.contains("handler") || l.contains("pay") || l.contains("card"),
               !handlers.contains(l), handlers.count < 16 {
                handlers.append(l)
            }
        } else if let a = v as? [Any] {
            for x in a { walk(x, key, depth + 1) }
        } else if let d = v as? [String: Any] {
            for (k, x) in d {
                if k.lowercased().contains("ap2") { ap2 = true }
                walk(x, k.lowercased(), depth + 1)
            }
        }
    }
    walk(obj, "", 0)
    return (handlers.sorted(), ap2, handlers.contains { $0.hasPrefix("dev.shopify.") })
}

// MARK: - reading them

/// GET a URL on the merchant's own site: no cookies or cache, redirects only within that site, at most `maxBytes`.
final class SiteFetch: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let origin: String
    let maxBytes: Int
    let lock = NSLock()
    var data = [UInt8]()
    var status = 0
    var headers: [String: String] = [:]
    var failure: String?
    var truncated = false               // more than maxBytes came: what's here isn't the whole answer
    let done = DispatchSemaphore(value: 0)

    init(origin: String, maxBytes: Int) {
        self.origin = origin
        self.maxBytes = maxBytes
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        let o = request.url.flatMap { u in u.scheme.flatMap { s in u.host.map { h in "\(s)://\(h)" + (u.port.map { ":\($0)" } ?? "") } } }
        completionHandler(o.flatMap(canonicalOrigin) == origin ? request : nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        lock.lock()
        if let h = response as? HTTPURLResponse {
            status = h.statusCode
            for (k, v) in h.allHeaderFields { if let ks = k as? String, let vs = v as? String { headers[ks.lowercased()] = String(vs.prefix(200)) } }
        }
        lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive d: Data) {
        lock.lock()
        if data.count + d.count > maxBytes { truncated = true }
        data.append(contentsOf: d.prefix(max(0, maxBytes - data.count)))
        let full = truncated
        lock.unlock()
        if full { dataTask.cancel() }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        if let e = error as NSError?, !(e.code == NSURLErrorCancelled && truncated) {
            failure = e.code == NSURLErrorTimedOut ? "no answer in time" : (e.code == NSURLErrorCancelled ? "a redirect to another site" : "network error \(e.code)")
        }
        lock.unlock()
        done.signal()
    }
}

/// (status, body, headers, why not, truncated): truncated when the answer was longer than the limit (only its start is here).
func fetchFromSite(_ origin: String, path: String, timeout: TimeInterval, extraHeaders: [String: String] = [:]) -> (Int, [UInt8], [String: String], String?, Bool) {
    guard let url = URL(string: origin + path) else { return (0, [], [:], "bad address", false) }
    let cfg = URLSessionConfiguration.ephemeral
    cfg.httpCookieStorage = nil
    cfg.httpShouldSetCookies = false
    cfg.urlCache = nil
    cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    cfg.timeoutIntervalForRequest = timeout
    cfg.timeoutIntervalForResource = timeout
    cfg.connectionProxyDictionary = [:]
    let f = SiteFetch(origin: origin, maxBytes: 256 << 10)
    let session = URLSession(configuration: cfg, delegate: f, delegateQueue: nil)
    var req = URLRequest(url: url)
    req.setValue("metacomputer-vault (+https://github.com/metavert-io/metacomputer)", forHTTPHeaderField: "User-Agent")
    req.setValue("text/markdown, text/plain, application/json;q=0.9, */*;q=0.1", forHTTPHeaderField: "Accept")
    for (k, v) in extraHeaders { req.setValue(v, forHTTPHeaderField: k) }
    let task = session.dataTask(with: req)
    task.resume()
    if f.done.wait(timeout: .now() + timeout + 2) == .timedOut { task.cancel(); _ = f.done.wait(timeout: .now() + 2) }
    session.invalidateAndCancel()
    f.lock.lock()
    defer { f.lock.unlock() }
    if let why = f.failure { return (0, [], [:], why, false) }
    return (f.status, f.data, f.headers, nil, f.truncated)
}

/// What marks a web page (anywhere in an answer, lower-cased): an /agents.md that has one isn't plainly rules.
let htmlMarkers = ["<html", "<!doctype", "<head", "<body", "<script", "<meta", "<title", "<iframe", "<style", "<?xml", "<svg"]

/// A Content-Type's media type, lower-cased, without its parameters ("" when there's none).
func mediaType(_ h: String?) -> String {
    (h ?? "").lowercased().split(separator: ";").first.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
}

/// The merchant's rules, read now from this Mac (each request signed with Web Bot Auth when that's on).
func merchantRules(_ origin: String, wba: WebBotAuthKey? = nil, timeout: TimeInterval = 6) -> MerchantRules {
    var r = MerchantRules()
    if isLoopbackOrigin(origin) {
        var fetchLoopback = false
        #if MCOMP_VAULT_TESTING
        // Test builds only: a stand-in merchant served on this Mac's loopback.
        fetchLoopback = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_FETCH_LOOPBACK"] == "1"
        #endif
        if !fetchLoopback {
            r.note = "not checked: a page on the VM's own loopback, which this Mac can't reach"
            return r
        }
    }
    func headers() -> [String: String] {
        guard let k = wba, k.on, let h = wbaSignatureHeaders(k, authority: originAuthority(origin)) else { return [:] }
        r.signed = true
        return h
    }
    let (st, body, hdr, why, cut) = fetchFromSite(origin, path: "/agents.md", timeout: timeout, extraHeaders: headers())
    // Only a whole, readable rules file counts as rules, and only a plain 404 or 410 as none: anything else is "can't tell".
    if let why {
        r.agentsMD = "error"
        r.note = why
    } else if st == 404 || st == 410 {
        r.agentsMD = "none"
    } else if st != 200 {
        r.agentsMD = "unclear"
        r.note = "HTTP \(st)"
    } else if cut {
        r.agentsMD = "unclear"
        r.note = "its /agents.md is larger than this reads whole"
    } else if let text = String(bytes: body, encoding: .utf8) {
        // Plainly an agents.md, or "can't tell": served as text or Markdown (or with no type), no web page anywhere in it
        // (its markers, in the whole answer), no control characters.
        let ctype = mediaType(hdr["content-type"])
        let low = text.lowercased()
        if !["", "text/plain", "text/markdown", "text/x-markdown"].contains(ctype) {
            r.agentsMD = "unclear"
            r.note = "the site answered /agents.md as \(clean(ctype, max: 60)), not text or Markdown"
        } else if htmlMarkers.contains(where: { low.contains($0) }) {
            r.agentsMD = "unclear"
            r.note = "the site answered /agents.md with a web page"
        } else if text.unicodeScalars.contains(where: { ($0.value < 0x20 && !["\n", "\r", "\t"].contains($0)) || $0.value == 0x7F || $0.value == 0xFFFD }) {
            r.agentsMD = "unclear"
            r.note = "its /agents.md isn't plain text"
        } else {
            r.agentsMD = "found"
            let p = parseAgentsMD(text)
            r.forbids = p.forbids
            r.buyerContinues = p.buyerContinues
            r.shopify = p.shopify
            r.understood = p.understood
        }
    } else {
        r.agentsMD = "unclear"
        r.note = "its /agents.md isn't text"
    }
    if (hdr["powered-by"] ?? "").lowercased().contains("shopify") || hdr["x-shopid"] != nil { r.shopify = true }
    let (st2, body2, hdr2, why2, cut2) = fetchFromSite(origin, path: "/.well-known/ucp", timeout: timeout, extraHeaders: headers())
    let ctype2 = mediaType(hdr2["content-type"])
    if why2 != nil {
        r.ucp = "error"
    } else if cut2 {
        r.ucp = "unclear"
    } else if st2 == 200, ctype2 == "application/json" || ctype2.hasSuffix("+json"), let u = parseUCPProfile(body2) {
        r.ucp = "found"
        r.handlers = u.handlers
        r.ap2 = u.ap2
        if u.shopify { r.shopify = true }
    } else {
        r.ucp = st2 == 404 || st2 == 410 ? "none" : "unclear"
    }
    return r
}


/// `merchant-rules https://shop [--json]` (anyone, no unlock): what a merchant publishes for agents, read now.
/// `--file PATH` / `--ucp-file PATH` read saved copies instead.
func cmdMerchantRules(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let a = try parseArgs(argv, command: "merchant-rules")
    var r = MerchantRules()
    var origin = ""
    if a.last("file") != nil || a.last("ucp-file") != nil {
        guard a.positional.isEmpty else { throw usageError("usage: merchant-rules https://shop [--json] | merchant-rules --file AGENTS.md [--ucp-file PROFILE.json]") }
        if let f = a.last("file") {
            let p = parseAgentsMD(String(decoding: try readFileBytes(absolutePath(f), max: 1 << 20), as: UTF8.self))
            (r.agentsMD, r.forbids, r.buyerContinues, r.shopify, r.understood) = ("found", p.forbids, p.buyerContinues, p.shopify, p.understood)
        }
        if let f = a.last("ucp-file") {
            guard let u = parseUCPProfile(try readFileBytes(absolutePath(f), max: 1 << 20)) else { throw VaultError("\(f) isn't a JSON profile") }
            (r.ucp, r.handlers, r.ap2) = ("found", u.handlers, u.ap2)
            if u.shopify { r.shopify = true }
        }
    } else {
        guard a.positional.count == 1, let o = canonicalOrigin(a.positional[0]) else {
            throw usageError("usage: merchant-rules https://shop [--json]   (the site as https://host)")
        }
        origin = o
        r = merchantRules(o)
    }
    var out = r.record
    out["ok"] = true
    if !origin.isEmpty { out["origin"] = origin }
    out["card_fill"] = r.forbidden ? "forbidden" : (r.known ? "allowed" : "unclear")
    if r.forbidden || !r.known {
        out["next"] = "stop at the review step and hand payment to the user: metacomputer handoff --why payment --say \"…\""
    }
    if a.has("json") { oprint(jsonLine((cleanAll(out) as? [String: Any]) ?? [:])); return Exit.ok }
    oprint(clean("agent rules:    \(r.summary)", max: 300))
    oprint("card fill:      " + (r.forbidden ? "forbidden here: hand payment to the user (metacomputer handoff --why payment)"
                                 : (r.known ? "allowed (with your approval)" : "can't tell: an agent card refuses; hand payment to the user if unsure")))
    if r.buyerContinues { oprint("checkout:       the site asks agents to have the buyer continue on its checkout page") }
    oprint("UCP profile:    \(r.ucp)" + (r.handlers.isEmpty ? "" : ", payment handlers \(r.handlers.joined(separator: ", "))")
           + (r.ap2 ? "; mentions AP2" : ""))
    if r.shopify { oprint("Shopify:        yes: check out through your own Shop account (metacomputer shop) instead of a card fill") }
    return Exit.ok
}

// MARK: - the rail

enum MerchantRulesRail: PaymentRail {
    static var name: String { "merchant-rules" }
    static var argSpecs: [String: ArgSpec] {
        ["merchant-rules": ArgSpec(values: ["file", "ucp-file"], flags: ["json"], words: 0...1)]
    }
    static func run(_ cmd: String, _ paths: Paths, _ argv: [String]) throws -> Int32? {
        cmd == "merchant-rules" ? try cmdMerchantRules(paths, argv) : nil
    }
    static var help: [RailHelp] {
        [RailHelp(section: .anywhere, order: 40,
                  text: "  merchant-rules https://shop [--json]   what a merchant publishes for agents (/agents.md, UCP profile); no unlock needed\n")]
    }
    static var selftests: [(order: Int, run: (RailCheck) -> Void)] { [(100, merchantRulesSelftest)] }
}

/// Merchants' agent rules: what /agents.md and a UCP profile say.
private func merchantRulesSelftest(_ check: RailCheck) {
    let shopify = parseAgentsMD("## Checkout\nDo not work around the tools by *scripting* checkout forms or page controls.\n"
                                + "If checkout tools are unavailable, ask the buyer to continue on the checkout page. Do not fall back to scripted form fills.\nPowered by Shopify.")
    check("agents.md: a ban on scripted checkout", shopify.forbids == ["no-scripted-checkout"] && shopify.buyerContinues && shopify.shopify)
    check("agents.md: a ban on entering card details", parseAgentsMD("Agents must never enter card details for a buyer.").forbids == ["no-card-entry"])
    check("agents.md: nothing against it", parseAgentsMD("# Agents\nYou may browse and compare. Checkout is open to agents acting for a buyer.").forbids.isEmpty)
    let unread = parseAgentsMD("# Agents\nDo not automate checkout.\n")
    check("agents.md: a rule about checkout it can't read is not understood (never taken as permission)", unread.forbids.isEmpty && !unread.understood
          && parseAgentsMD("# Agents\nYou may browse and compare. Checkout is open to agents acting for a buyer.").understood
          && parseAgentsMD("Automated purchasing is welcome.\n\nThank you.").understood)
    let qualified = ["Agents may browse, but checkout is reserved for customers.", "Agents may complete checkout if the buyer is present.",
                     "Agents can purchase up to $50.", "Agents may complete checkout via our API.", "# Agents\n- Agents may browse products\n- Automated checkout is disabled\n"]
    check("agents.md: permission only from a whole permissive sentence (a restriction after it, a condition, a limit, another channel, "
          + "or the next list item's rule is can't tell)", qualified.allSatisfy { !parseAgentsMD($0).understood && parseAgentsMD($0).forbids.isEmpty }
          && parseAgentsMD("# Agents\n- Agents may browse, compare and buy products for a buyer who asked them to.\n- Checkout is open to agents.\n"
                           + "\nHelp: https://shop.example.com/checkout/help\n").understood)
    let carried = ["Agents may complete checkout\nonly if a human confirms.", "Agents may buy\nonly with prior written consent.",
                   "Agents may check out; only with prior written consent.", "Agents may complete checkout\r\nonly if a human confirms.",
                   "# Agents\n- Agents may buy products\n  only with prior written consent.\n"]
    check("agents.md: a permission's block is read whole (a condition on the next line, after a ';', or in the list item's "
          + "next line is can't tell)", carried.allSatisfy { !parseAgentsMD($0).understood && parseAgentsMD($0).forbids.isEmpty }
          && parseAgentsMD("Agents may check out.\n\nContact: support@shop.example\n").understood)
    let apart = ["## Automated checkout\n### Disabled\n", "Agents may buy.\n\nOnly with prior written consent.",
                 "- Agents may buy.\n- Only with prior written consent.\n", "# Agents\nAgents may browse and buy.\n\n## Payment\nA human confirms every order.\n"]
    check("agents.md: a restricting word anywhere outside a rule it knows (another paragraph, list item or heading) is can't tell",
          apart.allSatisfy { !parseAgentsMD($0).understood && parseAgentsMD($0).forbids.isEmpty }
          && parseAgentsMD("# Agents\nAgents may browse and buy.\n\n## Agents\nThanks for shopping with us.\n").understood)
    let unrecognised = ["Agents may buy.\n\nAfter obtaining written authorization.", "Agents may buy.\n\nWith written permission.",
                        "Agents may buy.\n\nExclusively via our API.", "Agents may check out.\n\nShipping takes three days.\n",
                        "Automated purchasing is welcome.\n\nPowered by Shopify."]
    check("agents.md: with a permission, every other line must be recognised (a rule, a title, a thank-you, a contact line)",
          unrecognised.allSatisfy { !parseAgentsMD($0).understood && parseAgentsMD($0).forbids.isEmpty }
          && !parseAgentsMD("Shipping takes three days.\n").understood && !parseAgentsMD("# Agents\n\nThank you.\n").understood)
    let quoted = parseAgentsMD("Agents may buy.\n\n> No automated\n> checkout.")
    let quotedHandoff = parseAgentsMD("Agents may buy.\n\n> Ask the buyer to\n> complete checkout.")
    check("agents.md: one parse decides what's recognised and what's enforced (a quoted, wrapped ban or handoff is one)",
          quoted.forbids == ["no-scripted-checkout"] && quotedHandoff.buyerContinues
          && parseAgentsMD("Agents may buy.\n\n- Ask the buyer to\n  complete checkout.\n").buyerContinues)
    let unreadAll = ["Exclusively via our API.\n", "# Agents\n\nThank you for visiting.\n\nExclusively via our API.\n",
                  "Le paiement par carte est interdit.\n", "N\u{200B}o a\u{200B}utomated c\u{200B}heckout.\n",
                  "# Agents\n\nAgents may browse products and compare prices.\n", "Agents may search the catalog and add items to the cart.\n"]
    check("agents.md: every line recognised, whether or not it grants anything; only text it reads; browsing isn't checkout",
          unreadAll.allSatisfy { !parseAgentsMD($0).understood && parseAgentsMD($0).forbids.isEmpty }
          && parseAgentsMD("# Agents\n\nAgents may browse and buy.\n").understood)
    let noPermission = ["# Checkout Policy for AI Agents\n\nDocs: https://shop.example/x\n", "# Agents\n\nhttps://shop.example/t\n",
                        "## Checkout is open to agents?\n\nDocs: https://shop.example/faq\n", "Agents may buy?\n"]
    check("agents.md: card entry needs an explicit checkout permission (titles, links, contact lines alone, or a permission "
          + "asked as a question, are can't tell); an empty file reads as before",
          noPermission.allSatisfy { !parseAgentsMD($0).understood && parseAgentsMD($0).forbids.isEmpty }
          && parseAgentsMD("").understood && parseAgentsMD("  \n").understood && parseAgentsMD("Agents may buy.\n").understood)
    let browsingOnly = ["Agents may check out our catalog and compare prices.\n", "Agents are welcome to check out our products.\n",
                        "AI agents may check out this site.\n", "## Checkout is open to agents:\n\nDocs: https://shop.example/checkout-requirements\n",
                        "Agents may buy:\n\nhttps://shop.example/agent-rules\n", "Agents may buy,\n",
                        "Agents may buy.\n\n" + String(repeating: "Thank you.\n", count: (256 << 10) / 11 + 1)]
    check("agents.md: \"check out\" a thing is looking at it, not checkout; a sentence or heading ending in \":\" or \",\" isn't a "
          + "permission; a file past 256 KiB is can't tell; \"Agents may check out.\" and \"Agents may complete checkout.\" still allow it",
          browsingOnly.allSatisfy { !parseAgentsMD($0).understood }
          && parseAgentsMD("Agents may check out.\n").understood && parseAgentsMD("Agents may complete checkout.\n").understood)
    check("agents.md: an ellipsis, or a \";\" that ends a block or a heading, is never a permission; one closing full stop or "
          + "exclamation mark is taken off, and a \";\" that splits a block",
          ["Agents may buy...\n\nDocs: https://shop.example/r\n", "Agents may buy;\n\nDocs: https://shop.example/r\n", "Agents may buy\u{2026}\n",
           "## Agents may buy;\n", "Agents may buy..\n"].allSatisfy { !parseAgentsMD($0).understood }
          && parseAgentsMD("Agents may buy!\n").understood && parseAgentsMD("Agents may buy; agents may check out.\n").understood)
    check("agents.md: a part that is empty or only punctuation once its mark is off (a spaced ellipsis, \"; .\", \". !\") "
          + "leaves the file can't tell, never dropped",
          ["Agents may buy. . .\n", "Agents may buy; .\n", "Agents may buy. !\n"].allSatisfy { !parseAgentsMD($0).understood }
          && parseAgentsMD("Agents may buy.\n").understood)
    check("UCP profile: handlers and AP2", parseUCPProfile(Array(#"{"payment":{"handlers":[{"id":"dev.shopify.shop_pay"},{"id":"com.google.pay"}]},"capabilities":["dev.ucp.shopping.ap2_mandate"]}"#.utf8))
          .map { $0.handlers == ["com.google.pay", "dev.shopify.shop_pay"] && $0.ap2 && $0.shopify } == true)
}
