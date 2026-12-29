// mcomp-vault: payment cards and purchases (SECURITY.md, "Paying for things").
//
// A card is a secret of kind `card`: its parts (number, expiry, security code, name, billing postal code) are one JSON
// value, typed by the user at their own terminal (`set NAME --kind card`) or read straight from a Shop spend request's
// card file (`shop-card`). It carries a label (what approvals, lists and the audit log call it), a pay policy (`ask`:
// every purchase asks the user, the default; `agent`: purchases within the caps don't ask) and optional caps (per
// purchase, per period, per merchant) that the unlock process enforces. A secret of kind `shop` holds no value: it's the
// policy and caps for purchases through the user's own Shop account (`metacomputer shop complete`).
//
// A purchase (`pay`) is approved once and then fills the card's parts, each at most once, into the one tab on the
// merchant's site, for a few minutes. The approval names the site the browser reports, the total the page shows (the
// page's own claim) and the card's label. Nothing here ever prints, logs or records a card's parts.
import Darwin
import Foundation

// MARK: - the card's parts

/// The parts a purchase can fill, and what each one types.
let cardParts = ["number", "exp", "exp-long", "exp-month", "exp-year", "exp-year2", "cvc", "name", "zip"]
let cardPartWords: [String: String] = [
    "number": "the card number", "exp": "the expiry as MM/YY", "exp-long": "the expiry as MM/YYYY", "exp-month": "the expiry month (MM)",
    "exp-year": "the expiry year (YYYY)", "exp-year2": "the expiry year (YY)", "cvc": "the security code", "name": "the name on the card",
    "zip": "the billing ZIP or postal code"]

/// How long an approved purchase may fill its card's parts.
let purchaseSeconds = 600
/// At most this many purchases in the hub's file (purchases-active.json) at once: past it, new purchases are refused until
/// older ones' windows pass (never an entry dropped to make room).
let activePurchasesMax = 1000
/// How long the hub keeps masking a purchase's card details after a fill ends (and after the purchase ends, when it
/// filled anything): what the fill made the page show has passed through the hub by then.
let purchaseSettleSeconds = 60

/// purchaseSeconds (test builds: MCOMP_VAULT_TEST_PURCHASE_SECONDS, for a purchase that ends during a fill).
func purchaseLifetime() -> Int {
    #if MCOMP_VAULT_TESTING
    if let s = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_PURCHASE_SECONDS"], let n = Int(s), n > 0 { return n }
    #endif
    return purchaseSeconds
}
/// How many times one part may be tried in one purchase (a fill the page refused can be tried again).
let purchasePartTries = 3
/// Payment-form sites a purchase may name (--frame-origin), and the longest site address an approval shows: with these,
/// every site that gets a card part fits, in full, in Touch ID's dialog, `requests` and the unlock terminal's question.
let payFramesMax = 3
let payOriginMax = 100
/// The most lines a purchase's question may have (none is ever dropped: a longer one isn't asked).
let payQuestionLines = 10

struct CardValue: Codable {
    var number: String          // digits only
    var exp_month: String       // "01"..."12"
    var exp_year: String        // "2030"
    var cvc: String             // 3 or 4 digits
    var name: String
    var zip: String?

    /// What one part types (nil: this card has none, like a missing postal code).
    func part(_ p: String) -> String? {
        switch p {
        case "number": return number
        case "exp": return exp_month + "/" + String(exp_year.suffix(2))
        case "exp-long": return exp_month + "/" + exp_year
        case "exp-month": return exp_month
        case "exp-year": return exp_year
        case "exp-year2": return String(exp_year.suffix(2))
        case "cvc": return cvc
        case "name": return name
        case "zip": return (zip ?? "").isEmpty ? nil : zip
        default: return nil
        }
    }

    func encoded() -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return (try? enc.encode(self)).map { String(decoding: $0, as: UTF8.self) } ?? ""
    }
}

func decodeCard(_ s: Secret) -> CardValue? {
    guard s.kind == "card" else { return nil }
    return try? JSONDecoder().decode(CardValue.self, from: Data(s.value.utf8))
}

/// The Luhn check every payment card number passes.
func luhnOK(_ digits: String) -> Bool {
    guard !digits.isEmpty, digits.allSatisfy({ $0.isASCII && $0.isNumber }) else { return false }
    var sum = 0
    for (i, ch) in digits.reversed().enumerated() {
        var d = Int(String(ch))!
        if i % 2 == 1 { d *= 2; if d > 9 { d -= 9 } }
        sum += d
    }
    return sum % 10 == 0
}

/// A card number as typed (spaces and dashes allowed): its digits, or nil when it isn't one.
/// A card number starts with 2-6 (Mastercard's 2-series, Amex, Visa, Mastercard, Discover and the like) and passes the card
/// check: the same shape the hub masks (lib/cardmask.py), so a number the vault accepts is one the hub would hide.
func cardNumber(_ typed: String) -> String? {
    let digits = typed.filter { $0 != " " && $0 != "-" }
    guard digits.count >= 12, digits.count <= 19, let f = digits.first, ("2"..."6").contains(f), luhnOK(digits) else { return nil }
    return digits
}

/// "MM/YY", "MM/YYYY", "MM-YY" or "MMYY": (month "01"-"12", year "20YY"), nil otherwise or when it's in the past.
func cardExpiry(_ typed: String, now: Date = Date()) -> (String, String)? {
    let t = typed.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: " ", with: "")
    var m = "", y = ""
    if let i = t.firstIndex(where: { $0 == "/" || $0 == "-" }) {
        m = String(t[..<i]); y = String(t[t.index(after: i)...])
    } else if t.count == 4 || t.count == 6 {
        m = String(t.prefix(2)); y = String(t.dropFirst(2))
    }
    guard (1...2).contains(m.count), m.allSatisfy({ $0.isASCII && $0.isNumber }), let mi = Int(m), (1...12).contains(mi),
          y.count == 2 || y.count == 4, y.allSatisfy({ $0.isASCII && $0.isNumber }), let yi = Int(y.count == 2 ? "20" + y : y) else { return nil }
    let cal = Calendar(identifier: .gregorian)
    let c = cal.dateComponents(in: TimeZone(identifier: "UTC")!, from: now)
    guard let cy = c.year, let cm = c.month, yi > cy || (yi == cy && mi >= cm), yi <= cy + 30 else { return nil }
    return (String(format: "%02d", mi), String(yi))
}

// MARK: - amounts

/// Minor-unit digits of a currency (ISO 4217): 2 unless it's one of these.
func currencyDigits(_ c: String) -> Int {
    if ["JPY", "KRW", "VND", "CLP", "ISK", "UGX", "XAF", "XOF", "PYG", "RWF", "KMF", "GNF", "VUV", "XPF", "BIF", "DJF"].contains(c) { return 0 }
    if ["BHD", "KWD", "OMR", "JOD", "TND", "LYD", "IQD"].contains(c) { return 3 }
    return 2
}

/// Currencies a page's total may name by code.
let knownCurrencies: Set<String> = ["USD", "EUR", "GBP", "CAD", "AUD", "NZD", "JPY", "CHF", "SEK", "NOK", "DKK", "INR", "HKD", "SGD",
                                    "MXN", "BRL", "PLN", "CZK", "ZAR", "KRW", "CNY", "ILS", "AED", "TRY", "HUF", "RON", "THB", "TWD"]

/// ISO 4217's codes: a page that names one of these that isn't supported above is refused, never read as another
/// currency. (Three capital letters that aren't a currency, like VAT, are just words.)
let iso4217Codes: Set<String> = Set(("AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BRL BSD BTN BWP BYN BZD CAD "
    + "CDF CHF CLP CNY COP CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HTG "
    + "HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK "
    + "MNT MOP MRU MUR MVR MWK MXN MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD "
    + "SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD UYU UZS VES VND VUV "
    + "WST XAF XCD XOF XPF YER ZAR ZMW ZWL").split(separator: " ").map(String.init))
let dollarCurrencies: Set<String> = ["USD", "CAD", "AUD", "NZD", "HKD", "SGD", "MXN", "TWD"]

func validCurrency(_ c: String) -> Bool { matches(c, "^[A-Z]{3}$") }

/// 1234 USD -> "USD 12.34"; with no currency, "12.34 (no currency shown)".
func formatMoney(_ minor: Int, _ currency: String?) -> String {
    let d = currency.map(currencyDigits) ?? 2
    var p = 1
    for _ in 0..<d { p *= 10 }
    let whole = minor / p, frac = minor % p
    let num = d == 0 ? "\(whole)" : "\(whole)." + String(format: "%0\(d)d", frac)
    return currency.map { "\($0) \(num)" } ?? "\(num) (no currency shown)"
}

/// An amount the user types for a cap ("50", "50.5", "1250.00"), in the currency's minor units.
func parseMajorAmount(_ s: String, currency: String) -> Int? {
    let d = currencyDigits(currency)
    let parts = s.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count <= 2, let w = parts.first, !w.isEmpty, w.count <= 9, w.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
    var frac = parts.count == 2 ? String(parts[1]) : ""
    guard frac.count <= d, frac.allSatisfy({ $0.isASCII && $0.isNumber }), !(parts.count == 2 && frac.isEmpty) else { return nil }
    while frac.count < d { frac += "0" }
    guard let v = Int(String(w) + frac), v > 0 else { return nil }
    return v
}

struct Money {
    var minor: Int
    var currency: String?
}

/// A number as a page writes it ("1,234.56", "1.234,56", "12,34", "1 200"): minor units, or nil when it can't be read
/// one way only.
func pageNumber(_ raw: String, currency: String?) -> Int? {
    let s = raw.filter { !($0 == " " || $0 == "\u{00A0}" || $0 == "\u{202F}") }
    let d = currency.map(currencyDigits) ?? 2
    var intPart = s, frac = ""
    let lastComma = s.lastIndex(of: ","), lastDot = s.lastIndex(of: ".")
    func split(at i: String.Index) { intPart = String(s[..<i]); frac = String(s[s.index(after: i)...]) }
    if let c = lastComma, let p = lastDot {
        split(at: max(c, p))                                        // both: the last one is the decimal separator
    } else if let sep = lastComma ?? lastDot {
        let tail = s.distance(from: sep, to: s.endIndex) - 1
        let count = s.filter { $0 == s[sep] }.count
        if tail == 3 && (count > 1 || d != 3) {
            if count == 1 && d == 2 && s[sep] == "." { return nil }  // "1.234": a thousands dot or a 3-digit fraction
            intPart = s; frac = ""                                  // "1,234" / "1.234.567": thousands
        } else if count == 1 && tail >= 1 && tail <= d {
            split(at: sep)                                          // "12.34" / "12,5"
        } else if count == 1 && tail == 0 {
            return nil
        } else if tail == 3 {
            intPart = s; frac = ""
        } else { return nil }
    }
    let digits = intPart.filter { $0 != "," && $0 != "." }
    guard !digits.isEmpty, digits.count <= 10, digits.allSatisfy({ $0.isASCII && $0.isNumber }),
          frac.count <= d, frac.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
    while frac.count < d { frac += "0" }
    return Int(digits + frac)
}

/// The characters an amount's line may hold: printable ASCII, the listed spaces, the currency symbols this reads.
func amountTextScalar(_ c: Unicode.Scalar) -> Bool {
    (c.value >= 0x20 && c.value <= 0x7E) || amountSpaces.contains(c) || amountCurrencySymbols.contains(c)
}

let amountCurrencySymbols: Set<Unicode.Scalar> = ["$", "€", "£", "¥", "₹"]
/// The spaces an amount's line may hold (a line break ends the line: amountLineBreaks).
let amountSpaces: Set<Unicode.Scalar> = [" ", "\t", "\u{00A0}", "\u{202F}", "\u{2009}"]
/// A line without the spaces at its ends. Not by a pattern: one for the spaces at the end is tried from every space of a
/// run in the middle too, and a page can fill a line with them.
func trimmedSpaces(_ line: String) -> String {
    let u = line.unicodeScalars
    guard let a = u.firstIndex(where: { !amountSpaces.contains($0) }), let b = u.lastIndex(where: { !amountSpaces.contains($0) }) else { return "" }
    return String(u[a...b])
}

/// Where a line ends, before anything is matched: no pattern ever reads across one.
let amountLineBreaks: Set<Unicode.Scalar> = ["\n", "\r", "\u{2028}", "\u{2029}", "\u{0085}", "\u{000B}", "\u{000C}"]

/// The supported currencies each sign the amount grammar reads can stand for.
let signCurrencies: [String: Set<String>] = ["€": ["EUR"], "£": ["GBP"], "₹": ["INR"], "¥": ["JPY", "CNY"], "$": dollarCurrencies,
                                             "US$": ["USD"], "CA$": ["CAD"], "C$": ["CAD"], "A$": ["AUD"], "AU$": ["AUD"],
                                             "NZ$": ["NZD"], "HK$": ["HKD"], "S$": ["SGD"]]

/// The currency an amount's tokens name, a sign or an ISO 4217 code before the number, after it or both: (code, why
/// not). A code must be one this supports, and a sign beside it one of that currency's. A sign alone counts only when it
/// stands for one currency: "¥" is yen or yuan, some twenty times apart, and the card's caps say nothing about the page.
/// A bare "$" is USD: what it mostly means, and the most any dollar here is worth, so a cap in USD holds whichever it is.
/// For a card whose caps are in another dollar currency that would be a guess too, so there the page must say which.
func amountCurrency(_ tokens: [String], cardCurrency: String?) -> (String?, String?) {
    let codes = Set(tokens.filter { signCurrencies[$0] == nil }), signs = Set(tokens.filter { signCurrencies[$0] != nil })
    guard codes.count <= 1, signs.count <= 1 else { return (nil, "it names two currencies") }
    if let code = codes.first {
        guard signs.allSatisfy({ signCurrencies[$0]!.contains(code) }) else { return (nil, "it names two currencies") }
        guard iso4217Codes.contains(code) else { return (nil, "its amount can't be read one way only (\"\(code)\" isn't a currency)") }
        guard knownCurrencies.contains(code) else { return (nil, "it's in \(code), a currency this doesn't support") }
        return (code, nil)
    }
    guard let sign = signs.first else { return (nil, nil) }
    let could = signCurrencies[sign]!.sorted()
    if could.count == 1 { return (could[0], nil) }
    if sign == "$" {
        guard let own = cardCurrency, own != "USD", dollarCurrencies.contains(own) else { return ("USD", nil) }
        return (nil, "its \"$\" could be another dollar than the \(own) the card's caps are in, and the page doesn't say which")
    }
    return (nil, "its \"\(sign)\" could be \(could.joined(separator: " or ")), and the page doesn't say which")
}

/// The amount on a total's line: (amount, why not). What follows the label on its line, or the next non-empty line
/// (parsePageTotal), must match a tiny grammar, and nothing else may be on it:
///   [CUR] NUMBER [CUR] [one phrase: "incl. VAT", "incl. tax", "including VAT", "tax included", "VAT included",
///   "N item(s)", "(N item(s))"] [.]
/// CUR is one listed currency symbol or one upper-case ISO 4217 code this supports; with both, they must name one
/// currency (amountCurrency). `allowZero`: a part of the price, which is only passed over, so it may be zero and a sign on
/// it needn't say which of its currencies it means.
/// Any other word, number, symbol, punctuation, currency, or a character outside printable ASCII, the listed spaces and
/// the listed currency symbols refuses it ("$1.2 K", "1 USD million", "1 € 234.00", "$12.34, GBP", "$1e3", "$12.34 2").
/// Without a currency, only a number written with a 2-digit fraction is an amount; any other refuses ("Total 1000").
func amountLine(_ line: String, cardCurrency: String?, allowZero: Bool = false) -> (Money?, String?) {
    if line.unicodeScalars.contains(where: { !amountTextScalar($0) }) {
        return (nil, "its amount can't be read one way only (its line has a character this doesn't read)")
    }
    let sp = "[ \\t\\u00A0\\u202F\\u2009]"
    let t = trimmedSpaces(line).replacingOccurrences(of: "^(?:\(sp)|[:=-])+", with: "", options: .regularExpression)
    let symbols = "US\\$|CA\\$|C\\$|A\\$|AU\\$|NZ\\$|HK\\$|S\\$|\\$|€|£|¥|₹"
    if !matches(t, "[0-9]") { return (nil, "its amount can't be read one way only (no amount is on its line)") }
    if !matches(t, "^(?:\(symbols)|[0-9])") {
        guard let code = t.range(of: "^[A-Z]{3}(?![A-Za-z])", options: .regularExpression).map({ String(t[$0]) }), iso4217Codes.contains(code) else {
            return (nil, "its amount can't be read one way only (it doesn't start with a currency or a number)")
        }
    }
    let number = "(\\d{1,3}(?:[,.\\u00A0\\u202F ]\\d{3})+(?:[.,]\\d{1,3})?|\\d+(?:[.,]\\d{1,3})?)"
    let phrase = "(?:(?i:incl\\.? (?:vat|tax)|including (?:vat|tax)|(?:vat|tax) included)|([1-9]\\d{0,3}) items?|\\(([1-9]\\d{0,3}) items?\\))"
    let pattern = "^(?:(\(symbols)|[A-Z]{3})\(sp)*)?\(number)(?:\(sp)*(\(symbols)|[A-Z]{3}))?(?:[,;:]?\(sp)+\(phrase))?\\.?$"
    guard let rx = try? NSRegularExpression(pattern: pattern) else { return (nil, "internal error") }
    let ns = t as NSString
    guard let m = rx.firstMatch(in: t, range: NSRange(location: 0, length: ns.length)) else {
        return (nil, "its amount can't be read one way only (its line holds more than an amount)")
    }
    func g(_ i: Int) -> String? { m.range(at: i).location == NSNotFound ? nil : ns.substring(with: m.range(at: i)) }
    let num = g(2) ?? ""
    // An item count of three digits right after a number with no cents could be its thousands group ("$1 500 items").
    if let count = g(4) ?? g(5), count.count == 3, !matches(num, "[.,][0-9]{1,2}$") {
        return (nil, "its amount can't be read one way only (its item count could be part of the number)")
    }
    let tokens = [g(1), g(3)].compactMap { $0 }
    if allowZero, tokens.count == 1, let could = signCurrencies[tokens[0]], could.count > 1 {
        guard let c = could.sorted().first(where: { pageNumber(num, currency: $0) != nil }), let v = pageNumber(num, currency: c), v <= 1_000_000_000 else {
            return (nil, "its amount can't be read one way only")
        }
        return (Money(minor: v, currency: c), nil)
    }
    let (cur, why) = amountCurrency(tokens, cardCurrency: cardCurrency)
    if let why { return (nil, why) }
    if cur == nil && !matches(num, "[.,][0-9]{2}$") { return (nil, "its amount can't be read one way only (its amount has no currency and no cents)") }
    guard let v = pageNumber(num, currency: cur), v <= 1_000_000_000 else { return (nil, "its amount can't be read one way only") }
    guard v > 0 || allowZero else { return (nil, "its amount is zero") }
    return (Money(minor: v, currency: cur), nil)
}

/// Words that make a "total" a part of the price, not what's paid: a PART line ("Sub total", "Items total", "Tax total",
/// "Total savings").
let nonPayableTotalWords: Set<String> = ["sub", "subtotal", "pre", "item", "items", "merchandise", "product", "products", "tax", "taxes",
                                         "shipping", "delivery", "discount", "discounts", "saving", "savings", "fee", "fees", "deposit",
                                         "before", "excluding", "excl", "without"]

/// The labels a page's payable total may be on (--total-label, case-insensitive; default "Total"). Nothing else: a label
/// the agent makes up could match part of an amount ("Total: 1", "Total US" before "$") or a part of the price ("Total VAT").
let payableLabels: [String] = ["total", "order total", "grand total", "total due", "amount due", "balance due", "total amount",
                               "estimated total", "total payable"]

/// Why a --total-label can't name the payable total, or nil: it must be one of payableLabels.
func payableLabelProblem(_ label: String) -> String? {
    payableLabels.contains(label.lowercased()) ? nil
        : "--total-label must be one of: Total, Order total, Grand total, Total due, Amount due, Balance due, Total amount, Estimated total, Total payable"
}

/// Whether the line right after an amount's line is one this recognises: one of a fixed set of whole lines
/// (amountNextLines), compared lower-cased with its spaces folded and at most one closing . : ! or ? taken off.
/// "Place order", "Pay now.", "Continue to payment", "I agree to the terms" are; "now", "a guest", "discount", "add
/// shipping", "British pounds", "charged per item" aren't (nor anything else).
func amountNextLineKnown(_ line: String) -> Bool {
    let sp = "[ \\t\\u00A0\\u202F\\u2009]"
    guard matches(line, "^\(sp)*[A-Za-z]+(?:\(sp)+[A-Za-z]+)*[.:!?]?\(sp)*$") else { return false }
    let words = line.split(whereSeparator: { !($0.isASCII && $0.isLetter) }).map { $0.lowercased() }
    return amountNextLines.contains(words.joined(separator: " "))
}

/// The whole lines that may follow an amount: checkout actions and links. None is, or holds, a part of the price
/// (discount, shipping, delivery, tax, fee), a lone "now" or a lone "payment", and none starts with "a", "an" or "as".
let amountNextLines: Set<String> = ["place order", "place your order", "pay now", "buy now", "complete order", "complete purchase",
                                    "complete checkout", "submit order", "confirm order", "continue", "continue to payment",
                                    "proceed to checkout", "proceed to payment", "checkout", "secure checkout", "express checkout",
                                    "guest checkout", "continue as guest", "review order", "review your order", "back to cart",
                                    "return to cart", "edit cart", "view cart", "update cart", "apply coupon", "have a promo code",
                                    "add a gift card", "promo code", "i agree to the terms", "i agree to the terms and conditions",
                                    "i accept the terms", "payment method", "pay with card", "billing address",
                                    "order summary", "return policy", "privacy policy", "secure payment", "sign in", "log in",
                                    "next", "done", "cancel"]

/// The order total in a page's text: (amount, why not). Text from the page is untrusted: only an amount and a currency
/// come out of it, never its words. It's read by whole lines, never around a match:
///  - Each text is split at every line break; a break other than a line feed or return anywhere refuses it.
///  - A line *mentions* the total when it holds "total" or "due" anywhere, in any case ("Subtotal" too). Every line that
///    mentions it must be exactly one of two shapes (totalLineShape), or the page is refused: a PLACE, the label (one of
///    payableLabels) with at most one ":" and an amount or nothing after it; or a PART, "Subtotal", "Sub-total", "Sub
///    total", "<part> total" or "total <part>" (a part of the price: nonPayableTotalWords) the same way.
///  - A line that isn't plain (printable ASCII, the listed spaces and the currency symbols the grammar reads) refuses
///    the page when it mentions the total once its other characters are taken out, or is within two non-empty lines of
///    a line that mentions it: a look-alike letter, a combining mark or an invisible character never sits near a total.
///  - A PLACE or PART with no amount on its line takes the next non-empty line, which must be exactly an amount (a
///    PART's may be zero). A PART is then left out. The line before a PLACE must be absent, end in an amount, or be one
///    of totalHeadingLines (in human mode two nodes can split "Sub" from "total"), and the line after its amount must be
///    absent or one of amountNextLines.
///  - A control character other than a tab or a line break anywhere refuses the text.
///  - Exactly one PLACE with an amount: that's the total. None, or several (even agreeing), is unclear and refused.
/// `texts` are rendered text: page mode, the one element's; human mode, the page's text from the start of each line
/// that mentions the total, with `befores` the text before it. `cut`: the page's text was cut where it was read
/// (refused outright, as is a text that reaches relayTextMax in any unit). `cuts`: a text ends at a slice (human mode's
/// 120 characters), so its last line isn't whole: a line the reading needs that runs into a slice's start or end is
/// refused. More texts or lines than are read (20 texts, 50 lines that mention the total) refuse it, never truncate.
func parsePageTotal(_ texts: [String], befores: [String]? = nil, cardCurrency: String?, label: String = "Total", cut: Bool = false,
                    cuts: [Bool]? = nil) -> (Money?, String?) {
    if let w = payableLabelProblem(label) { return (nil, w) }
    if cut || texts.contains(where: { reachesCap($0, relayTextMax) }) {
        return (nil, "the page's text is longer than can be read, so where \"\(label)\" and its amount end can't be told")
    }
    if texts.count > 20 { return (nil, "too many lines say \"\(label)\" to read them all") }
    let refuse = { (why: String) -> (Money?, String?) in (nil, "after \"\(label)\": \(why)") }
    let partial = "its amount can't be read one way only (its line, or the next, goes on past what's read)"
    let human = befores != nil
    var found: [Money] = []
    for (i, text) in texts.enumerated() {
        let before = human && i < (befores?.count ?? 0) ? befores![i] : ""
        let textCut = cuts.map { i >= $0.count || $0[i] } ?? false
        if (before + text).unicodeScalars.contains(where: { amountLineBreaks.contains($0) && $0 != "\n" && $0 != "\r" }) {
            return refuse("its amount can't be read one way only (a line break this doesn't read is near it)")
        }
        // A control character other than a tab or a line break anywhere: the text isn't plain.
        if (before + text).unicodeScalars.contains(where: { ($0.value < 0x20 && $0 != "\t" && !amountLineBreaks.contains($0)) || $0.value == 0x7F }) {
            return refuse("its amount can't be read one way only (the page's text has a control character)")
        }
        // The lines: the ones before (human mode), then the text's. In human mode the text starts a line, so the
        // before's last line (after its last break) is the start of the first one.
        var beforeLines = human ? totalTextLines(before) : []
        var lines = totalTextLines(text)
        let startCut = human && beforeLines.count == 1 && !before.isEmpty && reachesCap(before, 40)
        if human { lines[0] = (beforeLines.popLast() ?? "") + lines[0] }
        let all = beforeLines + lines
        let first = beforeLines.count, last = all.count - 1
        func whole(_ k: Int) -> Bool { !(k == first && startCut) && !(k == last && textCut) }
        func blank(_ x: String) -> Bool { x.unicodeScalars.allSatisfy { amountSpaces.contains($0) } }
        func next(_ k: Int) -> Int? { all.indices.dropFirst(k + 1).first(where: { !blank(all[$0]) }) }
        // Look-alikes, marks and invisibles near a line that mentions the total.
        let nonEmpty = all.indices.filter { !blank(all[$0]) }
        let mentioning = Set(all.indices.filter { mentionsTotal(all[$0]) })
        for (r, k) in nonEmpty.enumerated() where !plainTotalLine(all[k]) {
            let near = nonEmpty[max(0, r - 2)...min(nonEmpty.count - 1, r + 2)]
            if near.contains(where: { mentioning.contains($0) }) {
                return refuse("its amount can't be read one way only (a line near it has a character this doesn't read)")
            }
        }
        // The lines to read: every line that mentions the total; in human mode the one this text starts, always (it was
        // sent because it mentions the total: one cut before it says so refuses, never drops out).
        let toRead = human ? [first] : all.indices.filter { mentioning.contains($0) }
        if toRead.count > 50 { return (nil, "too many lines say \"\(label)\" to read them all") }
        for k in toRead {
            guard whole(k) else { return refuse(partial) }
            var money: Money? = nil, amountAt = k, place = false
            switch totalLineShape(all[k], label: label, cardCurrency: cardCurrency) {
            case .other(let why): return refuse(why)
            case .part(let m): money = m
            case .place(let m): money = m; place = true
            }
            if money == nil {
                // The amount is exactly the next non-empty line (a part of the price's may be zero).
                guard let n = next(k), whole(n) else { return refuse(partial) }
                guard let mm = amountOnlyLine(all[n], cardCurrency: cardCurrency, allowZero: !place) else {
                    return refuse("its amount can't be read one way only (the line after it isn't only an amount)")
                }
                money = mm
                amountAt = n
            }
            guard place, let total = money else { continue }
            // The line before is one this recognises: a line ending in an amount (a part of the price with its amount
            // too), or one of a few headings (totalHeadingLines). Anything else may be part of the label ("VAT",
            // "Item(s)", "Tax (8%)", "Free shipping", "-"). A human-mode slice's first line may have lost its start: only
            // its end counts there.
            if let p = all.indices.prefix(k).last(where: { !blank(all[$0]) }) {
                let clipped = p == 0 && human && reachesCap(before, 40)
                guard endsInAmount(all[p], cardCurrency: cardCurrency) || (!clipped && totalHeadingLine(all[p])) else {
                    return refuse("its amount can't be read one way only (what's on the line before it may be part of its label)")
                }
            } else if human && reachesCap(before, 40) {
                return refuse("its amount can't be read one way only (what's before it goes on past what's read)")
            }
            // The line after the amount: none, or a checkout action this knows.
            if let n = next(amountAt) {
                guard whole(n) else { return refuse(partial) }
                guard amountNextLineKnown(all[n]) else {
                    return refuse("its amount can't be read one way only (the line after it isn't one this recognises)")
                }
            } else if textCut {
                return refuse(partial)
            }
            found.append(total)
        }
    }
    guard let first = found.first else { return (nil, "no line says \"\(label)\" with an amount this reads") }
    guard found.count == 1 else {
        let n = Set(found.map { formatMoney($0.minor, $0.currency) }).count
        return (nil, "\"\(label)\" is followed by an amount in \(found.count) places" + (n > 1 ? " (\(n) different amounts)" : "") + ": it's unclear which is the total")
    }
    return (first, nil)
}

/// A text's lines, split at every line break (amountLineBreaks).
func totalTextLines(_ text: String) -> [String] {
    var lines: [String] = [""]
    for c in text.unicodeScalars {
        if amountLineBreaks.contains(c) { lines.append("") } else { lines[lines.count - 1].unicodeScalars.append(c) }
    }
    return lines
}

/// Whether a line is plain: printable ASCII, the listed spaces and the currency symbols the amount grammar reads.
func plainTotalLine(_ line: String) -> Bool { line.unicodeScalars.allSatisfy(amountTextScalar) }

/// Whether a line mentions the total: "total" or "due" anywhere in it, in any case, once anything that isn't printable
/// ASCII is taken out ("Subtotal", "S\u{0405}ub total" and "Ta\u{200B}x ... Total" all do).
func mentionsTotal(_ line: String) -> Bool {
    let t = String(String.UnicodeScalarView(line.unicodeScalars.filter { $0.value >= 0x20 && $0.value < 0x7F })).lowercased()
    return t.contains("total") || t.contains("due")
}

/// The shape of a line that mentions the total: the label (a PLACE) or a part of the price (a PART), with its amount
/// (nil: the amount is on the next line), or anything else, with why it's refused.
enum TotalLineShape { case place(Money?), part(Money?), other(String) }

func totalLineShape(_ line: String, label: String, cardCurrency: String?) -> TotalLineShape {
    let sp = "[ \\t\\u00A0\\u202F\\u2009]"
    let t = trimmedSpaces(line)
    let unknown = "a line says total in a way this doesn't recognise"
    guard plainTotalLine(t) else { return .other(unknown) }
    // What follows the words: nothing, or a space or one ":" and then nothing or exactly an amount.
    func after(_ words: String) -> TotalLineShape? {
        guard let r = t.range(of: "^" + words + "(?![A-Za-z0-9])", options: [.regularExpression, .caseInsensitive]) else { return nil }
        let head = t[t.startIndex..<r.upperBound].lowercased().split(whereSeparator: { !$0.isLetter }).map(String.init)
        let isPart = head.contains(where: { $0 != "total" && nonPayableTotalWords.contains($0) }) || head == ["subtotal"]
        let isPlace = head == label.lowercased().split(separator: " ").map(String.init)
        guard isPart || isPlace else { return nil }
        let shape = { (m: Money?) -> TotalLineShape in isPart ? .part(m) : .place(m) }
        var rest = String(t[r.upperBound...])
        if rest.isEmpty { return shape(nil) }
        guard matches(rest, "^(?:\(sp)|:)") else { return .other(unknown) }
        rest = rest.replacingOccurrences(of: "^\(sp)*:?\(sp)*", with: "", options: .regularExpression)
        if rest.isEmpty { return shape(nil) }
        guard !matches(rest, "^[:=-]") else { return .other(unknown) }
        let (m, why) = amountLine(rest, cardCurrency: cardCurrency, allowZero: isPart)   // (a part of the price may be zero)
        return m != nil ? shape(m) : .other(why ?? unknown)
    }
    let lw = label.lowercased().split(separator: " ").map { NSRegularExpression.escapedPattern(for: String($0)) }.joined(separator: "\(sp)+")
    for words in ["sub-total", "subtotal", "[A-Za-z]+\(sp)+total", "total\(sp)+[A-Za-z]+", lw] {
        if let shape = after(words) { return shape }
    }
    return .other(unknown)
}

/// A line that is exactly an amount (the amount grammar, nothing before it).
func amountOnlyLine(_ line: String, cardCurrency: String?, allowZero: Bool = false) -> Money? {
    let t = line.replacingOccurrences(of: "^[ \\t\\u00A0\\u202F\\u2009]+", with: "", options: .regularExpression)
    guard plainTotalLine(t), !mentionsTotal(t), !matches(t, "^[:=-]") else { return nil }
    return amountLine(t, cardCurrency: cardCurrency, allowZero: allowZero).0
}

/// Whether a line ends in a bare amount (the amount grammar with no phrase after it, after a space or at the line's
/// start, with at most one "-" before it): "Shipping $2.00", "-$2.00", "$10.00", "Subtotal: $10.00"; not "Subtotal $10.00
/// incl. VAT" or "$10.00 (2 items)".
func endsInAmount(_ line: String, cardCurrency: String?) -> Bool {
    guard plainTotalLine(line) else { return false }
    let words = line.split(whereSeparator: { $0.unicodeScalars.allSatisfy { amountSpaces.contains($0) } }).map(String.init)
    // (A "-", a currency, up to four groups of digits and a currency: an amount is never more words than that, and the
    // line may be as long as a page makes it.)
    for k in words.indices.suffix(8) {
        var tail = words[k...].joined(separator: " ")
        if tail.hasPrefix("-") { tail.removeFirst() }
        // A bare amount: no phrase after it ("Subtotal $10.00 incl. VAT" may name a part of the price, not end in one).
        if amountLine(tail, cardCurrency: cardCurrency, allowZero: true).0 != nil, !matches(tail, "^[:=-]"),
           !matches(tail, "(?i)(?<![A-Za-z])(?:incl|including|included|items?)(?![A-Za-z])") { return true }
    }
    return false
}

/// The headings that may stand right above the total's line.
let totalHeadingLines: Set<String> = ["order summary", "summary", "your order", "order details", "payment", "checkout"]

/// Whether a line is exactly one of totalHeadingLines (any case, spaces folded, at most one closing ":").
func totalHeadingLine(_ line: String) -> Bool {
    guard plainTotalLine(line), matches(line, "^[ \\t\\u00A0\\u202F\\u2009]*[A-Za-z]+(?:[ \\t\\u00A0\\u202F\\u2009]+[A-Za-z]+)*:?[ \\t\\u00A0\\u202F\\u2009]*$") else {
        return false
    }
    return totalHeadingLines.contains(line.split(whereSeparator: { !($0.isASCII && $0.isLetter) }).map { $0.lowercased() }.joined(separator: " "))
}

/// Whether a text reaches `cap` in any unit a helper may have cut it in: characters, UTF-16 units (JavaScript's
/// slice) or scalars (Python's).
func reachesCap(_ s: String, _ cap: Int) -> Bool {
    s.count >= cap || s.utf16.count >= cap || s.unicodeScalars.count >= cap
}

// MARK: - caps and the spending record

struct MerchantCap: Codable {
    var origin: String
    var amount: Int             // minor units, in the caps' currency
    var period_s: Int
}

struct CardCaps: Codable {
    var currency: String
    var per_purchase: Int?
    var per_period: Int?
    var period_s: Int?
    var merchants: [MerchantCap]?

    var isEmpty: Bool { per_purchase == nil && per_period == nil && (merchants ?? []).isEmpty }

    /// The spending of this card (its id) that these caps can't count, each entry with when it's older than they look back:
    /// what was charged in another currency than was approved (`unaccounted`: it holds up every cap), and what was spent
    /// in another currency before the caps were in this one (it holds up the caps whose period, and store, it's in). At
    /// `origin`, or at any store (nil). A cap on each purchase looks back at nothing.
    func uncounted(_ spend: [SpendEntry], card: String, at origin: String?, now: Double) -> [(entry: SpendEntry, until: Double)] {
        var looks: [(period: Int, site: String?)] = (merchants ?? []).filter { origin == nil || $0.origin == origin }.map { ($0.period_s, $0.origin) }
        if per_period != nil, let p = period_s { looks.append((p, nil)) }
        let longest = max(period_s ?? 0, (merchants ?? []).map { $0.period_s }.max() ?? 0)
        return spend.compactMap { e in
            guard e.card == card, e.unaccounted == true || e.currency != currency else { return nil }
            let back = e.unaccounted == true ? longest : looks.filter { $0.site == nil || $0.site == e.origin }.map { $0.period }.max() ?? 0
            return back > 0 && e.t + Double(back) >= now ? (e, e.t + Double(back)) : nil
        }
    }

    /// Whether `now` lets through what these would stop: a cap gone, raised, over a shorter period or in another currency.
    func loosened(to now: CardCaps?) -> Bool {
        guard !isEmpty else { return false }
        guard let now, now.currency == currency else { return true }
        func looser(_ old: Int?, _ new: Int?, per: Int? = nil, now newPer: Int? = nil) -> Bool {
            guard let old else { return false }
            guard let new else { return true }
            return new > old || (newPer ?? 0) < (per ?? 0)
        }
        return looser(per_purchase, now.per_purchase) || looser(per_period, now.per_period, per: period_s, now: now.period_s)
            || (merchants ?? []).contains { m in
                let n = (now.merchants ?? []).first { $0.origin == m.origin }
                return looser(m.amount, n?.amount, per: m.period_s, now: n?.period_s)
            }
    }

    /// One line, as list and the approval show it.
    var words: String {
        var w: [String] = []
        if let p = per_purchase { w.append("at most \(formatMoney(p, currency)) a purchase") }
        if let p = per_period, let s = period_s { w.append("\(formatMoney(p, currency)) per \(periodWords(s))") }
        for m in merchants ?? [] { w.append("\(formatMoney(m.amount, currency)) per \(periodWords(m.period_s)) at \(m.origin)") }
        return w.isEmpty ? "no caps" : w.joined(separator: ", ")
    }
}

/// One purchase that filled a card's parts, kept (in the vault) for the period caps.
struct SpendEntry: Codable {
    var card: String            // the card secret's id
    var origin: String
    var amount: Int
    var currency: String
    var t: Double               // when (Unix seconds)
    var purchase: String
    var unaccounted: Bool? = nil // spending the caps' currency can't count (Shop charged in another): blocks the caps' period
}

/// A Shop completion whose final spending isn't recorded yet: written into the vault with its reservation, before the
/// completion runs, and removed only with what Shop charged beyond it. While it's there its entry buys nothing.
struct UnresolvedSpend: Codable {
    var card: String
    var origin: String
    var purchase: String        // the reservation's tag
    var amount: Int             // what was reserved
    var currency: String
    var t: Double
}

/// One record of spend-pending.jsonl: the outcome of an unresolved completion that the vault couldn't write at the time,
/// with an HMAC-SHA256 under the vault's spend_key (which only the unlocked vault holds) over the rest.
struct PendingSpendRecord: Codable {
    var v: Int
    var purchase: String        // the unresolved completion it settles
    var card: String
    var extras: [SpendEntry]    // spending beyond the reservation (each positive), maybe none
    var t: Double
    var mac: String
}

/// The longest period any cap may name.
let maxCapPeriod = 366 * 86400

func periodWords(_ s: Int) -> String {
    if s % 86400 == 0 { return s == 86400 ? "day" : "\(s / 86400) days" }
    if s % 3600 == 0 { return s == 3600 ? "hour" : "\(s / 3600) hours" }
    return "\(s) s"
}

/// "200/30d" -> (amount in minor units, period in seconds).
func parseCapPeriod(_ s: String, currency: String) -> (Int, Int)? {
    let p = s.split(separator: "/")
    guard p.count == 2, let a = parseMajorAmount(String(p[0]), currency: currency), let d = parseDuration(String(p[1])),
          d >= 3600, d <= maxCapPeriod else { return nil }
    return (a, d)
}

/// The card options `set --kind card|shop` and `policy` share: --pay, --label, --currency and the caps.
struct CardOptions {
    var pay: String?
    var label: String?
    var caps: CardCaps?
    var clearCaps = false
    var allowFrames: [String]?      // payment-form sites an agent card may also give card parts to (no question asks)
    var singleUse = false           // the user says the number is single-use (the vault then allows one purchase)
    var merchantLocked = false      // the user says the card is locked to its --origin merchants at the bank
    var given: Bool { pay != nil || label != nil || caps != nil || clearCaps || allowFrames != nil || singleUse || merchantLocked }
}

let cardValueFlags: Set<String> = ["pay", "label", "currency", "max-purchase", "max-per", "merchant-max", "allow-frame"]
let cardBoolFlags: Set<String> = ["no-caps", "single-use", "merchant-locked", "no-frames"]

/// Approval gates disclosure, not the charge: the warning for a card that's neither single-use nor merchant-locked.
func reusableCardWarning(_ s: Secret?) -> String? {
    guard let s, s.kind == "card", s.single_use != true, s.merchant_locked != true else { return nil }
    return """
    WARNING: approval gates disclosure, not the charge. Once this reusable card's details reach a site, that site can
    charge it again, for any amount, as often as it likes; the vault can't stop that, and neither can an approval or a cap.
    Use a single-use or merchant-locked card where you can (a Shop spend request's card is both: metacomputer shop card),
    and mark yours with --single-use or --merchant-locked when it is one.
    """
}

/// `amounts`: false leaves the caps out (their currency isn't known yet).
func parseCardOptions(_ a: Args, existing: CardCaps?, amounts: Bool = true) throws -> CardOptions {
    var o = CardOptions()
    if let p = a.last("pay") {
        guard ["ask", "agent"].contains(p) else { throw usageError("--pay ask (every purchase asks you; the default) or agent (purchases within the caps don't ask)") }
        o.pay = p
    }
    if let l = a.last("label") {
        guard !l.isEmpty, l.count <= 60, clean(l, max: 60) == l else { throw usageError("--label: 1-60 printable characters, like \"Agent Visa\"") }
        o.label = l
    }
    o.clearCaps = a.has("no-caps")
    o.singleUse = a.has("single-use")
    o.merchantLocked = a.has("merchant-locked")
    if a.has("no-frames") { o.allowFrames = [] }
    if !a.all("allow-frame").isEmpty {
        guard !a.has("no-frames") else { throw usageError("--allow-frame or --no-frames, not both") }
        var fr: [String] = []
        for f in a.all("allow-frame") {
            guard let c = canonicalOrigin(f), c == f, c.hasPrefix("https://") else {
                throw usageError("--allow-frame: a payment form's site as https://host, like https://js.stripe.com")
            }
            if !fr.contains(c) { fr.append(c) }
        }
        guard fr.count <= 8 else { throw usageError("--allow-frame: at most 8") }
        o.allowFrames = fr
    }
    let capFlags = ["max-purchase", "max-per", "merchant-max"].filter { a.last($0) != nil }
    if amounts && (a.last("currency") != nil || !capFlags.isEmpty) {
        guard !o.clearCaps else { throw usageError("--no-caps clears the caps: leave out --currency, --max-purchase, --max-per and --merchant-max") }
        let cur = (a.last("currency") ?? existing?.currency ?? "USD").uppercased()
        guard validCurrency(cur) else { throw usageError("--currency: a three-letter code like USD or EUR") }
        if let ex = existing, ex.currency != cur {
            // None of the caps can stay as it is in another currency: every one of them has to be given again.
            let sites = a.all("merchant-max").compactMap { mm in mm.firstIndex(of: "=").flatMap { canonicalOrigin(String(mm[..<$0])) } }
            var missing: [String] = []
            if let v = ex.per_purchase, a.last("max-purchase") == nil { missing.append("--max-purchase (now \(formatMoney(v, ex.currency)))") }
            if let v = ex.per_period, a.last("max-per") == nil {
                missing.append("--max-per (now \(formatMoney(v, ex.currency)) per \(periodWords(ex.period_s ?? 0)))")
            }
            for m in ex.merchants ?? [] where !sites.contains(m.origin) {
                missing.append("--merchant-max for \(m.origin) (now \(formatMoney(m.amount, ex.currency)) per \(periodWords(m.period_s)))")
            }
            guard missing.isEmpty else {
                throw usageError("changing the caps from \(ex.currency) to \(cur) needs each of them again in \(cur): also give "
                                 + missing.joined(separator: ", ") + ". To go without them, clear the caps first (--no-caps)")
            }
        }
        var caps = (existing?.currency == cur ? existing : nil) ?? CardCaps(currency: cur)
        if let m = a.last("max-purchase") {
            guard let v = parseMajorAmount(m, currency: cur) else { throw usageError("--max-purchase: an amount in \(cur), like 50 or 49.99") }
            caps.per_purchase = v
        }
        if let m = a.last("max-per") {
            guard let (v, d) = parseCapPeriod(m, currency: cur) else {
                throw usageError("--max-per: an amount and a period, like 200/30d or 50/1d (from 1h to 366d)")
            }
            caps.per_period = v
            caps.period_s = d
        }
        // A store's cap given here takes the place of that store's; the others stay (--no-caps clears them).
        var merchants = caps.merchants ?? []
        for mm in a.all("merchant-max") {
            guard let eq = mm.firstIndex(of: "="), let o = canonicalOrigin(String(mm[..<eq])),
                  let (v, d) = parseCapPeriod(String(mm[mm.index(after: eq)...]), currency: cur) else {
                throw usageError("--merchant-max: a site and an amount per period, like https://shop.example=100/30d")
            }
            merchants.removeAll { $0.origin == o }
            merchants.append(MerchantCap(origin: o, amount: v, period_s: d))
        }
        guard merchants.count <= 32 else { throw usageError("--merchant-max: at most 32 sites") }
        caps.merchants = merchants.isEmpty ? nil : merchants
        o.caps = caps
    }
    return o
}

/// The card's parts, typed at the user's own terminal (each hidden), checked; the caller wipes nothing of a String, so
/// the bytes typed are wiped here.
func readCardFromTerminal(_ name: String) throws -> CardValue {
    var raw = try readHidden("Card number for \(name): ")
    let number = cardNumber(String(decoding: raw, as: UTF8.self))
    wipe(&raw)
    guard let n = number else { throw VaultError("that isn't a card number (12-19 digits that pass the card check)") }
    raw = try readHidden("Expiry (MM/YY): ")
    let exp = cardExpiry(String(decoding: raw, as: UTF8.self))
    wipe(&raw)
    guard let (m, y) = exp else { throw VaultError("the expiry: MM/YY (or MM/YYYY), not in the past") }
    raw = try readHidden("Security code (CVC): ")
    let cvc = String(decoding: raw, as: UTF8.self)
    wipe(&raw)
    guard (3...4).contains(cvc.count), cvc.allSatisfy({ $0.isASCII && $0.isNumber }) else { throw VaultError("the security code: 3 or 4 digits") }
    raw = try readHidden("Name on the card: ")
    let holder = String(decoding: raw, as: UTF8.self).trimmingCharacters(in: .whitespaces)
    wipe(&raw)
    guard !holder.isEmpty, holder.count <= 100, clean(holder, max: 100) == holder else { throw VaultError("the name on the card: 1-100 printable characters") }
    raw = try readHidden("Billing ZIP or postal code (Enter to leave it out): ")
    let zip = String(decoding: raw, as: UTF8.self).trimmingCharacters(in: .whitespaces)
    wipe(&raw)
    guard zip.count <= 12, matches(zip, "^[A-Za-z0-9 -]*$") else { throw VaultError("the postal code: up to 12 letters, digits, spaces or dashes") }
    return CardValue(number: n, exp_month: m, exp_year: y, cvc: cvc, name: holder, zip: zip.isEmpty ? nil : zip)
}

// MARK: - client commands

/// `pay`: start a purchase, fill a part of one, or end it (Server: opPay, opPayFill, opPayEnd).
func cmdPay(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: pay CARD --vm VM --origin https://shop (--total-selector CSS | --human [--window-id N]) [--total-label TEXT]"
        + " [--frame-origin https://pay.example ...] [--profile P] [--browser-pid PID] [--fill PART=CSS ...]"
        + " | pay --purchase KEY --vm VM --field PART [--selector CSS] | pay --purchase KEY --done   (PART: \(cardParts.joined(separator: "|")))"
    let a = try parseArgs(argv, command: "pay")
    // Ending a purchase takes its key and nothing else (at most --vm, which must be the purchase's own VM): --done with
    // any other word, or without --purchase, is refused, never read as a new purchase or a fill.
    if a.has("done") {
        let others = Set(a.values.keys).subtracting(["purchase", "vm"]).union(a.flags.subtracting(["done"]))
        guard let pid = a.last("purchase"), a.values["purchase"]?.count == 1, (a.values["vm"]?.count ?? 0) <= 1, others.isEmpty,
              a.positional.isEmpty, validPurchaseKey(pid), a.last("vm").map(validName) ?? true else {
            throw usageError("usage: pay --purchase KEY --done [--vm VM]   (--done ends a purchase and takes nothing else; KEY: the purchase_id pay printed)")
        }
        var req: [String: Any] = ["op": "pay_end", "purchase": pid]
        if let vm = a.last("vm") { req["vm"] = vm }
        let res: [String: Any]
        do { res = try request(paths, req, timeout: 60) } catch ClientError.locked {
            oprint(jsonLine(["ok": false, "reason": "locked", "purchase_id": pid]))
            return Exit.locked
        }
        printResult(res, ["ok", "purchase", "name", "label", "origin", "filled", "outcome", "reason"])
        return exitFor(res)
    }
    if let pid = a.last("purchase") {
        guard validPurchaseKey(pid), a.positional.isEmpty else { throw usageError(usage + "   (KEY: the purchase_id pay printed, 32 hex digits)") }
        guard let vm = a.last("vm"), validName(vm), let field = a.last("field"), cardParts.contains(field) else {
            throw usageError("usage: pay --purchase ID --vm VM --field \(cardParts.joined(separator: "|")) [--selector CSS]")
        }
        guard a.last("origin") == nil, a.last("fill") == nil, a.last("total-selector") == nil else {
            throw usageError("a purchase's site and total were fixed when it was approved: --purchase takes --field and --selector only")
        }
        var req: [String: Any] = ["op": "pay_fill", "purchase": pid, "vm": vm, "field": field, "human": a.has("human")]
        if let s = a.last("selector") {
            guard !s.isEmpty, s.count <= 300 else { throw usageError("--selector: 1-300 characters of CSS that match exactly one field") }
            req["selector"] = s
        }
        let res: [String: Any]
        do { res = try request(paths, req, timeout: 300, cancellable: true) } catch ClientError.locked {
            return lockedUse(paths, "pay_fill", ["vm": vm, "purchase_id": pid, "field": field])
        }
        printResult(res, ["ok", "purchase", "name", "label", "vm", "field", "origin", "route", "filled", "reason"])
        return exitFor(res)
    }
    guard a.positional.count == 1, validName(a.positional[0]), let vm = a.last("vm"), validName(vm), let origin = a.last("origin") else {
        throw usageError(usage)
    }
    guard canonicalOrigin(origin) == origin else { throw usageError("--origin: the merchant's site as https://host (no path), as the address bar shows it") }
    let name = a.positional[0]
    var req: [String: Any] = ["op": "pay", "name": name, "vm": vm, "origin": origin, "human": a.has("human")]
    if a.has("human") {
        guard a.last("total-selector") == nil, a.last("fill") == nil, a.last("profile") == nil, a.last("browser-pid") == nil, a.all("frame-origin").isEmpty else {
            throw usageError("--human: the focused field of the VM's Firefox (or a Chrome started normally); its total comes from the words after --total-label (default \"Total\"). No --total-selector, --fill, --profile, --browser-pid or --frame-origin")
        }
        if let l = a.last("total-label") {
            guard !l.isEmpty, l.count <= 40, clean(l, max: 40) == l else { throw usageError("--total-label: 1-40 printable characters, the words before the total on the page") }
            req["total_label"] = l
        }
        if let w = a.last("window-id") {
            guard let n = Int(w), n > 0 else { throw usageError("--window-id: the browser window's id (list_windows)") }
            req["window_id"] = n
        }
    } else {
        guard let ts = a.last("total-selector"), !ts.isEmpty, ts.count <= 300 else {
            throw usageError("--total-selector CSS: the element that shows the order total (the approval shows what it says), or --human for Firefox")
        }
        guard a.last("window-id") == nil else { throw usageError("--window-id goes with --human") }
        req["total_selector"] = ts
        if let l = a.last("total-label") {
            guard !l.isEmpty, l.count <= 40, clean(l, max: 40) == l else { throw usageError("--total-label: 1-40 printable characters, the words right before the total") }
            req["total_label"] = l
        }
        var frames: [String] = []
        for f in a.all("frame-origin") {
            guard let c = canonicalOrigin(f), c == f, c != origin else {
                throw usageError("--frame-origin: a payment form's own site, as https://host, like https://js.stripe.com (another site than --origin)")
            }
            if !frames.contains(c) { frames.append(c) }
        }
        guard frames.count <= 4 else { throw usageError("--frame-origin: at most 4") }
        if !frames.isEmpty { req["frame_origins"] = frames }
        if let p = a.last("profile") {
            guard validName(p) else { throw usageError("--profile: a driver profile name") }
            req["profile"] = p
        }
        try browserPIDOption(a, &req)
        var fills: [[String]] = []
        for f in a.all("fill") {
            guard let eq = f.firstIndex(of: "="), cardParts.contains(String(f[..<eq])) else {
                throw usageError("--fill PART=CSS, PART one of \(cardParts.joined(separator: ", ")), like --fill number='#cc-number'")
            }
            let part = String(f[..<eq]), sel = String(f[f.index(after: eq)...])
            guard !sel.isEmpty, sel.count <= 300, !fills.contains(where: { $0[0] == part }) else {
                throw usageError("--fill \(part)=: 1-300 characters of CSS, once per part")
            }
            fills.append([part, sel])
        }
        if !fills.isEmpty { req["fills"] = fills }
    }
    try useOptions(a, &req)
    let res: [String: Any]
    do { res = try request(paths, req, timeout: 600, cancellable: true) } catch ClientError.locked {
        return lockedUse(paths, "pay", ["name": name, "vm": vm, "origin": origin])
    }
    printResult(res, ["ok", "name", "label", "vm", "origin", "frame_origins", "purchase_id", "purchase", "total", "approval", "rules", "caps", "filled",
                      "failed", "expires_in_s", "request_id", "reason", "handoff"])
    return exitFor(res)
}

// MARK: - files safe to run from (a payment rail's pinned program, and `mint-setup`'s adapters: Mint.swift)

/// Why a file or folder isn't safe to run from (owned by someone other than you or root, writable by others, a link
/// where a file was expected), checked for it and every folder above it; nil when it is.
func runPathProblem(_ path: String) -> String? {
    var p = path
    var first = true
    while true {
        var st = stat()
        guard lstat(p, &st) == 0 else { return "\(p) can't be read" }
        if first && (st.st_mode & S_IFMT) == S_IFLNK { return "\(p) is a link" }
        guard st.st_uid == getuid() || st.st_uid == 0 else { return "\(p) belongs to another user" }
        let dir = (st.st_mode & S_IFMT) == S_IFDIR
        // Writable by other users: refused, except a folder above it with the sticky bit (/tmp), where others can't
        // replace what's yours, and group write for admin or wheel (Homebrew's folders), whose members can be root anyway.
        let worldW = st.st_mode & 0o002 != 0 && !(dir && !first && st.st_mode & S_ISVTX != 0)
        let groupW = st.st_mode & 0o020 != 0 && st.st_gid != 80 && st.st_gid != 0
        if worldW || groupW { return "\(p) can be changed by other users (" + (dir ? "a folder" : "a file") + ")" }
        first = false
        if p == "/" { return nil }
        p = (p as NSString).deletingLastPathComponent
        if p.isEmpty { p = "/" }
    }
}

/// What saving or changing a card's policy says (to the user, at their terminal).
func payPolicyWords(_ name: String, _ s: Secret?, saving: String) -> String {
    guard let s else { return "\(saving) \(name)." }
    let what = s.kind == "shop" ? "purchases through your Shop account" : "card \"\(s.card_label ?? name)\""
    var where_ = s.origins.isEmpty ? "" : " (only at \(s.origins.joined(separator: ", ")))"
    if s.single_use == true { where_ += ", single-use" }
    if s.merchant_locked == true { where_ += ", merchant-locked" }
    if let fr = s.allowed_frames, !fr.isEmpty { where_ += ", payment forms allowed without a question: \(fr.joined(separator: ", "))" }
    let policy = s.pay == "agent"
        ? "an agent card: purchases within its caps don't ask you" + ((s.caps?.isEmpty ?? true) ? " (it has no caps: its own limit at your bank is the only one)" : "")
        : "every purchase asks you first (Touch ID or your typed confirmation)"
    return "\(saving) \(name), \(what)\(where_): \(policy); caps: \(s.caps?.words ?? "none")."
}

/// What to say, where a card's caps were just set, when they can't count some of what it spent before (CardCaps.uncounted).
func uncountedWords(_ name: String, _ s: Secret, _ p: Payload) -> String? {
    guard let caps = s.caps else { return nil }
    let left = caps.uncounted(p.spend ?? [], card: s.id ?? name, at: nil, now: Date().timeIntervalSince1970)
    guard let until = left.map({ $0.until }).max() else { return nil }
    let by = Dictionary(grouping: left.map { $0.entry }, by: { $0.currency })
    let spent = by.keys.sorted().map { c in formatMoney(by[c]!.reduce(0) { $0 + $1.amount }, c == "-" ? nil : c) }.joined(separator: " and ")
    return "\(s.card_label ?? name) spent \(spent) before, which caps in \(caps.currency) can't count: the purchases they cover are refused "
        + "until that's older than the caps' period (\(isoTime(Date(timeIntervalSince1970: until)).prefix(10))). A cap on each purchase alone "
        + "(--no-caps, then --max-purchase) isn't held up."
}

let virtualCardAdvice = """
Tip: use a virtual card for your agent, one you can cap and freeze at your bank or card provider (a virtual or
single-use card number). Once a number is typed into a page in the VM, a program running there could read it; the card's
own limit is the real backstop. See docs/payments.md.
"""

// MARK: - what the payment rails share (payments/<rail>/vault)

/// Whether an origin is the VM's own loopback (a page served inside the VM, which this Mac can't reach): by its host,
/// whatever its scheme and port. The system reads an address in more forms than four numbers (127.1, 2130706433), and
/// takes 0.0.0.0 for the computer it runs on.
func isLoopbackOrigin(_ origin: String) -> Bool {
    let host = String(originAuthority(origin).prefix { $0 != ":" })
    if host == "localhost" || host.hasSuffix(".localhost") { return true }
    var a = in_addr()
    return inet_aton(host, &a) == 1 && [0, 127].contains(UInt32(bigEndian: a.s_addr) >> 24)
}

/// host[:port] of an origin, as HTTP's @authority.
func originAuthority(_ origin: String) -> String {
    guard let r = origin.range(of: "://") else { return origin }
    return String(origin[r.upperBound...])
}
func base64urlDecode(_ s: String) -> [UInt8]? {
    guard matches(s, "^[A-Za-z0-9_-]*$") else { return nil }
    var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while t.count % 4 != 0 { t += "=" }
    return Data(base64Encoded: t).map(Array.init)
}

/// The origin of a URL ("https://shop.example/about" -> "https://shop.example"), nil when it has none.
func canonicalOriginOfURL(_ s: String) -> String? {
    guard s.count <= 2048, let u = URL(string: s), let sc = u.scheme, let h = u.host, u.user == nil, u.password == nil else { return nil }
    return canonicalOrigin("\(sc)://\(h)" + (u.port.map { ":\($0)" } ?? ""))
}

// MARK: - selftest

/// The payment parts of `selftest`: card checks, amounts on pages and caps, then every payment rail's checks.
func paymentSelftest(_ check: (String, Bool) -> Void) {
    check("card number: Luhn, and it starts like a card (2-6)", cardNumber("4242 4242 4242 4242") == "4242424242424242" && cardNumber("4242-4242-4242-4241") == nil
          && cardNumber("4242") == nil && cardNumber("4242424242424242x") == nil && cardNumber("2223003122003222") != nil && cardNumber("1234567812345670") == nil)
    let ref = Date(timeIntervalSince1970: 1_800_000_000)          // January 2027
    let e1 = cardExpiry("11/30", now: ref), e2 = cardExpiry("1/2031", now: ref)
    check("card expiry", e1?.0 == "11" && e1?.1 == "2030" && e2?.0 == "01" && e2?.1 == "2031" && cardExpiry("12/26", now: ref) == nil
          && cardExpiry("13/30", now: ref) == nil && cardExpiry("01/27", now: ref) != nil)
    let totals: [(String, String?, Int?, String?)] = [
        ("Total $12.34", nil, 1234, "USD"), ("Total: €1.234,56", nil, 123456, "EUR"), ("Subtotal $10.00 Tax $0.80 Total $10.80", nil, nil, nil),
        ("Order total 12.34", "USD", nil, nil), ("2 items", "USD", nil, nil), ("$10.00 or $12.00", nil, nil, nil),
        ("Total CA$5.00", "USD", 500, "CAD"), ("Total USD 1,000", nil, 100000, "USD"), ("Total £3", nil, 300, "GBP"),
        // A sign that several currencies share is never settled by the card's caps: the code beside it says which. A bare
        // "$" is USD, but not for a card whose caps are in another dollar currency.
        ("Total ¥1,200", nil, nil, nil), ("Total ¥1,200", "JPY", nil, nil), ("Total ¥1,200", "CNY", nil, nil), ("Total 1,200 ¥", "JPY", nil, nil),
        ("Total:\n¥1,200\nPay now", "JPY", nil, nil),
        ("Total ¥1,200 JPY", nil, 1200, "JPY"), ("Total ¥1,200.00 CNY", "JPY", 120000, "CNY"), ("Total JPY 1,200 ¥", "CNY", 1200, "JPY"),
        ("Total ¥1,200 KRW", nil, nil, nil), ("Total ¥12.34 USD", nil, nil, nil),
        ("Total $7.50", "CAD", nil, nil), ("Total $400", "HKD", nil, nil), ("Total 7.50 $", "MXN", nil, nil), ("Total $7.50", "EUR", 750, "USD"),
        ("Total $7.50 CAD", "CAD", 750, "CAD"), ("Total CA$7.50", "CAD", 750, "CAD"), ("Total $7.50 USD", nil, 750, "USD"), ("Total $7.50 TWD", nil, 750, "TWD"),
        ("Total $7.50 EUR", nil, nil, nil), ("Total $7.50 COP", nil, nil, nil), ("Total CA$7.50 USD", nil, nil, nil), ("Total CA$7.50 CAD", nil, 750, "CAD"),
        ("Total £12 GBP", nil, 1200, "GBP"), ("Total USD 7.50 $", nil, 750, "USD"),
        // ...and a part of the price, which is only passed over, needn't say which.
        ("Subtotal ¥1,000\nTax total ¥200\nTotal ¥1,200 JPY", nil, 1200, "JPY"), ("Subtotal $7.00\nTotal $7.50 CAD", "CAD", 750, "CAD"),
        ("Shipping ¥1,000.50\nTotal ¥1,200.00 CNY", "CNY", 120000, "CNY"),
        ("Total 1.234", "USD", nil, nil), ("Grand total: 42.00 EUR", nil, nil, nil), ("Total $100.00 Total savings $1.00", nil, nil, nil), ("Total $100.00\nTotal savings $1.00", nil, nil, nil), ("Sub-total $90.00 Total $100.00", nil, nil, nil),
        ("Sub total $90.00", nil, nil, nil), ("Sub\u{2011}total $90.00", nil, nil, nil), ("Total $5.00 Total $5.00", nil, nil, nil), ("Items total $9.00 Total $9.50", nil, nil, nil),
        ("Total BHD 4.00", "USD", nil, nil), ("Total $0.00", nil, nil, nil), ("Total $5.00 ... Total $6.00", nil, nil, nil), ("Total VAT 12.00", nil, nil, nil),
        // A number that goes on past an amount is refused, never read as the part the pattern took; every shape read
        // before reads the same.
        ("Total $1.2345", nil, nil, nil), ("Total $12.34.56", nil, nil, nil), ("Total $1,2345", nil, nil, nil), ("Total $1,234.5678", nil, nil, nil),
        ("Total CHF 1'234.50", nil, nil, nil), ("Total €1\u{00A0}234\u{00A0}56", nil, nil, nil), ("Total $1\u{2009}234.00", nil, nil, nil),
        ("Total 12.3456 Total $5.00", "USD", nil, nil),
        // ...nor one whose number doesn't end at a token boundary: a space and more digits, a separator twice or with a
        // space, an exponent, a modifier letter or another script's decimal mark as a separator.
        ("Total $1 2345.00", nil, nil, nil), ("Total $1 23.45", nil, nil, nil), ("Total $1, 234.56", nil, nil, nil), ("Total $12..34", nil, nil, nil),
        ("Total $12,,34", nil, nil, nil), ("Total €1 234 56", nil, nil, nil), ("Total $1e3", nil, nil, nil), ("Total CHF 1\u{02BC}234.50", nil, nil, nil),
        ("Total $1\u{066B}2345", nil, nil, nil),
        ("Total $12.34.", nil, 1234, "USD"), ("Total $1,234.56, tax included", nil, 123456, "USD"), ("Total $12.34 2 items", nil, 1234, "USD"),
        ("Total $12.34\u{00A0}2 items", nil, 1234, "USD"), ("Total $12.34, 2 items", nil, 1234, "USD"), ("Total $12.34; 2 items", nil, 1234, "USD"),
        ("Total $12.34,56", nil, nil, nil),
        // ...nor one with a signed exponent or an invisible character inside it; and a whole amount followed by a count
        // reads as it says, unless what follows could be a group of it.
        ("Total $1e+3", nil, nil, nil), ("Total $1E+3", nil, nil, nil), ("Total $1e-3", nil, nil, nil), ("Total $1.5e+3", nil, nil, nil),
        ("Total $1\u{200B}234.00", nil, nil, nil), ("Total $1\u{200D}234", nil, nil, nil), ("Total $1\u{2060}234", nil, nil, nil),
        ("Total $1\u{FEFF}234", nil, nil, nil), ("Total $1\u{00AD}234", nil, nil, nil), ("Total $12.34\u{200B}5", nil, nil, nil),
        ("Total $12 2 items", nil, 1200, "USD"), ("Total JPY 1200 2 items", nil, 1200, "JPY"), ("Total \u{00A5}1,200 JPY 2 items", nil, 1200, "JPY"),
        ("Total $12  3 items", nil, 1200, "USD"), ("Total $1 234", nil, 123400, "USD"),
        // ...and positive evidence only: invisible characters in any number refuse it, a second number reads only as an
        // item count, for a decimal, a whole or a grouped amount alike.
        ("Total $1\u{200B}\u{200B}234.00", nil, nil, nil), ("Total $1\u{200B}\u{200B}\u{200B}234.00", nil, nil, nil),
        ("Total $1\u{200B}\u{200B}\u{200B}\u{200B}234.00", nil, nil, nil), ("Total $1\u{200B}\u{200B}\u{200B}\u{200B}\u{200B}234.00", nil, nil, nil),
        ("Total $1 2345", nil, nil, nil), ("Total $12.34 2", nil, nil, nil), ("Total $12 2 boxes", nil, nil, nil),
        ("Total $12, 2 items", nil, 1200, "USD"), ("Total JPY 1200, 2 items", nil, 1200, "JPY"), ("Total \u{20AC}1 234 2 items", nil, 123400, "EUR"),
        ("Total $12.34 2 items.", nil, 1234, "USD"), ("Total $12.34 (2 items)", nil, 1234, "USD"),
        // ...an allow-list for what follows the number: a combining or invisible character of any kind, a variation
        // selector, a letter right after it that isn't its currency's code, refuse it.
        ("Total $1\u{034F}\u{034F}234.00", nil, nil, nil), ("Total $1\u{FE0F}\u{FE0F}234.00", nil, nil, nil), ("Total $1e\u{200B}3", nil, nil, nil),
        ("Total $12USD", nil, 1200, "USD"), ("Total $1\u{0301}234.00", nil, nil, nil), ("Total $12.34 2 items\u{034F}", nil, nil, nil),
        ("Total $12.34: 2 items", nil, 1234, "USD"),
        // ...and at the input: any character outside printable ASCII, the listed spaces and the known currency symbols
        // refuses the total; a run of spaces is one separator (a second currency past two spaces is still a second one);
        // punctuation after the spaces refuses it.
        ("Total $1 \u{200B}234.00", nil, nil, nil), ("Total $1\u{2009}\u{200B}234.00", nil, nil, nil), ("Total $1 , 2345.00", nil, nil, nil),
        ("Total USD 12.34  EUR", nil, nil, nil), ("Total $12.34  GBP", nil, nil, nil), ("Total $12.34 \u{00A3}", nil, nil, nil),
        ("Total \u{FF11}2.34 USD", nil, nil, nil), ("Total $12.34 \u{2713}", nil, nil, nil),
        ("Total 12.34  USD", nil, 1234, "USD"), ("Total $12.34 incl. VAT", nil, 1234, "USD"),
        // ...but a word that scales the amount refuses it.
        ("Total $1.2 K", nil, nil, nil), ("Total $1 k", nil, nil, nil), ("Total $1 thousand", nil, nil, nil), ("Total $1.5 million", nil, nil, nil),
        ("Total $2 M", nil, nil, nil), ("Total $3 bn", nil, nil, nil), ("Total $1 lakh", nil, nil, nil), ("Total $1 crore", nil, nil, nil),
        ("Total $1 mil", nil, nil, nil), ("Total $1 grand", nil, nil, nil), ("Total $1.5 Million.", nil, nil, nil), ("Total $2 M.", nil, nil, nil),
        // ...and the whole line, a tiny grammar: [CUR] NUMBER [CUR] [one phrase]; anything else on it refuses the total.
        ("Total 1 USD million", nil, nil, nil), ("Total 1.2 USD K", nil, nil, nil), ("Total 1 EUR thousand", nil, nil, nil),
        ("Total 1 USD 234.00", nil, nil, nil), ("Total 1 USD , 2345.00", nil, nil, nil), ("Total 1 \u{20AC} 234.00", nil, nil, nil),
        ("Total 1 \u{20AC} million", nil, nil, nil), ("Total \u{20AC}12.34 \u{20AC}500.00", nil, nil, nil), ("Total USD 12.34 USD 500.00", nil, nil, nil),
        ("Total \u{20AC}12.34 EUR 500.00", nil, nil, nil), ("Total 12.34 \u{20AC}500", nil, nil, nil), ("Total $5 hundred", nil, nil, nil),
        ("Total $1.5 mln", nil, nil, nil), ("Total $1.5 bln", nil, nil, nil), ("Total \u{20AC}1.5 milliard", nil, nil, nil), ("Total $10.00 x 100", nil, nil, nil),
        ("Total $1 e3", nil, nil, nil), ("Total $1 e+3", nil, nil, nil), ("Total $10 times 100", nil, nil, nil), ("Total $1.5 in thousands", nil, nil, nil),
        ("Total $10 plus $990", nil, nil, nil), ("Total $12.34 2 x 100", nil, nil, nil), ("Total $12.34 2 items $500.00", nil, nil, nil),
        ("Total USD 12.34, EUR", nil, nil, nil), ("Total $12.34, GBP", nil, nil, nil), ("Total $12.34 gbp", nil, nil, nil), ("Total $12.34 in EUR", nil, nil, nil),
        ("Total $12.34 MX$", nil, nil, nil), ("Total $12.34 USDT", nil, nil, nil), ("Total $12.34, $999.00", nil, nil, nil), ("Total 12.34 $999.00", nil, nil, nil),
        ("Total 1.5 USD 2345", nil, nil, nil), ("Total 1,5 \u{20AC} mio", nil, nil, nil), ("Total \u{20AC}1.5 EUR million", nil, nil, nil),
        ("Total:\n1 \u{20AC} \u{200B}234.00", nil, nil, nil), ("Total\n$1.5 mi\u{200B}llion", nil, nil, nil), ("Total $1.5\nmi\u{200B}llion", nil, nil, nil),
        ("Total\n12.34 USD\u{200B}", nil, nil, nil), ("Total\u{2028}$1.5 million", nil, nil, nil), ("Total $1.5\u{000B}000", nil, nil, nil),
        ("Total $12.34", nil, 1234, "USD"), ("Total: USD 12.34", nil, 1234, "USD"), ("Total 12.34 EUR", nil, 1234, "EUR"),
        ("Total \u{20AC}1 234,56", nil, 123456, "EUR"), ("Total JPY 1200", nil, 1200, "JPY"), ("Total 12.34 \u{00A3}", nil, 1234, "GBP"),
        ("Total:\n$12.34", nil, 1234, "USD"), ("Total: \n $9.99 \n Pay now", nil, 999, "USD"), ("Total $12.34 tax included", nil, 1234, "USD"),
        // ...the next non-empty line can't carry the amount on; a line with a digit is an amount or a refusal; item counts
        // [1-9]\d{0,3}, never three digits right after a number with no cents.
        ("Total $1.5\nmillion", nil, nil, nil), ("Total:\n$1.5\nmillion", nil, nil, nil), ("Total $1.5\nK", nil, nil, nil),
        ("Total $1\n234.00", nil, nil, nil), ("Total:\n$1\n,000.00", nil, nil, nil), ("Total:\n$12\n.99", nil, nil, nil),
        ("Total $10\nx 100", nil, nil, nil), ("Total $10\n+ $990", nil, nil, nil), ("Total $10\nplus $990", nil, nil, nil),
        ("Total $12.34\nGBP", nil, nil, nil), ("Total:\n$12.34\neur", nil, nil, nil), ("Total:\n$12.34\n\u{00A3}", nil, nil, nil),
        ("Total:\n$12.34\nPlace order", nil, 1234, "USD"), ("Total $12.34\nPay now", nil, 1234, "USD"), ("Total\n$12.34", nil, 1234, "USD"),
        ("Total MX$1000.00\nTotal $1.00", nil, nil, nil), ("Total R$1000.00\nTotal $1.00", nil, nil, nil), ("Total NT$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total 1000 pesos\nTotal $1.00", nil, nil, nil), ("Total $1 000 items", nil, nil, nil), ("Total \u{20AC}1 000 items", nil, nil, nil),
        ("Total $1, 000 items", nil, nil, nil), ("Total $1 500 items", nil, nil, nil), ("Total $1 234 items", nil, nil, nil), ("Total $12.34 0 items", nil, nil, nil),
        ("Total $12, 2 items", nil, 1200, "USD"), ("Total $12.34 (120 items)", nil, 1234, "USD"), ("Sub\u{2009}total $1.00", nil, nil, nil), ("Total \u{20AC}12.34  EUR", nil, 1234, "EUR"), ("Total $12.34 | 2 items", nil, nil, nil), ("Total 12.34 USD", nil, 1234, "USD"),
        // ...a cut never leaves a second "Total" to win; a number with no currency and no cents, or a currency apart from
        // its amount, refuses; the whole next line is read (any currency, digit, operator, code or scale word on it).
        ("Total" + String(repeating: " ", count: 1024) + "$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total:" + String(repeating: "\n", count: 1024) + "$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total" + String(repeating: " ", count: 1023) + "$1000.00\nTotal $1.00", nil, nil, nil), ("Total summary\nTotal $1.00", nil, nil, nil),
        ("Total 1000\nTotal $1.00", nil, nil, nil), ("Total 1,000\nTotal $1.00", nil, nil, nil), ("Total 12.5\nTotal $1.00", nil, nil, nil),
        ("Total 1000 incl. VAT\nTotal $1.00", nil, nil, nil), ("Total $\n1000.00\nTotal $1.00", nil, nil, nil),
        ("Total\n$\n1000.00\nTotal $1.00", nil, nil, nil), ("Total USD\n1000.00\nTotal $1.00", nil, nil, nil),
        ("Total:\n$12.34\nMX$", nil, nil, nil), ("Total:\n$12.34\nCA$", nil, nil, nil), ("Total:\n12.34\nCA$", "USD", nil, nil),
        ("Total:\n$12.34\nUS$", nil, nil, nil), ("Total:\n$12.34\nNT$", nil, nil, nil), ("Total:\n$12.34\nHK$5", nil, nil, nil),
        ("Total $10.00\nexcl. $990.00 tax", nil, nil, nil), ("Total $10.00\nmultiplied by 100", nil, nil, nil), ("Total $10.00\neach x 100", nil, nil, nil),
        ("Total $10.00\nmonthly x 12", nil, nil, nil), ("Total $1.50\nto $1500.00", nil, nil, nil), ("Total $12.34\nbilled in GBP", nil, nil, nil),
        ("Total $12.34\napprox EUR", nil, nil, nil), ("Total $12.34\nUSDT", nil, nil, nil), ("Total $12.34\nUS$999.00", nil, nil, nil),
        ("Total $1.5\nkilo", nil, nil, nil), ("Total $12.34\nBTC", nil, nil, nil), ("Total $12.34\npesos", nil, nil, nil), ("Total $12.34\nkr", nil, nil, nil),
        ("Total $12.34\nmonthly", nil, nil, nil), ("Total $12.34\n(USD)", nil, nil, nil), ("Total $12.34\nPlace order", nil, 1234, "USD"),
        ("Total:\n$12.34\nPay now.", nil, 1234, "USD"), ("Total:\n$12.34\nContinue:", nil, 1234, "USD"), ("Total $12.34\nContinue to payment", nil, 1234, "USD"),
        ("Total $12.34\nReview your order", nil, 1234, "USD"), ("Sub\u{00AD}total $1.00", nil, nil, nil), ("Sub\u{200B}total $1.00", nil, nil, nil),
        ("Sub\u{200A}total $1.00", nil, nil, nil), ("Total $1.00\n" + String(repeating: "Sub total $0.00\n", count: 49) + "Total $9999.00", nil, nil, nil),
        // ...a place is passed over only when nothing near it could be its amount; the line after an amount is one this
        // recognises (ordinary checkout words), nothing else; an invisible character right before the label refuses it.
        ("Total: NET USD\n1000.00\nTotal $1.00", nil, nil, nil), ("Total DUE EUR\n1000.00\nTotal $1.00", nil, nil, nil),
        ("Total usd\n1000.00\nTotal $1.00", nil, nil, nil), ("Total due\n$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total (incl. VAT)\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total to pay\n$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total amount\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total due\u{000B}$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total due\u{0085}$1000.00\nTotal $1.00", nil, nil, nil), ("Total due\u{2028}$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total due\u{2029}$1000.00\nTotal $1.00", nil, nil, nil), ("Total summary\n\nTotal $1.00", nil, nil, nil),
        ("Total $12.34\nBritish pounds", nil, nil, nil), ("Total $12.34\nSwiss francs", nil, nil, nil), ("Total $12.34\nCanadian dollars", nil, nil, nil),
        ("Total $12.34\nCharged in euros", nil, nil, nil), ("Total $12.34\nPay BTC", nil, nil, nil), ("Total $12.34\nPay USDT", nil, nil, nil),
        ("Total $12.34\nSwiss Fr.", nil, nil, nil), ("Total $12.34\nSwedish kr", nil, nil, nil), ("Total $12.34\nUS dollars", "CAD", nil, nil),
        ("Total $10.00\ncharged per item", nil, nil, nil), ("Total $10.00\nprice per unit", nil, nil, nil), ("Total $10.00\npaid per month", nil, nil, nil),
        ("Total $10.00\nevery month", nil, nil, nil), ("Total $10.00\nquarterly subscription", nil, nil, nil),
        ("Total $12.34\nPay now", nil, 1234, "USD"), ("Total $12.34\nPay now.", nil, 1234, "USD"), ("Total $12.34\nContinue:", nil, 1234, "USD"),
        ("Total $12.34\nBack to cart", nil, 1234, "USD"), ("Total $12.34\nApply coupon", nil, 1234, "USD"),
        ("Total $12.34\nI agree to the terms", nil, 1234, "USD"), ("Total $12.34\nto checkout", nil, nil, nil),
        ("Sub" + String(repeating: "\u{00AD}", count: 40) + "total $1.00", nil, nil, nil),
        ("Sub" + String(repeating: "\u{200B}", count: 38) + "total $1.00", nil, nil, nil),
        ("Sub" + String(repeating: "\u{200B}", count: 40) + "total $1.00", nil, nil, nil),
        // ...the word before the label never crosses a line break into a part of the price, nor hides behind an
        // invisible or combining scalar; any separator on its line is one ("Sub/total" is a subtotal, passed over); a
        // part of the price anywhere on its line refuses it; a place is passed over only when nothing up to the next
        // place could be its amount; the line after an amount is one of a set of whole lines.
        ("Total $1.00\nFree shipping\nTotal $999.00", nil, nil, nil), ("Total $12.00\nApply discount\nTotal $5.00", nil, nil, nil),
        ("Total $1.00\nPlace order\nShipping\nTotal $9.00", nil, nil, nil),
        ("Ship\u{00AD}ping total $1.00\nTotal $9.00", nil, nil, nil), ("Su\u{200B}b-total $1.00\nTotal $9.00", nil, nil, nil),
        ("Sub\u{0300}total $1.00\nTotal $9.00", nil, nil, nil), ("Item(s) total $1.00\nTotal $9.00", nil, nil, nil),
        ("Sub/total $1.00\nTotal $9.00", nil, nil, nil), ("Sub.total $1.00\nTotal $9.00", nil, nil, nil),
        ("Sub\u{2212}total $1.00\nTotal $9.00", nil, nil, nil), ("Sub\u{2015}total $1.00\nTotal $9.00", nil, nil, nil),
        ("Total due\nincluding taxes\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total due\n(incl. VAT)\n$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total amount\nTax included\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total\nEstimated\n(incl. VAT)\n$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total summary\nItem A $5.00\nTotal $10.00", nil, nil, nil),
        ("Total $12.34\na guest", nil, nil, nil), ("Total $12.34\na delivery", nil, nil, nil), ("Total $12.34\nnow", nil, nil, nil),
        ("Total $12.34\ndiscount", nil, nil, nil), ("Total $12.34\npromo discount", nil, nil, nil), ("Total $12.34\nadd shipping", nil, nil, nil),
        ("Total $12.34\nas a discount", nil, nil, nil), ("Total $12.34\nPlace  order", nil, 1234, "USD"), ("Total $12.34\nSecure checkout!", nil, 1234, "USD"),
        // ...read by whole lines (round 11): every line that says total or due is the label or a part of the price, with
        // its amount on it or exactly on the next line; nothing near it outside plain ASCII; exactly one label line.
        ("Free shipping. Total $999.00\nTotal $1.00", nil, nil, nil), ("Total due\nTotal savings\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total: tax included\n$1000.00\nTotal $1.00", nil, nil, nil), ("\u{0405}ub total $1.00\nTotal $9.00", nil, nil, nil), ("Sub\u{302E}total $1.00\nTotal $9.00", nil, nil, nil), ("Ta\u{200B}x $0.80 Total $1.00", nil, nil, nil), ("Total $10.00\nPay now,\n$990.00 on delivery", nil, nil, nil), ("Total $10.00\npayment\nper month", nil, nil, nil), ("Total $10.00\npayment\n(1 of 12)", nil, nil, nil), ("2 items | Total $999.00\nTotal $1.00", nil, nil, nil), ("Includes tax: Total $999.00\nTotal $1.00", nil, nil, nil), ("Subtotal $900.00, Free shipping. Total $999.00\nTotal $1.00", nil, nil, nil), ("Total $1.00\nPlace order\nNo fees! Total $999.00", nil, nil, nil), ("Total $1.00\nPlace order\nApply discount: Total $999.00", nil, nil, nil), ("Total $1.00\nPlace order\nSubtotal $900.00 + tax: Total $999.00", nil, nil, nil), ("It\u{0435}ms total $1.00\nTotal $9.00", nil, nil, nil), ("Item\u{02BC}s total $1.00\nTotal $9.00", nil, nil, nil), ("Ship\u{00AD}ping (est.) total $1.00\nTotal $9.00", nil, nil, nil), ("Ship\u{0440}ing total $1.00\nTotal $9.00", nil, nil, nil), ("Ship\u{0903}ping total $1.00\nTotal $9.00", nil, nil, nil), ("Su\u{200B}b (1) total $1.00\nTotal $9.00", nil, nil, nil), ("T\u{0430}x total $1.00\nTotal $9.00", nil, nil, nil), ("Ta\u{200B}x (USD) total $1.00\nTotal $9.00", nil, nil, nil), ("Total $1000.00\nDue now $10.00", nil, nil, nil), ("Total $1000.00\nDue today $10.00", nil, nil, nil), ("Due today $10.00\nTotal $10.00", nil, nil, nil), ("Total $1000.00\nTotal CA$1.00", nil, nil, nil), ("Total $1000.00\nTotal MX$1.00", nil, nil, nil), ("Total - shipping included\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total VAT $12.00\nPlace order\nTotal $112.00", nil, nil, nil), ("Total due\n(includes total tax)\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total due\n(pre-total note)\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total due\nSub-total included\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total due\nSub-total\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total: tax included $1000.00\nTotal $1.00", nil, nil, nil), ("Total\n-$5.00", nil, nil, nil), ("Shipping\nTotal $8.00", nil, nil, nil), ("Overdue balance\nTotal $8.00", nil, nil, nil), ("Subtotal\n$10.00\nShipping\n$2.00\nTotal\n$12.00", nil, 1200, "USD"), ("Sub-total $90.00\nTotal $100.00\nPlace order", nil, 10000, "USD"), ("Discount\n-$2.00\nTotal\n$8.00", nil, 800, "USD"), ("Subtotal: $10.00\nTax total $0.80\nTotal savings: $1.00\nTotal: $9.80\nPlace order", nil, 980, "USD"), 
        // ...the line before a PLACE is recognised (it ends in an amount, or it's one of a few headings); a control
        // character anywhere refuses the text; a part of the price may be zero.
        ("VAT\nTotal $1.00", nil, nil, nil), ("Item(s)\nTotal $1.00", nil, nil, nil), ("Tax (8%)\nTotal $1.00", nil, nil, nil), ("Shipping (est.)\nTotal $1.00", nil, nil, nil), ("-\nTotal $1.00", nil, nil, nil), (":\nTotal $1.00", nil, nil, nil), ("Order summary (2)\nTotal $9.00", nil, nil, nil), ("Shipping\nFree\nTotal $8.00", nil, nil, nil), ("T\u{007F}otal $1000.00\nTotal $1.00", nil, nil, nil), ("Total $1.00\n\u{0007}", nil, nil, nil), ("Order\u{001F}\nTotal $5.00", nil, nil, nil), ("Total $1.00\u{0001}", nil, nil, nil), ("Shipping $2.00\nTotal $12.00", nil, 1200, "USD"), ("Order summary\nTotal $9.00", nil, 900, "USD"), ("Your order:\nTotal $9.00", nil, 900, "USD"), ("-$2.00\nTotal $8.00", nil, 800, "USD"), ("Payment\nTotal $9.00", nil, 900, "USD"), ("Tax total $0.00\nTotal $9.00", nil, 900, "USD"), ("Shipping total:\n$0.00\nTotal $9.00", nil, 900, "USD"), ("Total $12.00\nCheckout\nTotal $5.00", nil, nil, nil), 
        // ...the line before a PLACE ends in a bare amount (round 13), and a bare "Cart" isn't a heading.
        ("Subtotal $10.00 incl. VAT\nTotal $1.00", nil, nil, nil), ("Items $10.00 (2 items)\nTotal $1.00", nil, nil, nil),
        ("Cart\nTotal $10.00", nil, nil, nil), ("Subtotal $10.00\nTotal $10.00", nil, 1000, "USD"),
        ("Total: 1 234,56 €", nil, 123456, "EUR"), ("Total 12,5 €", nil, 1250, "EUR"), ("Total $1,234,567.89", nil, 123456789, "USD"),
        ("Total €12,345", nil, 1234500, "EUR"), ("Total 12.34USD", nil, 1234, "USD"), ("Total $0.99", nil, 99, "USD"), ("Total: 12,34\u{00A0}€", nil, 1234, "EUR")]
    for (text, cur, want, wantCur) in totals {
        let (m, _) = parsePageTotal([text], cardCurrency: cur)
        check("page total '\(text)'", m?.minor == want && m?.currency == wantCur)
    }
    check("page totals: every sign the grammar reads, beside each currency it can stand for, reads as that currency",
          signCurrencies.allSatisfy { sign, could in could.allSatisfy { c in
              ["\(sign)5,000 \(c)", "\(c) 5,000 \(sign)"].allSatisfy { parsePageTotal(["Total \($0)"], cardCurrency: nil).0?.currency == c }
          } })
    // Nothing read past the window after the label, nor past the end of a page's text cut at relayTextMax.
    let pad = { (n: Int, c: String) in String(repeating: c, count: n) }
    let windowed = ["Total" + pad(1022, " ") + "$1000.00", "Total $1.5" + pad(1020, " ") + "million", "Total $12.34" + pad(1020, " ") + "GBP",
                    "Total $1.50\n" + pad(1020, " ") + "\u{200B}", "Total" + pad(1022, "\u{00A0}") + "$1000.00", "Total:" + pad(1020, "\n") + "$1000.00",
                    "Total $12.34" + pad(1020, "\u{00A0}") + "GBP"]
    check("page totals: a total's line is read whole, however long (no window): spaces or line breaks before its amount "
          + "don't hide it, and what follows the amount on its line still counts",
          windowed.map { parsePageTotal([$0], cardCurrency: nil).0?.minor } == [100000, nil, nil, nil, 100000, 100000, nil])
    check("page totals: a page's text that was cut where it was read is refused outright (cut: true, or a text that reaches "
          + "relayTextMax in characters, UTF-16 units or scalars); a text that ends at a slice (cuts) reads only lines that end before it",
          parsePageTotal(["Total $12.34"], cardCurrency: nil, cut: true).0 == nil
          && parsePageTotal(["Total $12.34\nPay now\n"], cardCurrency: nil, cut: true).0 == nil
          && parsePageTotal([pad(relayTextMax - 13, "x") + " Total $12.34"], cardCurrency: nil).0 == nil
          && parsePageTotal([pad(relayTextMax - 20, "\r\n") + "Total $12.34"], cardCurrency: nil).0 == nil
          && parsePageTotal([pad((relayTextMax - 12) / 2, "\u{1F600}") + "Total $12.34"], cardCurrency: nil).0 == nil
          && parsePageTotal([String(("Total $12.34\nPay now\n" + pad(relayTextMax - 20, "x") + "\nTotal $9999.00").prefix(relayTextMax))],
                            cardCurrency: nil).0 == nil
          && parsePageTotal(["Total $1.5" + pad(110, " ")], cardCurrency: nil, cuts: [true]).0 == nil
          && parsePageTotal(["Total $12.34 \n Place order \n " + pad(80, "x")], cardCurrency: nil, cuts: [true]).0?.minor == 1234
          && parsePageTotal(["Total $12.34"], cardCurrency: nil, cuts: [false]).0?.minor == 1234
          && parsePageTotal(Array(repeating: "Total $1.00", count: 21), befores: Array(repeating: "", count: 21), cardCurrency: nil).1?.contains("too many") == true)
    // In this thread's own processor time, so a busy Mac doesn't change the answer.
    let spaces = pad(8100, " "), t0 = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)
    let filled = ["Total" + spaces + "x", "Total $1" + spaces + "x", "Total\n$1" + spaces + "x", pad(4060, "1 ") + "x\nTotal $1.00", pad(4060, "a ") + "1\nTotal $1.00"]
    let unread = filled.allSatisfy { parsePageTotal([$0], cardCurrency: nil).0 == nil }
    check("page totals: a text a page fills with thousands of spaces or words is refused at once (the unlocked vault waits for the "
          + "answer), and an amount after as many words still ends its line",
          unread && clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - t0 < 2_000_000_000
          && parsePageTotal([pad(3000, "a ") + "- $1 234 567.00 USD\nTotal $1.00"], cardCurrency: nil).0?.minor == 100)
    let badLabels = ["Total: 1", "Total 10", "Total USD", "Total ", " Total", "Order  Total", "Order\u{00A0}Total", "Total-due", "Total usd",
                     "Total US", "Total CA", "Total R", "Total BTC", "Due today", "Total VAT", "Total NT", "Total MX", "Due now", "Subtotal",
                     "Total savings", "Total Fr", "Total Kr", "Total ETH", "Total USDT"]
    check("page totals: --total-label is words of letters with single spaces, no currency code, no part of the price "
          + "(\"Total: 1\", \"Total USD\", \"Total \", \"Order  Total\", \"Total-due\" refused); \"Total: 1\" never reads "
          + "\"Total: 1 005.00 USD\" as USD 5.00; a human-mode place after a line break and a part of the price, or after 40 "
          + "scalars of line breaks and spaces, refuses",
          badLabels.allSatisfy { payableLabelProblem($0) != nil } && payableLabels.allSatisfy { payableLabelProblem($0) == nil }
          && payableLabelProblem("ORDER TOTAL") == nil
          && parsePageTotal(["Order total: $12.34"], cardCurrency: nil, label: "Order total").0?.minor == 1234
          && parsePageTotal([" Subtotal $10.00 \n Total $12.34", " Total $12.34"], befores: ["", "Subtotal $10.00 \n"], cardCurrency: nil).0?.minor == 1234
          && parsePageTotal(["Order total: $12.34\nTotal $1.00"], cardCurrency: nil, label: "Order total").0 == nil
          && parsePageTotal([String("Your order includes 3 items with express international shipping, handling, customs fees, and local sales taxes applied here: Total $1000.00".prefix(120)), " Total $1.00"], befores: ["", "les taxes applied here: Total $1000.00 \n"],
                            cardCurrency: nil, cuts: [true, false]).0 == nil
          && parsePageTotal(["Total: 1 005.00 USD"], cardCurrency: nil, label: "Total: 1").0 == nil
          && parsePageTotal(["total $1.00 \n Place order", "Total $9.00"], befores: ["Sub \n ", ""], cardCurrency: nil).0 == nil
          && parsePageTotal(["Total $1.00 \n Place order", "Total $999.00"], befores: ["", "Place order \n Free shipping \n "], cardCurrency: nil).0 == nil
          && parsePageTotal(["total $1.00"], befores: [String(repeating: "\r\n ", count: 13) + " "], cardCurrency: nil).0 == nil)
    check("page totals: the word before the label is read from all the text before it in page mode; in human mode, 40 spaces "
          + "before the label (the word may be past them) refuse it, fewer at the page's start don't; \"Order total\" then "
          + "\"$12.34\" reads with --total-label \"Order total\"",
          parsePageTotal(["Sub" + String(repeating: " ", count: 60) + "total $1.00"], cardCurrency: nil).0 == nil
          && parsePageTotal(["total $1.00"], befores: [String(repeating: " ", count: 40)], cardCurrency: nil).0 == nil
          && parsePageTotal(["Total $1.00"], befores: ["   "], cardCurrency: nil).0?.minor == 100
          && parsePageTotal(["Order total\n$12.34"], cardCurrency: nil, label: "Order total").0?.minor == 1234)
    check("caps amounts", parseMajorAmount("50", currency: "USD") == 5000 && parseMajorAmount("49.9", currency: "USD") == 4990
          && parseMajorAmount("1200", currency: "JPY") == 1200 && parseMajorAmount("1.5", currency: "JPY") == nil && parseMajorAmount("-1", currency: "USD") == nil
          && parseCapPeriod("200/30d", currency: "USD").map { $0.0 == 20000 && $0.1 == 30 * 86400 } == true)
    // Then every rail's (vault/PaymentRails.swift), each group where its order puts it.
    railSelftests(check)
}
