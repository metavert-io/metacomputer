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
/// Where a line ends, before anything is matched: no pattern ever reads across one.
let amountLineBreaks: Set<Unicode.Scalar> = ["\n", "\r", "\u{2028}", "\u{2029}", "\u{0085}", "\u{000B}", "\u{000C}"]

/// What a currency token names: (code, why not). A "$" alone is the card's caps currency when that's a dollar currency,
/// else USD; a code must be an ISO 4217 code this supports.
func amountCurrency(_ token: String, cardCurrency: String?) -> (String?, String?) {
    switch token {
    case "€": return ("EUR", nil)
    case "£": return ("GBP", nil)
    case "¥": return ("JPY", nil)
    case "₹": return ("INR", nil)
    case "US$": return ("USD", nil)
    case "CA$", "C$": return ("CAD", nil)
    case "A$", "AU$": return ("AUD", nil)
    case "NZ$": return ("NZD", nil)
    case "HK$": return ("HKD", nil)
    case "S$": return ("SGD", nil)
    case "$": return (cardCurrency.map { dollarCurrencies.contains($0) ? $0 : "USD" } ?? "USD", nil)
    default:
        guard iso4217Codes.contains(token) else { return (nil, "its amount can't be read one way only (\"\(token)\" isn't a currency)") }
        guard knownCurrencies.contains(token) else { return (nil, "it's in \(token), a currency this doesn't support") }
        return (token, nil)
    }
}

/// The amount on a total's line: (amount, why not). The whole line (what follows the label on its line, or, when that's
/// only separators, the next non-empty line) must match a tiny grammar, and nothing else may be on it:
///   [CUR] NUMBER [CUR] [one phrase: "incl. VAT", "incl. tax", "including VAT", "tax included", "VAT included",
///   "N item(s)", "(N item(s))"] [.]
/// CUR is one listed currency symbol or one upper-case ISO 4217 code this supports; with both, they must be the same one.
/// Any other word, number, symbol, punctuation, currency, or a character outside printable ASCII, the listed spaces and
/// the listed currency symbols refuses it ("$1.2 K", "1 USD million", "1 € 234.00", "$12.34, GBP", "$1e3", "$12.34 2").
/// "no amount follows it" only for a line with no digit and no currency at all ("Total savings ...", "Total summary"):
/// that place doesn't count. A line with a digit is an amount or a refusal, as is one holding only a currency ("Total
/// $" then "1000.00" below it). Without a currency, only a number written with a 2-digit fraction is an amount; any
/// other refuses ("Total 1000").
func amountLine(_ line: String, cardCurrency: String?) -> (Money?, String?) {
    if line.unicodeScalars.contains(where: { !amountTextScalar($0) }) {
        return (nil, "its amount can't be read one way only (its line has a character this doesn't read)")
    }
    let sp = "[ \\t\\u00A0\\u202F\\u2009]"
    var t = line.replacingOccurrences(of: "^(?:\(sp)|[:=-])+", with: "", options: .regularExpression)
    t = t.replacingOccurrences(of: "\(sp)+$", with: "", options: .regularExpression)
    let symbols = "US\\$|CA\\$|C\\$|A\\$|AU\\$|NZ\\$|HK\\$|S\\$|\\$|€|£|¥|₹"
    // A line with no digit at all isn't an amount: not this place. One with a digit is an amount or a refusal ("Total
    // MX$1000.00", "Total 1000 pesos": never passed over so another place could win).
    if !matches(t, "[0-9]") {
        // A currency on its own, its amount below it ("Total $", "Total DUE EUR", "Total usd" then "1000.00"), is never
        // passed over: any currency symbol, or a currency code as any 3-letter word in any case.
        if amountish(t) {
            return (nil, "its amount can't be read one way only (its currency stands apart from its amount)")
        }
        return (nil, "no amount follows it")
    }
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
    if let a = g(1), let b = g(3), a != b, !(a == "€" && b == "EUR"), !(a == "EUR" && b == "€") {
        return (nil, "it names two currencies")
    }
    var cur: String? = nil
    if let token = g(1) ?? g(3) {
        let (c, why) = amountCurrency(token, cardCurrency: cardCurrency)
        guard let cc = c else { return (nil, why) }
        cur = cc
    }
    if cur == nil && !matches(num, "[.,][0-9]{2}$") { return (nil, "its amount can't be read one way only (its amount has no currency and no cents)") }
    guard let v = pageNumber(num, currency: cur), v <= 1_000_000_000 else { return (nil, "its amount can't be read one way only") }
    guard v > 0 else { return (nil, "its amount is zero") }
    return (Money(minor: v, currency: cur), nil)
}

/// Words that make a "total" a part of the price, not what's paid: right before the label ("Sub-total", "Sub total",
/// "Items total", "Tax total") or anywhere in a --total-label.
let nonPayableTotalWords: Set<String> = ["sub", "subtotal", "pre", "item", "items", "merchandise", "product", "products", "tax", "taxes",
                                         "shipping", "delivery", "discount", "discounts", "saving", "savings", "fee", "fees", "deposit",
                                         "before", "excluding", "excl", "without"]

/// Why a --total-label can't name the payable total, or nil: it must say "total" or "due" (as whole words) and nothing
/// that names a part of the price ("Subtotal", "Total savings", "Tax total").
func payableLabelProblem(_ label: String) -> String? {
    // Only words of ASCII letters with single spaces between them: no digits, marks or currency to match part of an
    // amount ("Total: 1" on "Total: 1 005.00 USD", "Total USD" on "Total USD 10.00 EUR"), no stray or repeated spaces.
    guard matches(label, "^[A-Za-z]+( [A-Za-z]+)*$") else {
        return "--total-label must be words of letters with single spaces between them (like \"Order total\")"
    }
    let words = label.lowercased().split(separator: " ").map(String.init)
    guard words.contains("total") || words.contains("due") else { return "--total-label must name the payable total (say \"total\" or \"due\")" }
    if let w = words.first(where: { nonPayableTotalWords.contains($0) }) { return "--total-label names a part of the price (\"\(w)\"), not the payable total" }
    if let w = words.first(where: { $0.count == 3 && iso4217Codes.contains($0.uppercased()) }) {
        return "--total-label names a currency (\"\(w)\"), which belongs to the amount"
    }
    return nil
}

/// Whether the line right after an amount's line is one this recognises: one of a fixed set of whole lines
/// (amountNextLines), compared lower-cased with its spaces folded and at most one closing . , : ! or ? taken off.
/// "Place order", "Pay now.", "Continue to payment", "I agree to the terms" are; "now", "a guest", "discount", "add
/// shipping", "British pounds", "charged per item" aren't (nor anything else).
func amountNextLineKnown(_ line: String) -> Bool {
    let sp = "[ \\t\\u00A0\\u202F\\u2009]"
    guard matches(line, "^\(sp)*[A-Za-z]+(?:\(sp)+[A-Za-z]+)*[.,:!?]?\(sp)*$") else { return false }
    let words = line.split(whereSeparator: { !($0.isASCII && $0.isLetter) }).map { $0.lowercased() }
    return amountNextLines.contains(words.joined(separator: " "))
}

/// The whole lines that may follow an amount: checkout actions and links. None is, or holds, a part of the price
/// (discount, shipping, delivery, tax, fee) or a lone "now", and none starts with "a", "an" or "as".
let amountNextLines: Set<String> = ["place order", "place your order", "pay now", "buy now", "complete order", "complete purchase",
                                    "complete checkout", "submit order", "confirm order", "continue", "continue to payment",
                                    "proceed to checkout", "proceed to payment", "checkout", "secure checkout", "express checkout",
                                    "guest checkout", "continue as guest", "review order", "review your order", "back to cart",
                                    "return to cart", "edit cart", "view cart", "update cart", "apply coupon", "have a promo code",
                                    "add a gift card", "promo code", "i agree to the terms", "i agree to the terms and conditions",
                                    "i accept the terms", "payment", "payment method", "pay with card", "billing address",
                                    "order summary", "return policy", "privacy policy", "secure payment", "sign in", "log in",
                                    "next", "done", "cancel"]

/// What's right before a label decides whether the place is a part of the price. Read backwards from the label:
///  - separators: spaces, line breaks, dashes and any other punctuation or symbol ("Sub-", "Sub ", "Sub/", "Sub.",
///    "Sub\u{2212}" all give "sub");
///  - then the word: letters only.
/// It refuses (`refuse`, why) when an invisible or combining scalar (format, a control that isn't a space, default-
/// ignorable, Mn, Me) is among the separators or inside the word ("Ship\u{00AD}ping total", "Sub\u{0300}total"); when
/// the word is a part of the price but on the line before (a line break among the separators: "Apply discount" then
/// "Total $5.00"); and when another word on the label's own line is a part of the price ("Item(s) total", "Subtotal
/// $10.00 Tax $0.80 Total $10.80"). It skips the place (`partOfPrice`) when the word right before it on its line is
/// one ("Sub-total"). `reachesStart`: the separators, the word or the label's line run to the start of what's given.
func labelContext(_ before: String) -> (partOfPrice: Bool, refuse: String?, reachesStart: Bool) {
    func hidden(_ c: Unicode.Scalar) -> Bool {
        let cat = c.properties.generalCategory
        return cat == .format || c.properties.isDefaultIgnorableCodePoint || cat == .nonspacingMark || cat == .enclosingMark
            || (cat == .control && !c.properties.isWhitespace)
    }
    func separator(_ c: Unicode.Scalar) -> Bool {
        if c.properties.isWhitespace { return true }
        switch c.properties.generalCategory {
        case .connectorPunctuation, .dashPunctuation, .openPunctuation, .closePunctuation, .initialPunctuation,
             .finalPunctuation, .otherPunctuation, .mathSymbol, .currencySymbol, .modifierSymbol, .otherSymbol: return true
        default: return false
        }
    }
    let invisible = "its amount can't be read one way only (an invisible character is right before it)"
    var t = Substring.UnicodeScalarView(before.unicodeScalars)
    var crossedBreak = false
    while let c = t.last, separator(c) || hidden(c) {
        if hidden(c) { return (false, invisible, false) }
        if amountLineBreaks.contains(c) { crossedBreak = true }
        t = t.dropLast()
    }
    var w = String.UnicodeScalarView()
    while let c = t.last, c.properties.isAlphabetic || hidden(c) {
        if hidden(c) { return (false, invisible, false) }
        w.insert(c, at: w.startIndex)
        t = t.dropLast()
    }
    let word = String(w).lowercased()
    if nonPayableTotalWords.contains(word) {
        if crossedBreak { return (false, "its amount can't be read one way only (what's on the line before it may be part of its label)", t.isEmpty) }
        return (true, nil, t.isEmpty)
    }
    // The label's own line: every word on it before the label.
    let lineStart = before.unicodeScalars.lastIndex(where: { amountLineBreaks.contains($0) })
    let line = String(before.unicodeScalars[(lineStart.map { before.unicodeScalars.index(after: $0) } ?? before.unicodeScalars.startIndex)...])
    if let other = line.split(whereSeparator: { !$0.isLetter }).map({ $0.lowercased() }).first(where: { nonPayableTotalWords.contains($0) }) {
        return (false, "its amount can't be read one way only (\"\(other)\" on its line may make it part of the price)", lineStart == nil)
    }
    return (false, nil, t.isEmpty || (lineStart == nil && !line.isEmpty))
}

/// The order total in a page's text: (amount, why not). Text from the page is untrusted: only an amount and a currency
/// come out of it, never its words. A place counts when the label (default "Total") stands as whole words, isn't a part
/// of the price ("Sub-total", "Items total": nonPayableTotalWords right before it) and is followed directly by the
/// amount ("Total savings $1.00" isn't). Exactly one place may count: none, or several (even agreeing), is unclear and
/// refused, so the agent hands payment to the user. `texts` are rendered text (page mode: the one element's; then the
/// words before each place are read from the same text), or, with `befores`, text starting at each place the browser
/// showed the label and the words before it (human mode).
/// Nothing is ever cut off unread: `cut` says the page's text was cut where it was read (page mode: the element's text
/// past relayTextMax; human mode: the page past the helper's caps), and refuses it outright, as does a text that reaches
/// relayTextMax in any unit it may have been counted in (characters, UTF-16 units, scalars: a helper that doesn't say);
/// `cuts` says a text ends at a slice (human mode's 120 characters from each place), so its last line ends at a cut, not
/// its end. More texts or places than are read (20 texts, 50 places) refuse it, never truncate it.
func parsePageTotal(_ texts: [String], befores: [String]? = nil, cardCurrency: String?, label: String = "Total", cut: Bool = false,
                    cuts: [Bool]? = nil) -> (Money?, String?) {
    if let w = payableLabelProblem(label) { return (nil, w) }
    if cut || texts.contains(where: { reachesCap($0, relayTextMax) }) {
        return (nil, "the page's text is longer than can be read, so where \"\(label)\" and its amount end can't be told")
    }
    if texts.count > 20 { return (nil, "too many places say \"\(label)\" to read them all") }
    // The label's words, with any run of the spaces a total's line may hold between them (as human mode matches it).
    let esc = label.split(separator: " ").map { NSRegularExpression.escapedPattern(for: String($0)) }.joined(separator: "[ \\t\\u00A0\\u202F\\u2009]+")
    guard let lrx = try? NSRegularExpression(pattern: "(?<![\\p{L}\\p{N}])" + esc + "(?![\\p{L}\\p{N}])", options: [.caseInsensitive]) else {
        return (nil, "internal error")
    }
    var found: [Money] = []
    var why: String?
    for (i, t) in texts.enumerated() {
        let textCut = cuts.map { i >= $0.count || $0[i] } ?? false      // what's here ends at a slice, not the text's end
        let ns = t as NSString
        let places = lrx.matches(in: t, range: NSRange(location: 0, length: ns.length))
        if places.count > 50 { return (nil, "too many places say \"\(label)\" to read them all") }
        for m in places {
            var before = ns.substring(to: m.range.location)
            if let bs = befores {                       // one place per text: the one it starts with
                guard m.range.location == 0, i < bs.count else { continue }
                before = bs[i]
            }
            // The word before it, from all the text before it (page mode), or the 40 characters the browser gave (human
            // mode). An invisible character right before the label hides what's there: the place refuses. So does a
            // human-mode slice whose separators or word run to its start (the word may be past it).
            let lc = labelContext(before)
            if befores != nil, lc.reachesStart, reachesCap(before, 40) {
                why = "its amount can't be read one way only (the words before it go on past what's read)"
                continue
            }
            if let r = lc.refuse {
                why = r
                continue
            }
            if lc.partOfPrice { continue }
            // ...nor one whose next word names a part of the price ("Total savings $1.00").
            if let next = ns.substring(from: m.range.location + m.range.length).range(of: "^[ \\t\\u00A0\\u202F\\u2009:=-]*([A-Za-z]+)", options: .regularExpression),
               nonPayableTotalWords.contains(String(ns.substring(from: m.range.location + m.range.length)[next])
                .trimmingCharacters(in: CharacterSet.letters.inverted).lowercased()) { continue }
            // The amount's line: the rest of the label's line, or, when that holds only separators, the next non-empty
            // line. Lines end at any line break, before anything is matched.
            let afterLabel = ns.substring(from: m.range.location + m.range.length).unicodeScalars
            var lines: [String] = [""]
            for c in afterLabel.prefix(1024) {
                if amountLineBreaks.contains(c) { lines.append("") } else { lines[lines.count - 1].unicodeScalars.append(c) }
            }
            // The last line read ends at a cut (the window, or the page's text cut at relayTextMax), not at a break or the
            // text's end: the amount's line, and the next non-empty one, must both end before it.
            let lastCut = afterLabel.count > 1024 || textCut
            func blank(_ x: String) -> Bool { x.unicodeScalars.allSatisfy { amountSpaces.contains($0) } }
            var at = 0
            if matches(lines[0], "^(?:[ \\t\\u00A0\\u202F\\u2009]|[:=-])*$") {
                at = lines.indices.dropFirst().first(where: { !blank(lines[$0]) }) ?? lines.count
            }
            let amountText = at < lines.count ? lines[at] : ""
            var (money, w) = amountLine(amountText, cardCurrency: cardCurrency)
            let nextAt = lines.indices.dropFirst(at + 1).first(where: { !blank(lines[$0]) })
            // Whatever the amount's line says: when it's the last line read, or the next non-empty line is (or there's
            // none before the cut), their ends aren't known ("Total" then 1,024 spaces, "$1000.00" past the window, then a
            // second "Total $1.00" never wins).
            if lastCut, at >= lines.count - 1 || nextAt == nil || nextAt == lines.count - 1 {
                (money, w) = (nil, "its amount can't be read one way only (its line, or the next, goes on past what's read)")
            }
            // A break other than a plain line feed or return (a vertical tab, a form feed, U+2028, U+2029, U+0085) may not
            // show as one: a place near one refuses, amount or not.
            if w == nil || w == "no amount follows it", ns.substring(from: m.range.location + m.range.length).unicodeScalars.prefix(1024)
                .contains(where: { amountLineBreaks.contains($0) && $0 != "\n" && $0 != "\r" }) {
                (money, w) = (nil, "its amount can't be read one way only (a line break this doesn't read is near it)")
            }
            // After an amount, the next non-empty line is one this recognises: one of a fixed set of whole lines
            // (amountNextLines: "Place order", "Pay now.", "Continue to payment"), nothing else.
            if money != nil, let n = nextAt, !amountNextLineKnown(lines[n]) {
                (money, w) = (nil, "its amount can't be read one way only (the line after it isn't one this recognises)")
            }
            // A place is passed over only when nothing up to the next place (or the text's end) could be its amount:
            // every line from its own on holds no digit, currency symbol or code ("Total summary" then "Total $1.00";
            // never "Total due", "including taxes", "$1000.00"), all of it read: not past the window or a cut.
            if w == "no amount follows it" {
                let end = places.first(where: { $0.range.location >= m.range.location + m.range.length })?.range.location
                let gap = ns.substring(with: NSRange(location: m.range.location + m.range.length,
                                                     length: (end ?? ns.length) - (m.range.location + m.range.length)))
                if gap.unicodeScalars.count > 1024 || (end == nil && textCut) {
                    (money, w) = (nil, "its amount can't be read one way only (what follows it goes on past what's read)")
                } else if gap.split(whereSeparator: { $0.unicodeScalars.contains(where: { amountLineBreaks.contains($0) }) }).contains(where: { amountish(String($0)) }) {
                    (money, w) = (nil, "its amount can't be read one way only (what follows it may be its amount)")
                }
            }
            if let mm = money { found.append(mm) } else if let ww = w, ww != "no amount follows it" { why = ww }
        }
    }
    if let w = why { return (nil, "after \"\(label)\": \(w)") }
    guard let first = found.first else { return (nil, "no amount follows \"\(label)\" there") }
    guard found.count == 1 else {
        let n = Set(found.map { formatMoney($0.minor, $0.currency) }).count
        return (nil, "\"\(label)\" is followed by an amount in \(found.count) places" + (n > 1 ? " (\(n) different amounts)" : "") + ": it's unclear which is the total")
    }
    return (first, nil)
}

/// Whether a line could hold an amount: a digit (any script's), a currency symbol, a currency code as a word in any case
/// at any position, or a character this doesn't read.
func amountish(_ line: String) -> Bool {
    if line.unicodeScalars.contains(where: { $0.properties.numericType != nil || $0.properties.generalCategory == .currencySymbol || !amountTextScalar($0) }) {
        return true
    }
    return line.split(whereSeparator: { !($0.isASCII && $0.isLetter) }).contains { $0.count == 3 && iso4217Codes.contains($0.uppercased()) }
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

func parseCardOptions(_ a: Args, existing: CardCaps?) throws -> CardOptions {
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
    if a.last("currency") != nil || !capFlags.isEmpty {
        guard !o.clearCaps else { throw usageError("--no-caps clears the caps: leave out --currency, --max-purchase, --max-per and --merchant-max") }
        let cur = (a.last("currency") ?? existing?.currency ?? "USD").uppercased()
        guard validCurrency(cur) else { throw usageError("--currency: a three-letter code like USD or EUR") }
        if let ex = existing, ex.currency != cur, capFlags.count < 1 {
            throw usageError("changing the caps' currency needs the caps again in it (--max-purchase, --max-per, --merchant-max)")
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
        var merchants = a.all("merchant-max").isEmpty ? (caps.merchants ?? []) : []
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

let virtualCardAdvice = """
Tip: use a virtual card for your agent, one you can cap and freeze at your bank or card provider (a virtual or
single-use card number). Once a number is typed into a page in the VM, a program running there could read it; the card's
own limit is the real backstop. See docs/payments.md.
"""

// MARK: - what the payment rails share (payments/<rail>/vault)

/// Whether an origin is the VM's own loopback (a page served inside the VM, which this Mac can't reach).
func isLoopbackOrigin(_ origin: String) -> Bool {
    origin.hasPrefix("http://127.0.0.1:") || origin.hasPrefix("http://localhost:")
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
        ("Order total 12.34", "USD", 1234, nil), ("2 items", "USD", nil, nil), ("$10.00 or $12.00", nil, nil, nil), ("Total ¥1,200", nil, 1200, "JPY"),
        ("Total CA$5.00", "USD", 500, "CAD"), ("Total USD 1,000", nil, 100000, "USD"), ("Total $7.50", "CAD", 750, "CAD"), ("Total £3", nil, 300, "GBP"),
        ("Total 1.234", "USD", nil, nil), ("Grand total: 42.00 EUR", nil, 4200, "EUR"), ("Total $100.00 Total savings $1.00", nil, nil, nil), ("Total $100.00\nTotal savings $1.00", nil, nil, nil), ("Sub-total $90.00 Total $100.00", nil, nil, nil),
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
        ("Total $12 2 items", nil, 1200, "USD"), ("Total JPY 1200 2 items", nil, 1200, "JPY"), ("Total \u{00A5}1,200 2 items", nil, 1200, "JPY"),
        ("Total $12  3 items", nil, 1200, "USD"), ("Total $1 234", nil, 123400, "USD"),
        // ...and positive evidence only: invisible characters in any number refuse it, a second number reads only as an
        // item count, for a decimal, a whole or a grouped amount alike.
        ("Total $1\u{200B}\u{200B}234.00", nil, nil, nil), ("Total $1\u{200B}\u{200B}\u{200B}234.00", nil, nil, nil),
        ("Total $1\u{200B}\u{200B}\u{200B}\u{200B}234.00", nil, nil, nil), ("Total $1\u{200B}\u{200B}\u{200B}\u{200B}\u{200B}234.00", nil, nil, nil),
        ("Total $1 2345", nil, nil, nil), ("Total $12.34 2", nil, nil, nil), ("Total $12 2 boxes", nil, nil, nil),
        ("Total $12, 2 items", nil, 1200, "USD"), ("Total JPY 1200, 2 items", nil, 1200, "JPY"), ("Total \u{20AC}1 234 2 items", nil, 123400, "EUR"),
        ("Total $12.34 2 items.", nil, 1234, "USD"), ("Total $12.34 (2 items)", nil, 1234, "USD"),
        // ...an allow-list for what follows the number: a combining or invisible character of any kind, a variation
        // selector, a letter right after it, refuse it.
        ("Total $1\u{034F}\u{034F}234.00", nil, nil, nil), ("Total $1\u{FE0F}\u{FE0F}234.00", nil, nil, nil), ("Total $1e\u{200B}3", nil, nil, nil),
        ("Total $12USD", nil, nil, nil), ("Total $1\u{0301}234.00", nil, nil, nil), ("Total $12.34 2 items\u{034F}", nil, nil, nil),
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
        ("Total" + String(repeating: " ", count: 1023) + "$1000.00\nTotal $1.00", nil, nil, nil), ("Total summary\nTotal $1.00", nil, 100, "USD"),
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
        ("Total due\u{2029}$1000.00\nTotal $1.00", nil, nil, nil), ("Total summary\n\nTotal $1.00", nil, 100, "USD"),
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
        ("Sub/total $1.00\nTotal $9.00", nil, 900, "USD"), ("Sub.total $1.00\nTotal $9.00", nil, 900, "USD"),
        ("Sub\u{2212}total $1.00\nTotal $9.00", nil, 900, "USD"), ("Sub\u{2015}total $1.00\nTotal $9.00", nil, 900, "USD"),
        ("Total due\nincluding taxes\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total due\n(incl. VAT)\n$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total amount\nTax included\n$1000.00\nTotal $1.00", nil, nil, nil), ("Total\nEstimated\n(incl. VAT)\n$1000.00\nTotal $1.00", nil, nil, nil),
        ("Total summary\nItem A $5.00\nTotal $10.00", nil, nil, nil),
        ("Total $12.34\na guest", nil, nil, nil), ("Total $12.34\na delivery", nil, nil, nil), ("Total $12.34\nnow", nil, nil, nil),
        ("Total $12.34\ndiscount", nil, nil, nil), ("Total $12.34\npromo discount", nil, nil, nil), ("Total $12.34\nadd shipping", nil, nil, nil),
        ("Total $12.34\nas a discount", nil, nil, nil), ("Total $12.34\nPlace  order", nil, 1234, "USD"), ("Total $12.34\nSecure checkout!", nil, 1234, "USD"),
        ("Total: 1 234,56 €", nil, 123456, "EUR"), ("Total 12,5 €", nil, 1250, "EUR"), ("Total $1,234,567.89", nil, 123456789, "USD"),
        ("Total €12,345", nil, 1234500, "EUR"), ("Total 12.34USD", nil, 1234, "USD"), ("Total $0.99", nil, 99, "USD"), ("Total: 12,34\u{00A0}€", nil, 1234, "EUR")]
    for (text, cur, want, wantCur) in totals {
        let (m, _) = parsePageTotal([text], cardCurrency: cur)
        check("page total '\(text)'", m?.minor == want && m?.currency == wantCur)
    }
    // Nothing read past the window after the label, nor past the end of a page's text cut at relayTextMax.
    let pad = { (n: Int, c: String) in String(repeating: c, count: n) }
    let windowed = ["Total" + pad(1022, " ") + "$1000.00", "Total $1.5" + pad(1020, " ") + "million", "Total $12.34" + pad(1020, " ") + "GBP",
                    "Total $1.50\n" + pad(1020, " ") + "\u{200B}", "Total" + pad(1022, "\u{00A0}") + "$1000.00", "Total:" + pad(1020, "\n") + "$1000.00",
                    "Total $12.34" + pad(1020, "\u{00A0}") + "GBP"]
    check("page totals: an amount's line, or the next, that goes on past the window read after the label is refused "
          + "(padding of spaces, no-break spaces or line feeds)", windowed.allSatisfy { parsePageTotal([$0], cardCurrency: nil).0 == nil })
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
    // "no amount follows it" (a place passed over, so another may win) only ever for a line with no digit and no currency:
    // every line of every shape above, and the rest of each line after a "Total" in it.
    var passed: [String] = []
    for (text, cur, _, _) in totals {
        for line in text.split(whereSeparator: { $0.unicodeScalars.contains(where: { amountLineBreaks.contains($0) }) }).map(String.init) {
            for piece in [line] + line.components(separatedBy: "Total").dropFirst() where amountLine(piece, cardCurrency: cur).1 == "no amount follows it" {
                passed.append(piece)
            }
        }
    }
    check("page totals: \"no amount follows it\" only for a line with no digit, no currency symbol and no currency code as any "
          + "word in any case (\(passed.count) such lines in the shapes)", !passed.isEmpty && passed.allSatisfy { !amountish($0) })
    let badLabels = ["Total: 1", "Total 10", "Total USD", "Total ", " Total", "Order  Total", "Order\u{00A0}Total", "Total-due", "Total usd"]
    check("page totals: --total-label is words of letters with single spaces, no currency code, no part of the price "
          + "(\"Total: 1\", \"Total USD\", \"Total \", \"Order  Total\", \"Total-due\" refused); \"Total: 1\" never reads "
          + "\"Total: 1 005.00 USD\" as USD 5.00; a human-mode place after a line break and a part of the price, or after 40 "
          + "scalars of line breaks and spaces, refuses",
          badLabels.allSatisfy { payableLabelProblem($0) != nil } && payableLabelProblem("Order total") == nil && payableLabelProblem("Amount due") == nil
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
