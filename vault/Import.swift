// mcomp-vault: bringing logins in. `import-passwords` reads Chrome's saved passwords (a copy of its
// Login Data, decrypted with the "Chrome Safe Storage" key that macOS's Keychain gives this program
// after asking you), or a CSV export from Chrome, the macOS Passwords app, 1Password or Bitwarden.
// `import-session` seals a site's cookies from your own Chrome as a session the VM's Chrome can load.
//
// Everything here runs in your own terminal and needs the vault passphrase, like `set`. Values go
// from the file (or Chrome's database) into the encrypted vault and nowhere else: the output names
// sites, secrets, counts and masked usernames (a username whole only in the command it prints to change
// a login that was left). Imported logins and sessions start at `each` approval.
//
// Test builds never read your Chrome or ask the Keychain: MCOMP_VAULT_TEST_CHROME_DIR (a folder of
// synthetic profiles, outside ~/Library) and MCOMP_VAULT_TEST_CHROME_KEY (the stand-in for the Safe
// Storage password) are required there, and release builds don't contain them.
import CommonCrypto
import Darwin
import Foundation
import Security
import SQLite3

// MARK: - Chrome on this Mac

/// Chrome's user-data folder: ~/Library/Application Support/Google/Chrome (test builds: the stand-in).
func chromeUserDataDir() throws -> String {
    #if MCOMP_VAULT_TESTING
    let d = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_CHROME_DIR"] ?? ""
    let lib = URL(fileURLWithPath: homeDirectory() + "/Library").resolvingSymlinksInPath().path + "/"
    let resolved = URL(fileURLWithPath: absolutePath(d.isEmpty ? "/" : d)).resolvingSymlinksInPath().path + "/"
    guard !d.isEmpty, !resolved.hasPrefix(lib) else {
        throw VaultError("this TEST build reads Chrome only from MCOMP_VAULT_TEST_CHROME_DIR, a folder outside ~/Library")
    }
    return absolutePath(d)
    #else
    return homeDirectory() + "/Library/Application Support/Google/Chrome"
    #endif
}

/// A Chrome profile folder's name ("Default", "Profile 1"): no path, nothing hidden.
func validChromeProfile(_ s: String) -> Bool {
    matches(s, "^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$") && !s.contains("..")
}

/// The password Chrome keeps in the login keychain as "Chrome Safe Storage". macOS asks you whether
/// this program may read it (the item belongs to Chrome). Test builds use the stand-in and never ask.
func chromeSafeStoragePassword() throws -> [UInt8] {
    #if MCOMP_VAULT_TESTING
    guard let k = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_CHROME_KEY"], !k.isEmpty else {
        throw VaultError("this TEST build never asks the Keychain: set MCOMP_VAULT_TEST_CHROME_KEY")
    }
    return Array(k.utf8)
    #else
    let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "Chrome Safe Storage",
                            kSecAttrAccount as String: "Chrome", kSecReturnData as String: true,
                            kSecMatchLimit as String: kSecMatchLimitOne]
    var out: CFTypeRef?
    let st = SecItemCopyMatching(q as CFDictionary, &out)
    switch st {
    case errSecSuccess:
        guard let d = out as? Data, !d.isEmpty else { throw VaultError("the Keychain gave an empty Chrome Safe Storage key") }
        return Array(d)
    case errSecItemNotFound: throw VaultError("no \"Chrome Safe Storage\" item in your login keychain: is Chrome installed and has it run?")
    case errSecUserCanceled, errSecAuthFailed: throw VaultError("macOS didn't allow reading Chrome's Safe Storage key (you chose Deny, or the password wasn't accepted)")
    case errSecInteractionNotAllowed: throw VaultError("macOS can't ask you about Chrome's Safe Storage key here (no window to show it in): run this in Terminal on the Mac's screen")
    default: throw VaultError("the Keychain refused Chrome's Safe Storage key (OSStatus \(st))")
    }
    #endif
}

/// Chrome's macOS key: PBKDF2-HMAC-SHA1(Safe Storage password, "saltysalt", 1003 rounds), 16 bytes.
func chromeMacKey(_ password: [UInt8]) -> [UInt8]? { pbkdf2SHA1(password, Array("saltysalt".utf8), 1003, 16) }

/// Chrome's key on Linux without a keyring (the "basic" store the VM's Chrome uses): "peanuts", one round.
func chromeLinuxKey() -> [UInt8] { pbkdf2SHA1(Array("peanuts".utf8), Array("saltysalt".utf8), 1, 16) ?? [] }

func pbkdf2SHA1(_ password: [UInt8], _ salt: [UInt8], _ rounds: Int, _ length: Int) -> [UInt8]? {
    var out = [UInt8](repeating: 0, count: length)
    let rc = password.withUnsafeBytes { pw in
        salt.withUnsafeBytes { s in
            out.withUnsafeMutableBytes { o in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw.baseAddress!.assumingMemoryBound(to: CChar.self), pw.count,
                                     s.baseAddress!.assumingMemoryBound(to: UInt8.self), s.count,
                                     CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), UInt32(rounds),
                                     o.baseAddress!.assumingMemoryBound(to: UInt8.self), length)
            }
        }
    }
    return rc == kCCSuccess ? out : nil
}

/// AES-128-CBC with Chrome's fixed IV (16 spaces) and PKCS#7 padding.
func chromeCBC(_ encrypt: Bool, key: [UInt8], _ input: [UInt8]) -> [UInt8]? {
    let iv = [UInt8](repeating: 0x20, count: 16)
    var out = [UInt8](repeating: 0, count: input.count + 16)
    var moved = 0
    let outCap = out.count
    let rc = key.withUnsafeBytes { k in
        iv.withUnsafeBytes { v in
            input.withUnsafeBytes { i in
                out.withUnsafeMutableBytes { o in
                    CCCrypt(CCOperation(encrypt ? kCCEncrypt : kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                            k.baseAddress, k.count, v.baseAddress, i.baseAddress, i.count, o.baseAddress, outCap, &moved)
                }
            }
        }
    }
    guard rc == kCCSuccess else { wipe(&out); return nil }
    let r = Array(out[0..<moved])
    wipe(&out)
    return r
}

/// A value Chrome encrypted ("v10" + AES-CBC); nil when it isn't one this program can open.
func chromeDecrypt(_ blob: [UInt8], key: [UInt8]) -> [UInt8]? {
    guard blob.count > 3, blob[0] == 0x76, blob[1] == 0x31, blob[2] == 0x30 else { return nil }   // "v10"
    return chromeCBC(false, key: key, Array(blob[3...]))
}

func chromeEncrypt(_ plain: [UInt8], key: [UInt8]) -> [UInt8] {
    Array("v10".utf8) + (chromeCBC(true, key: key, plain) ?? [])
}

// MARK: - reading a copy of a Chrome database

/// Copy a SQLite database (with its -wal and -journal) into a private folder, run body on the copy, and
/// remove the copy. Chrome keeps its databases open, so they're never read in place.
func withDatabaseCopy<T>(_ src: String, _ body: (OpaquePointer) throws -> T) throws -> T {
    var st = stat()
    guard lstat(src, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { throw VaultError("no database at \(src)") }
    let dir = userTempDir() + "/mcomp-import-\(getpid())-" + randomBytes(6).map { String(format: "%02x", $0) }.joined()
    guard mkdir(dir, 0o700) == 0 else { throw VaultError("cannot make a private folder for the copy") }
    defer {
        for ext in ["", "-wal", "-journal", "-shm"] { unlink(dir + "/db" + ext) }
        rmdir(dir)
    }
    for ext in ["", "-wal", "-journal"] where fileExists(src + ext) {
        var b = try readFileBytes(src + ext, max: 1 << 30)
        defer { wipe(&b) }
        let fd = open(dir + "/db" + ext, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0, writeAll(fd, b) else { if fd >= 0 { close(fd) }; throw VaultError("cannot copy \(src)") }
        close(fd)
    }
    var db: OpaquePointer?
    guard sqlite3_open_v2(dir + "/db", &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, let h = db else {
        sqlite3_close(db)
        throw VaultError("\(src) isn't a database this program can read")
    }
    defer {
        sqlite3_progress_handler(h, 0, nil, nil)
        sqlite3_close(h)
    }
    // The file may not be Chrome's: a schema can make a small file produce endless rows or huge values, so no
    // single value may pass 16 MB, and reading stops after importMaxSeconds.
    sqlite3_limit(h, SQLITE_LIMIT_LENGTH, 16 << 20)
    importDeadline = Moment().addingTimeInterval(importMaxSeconds)
    sqlite3_progress_handler(h, 10_000, { _ in Moment() > importDeadline ? 1 : 0 }, nil)
    return try body(h)
}

/// Limits on what one database copy may yield, whoever prepared it (Chrome's own stay far below them).
let importMaxRows = 200_000
let importMaxBytes = 256 << 20
let importMaxSeconds: TimeInterval = 60
nonisolated(unsafe) var importDeadline = Moment.distantPast

/// A statement on a copied database, which may be anyone's: SQLite prepares none that would use a virtual table.
func prepareRead(_ db: OpaquePointer, _ sql: String) -> OpaquePointer? {
    var stmt: OpaquePointer?
    return sqlite3_prepare_v3(db, sql, -1, UInt32(SQLITE_PREPARE_NO_VTAB), &stmt, nil) == SQLITE_OK ? stmt : nil
}

/// Refuse unless each name is an ordinary table: a view or a virtual table runs code of the file's choosing
/// (a recursive query, a join without end) each time it's read, and Chrome's databases have neither there.
func requireTables(_ db: OpaquePointer, _ names: [String]) throws {
    for n in names {
        guard let s = prepareRead(db, "SELECT type FROM sqlite_master WHERE name = ?1 COLLATE NOCASE") else {
            throw VaultError("the database's schema can't be read")
        }
        defer { sqlite3_finalize(s) }
        sqlite3_bind_text(s, 1, n, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        var kinds: [String] = []
        var rc = sqlite3_step(s)
        while rc == SQLITE_ROW {
            kinds.append(sqlite3_column_text(s, 0).map { String(cString: $0) } ?? "")
            rc = sqlite3_step(s)
        }
        guard rc == SQLITE_DONE else { throw VaultError("the database's schema can't be read") }
        // The schema calls a virtual table a table too, and only its text tells them apart, which has more than one spelling: whether
        // SQLite would read this one (prepareRead) doesn't depend on that.
        let read = kinds == ["table"] ? prepareRead(db, "SELECT 1 FROM \(n)") : nil
        defer { sqlite3_finalize(read) }
        guard read != nil else {
            throw VaultError(kinds.isEmpty ? "the database has no \(n) table: not one Chrome wrote"
                             : "the database's \(n) isn't an ordinary table (\(kinds == ["table"] ? "a virtual table" : kinds.joined(separator: ", "))): not one Chrome wrote, so it isn't read")
        }
    }
}

/// The rows of a query, each column by name (text, integer or blob), at most importMaxRows rows and importMaxBytes
/// of values; anything that stops the query early (an error, the time limit) is an error, never a shorter list.
func sqliteRows(_ db: OpaquePointer, _ sql: String) throws -> [[String: Any]] {
    guard let s = prepareRead(db, sql) else {
        throw VaultError("the database doesn't have what was expected (\(String(cString: sqlite3_errmsg(db))))")
    }
    defer { sqlite3_finalize(s) }
    var rows: [[String: Any]] = []
    var bytes = 0
    var rc = sqlite3_step(s)
    while rc == SQLITE_ROW {
        guard rows.count < importMaxRows else { throw VaultError("the database holds more than \(importMaxRows) rows there: not one this imports") }
        var r: [String: Any] = [:]
        for i in 0..<sqlite3_column_count(s) {
            let name = String(cString: sqlite3_column_name(s, i))
            switch sqlite3_column_type(s, i) {
            case SQLITE_INTEGER: r[name] = Int64(sqlite3_column_int64(s, i))
            case SQLITE_TEXT:
                bytes += Int(sqlite3_column_bytes(s, i))
                r[name] = sqlite3_column_text(s, i).map { String(cString: $0) } ?? ""
            case SQLITE_BLOB:
                let n = Int(sqlite3_column_bytes(s, i))
                bytes += n
                if n > 0, let p = sqlite3_column_blob(s, i) { r[name] = Array(UnsafeRawBufferPointer(start: p, count: n)) } else { r[name] = [UInt8]() }
            default: break
            }
        }
        guard bytes <= importMaxBytes else { throw VaultError("the database's values there pass \(importMaxBytes >> 20) MB: not one this imports") }
        rows.append(r)
        rc = sqlite3_step(s)
    }
    guard rc == SQLITE_DONE else {
        throw VaultError(rc == SQLITE_INTERRUPT ? "reading the database took longer than \(Int(importMaxSeconds)) seconds: stopped, nothing imported"
                         : "reading the database failed part way (\(String(cString: sqlite3_errmsg(db)))): nothing imported")
    }
    return rows
}

// MARK: - logins, from Chrome or a CSV

/// One login to import: where, who, the password, and an optional TOTP seed (base32).
struct ImportedLogin {
    var origins: [String]
    var username: String
    var password: String            // in a dry run of Chrome's, its encrypted form: the same for the same password
    var totp: String?
    var title: String?
    var repeats: [ImportedLogin] = []   // the earlier ones for the same first site and username (dedupe)
    var wanted = true               // false: for none of the --site hosts (it brings nothing in: ImportedValue)
}

/// The most sites one imported login keeps (the first ones listed): a login for more is cut to these, so one
/// cell of a file can't make a secret, or the audit record naming its sites, without bound.
let maxOriginsPerLogin = 20

/// The origin one saved address stands for (https only; http for localhost or 127.0.0.1 with a port). Only its scheme and
/// host are read: whatever follows them (a path may hold commas, spaces, whole other addresses) never names a site. nil
/// too with a backslash before the path, where a browser ends the host and other programs don't.
func originOf(_ address: String) -> String? {
    let s = address.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let r = s.range(of: #"^https?://[^/?#\\]{1,2048}(?=[/?#]|$)"#, options: [.regularExpression, .caseInsensitive]),
          let u = URLComponents(string: String(s[r])), let scheme = u.scheme, let host = u.host, !host.isEmpty else { return nil }
    return canonicalOrigin("\(scheme)://\(host)" + (u.port.map { ":\($0)" } ?? ""))
}

/// The origins a saved login's address cell stands for, at most maxOriginsPerLogin + 1 of them (the caller says when a
/// login had more). A cell is one address, unless its format lists several in one (`list`): there a new one begins only
/// where a whole http(s):// starts after a comma, so no other part of an address can give its password another site.
func originsOf(_ cell: String, list: Bool) -> [String] {
    var out: [String] = []
    for part in list ? cell.split(separator: ",").map(String.init) : [cell] {
        if let o = originOf(part), !out.contains(o) { out.append(o) }
        if out.count > maxOriginsPerLogin { break }
    }
    return out
}

/// A login's origins cut to maxOriginsPerLogin, noting the cut.
func capOrigins(_ origins: [String], _ s: inout ImportSummary) -> [String] {
    guard origins.count > maxOriginsPerLogin else { return origins }
    s.skip("sites past the first \(maxOriginsPerLogin) of one login (the login comes in with its first \(maxOriginsPerLogin))")
    return Array(origins.prefix(maxOriginsPerLogin))
}

struct ImportSummary {
    var read = 0
    var skipped: [String: Int] = [:]
    var logins: [ImportedLogin] = []
    mutating func skip(_ why: String) { skipped[why, default: 0] += 1 }
}

/// Keep one login per (origin, username): the last one read wins, with the earlier ones in its `repeats`.
func dedupe(_ s: inout ImportSummary) {
    var seen: [String: Int] = [:]
    var out: [[ImportedLogin]] = []
    for l in s.logins {
        let k = (l.origins.first ?? "") + "\n" + l.username
        if let i = seen[k] { out[i].append(l); s.skip("a repeat of another login (the last one is kept)") } else { seen[k] = out.count; out.append([l]) }
    }
    s.logins = out.map { same in
        var last = same[same.count - 1]
        last.repeats = Array(same.dropLast())
        return last
    }
}

/// Chrome's saved passwords from a copy of the profile's Login Data. With decrypt false (a dry run),
/// the passwords aren't opened, and no key is asked for: Chrome encrypts the same password the same way, which is enough
/// to tell whether two logins have the same one.
func chromeLogins(profile: String, decrypt: Bool) throws -> ImportSummary {
    let path = try chromeUserDataDir() + "/" + profile + "/Login Data"
    guard fileExists(path) else { throw VaultError("no Chrome profile \"\(profile)\" with saved passwords (\(tildePath(path)))") }
    var key: [UInt8] = []
    defer { wipe(&key) }
    if decrypt {
        var pw = try chromeSafeStoragePassword()
        defer { wipe(&pw) }
        guard let k = chromeMacKey(pw) else { throw VaultError("key derivation failed") }
        key = k
    }
    var s = ImportSummary()
    try withDatabaseCopy(path) { db in
        try requireTables(db, ["logins"])
        for r in try sqliteRows(db, "SELECT origin_url, username_value, password_value, blacklisted_by_user FROM logins") {
            s.read += 1
            if (r["blacklisted_by_user"] as? Int64 ?? 0) != 0 { s.skip("a 'never save' entry"); continue }
            let url = r["origin_url"] as? String ?? ""
            if url.hasPrefix("android://") { s.skip("an app's login, not a website's"); continue }
            let origins = capOrigins(originsOf(url, list: false), &s)
            guard !origins.isEmpty else { s.skip("not an https site"); continue }
            let user = r["username_value"] as? String ?? ""
            let sealed = r["password_value"] as? [UInt8] ?? []
            var pass = ""
            guard !sealed.isEmpty else { s.skip("an empty password"); continue }
            if decrypt {
                guard var plain = chromeDecrypt(sealed, key: key) else {
                    s.skip("a password this program can't open (not Chrome's v10 format)"); continue
                }
                defer { wipe(&plain) }
                guard let t = String(validating: plain, as: UTF8.self) else {
                    s.skip("a password this program can't open (not Chrome's v10 format)"); continue
                }
                guard !t.isEmpty else { s.skip("an empty password"); continue }
                pass = t
            } else {
                guard sealed.starts(with: Array("v10".utf8)) else {
                    s.skip("a password this program can't open (not Chrome's v10 format)"); continue
                }
                pass = sealed.map { String(format: "%02x", $0) }.joined()
            }
            s.logins.append(ImportedLogin(origins: origins, username: user, password: pass, totp: nil, title: nil))
        }
    }
    dedupe(&s)
    return s
}

/// RFC 4180 CSV: quoted fields (with "" for a quote and line breaks inside), a byte-order mark ignored.
func parseCSV(_ text: String) -> [[String]] {
    var rows: [[String]] = [], row: [String] = [], field = ""
    var inQuotes = false, i = text.unicodeScalars.startIndex
    let u = text.unicodeScalars
    if i < u.endIndex, u[i] == "\u{FEFF}" { i = u.index(after: i) }
    var startedField = false
    while i < u.endIndex {
        let c = u[i]
        if inQuotes {
            if c == "\"" {
                let n = u.index(after: i)
                if n < u.endIndex, u[n] == "\"" { field.unicodeScalars.append("\""); i = u.index(after: n); continue }
                inQuotes = false
            } else {
                field.unicodeScalars.append(c)
            }
        } else {
            switch c {
            case "\"" where !startedField || field.isEmpty: inQuotes = true; startedField = true
            case ",": row.append(field); field = ""; startedField = false
            case "\r": break
            case "\n": row.append(field); rows.append(row); row = []; field = ""; startedField = false
            default: field.unicodeScalars.append(c); startedField = true
            }
        }
        i = u.index(after: i)
    }
    if startedField || !field.isEmpty || !row.isEmpty { row.append(field); rows.append(row) }
    return rows.filter { !($0.count == 1 && $0[0].isEmpty) }
}

/// Logins from a CSV export: Chrome (name,url,username,password,note), the macOS Passwords app
/// (Title,URL,Username,Password,Notes,OTPAuth), 1Password (Title,Url,Username,Password,OTPAuth,...) or
/// Bitwarden (folder,...,type,name,...,login_uri,login_username,login_password,login_totp). Returns the
/// format it recognised.
func csvLogins(_ path: String) throws -> (ImportSummary, String) {
    var bytes = try readFileBytes(absolutePath(path), max: 32 << 20)
    defer { wipe(&bytes) }
    guard let text = String(validating: bytes, as: UTF8.self) else { throw VaultError("\(path) isn't UTF-8 text") }
    var rows = parseCSV(text)
    guard let header = rows.first else { throw VaultError("\(path) is empty") }
    rows.removeFirst()
    let h = header.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
    func col(_ names: [String]) -> Int? { names.lazy.compactMap { h.firstIndex(of: $0) }.first }
    guard let urlC = col(["login_uri", "url", "website", "web site"]), let passC = col(["login_password", "password"]) else {
        throw VaultError("\(path) has no url and password columns: not a Chrome, Passwords app, 1Password or Bitwarden export")
    }
    let userC = col(["login_username", "username", "user name", "login"])
    let otpC = col(["login_totp", "otpauth", "totp", "one-time password"])
    let typeC = h.contains("login_uri") ? col(["type"]) : nil
    let titleC = col(["name", "title"])
    let severalSites = h.contains("login_uri")      // Bitwarden's: all of a login's addresses in one cell, comma after comma
    let format = severalSites ? "Bitwarden" : (h.contains("otpauth") ? (h.contains("favorite") ? "1Password" : "Passwords app") : "Chrome")
    var s = ImportSummary()
    for r in rows {
        func v(_ c: Int?) -> String { c.flatMap { $0 < r.count ? r[$0] : nil } ?? "" }
        s.read += 1
        if let t = typeC, !v(t).isEmpty, v(t).lowercased() != "login" { s.skip("not a login (a note, card or identity)"); continue }
        let origins = capOrigins(originsOf(v(urlC), list: severalSites), &s)
        guard !origins.isEmpty else { s.skip("not an https site"); continue }
        let pass = v(passC)
        guard !pass.isEmpty, pass.utf8.count <= 4096 else { s.skip(pass.isEmpty ? "an empty password" : "a password over 4096 bytes"); continue }
        let user = v(userC)
        let otp = v(otpC).trimmingCharacters(in: .whitespaces)
        s.logins.append(ImportedLogin(origins: origins, username: user, password: pass, totp: otp.isEmpty ? nil : otp,
                                      title: titleC.map { v($0) }))
    }
    dedupe(&s)
    return (s, format)
}

/// `base`, else base-2, base-3... when taken: the base cut so the number always fits a name's 64 characters.
func freeName(_ base: String, _ taken: Set<String>) -> String {
    var name = base, n = 2
    while taken.contains(name) || !validName(name) { name = String(base.prefix(63 - String(n).count)) + "-\(n)"; n += 1 }
    return name
}

/// A secret name for a site: its host, made a valid name, with -2, -3... when taken.
func importName(_ origin: String, _ taken: Set<String>) -> String {
    var base = originHost(origin).lowercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == "_") }
    if base.isEmpty || base.hasPrefix("-") { base = "login" + base }
    return freeName(String(base.prefix(60)), taken)
}

/// A new 2FA code's name: its login's name with -otp (then -otp-2, -otp-3... when taken), so which account it
/// belongs to reads off the name as well as its totp_for.
func totpImportName(_ login: String, _ taken: Set<String>) -> String { freeName(String(login.prefix(56)) + "-otp", taken) }

/// What an import does with a login or a 2FA code (`left`: a stored one it matched and may not change).
enum ImportOutcome: String { case new, updated, unchanged, left }

/// One line of an import's summary, and what it changes in the vault.
struct ImportEntry {
    var what: ImportOutcome
    var names: [String]             // the login's; several when an imported one matches several stored ones
    var origins: [String]           // the stored logins' own sites (a new one's: those it was saved for)
    var username: String
    var password = ""               // new, updated: what goes in
    var why = ""                    // left: the reason
    var notAdded: [String] = []     // sites it was saved for that none of them covers
    var codes: [ImportCode] = []
}

/// A 2FA code that comes with a login.
struct ImportCode {
    var what: ImportOutcome
    var names: [String]             // the code's; none when a dry run can't know it, or whose code it is can't be told
    var logins: [String]            // the login it belongs to; several when that can't be told
    var origins: [String]
    var seed = ""                   // new, updated: what goes in
    var why = ""                    // left: the reason
    var notAdded: [String] = []     // sites its seed was saved for that it doesn't cover
}

/// One imported login, with its 2FA seed in base32 (nil: none, or one this vault can't use). One that brings nothing in (left
/// out by --site, or replaced by a later one for the same first site) still counts, as ImportedValue says.
struct ImportRow {
    var login: ImportedLogin
    var seed: String?
    var brings: Bool

    init(_ l: ImportedLogin, brings: Bool) {
        login = l
        self.brings = brings
        if let t = l.totp, var bytes = try? parseTOTPSeed(t) { seed = base32Encode(bytes); wipe(&bytes) }
    }
}

/// An imported password or 2FA seed, as it's judged: the sites it was saved for and its username. One that brings nothing in
/// counts only when two disagree, and for the sites it was saved for.
struct ImportedValue {
    var value: String
    var origins: [String]
    var username = ""
    var brings: Bool
}

/// What becomes of one stored secret an import has something for, or of several that one imported value matches together.
struct ImportVerdict {
    var what: ImportOutcome
    var names: [String]
    var value = ""                  // updated: what goes in
    var why = ""                    // left: the reason
}

/// SITES, each once, less those in HAVE.
func sitesLess(_ sites: [String], _ have: [String]) -> [String] {
    var seen = Set(have)
    return sites.filter { seen.insert($0).inserted }
}

/// Imported values against the stored secrets of their kind: one rule, for logins and for 2FA codes. A value matches each stored
/// one with any site of it and its username (only the one that holds it already, when one does; of several, the one with just
/// its sites). It never widens where a secret goes: a stored one changes only when that one value was saved for every site it
/// covers. Two values that differ, or one that matches two stored ones, change nothing about them. Returns the stored ones each
/// value matches, and what becomes of each by its name (nothing when no value that matches it is to come in). `compare` false (a
/// dry run): `stored` has no values, so `updated` means "if its value is a new one".
func judgeImport(_ values: [ImportedValue], _ stored: [String: Secret], compare: Bool, one: String, several: String)
    -> (matched: [[String]], verdicts: [String: ImportVerdict]) {
    var at: [String: [String]] = [:]        // "SITE\nUSERNAME": the stored ones there
    for (name, x) in stored { for o in Set(x.origins) { at[o + "\n" + (x.username ?? ""), default: []].append(name) } }
    let matched: [[String]] = values.map { v in
        let found = Set(v.origins.flatMap { at[$0 + "\n" + v.username] ?? [] }).sorted()
        let sites = Set(v.origins), holders = compare ? found.filter { stored[$0]!.value == v.value && sites.isSubset(of: stored[$0]!.origins) } : []
        if let holder = holders.first(where: { Set(stored[$0]!.origins) == sites }) ?? holders.first { return [holder] }
        return found
    }
    // Stored ones that one value matches are judged together, under the first of them.
    var under: [String: String] = [:]
    func lead(_ name: String) -> String {
        var n = name
        while let up = under[n] {
            if let higher = under[up] { under[n] = higher }
            n = up
        }
        return n
    }
    for (v, m) in zip(values, matched) where v.brings {
        for n in m.dropFirst() {
            let a = lead(m[0]), b = lead(n)
            if a != b { under[max(a, b)] = min(a, b) }
        }
    }
    var names: [String: [String]] = [:], those: [String: [ImportedValue]] = [:]
    for n in Set(matched.joined()).sorted() { names[lead(n), default: []].append(n) }
    for (v, m) in zip(values, matched) { for n in Set(m.map(lead)) { those[n, default: []].append(v) } }
    var verdicts: [String: ImportVerdict] = [:]
    for (first, together) in names {
        let all = those[first] ?? [], coming = all.filter(\.brings), sites = Set(all.flatMap(\.origins))
        guard let new = coming.first else { continue }
        let missing = sitesLess(together.flatMap { stored[$0]!.origins }, Array(sites))
        var v = ImportVerdict(what: .updated, names: together, value: new.value)
        if compare && coming.allSatisfy({ c in together.allSatisfy { stored[$0]!.value == c.value } }) {
            v.what = .unchanged
        } else if together.count > 1 {
            v.what = .left
            v.why = "an imported \(one) matches more than one of them"
        } else if Set(all.map(\.value)).count > 1 {
            v.what = .left
            v.why = "the imported logins have different \(several)"
        } else if !missing.isEmpty {
            v.what = .left
            v.why = "the imported \(one) isn't for " + missing.joined(separator: " ")
        }
        for n in together { verdicts[n] = v }
    }
    return (matched, verdicts)
}

/// What an import does with each login and each 2FA code, against the secrets the vault holds (judgeImport's rule).
/// `compare` false (a dry run): `secrets` has no values, nor whose code each is.
func planImport(_ s: inout ImportSummary, _ secrets: [String: Secret], compare: Bool) -> [ImportEntry] {
    let stored = secrets.filter { $0.value.kind == "password" }
    var codesOf: [String: [String: Secret]] = [:], holding: [String: [Secret]] = [:]        // 2FA codes by their login's id, by their seed
    for (name, x) in secrets where x.kind == "totp" {
        if let id = x.totp_for { codesOf[id, default: [:]][name] = x }
        holding[x.value, default: []].append(x)
    }
    let rows = s.logins.flatMap { l in [ImportRow(l, brings: l.wanted)] + l.repeats.map { ImportRow($0, brings: false) } }
    for r in rows where r.brings && r.login.totp != nil && r.seed == nil {
        s.skip("a 2FA seed this vault can't use (only SHA1, 6-digit, 30-second codes); its login is listed above")
    }
    let passwords = rows.map { ImportedValue(value: $0.login.password, origins: $0.login.origins, username: $0.login.username, brings: $0.brings) }
    let (matched, verdicts) = judgeImport(passwords, stored, compare: compare, one: "login", several: "passwords")
    var rowsOf: [String: [Int]] = [:]
    for (i, m) in matched.enumerated() { for n in m { rowsOf[n, default: []].append(i) } }
    var taken = Set(secrets.keys), said: Set<String> = [], out: [ImportEntry] = []
    for (i, r) in rows.enumerated() where r.brings {
        let l = r.login
        guard let v = matched[i].first.flatMap({ verdicts[$0] }) else {
            let name = importName(l.origins[0], taken)
            taken.insert(name)
            out.append(ImportEntry(what: .new, names: [name], origins: l.origins, username: l.username, password: l.password,
                                   notAdded: sitesLess(l.repeats.flatMap(\.origins), l.origins),
                                   codes: planCodes([r], of: name, sites: l.origins, own: [:], &taken)))
            continue
        }
        // One entry per stored login, whatever number of imported ones are its (or for several that one of them matches).
        guard said.insert(v.names[0]).inserted else { continue }
        var e = ImportEntry(what: v.what, names: v.names, origins: sitesLess(v.names.flatMap { stored[$0]!.origins }, []),
                            username: l.username, password: v.value, why: v.why)
        let coming = Set(v.names.flatMap { rowsOf[$0] ?? [] }).sorted().filter { rows[$0].brings }
        e.notAdded = sitesLess(coming.flatMap { [rows[$0].login] + rows[$0].login.repeats }.flatMap(\.origins), e.origins)
        // Its 2FA codes are judged by themselves, whatever becomes of its password.
        for name in v.names {
            let its = (rowsOf[name] ?? []).map { j -> ImportRow in
                var x = rows[j]
                x.brings = x.brings && matched[j].count == 1
                return x
            }
            let others = stored.filter { $0.key != name && ($0.value.username ?? "") == l.username }.compactMap(\.value.id)
            e.codes += planCodes(its, of: name, sites: stored[name]!.origins, own: compare ? (stored[name]!.id.flatMap { codesOf[$0] } ?? [:]) : nil,
                                 others: others.flatMap { codesOf[$0].map { Array($0.values) } ?? [] }, &taken)
        }
        // A seed whose login matches several stored ones could be any of theirs: left, unless the vault has it for those sites.
        for j in coming where matched[j].count > 1 {
            guard let seed = rows[j].seed else { continue }
            let sites = rows[j].login.origins.filter(e.origins.contains)
            if compare && (holding[seed] ?? []).contains(where: { Set(sites).isSubset(of: $0.origins) }) { continue }
            let extra = sitesLess(rows[j].login.origins, sites)
            if let k = e.codes.firstIndex(where: { $0.names.isEmpty && $0.seed == seed }) {
                e.codes[k].logins = Set(e.codes[k].logins + matched[j]).sorted()
                e.codes[k].origins = sitesLess(e.codes[k].origins + sites, [])
                e.codes[k].notAdded = sitesLess(e.codes[k].notAdded + extra, [])
            } else {
                e.codes.append(ImportCode(what: .left, names: [], logins: matched[j], origins: sites, seed: seed,
                                          why: "which of them it belongs to can't be told", notAdded: extra))
            }
        }
        out.append(e)
    }
    return out
}

/// The 2FA codes that come with one login's imported logins. `own`: the codes recorded as that login's (totp_for: the
/// login's id), nil when a dry run can't know them. Only such a code is replaced, never another account's, not even one
/// whose login had this name before, and by judgeImport's rule; a seed for none of their sites is a new code, for those of
/// its sites the login covers, unless one of `others` (the codes of the stored logins with the same username) is that code there.
func planCodes(_ rows: [ImportRow], of login: String, sites: [String], own: [String: Secret]?, others: [Secret] = [],
               _ taken: inout Set<String>) -> [ImportCode] {
    let seeds = rows.compactMap { r in r.seed.map { ImportedValue(value: $0, origins: r.login.origins, brings: r.brings) } }
    let coming = seeds.filter(\.brings)
    guard !coming.isEmpty else { return [] }
    guard let own else {
        return [ImportCode(what: .updated, names: [], logins: [login], origins: sites.filter { o in coming.contains { $0.origins.contains(o) } })]
    }
    let (matched, verdicts) = judgeImport(seeds, own, compare: true, one: "2FA code", several: "2FA codes")
    var out: [ImportCode] = []
    for (x, m) in zip(seeds, matched) where x.brings {
        let v = m.first.flatMap { verdicts[$0] }
        var i = out.count
        if let v {
            i = out.firstIndex { $0.names == v.names } ?? i
            if i == out.count {
                out.append(ImportCode(what: v.what, names: v.names, logins: [login], origins: sitesLess(v.names.flatMap { own[$0]!.origins }, []),
                                      seed: v.value, why: v.why))
            }
        } else {
            if others.contains(where: { $0.value == x.value && Set(sites.filter(x.origins.contains)).isSubset(of: $0.origins) }) { continue }
            i = out.firstIndex { $0.what == .new && $0.seed == x.value } ?? i
            if i == out.count {
                let name = totpImportName(login, taken)
                taken.insert(name)
                out.append(ImportCode(what: .new, names: [name], logins: [login], origins: [], seed: x.value))
            }
            out[i].origins = sites.filter { out[i].origins.contains($0) || x.origins.contains($0) }
        }
        out[i].notAdded = sitesLess(out[i].notAdded + x.origins, out[i].origins)
    }
    return out
}

/// The summary's lines: one per login, with the 2FA codes that come with it; a code that's left, or whose login is, has a line
/// of its own. Every site is said (nothing is cut short here): it's where the person sees what each password goes to.
func importLines(_ entries: [ImportEntry], dry: Bool) -> [String] {
    func line(_ what: ImportOutcome, _ names: String, _ why: String, _ rest: String) -> String {
        let word = dry ? (what == .new ? "would import" : (what == .left ? "would leave" : "would update")) : what.rawValue
        return clean("  \(word.padding(toLength: 12, withPad: " ", startingAt: 0)) \(names)\(why.isEmpty ? "" : ": " + why)  \(rest)", max: 1 << 20)
    }
    func notAdded(_ sites: [String]) -> String { sites.isEmpty ? "" : "  (not added: \(sites.joined(separator: " ")))" }
    return entries.flatMap { e -> [String] in
        var codes = "", own: [String] = []
        for c in e.codes {
            let names = c.names.joined(separator: ", "), sites = c.origins.joined(separator: " ")
            let more = notAdded(sitesLess(c.notAdded, e.notAdded))      // (the login's line says those it doesn't get either)
            if c.what != .left && e.what != .left {
                codes += "  + 2FA code" + (names.isEmpty ? "" : " as " + names + (Set(c.origins) == Set(e.origins) ? "" : " for " + sites)) + more
            } else {
                own.append(line(c.what, names.isEmpty ? "2FA code for " + c.logins.joined(separator: ", ") : names,
                                c.what == .left || names.isEmpty ? c.why : "the 2FA code of \(c.logins[0])", sites + more))
            }
        }
        let user = e.username.isEmpty ? "" : "  " + maskUsername(e.username)
        return [line(e.what, e.names.joined(separator: ", "), e.why, e.origins.joined(separator: " ") + user + codes + notAdded(e.notAdded))] + own
    }
}

/// The command that gives a stored login or 2FA code a new value and changes nothing else about it: everything `set` takes for
/// it is on the line, so none of it is left to a default, each word quoted for a shell. nil when no command line can say it (a
/// username that starts with "-", or isn't printable).
func setCommand(_ name: String, _ x: Secret, replace: Bool = true) -> String? {
    var words = ["metacomputer", "secrets", "set", name, "--kind", x.kind]
    for o in x.origins { words += ["--origin", [o, o + ":80"].first { canonicalOrigin($0) == o } ?? o] }     // (http://localhost: its port typed)
    if let u = x.username, !u.isEmpty {
        guard !u.hasPrefix("-"), clean(u, max: 256) == u else { return nil }
        words += ["--username", u]
    }
    words += ["--approval", x.approval]
    for p in x.projects ?? [] { words += ["--project", p] }
    if replace { words.append("--replace") }
    let line = words.map { matches($0, "^[A-Za-z0-9_@+:,./-]+$") ? $0 : shellQuote($0) }.joined(separator: " ")
    return clean(line, max: 1 << 20) == line ? line : nil
}

/// What a person can run for each login and 2FA code an import left, against the secrets as the import left them: the commands,
/// and the names no command line can say.
func leftCommands(_ entries: [ImportEntry], _ secrets: [String: Secret]) -> (commands: [String], others: [String]) {
    var taken = Set(secrets.keys), commands: [String] = [], others: [String] = []
    for e in entries {
        for n in (e.what == .left ? e.names : []) + e.codes.filter({ $0.what == .left }).flatMap(\.names) {
            if let x = secrets[n], let c = setCommand(n, x) { commands.append(c) } else { others.append(n) }
        }
        for c in e.codes where c.what == .left && c.names.isEmpty {
            let name = totpImportName(importName(c.origins[0], taken), taken)
            taken.insert(name)
            let x = Secret(kind: "totp", value: "", username: nil, origins: c.origins, approval: "each", created: "", rotated: nil, last_used: nil,
                           uses: 0, projects: nil, api_host: nil, api_header: nil, api_path_prefix: nil)
            if let c = setCommand(name, x, replace: false) { commands.append(c) }
        }
    }
    return (commands, others)
}

/// What an unlocked vault lists (names, kinds, sites and usernames, never a value), for a dry run to compare with; nil
/// while it's locked.
func listedSecrets(_ paths: Paths) throws -> [String: Secret]? {
    let res: [String: Any]
    do { res = try request(paths, ["op": "list"], timeout: 15) } catch ClientError.locked { return nil }
    guard res["ok"] as? Bool == true, let all = res["secrets"] as? [[String: Any]] else {
        throw VaultError(res["reason"] as? String ?? "the unlock process didn't say what the vault holds")
    }
    var out: [String: Secret] = [:]
    for x in all {
        guard let name = x["name"] as? String, let kind = x["kind"] as? String, let origins = x["origins"] as? [String] else {
            throw VaultError("the unlock process didn't say what the vault holds")
        }
        out[name] = Secret(kind: kind, value: "", username: x["username"] as? String, origins: origins, approval: "each", created: "",
                           rotated: nil, last_used: nil, uses: 0, projects: nil, api_host: nil, api_header: nil, api_path_prefix: nil)
    }
    return out
}

/// `import-passwords --browser chrome [--profile NAME] | --csv FILE [--site HOST ...] [--dry-run]`
func cmdImportPasswords(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: import-passwords --browser chrome [--profile NAME] [--site HOST ...] [--dry-run] | import-passwords --csv FILE [--site HOST ...] [--dry-run]"
    let a = try parseArgs(argv, command: "import-passwords")
    guard a.positional.isEmpty, (a.last("browser") == nil) != (a.last("csv") == nil) else { throw usageError(usage) }
    if let b = a.last("browser"), b != "chrome" { throw usageError("--browser: only chrome (the others: export a CSV and use --csv)") }
    let profile = a.last("profile") ?? "Default"
    guard validChromeProfile(profile) else { throw usageError("--profile: a Chrome profile folder's name, like Default or \"Profile 1\"") }
    if a.last("profile") != nil && a.last("csv") != nil { throw usageError("--profile goes with --browser chrome") }
    let sites = try a.all("site").map { s -> String in
        let h = s.lowercased()
        guard matches(h, "^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$"), h.contains(".") || h == "localhost" else { throw usageError("--site: a host name like github.com") }
        return h
    }
    let dry = a.has("dry-run")
    try requireTTY("import-passwords")
    installPromptSignalHandlers()
    // The vault first (a dry run doesn't open it), then the source: for Chrome, macOS asks about its key.
    var key: VaultKey?
    if !dry { key = try unlockKey(paths).0 }
    defer { key?.wipeKey() }
    var summary: ImportSummary
    let source: String
    if let f = a.last("csv") {
        let (s, format) = try csvLogins(f)
        summary = s
        source = "\(format) export \(URL(fileURLWithPath: f).lastPathComponent)"
    } else {
        if !dry { oprint("macOS will ask whether mcomp-vault may use Chrome's \"Chrome Safe Storage\" key: allow it once to read the passwords.") }
        summary = try chromeLogins(profile: profile, decrypt: !dry)
        source = "Chrome (profile \(profile))"
    }
    defer { summary.logins = [] }
    if !sites.isEmpty {
        for i in summary.logins.indices {
            let hosts = summary.logins[i].origins.map(originHost)
            if !hosts.contains(where: { h in sites.contains { h == $0 || h.hasSuffix("." + $0) } }) {
                summary.logins[i].wanted = false
                summary.skip("not one of the --site hosts")
            }
        }
    }
    oprint(clean("\(source): \(summary.read) entries read, \(summary.logins.filter(\.wanted).count) logins to bring in", max: 300))
    func say(_ entries: [ImportEntry]) {
        for l in importLines(entries, dry: dry) { oprint(l) }
        for (why, n) in summary.skipped.sorted(by: { $0.key < $1.key }) { oprint("  skipped     \(n): \(why)") }
    }
    if dry {
        let held = try listedSecrets(paths)
        let entries = planImport(&summary, held ?? [:], compare: false)
        say(entries)
        let unknown = entries.flatMap(\.codes).contains { $0.what != .left && $0.names.isEmpty }
        oprint((held == nil ? "Dry run: nothing was saved, and nothing was compared with the vault (it's locked)."
                            : "Dry run: nothing was saved. A login the vault already has changes only if its password is a new one"
                              + (unknown ? "; its 2FA codes weren't compared." : "."))
               + " Run it again without --dry-run to import (it asks for the vault passphrase).")
        return Exit.ok
    }
    guard let key else { return Exit.failed }
    var entries: [ImportEntry] = [], records: [[String: Any]] = [], left: (commands: [String], others: [String]) = ([], [])
    let now = isoTime()
    func newGen() -> String { randomBytes(8).map { String(format: "%02x", $0) }.joined() }
    // Planned on what the vault holds as it's written: a secret made or changed since the passphrase was typed counts.
    try updateVault(paths, key) { p in
        entries = planImport(&summary, p.secrets, compare: true)
        for e in entries {
            let name = e.names[0]
            if e.what == .new {
                p.secrets[name] = Secret(kind: "password", value: e.password, username: e.username.isEmpty ? nil : e.username, origins: e.origins,
                                         approval: "each", created: now, rotated: nil, last_used: nil, uses: 0, projects: nil,
                                         api_host: nil, api_header: nil, api_path_prefix: nil, gen: newGen(), id: newSecretID())
            } else if e.what == .updated {
                p.secrets[name]?.value = e.password
                p.secrets[name]?.rotated = now
                p.secrets[name]?.gen = newGen()
            }
            if e.what == .new || e.what == .updated, let login = p.secrets[name] {
                var rec: [String: Any] = ["op": e.what == .new ? "set" : "rotate", "result": "ok", "name": name, "kind": "password",
                                          "approval_mode": login.approval, "origins": login.origins, "imported_from": source]
                if !e.username.isEmpty { rec["username_hint"] = maskUsername(e.username) }
                records.append(rec)
            }
            // A login from before ids existed gets one now: a code is tied to it by that.
            if e.what != .left || e.codes.contains(where: { $0.what == .new }) {
                for n in e.names where p.secrets[n]?.id == nil { p.secrets[n]?.id = newSecretID() }
            }
            // Every 2FA code made or replaced has its own record, whether or not its login changed.
            for c in e.codes where c.what == .new || c.what == .updated {
                let code = c.names[0], login = c.logins[0]
                guard let loginID = p.secrets[login]?.id else { continue }
                if c.what == .new {
                    p.secrets[code] = Secret(kind: "totp", value: c.seed, username: nil, origins: c.origins, approval: "each", created: now,
                                             rotated: nil, last_used: nil, uses: 0, projects: nil, api_host: nil, api_header: nil,
                                             api_path_prefix: nil, gen: newGen(), totp_for: loginID, id: newSecretID())
                } else {
                    p.secrets[code]?.value = c.seed
                    p.secrets[code]?.rotated = now
                    p.secrets[code]?.gen = newGen()
                }
                records.append(["op": c.what == .new ? "set" : "rotate", "result": "ok", "name": code, "kind": "totp",
                                "approval_mode": p.secrets[code]?.approval ?? "each", "origins": c.origins, "totp_for": login,
                                "totp_for_id": loginID, "imported_from": source])
            }
        }
        left = leftCommands(entries, p.secrets)
    }
    let ak = vaultAuditKey(paths, key)
    for rec in records { audit(paths, rec, macKey: ak) }
    // Counted by stored login: several imported ones can be one's, and one can match several. A code whose login can't be told is one.
    func count(_ what: ImportOutcome) -> Int { Set(entries.filter { $0.what == what }.flatMap(\.names)).count }
    let codes = entries.flatMap(\.codes)
    func countCodes(_ what: ImportOutcome) -> Int { codes.filter { $0.what == what }.reduce(0) { $0 + max(1, $1.names.count) } }
    audit(paths, ["op": "import_passwords", "result": "ok", "source": source, "new": count(.new), "updated": count(.updated),
                  "unchanged": count(.unchanged), "left": count(.left), "totp_changed": countCodes(.new) + countCodes(.updated),
                  "totp_left": countCodes(.left), "skipped": summary.skipped.values.reduce(0, +)], macKey: ak)
    say(entries)
    let codesToo = "; 2FA codes: \(countCodes(.new)) new, updated \(countCodes(.updated)), left \(countCodes(.unchanged) + countCodes(.left))"
    oprint("Imported \(count(.new)) new, updated \(count(.updated)), left \(count(.unchanged) + count(.left)) as they were" + (codes.isEmpty ? "" : codesToo) + ".")
    if !left.commands.isEmpty {
        oprint("To change one that was left, run its line (with the same --vm, if you gave one): it asks for the new value and keeps the rest.")
        for c in left.commands { oprint("  " + c) }
    }
    for n in left.others {
        oprint("\(n) can't be changed that way (its username can't be typed there): `metacomputer secrets delete \(n)`, then import it again. "
               + "It starts over: it asks before each use, for any project.")
    }
    if count(.new) > 0 { oprint("Every new login asks before each use. `metacomputer secrets policy NAME --approval session` relaxes one; `rule add` allows one project for a while.") }
    return Exit.ok
}

// MARK: - a site's session (cookies) from your Chrome

/// One cookie, with its value, as the VM's Chrome will hold it.
func cookieRecord(_ r: [String: Any], value: [UInt8]) -> [String: Any] {
    var c: [String: Any] = [:]
    for k in ["host_key", "name", "path", "top_frame_site_key"] { c[k] = r[k] as? String ?? "" }
    for k in ["expires_utc", "is_secure", "is_httponly", "last_access_utc", "has_expires", "is_persistent", "priority", "samesite",
              "source_scheme", "source_port", "creation_utc", "last_update_utc", "source_type", "has_cross_site_ancestor"] {
        if let v = r[k] as? Int64 { c[k] = v }
    }
    c["value"] = Data(value).base64EncodedString()
    return c
}

/// Does this cookie belong to one of the sites (the site itself, its subdomains, or a domain cookie above it)?
func cookieForSites(_ hostKey: String, _ sites: [String]) -> Bool {
    let domain = hostKey.hasPrefix(".")
    let h = (domain ? String(hostKey.dropFirst()) : hostKey).lowercased()
    return sites.contains { s in h == s || h.hasSuffix("." + s) || (domain && h.contains(".") && s.hasSuffix("." + h)) }
}

/// `import-session --browser chrome --site HOST [--site ...] --name NAME --vm VM --to-profile P [--profile NAME]
///  [--allow-identity-provider] [--replace] [--dry-run]`
func cmdImportSession(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: import-session --browser chrome --site HOST [--site ...] --name NAME --vm VM --to-profile P [--profile NAME] [--allow-identity-provider] [--replace] [--dry-run]"
    let a = try parseArgs(argv, command: "import-session")
    guard a.positional.isEmpty, a.last("browser") == nil || a.last("app") == nil else { throw usageError(usage) }
    guard (a.last("browser") ?? a.last("app")) == "chrome" else { throw usageError("--browser chrome (the only browser this imports from)") }
    let profile = a.last("profile") ?? "Default"
    guard validChromeProfile(profile) else { throw usageError("--profile: a Chrome profile folder's name, like Default or \"Profile 1\"") }
    let sites = try a.all("site").map { s -> String in
        let h = s.lowercased()
        guard matches(h, "^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$"), h.contains(".") || h == "localhost" else { throw usageError("--site: a host name like github.com") }
        return h
    }
    guard !sites.isEmpty else { throw usageError("import-session: name each site with --site (there is no 'every site')") }
    let dry = a.has("dry-run")
    guard let name = a.last("name"), validName(name) else { throw usageError("--name: the sealed session's name (letters, digits, '.', '_', '-')") }
    guard let vm = a.last("vm"), validName(vm) else { throw usageError("--vm: the VM it's for (metacomputer secrets fills it in)") }
    guard let target = a.last("to-profile"), validName(target) else { throw usageError("--to-profile: the driver profile in the VM it loads into (browser_prepare's isolated_named name)") }
    try requireTTY("import-session")
    installPromptSignalHandlers()
    var key: VaultKey?
    var existing: Payload?
    if !dry {
        let (k, p) = try unlockKey(paths)
        key = k
        existing = p
        if p.sessions[name] != nil && !a.has("replace") { throw VaultError("a sealed session named \(name) exists: add --replace to overwrite it") }
    }
    defer { key?.wipeKey() }
    let dir = try chromeUserDataDir() + "/" + profile
    let cookiePath = [dir + "/Network/Cookies", dir + "/Cookies"].first(where: fileExists)
    guard let cookiePath else { throw VaultError("no cookie store in Chrome profile \"\(profile)\" (\(tildePath(dir)))") }
    var macKey: [UInt8] = []
    defer { wipe(&macKey) }
    if !dry {
        oprint("macOS will ask whether mcomp-vault may use Chrome's \"Chrome Safe Storage\" key: allow it once to read the cookies.")
        var pw = try chromeSafeStoragePassword()
        defer { wipe(&pw) }
        guard let k = chromeMacKey(pw) else { throw VaultError("key derivation failed") }
        macKey = k
    }
    var cookies: [[String: Any]] = []
    var perSite: [String: Int] = [:]
    var unreadable = 0
    var idpHosts: Set<String> = []
    var relabeled = 0
    try withDatabaseCopy(cookiePath) { db in
        try requireTables(db, ["meta", "cookies"])
        let version = Int(try sqliteRows(db, "SELECT value FROM meta WHERE key='version'").first?["value"] as? String ?? "0") ?? 0
        // From version 24 (Chrome 130) each encrypted value starts with the SHA-256 of its cookie's domain, which is what
        // ties a value to its host_key: without it, a cookie for another site could be relabeled as one of these.
        guard version >= 24 else {
            throw VaultError("Chrome's cookie store in profile \(profile) says it's version \(version); this import needs version 24 or later "
                             + "(Chrome 130 and later), where each cookie's value carries its own domain: update Chrome, open it once, then import")
        }
        for r in try sqliteRows(db, "SELECT * FROM cookies") {
            let hk = r["host_key"] as? String ?? ""
            guard cookieForSites(hk, sites) else { continue }
            perSite[hk, default: 0] += 1
            if cookieReachesIdentityProvider(hk) { idpHosts.insert(hk) }
            if dry { continue }
            var plain: [UInt8]
            if let enc = r["encrypted_value"] as? [UInt8], !enc.isEmpty {
                guard var p = chromeDecrypt(enc, key: macKey) else { unreadable += 1; continue }
                defer { wipe(&p) }
                let h = hexToBytes(sha256Hex(Array(hk.utf8)))
                guard p.count >= 32, Array(p[0..<32]) == h else { relabeled += 1; continue }
                plain = Array(p[32...])
            } else {
                // A value Chrome didn't encrypt was never secret on this Mac: whatever its label, it reveals nothing new.
                plain = Array((r["value"] as? String ?? "").utf8)
            }
            cookies.append(cookieRecord(r, value: plain))
            wipe(&plain)
        }
    }
    guard relabeled == 0 else {
        for i in cookies.indices { cookies[i]["value"] = "" }
        throw VaultError("\(relabeled) cookie\(relabeled == 1 ? "" : "s") in profile \(profile) carr\(relabeled == 1 ? "ies" : "y") another domain inside the encrypted value "
                         + "than the host it's filed under: the store was changed after Chrome wrote it. Nothing was imported")
    }
    let n = perSite.values.reduce(0, +)
    oprint(clean("Chrome (profile \(profile)): \(n) cookies for \(sites.joined(separator: ", "))", max: 300))
    for (h, c) in perSite.sorted(by: { $0.key < $1.key }) { oprint(clean("  \(h)  \(c) cookie\(c == 1 ? "" : "s")", max: 300)) }
    if unreadable > 0 { oprint("  skipped \(unreadable) this program can't open (not Chrome's v10 format)") }
    oprint("  localStorage and IndexedDB: not imported. Chrome keeps them in LevelDB stores that can't be merged into another profile reliably; a site that keeps its sign-in there will need a fresh sign-in in the VM.")
    guard n > 0 else { throw VaultError("Chrome has no cookies for \(sites.joined(separator: ", ")) in profile \(profile)") }
    let idp = !idpHosts.isEmpty
    if idp && !a.has("allow-identity-provider") {
        throw VaultError("these cookies reach an identity provider's sign-in pages (\(idpHosts.sorted().joined(separator: ", "))), which open every site that trusts them. Add --allow-identity-provider if you mean it; such a session asks at every load")
    }
    if dry {
        oprint("Dry run: no cookie was opened and nothing was saved." + (idp ? " (It would reach an identity provider: every load would ask.)" : ""))
        return Exit.ok
    }
    guard !cookies.isEmpty else {
        throw VaultError((n == 1 ? "this cookie couldn't" : "none of these \(n) cookies could") + " be opened, so nothing was saved: a session without any signs nobody in")
    }
    guard let key else { return Exit.failed }
    var payload = Array(jsonLine(["kind": "cookies", "version": 1, "source": "chrome:\(profile)", "sites": sites, "cookies": cookies]).utf8)
    defer { wipe(&payload) }
    for i in cookies.indices { cookies[i]["value"] = "" }
    try ensurePrivateDir(paths.sessions)
    let bytes = payload.count
    let pl = payload
    var rules: [String] = []
    try updateVault(paths, key) { p in
        // What `--replace` is for is the session there when this began.
        guard sessionGen(p.sessions[name]) == sessionGen(existing?.sessions[name]) else {
            throw VaultError("the sealed session \(name) was saved, changed or deleted while Chrome's cookies were read: nothing was saved. Look at it, then run it again")
        }
        // A replacement starts at `each` again, without the rules made for what it replaces, and keeps an identity provider's
        // mark from it.
        let keepIdp = idp || p.sessions[name]?.identity_provider == true
        rules = p.dropRules(session: name)
        try p.seal(paths, name, SessionMeta(vm: vm, profile: target, saved_at: isoTime(), bytes: bytes, last_loaded: nil, loads: 0, approval: "each",
                                            identity_provider: keepIdp ? true : nil, kind: "cookies", source: "chrome:\(profile)", sites: sites,
                                            gen: newGen()), pl)
    }
    audit(paths, ["op": "import_session", "result": "ok", "name": name, "vm": vm, "profile": target, "source": "chrome:\(profile)",
                  "sites": sites, "cookies": cookies.count, "identity_provider": idp], macKey: vaultAuditKey(paths, key))
    let ruled = recordDroppedRules(paths, key, rules, why: "the sealed session \(name) was replaced")
    oprint("Sealed \(cookies.count) cookies as the session \(name), for profile \(target) on VM \(vm). Every load asks first"
           + (idp ? " (always: it reaches an identity provider)." : " (`session policy \(name) --approval session` relaxes it for that VM)."))
    if !ruled.isEmpty { oprint("\(name) replaces the session you had under that name." + ruled) }
    oprint("Load it with `metacomputer secrets session load \(name)` while no Chrome uses profile \(target); the profile must have been opened once in page-mode Chrome.")
    return Exit.ok
}

// MARK: - loading imported cookies in the VM (as the desktop account)

/// Puts imported cookies into a driver profile's own cookie store: the profile must exist (opened once by
/// the driver) and no Chrome may be using it. It adapts to the store's columns, replaces cookies with the same
/// host, name and path, and refuses a store encrypted with a keyring (v11).
let cookieLoader = #"""
# mcomp-cookie-load: put imported cookies into a driver profile's cookie store.
import json, os, sqlite3, sys
root, name = sys.argv[1], sys.argv[2]
def stop(msg, code=5):
    sys.stderr.write(msg + "\n")
    sys.exit(code)
d = os.path.join(root, name)
if os.path.islink(root) or os.path.islink(d):
    stop("the profile folder is a symbolic link; refusing")
db = None
for rel in ("Default/Network/Cookies", "Default/Cookies"):
    p = os.path.join(d, rel)
    if os.path.isfile(p) and not os.path.islink(p):
        db = p
        break
if db is None:
    stop("the VM has no driver profile " + name + " with a cookie store yet: open it once in page-mode Chrome "
         "(browser_prepare, profile isolated_named " + name + "), end that session, then load again", 6)
try:
    cookies = json.loads(sys.stdin.buffer.read())["cookies"]
    assert isinstance(cookies, list)
except Exception:
    stop("the imported session isn't readable")
con = sqlite3.connect(db, timeout=10, isolation_level=None)
try:
    ver = int((con.execute("SELECT value FROM meta WHERE key='version'").fetchone() or ["0"])[0])
    cols = {r[1]: r for r in con.execute("PRAGMA table_info(cookies)").fetchall()}
    if not {"host_key", "name", "path", "encrypted_value", "value"} <= set(cols):
        stop("this VM's Chrome keeps cookies in a form this loader doesn't know; refusing")
    row = con.execute("SELECT encrypted_value FROM cookies WHERE length(encrypted_value) > 3 LIMIT 1").fetchone()
    if row and bytes(row[0][:3]) != b"v10":
        stop("this VM's Chrome encrypts its cookies with a keyring, not its built-in key; refusing")
    con.execute("BEGIN IMMEDIATE")
    n = 0
    for c in cookies:
        vals = {k: c[k] for k in c if k not in ("enc", "enc_hashed") and k in cols}
        vals["value"] = ""
        vals["encrypted_value"] = bytes.fromhex(c["enc_hashed"] if ver >= 24 else c["enc"])
        for k, r in cols.items():
            if k not in vals and r[3] and r[4] is None and not r[5]:
                t = (r[2] or "").upper()
                vals[k] = "" if "TEXT" in t else (b"" if "BLOB" in t else 0)
        where = ["host_key=?", "name=?", "path=?"]
        args = [vals.get("host_key", ""), vals.get("name", ""), vals.get("path", "")]
        if "top_frame_site_key" in cols:
            where.append("top_frame_site_key=?")
            args.append(vals.get("top_frame_site_key", ""))
        con.execute("DELETE FROM cookies WHERE " + " AND ".join(where), args)
        keys = sorted(vals)
        con.execute("INSERT INTO cookies (" + ",".join('"' + k + '"' for k in keys) + ") VALUES (" + ",".join("?" * len(keys)) + ")",
                    [vals[k] for k in keys])
        n += 1
    con.execute("COMMIT")
except sqlite3.Error as e:
    try:
        con.execute("ROLLBACK")
    except sqlite3.Error:
        pass
    stop("the profile's cookie store couldn't be updated (" + type(e).__name__ + "); nothing changed")
print(json.dumps({"ok": True, "cookies": n}))
"""#

/// Before anyone is asked: does the profile have a cookie store to load into? (exit 6 when it doesn't)
func cookieStoreCheckScript(user: String, profile: String) -> String {
    let root = profileRoot(user), d = root + "/" + profile
    return "# mcomp-cookie-check\n"
        + "[ ! -L '\(root)' ] && [ ! -L '\(d)' ] || { echo 'the profile folder is a symbolic link; refusing' >&2; exit 5; }\n"
        + "[ -f '\(d)/Default/Network/Cookies' ] || [ -f '\(d)/Default/Cookies' ] || { echo 'the VM has no driver profile \(profile) with a cookie store yet: "
        + "open it once in page-mode Chrome (browser_prepare, profile isolated_named \(profile)), end that session, then load again' >&2; exit 6; }\n"
        + "exit 0\n"
}

func cookieLoadScript(user: String, profile: String) -> String {
    let root = profileRoot(user), d = root + "/" + profile
    return "set -e\n"
        + "[ ! -L '\(root)' ] && [ ! -L '\(d)' ] || { echo 'the profile folder is a symbolic link; refusing' >&2; exit 5; }\n"
        + inUseCheck(d, profile)
        + "exec python3 -I -c \(shellQuote(cookieLoader)) '\(root)' '\(profile)'\n"
}

/// The sealed cookies as the VM's loader takes them: each value encrypted with the VM's Chrome key, with and
/// without the domain hash that cookie stores from version 24 put before it. Never leaves this process except on
/// ssh's standard input.
/// With `only`, just the cookies a browser sends to those sites (cookieForSites).
func cookiesForVM(_ sealedPlain: [UInt8], only: [String]? = nil) -> [UInt8]? {
    guard let o = parseJSONObject(sealedPlain), o["kind"] as? String == "cookies", let list = o["cookies"] as? [[String: Any]] else { return nil }
    let key = chromeLinuxKey()
    var out: [[String: Any]] = []
    for c in list {
        if let only, !cookieForSites(c["host_key"] as? String ?? "", only) { continue }
        guard let b64 = c["value"] as? String, var v = Data(base64Encoded: b64).map(Array.init) else { return nil }
        defer { wipe(&v) }
        var r = c
        r["value"] = nil
        let host = c["host_key"] as? String ?? ""
        r["enc"] = sha256HexRaw(chromeEncrypt(v, key: key))
        r["enc_hashed"] = sha256HexRaw(chromeEncrypt(hexToBytes(sha256Hex(Array(host.utf8))) + v, key: key))
        out.append(r)
    }
    return Array(jsonLine(["cookies": out]).utf8)
}

/// How many cookies a cookiesForVM payload carries.
func cookieCount(_ payload: [UInt8]) -> Int {
    (parseJSONObject(payload)?["cookies"] as? [Any])?.count ?? 0
}

/// A host name as `--site` takes it (github.com, localhost).
func validSiteHost(_ s: String) -> Bool {
    let h = s.lowercased()
    return matches(h, "^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$") && (h.contains(".") || h == "localhost")
}
