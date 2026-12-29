// mcomp-vault: shared helpers (paths, errors, arguments, JSON, audit log).
import Darwin
import Foundation
import os

// Exit codes. fill/session: 0 ok, 2 denied, 3 locked, 4 error.
enum Exit {
    static let ok: Int32 = 0
    static let failed: Int32 = 1
    static let denied: Int32 = 2
    static let locked: Int32 = 3
    static let error: Int32 = 4
    static let unconfirmed: Int32 = 5   // a request was sent and no answer came: the unlock process may still be on it (`settle`)
    static let expired: Int32 = 6       // a one-time code request ran out of time (or was already used) before it was filled
    static let needsApproval: Int32 = 7 // a one-time code request waits for `secrets approve ID`: nothing asked, nothing waits here
    static let usage: Int32 = 64
}

struct VaultError: Error {
    let message: String
    let code: Int32
    init(_ message: String, code: Int32 = Exit.failed) {
        self.message = message
        self.code = code
    }
}

func usageError(_ message: String) -> VaultError { VaultError(message, code: Exit.usage) }

// Plain write(2): a terminal that has gone away (EIO) must not end the process
// before the vault locks itself properly.
func eprint(_ s: String) { _ = writeAll(2, Array((s + "\n").utf8)) }

func oprint(_ s: String) { _ = writeAll(1, Array((s + "\n").utf8)) }

func eprintRaw(_ s: String) { _ = writeAll(2, Array(s.utf8)) }

// MARK: - build information

enum Build {
    #if MCOMP_VAULT_TESTING
    static let isTest = true
    #else
    static let isTest = false
    #endif
    static var kind: String { isTest ? "test" : "release" }
}

// MARK: - paths

/// The vault's folder: MCOMP_VAULT_DIR, or ~/Library/Application Support/metacomputer.
struct Paths: Sendable {
    let dir: String
    var vault: String { dir + "/vault.json" }
    var socket: String { dir + "/vault.sock" }
    var lock: String { dir + "/vault.lock" }
    var unlockLock: String { dir + "/unlock.lock" }
    var audit: String { dir + "/audit.jsonl" }
    var sessions: String { dir + "/sessions" }

    static func current() -> Paths {
        if let d = ProcessInfo.processInfo.environment["MCOMP_VAULT_DIR"], !d.isEmpty {
            return Paths(dir: absolutePath(d))
        }
        return Paths(dir: homeDirectory() + "/Library/Application Support/metacomputer")
    }
}

func homeDirectory() -> String {
    if let pw = getpwuid(getuid()), let d = pw.pointee.pw_dir {
        return String(cString: d)
    }
    return NSHomeDirectory()
}

func absolutePath(_ p: String) -> String {
    if p.hasPrefix("/") { return p }
    if p == "~" { return homeDirectory() }
    if p.hasPrefix("~/") { return homeDirectory() + String(p.dropFirst(1)) }
    return FileManager.default.currentDirectoryPath + "/" + p
}

/// A private folder of ours: made 0700 when missing; refused when it's a link or someone else's.
func ensurePrivateDir(_ path: String) throws {
    var st = stat()
    if lstat(path, &st) != 0 {
        if mkdir(path, 0o700) != 0 && errno != EEXIST {
            throw VaultError("cannot create \(path): \(String(cString: strerror(errno)))")
        }
        guard lstat(path, &st) == 0 else { throw VaultError("cannot read \(path)") }
    }
    guard (st.st_mode & S_IFMT) == S_IFDIR else { throw VaultError("\(path) is not a plain folder (a link?); refusing") }
    guard st.st_uid == getuid() else { throw VaultError("\(path) belongs to another user; refusing") }
    if st.st_mode & 0o077 != 0 { chmod(path, 0o700) }
}

/// A NUL-terminated C buffer as a String.
func stringFromCBuffer(_ buf: [CChar]) -> String {
    String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
}

func fileExists(_ path: String) -> Bool {
    var st = stat()
    return lstat(path, &st) == 0
}

/// The per-user temporary folder (not $TMPDIR, which the environment can change).
func userTempDir() -> String {
    let n = confstr(_CS_DARWIN_USER_TEMP_DIR, nil, 0)
    if n > 0 {
        var buf = [CChar](repeating: 0, count: n)
        if confstr(_CS_DARWIN_USER_TEMP_DIR, &buf, n) > 0 {
            var s = stringFromCBuffer(buf)
            while s.hasSuffix("/") && s.count > 1 { s.removeLast() }
            return s
        }
    }
    return "/tmp"
}

// MARK: - file I/O

/// The last `count` bytes of a file (all of it when smaller); nil when it can't be read.
func readTail(_ path: String, _ count: Int) -> [UInt8]? {
    let fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0 else { return nil }
    let size = Int(st.st_size)
    let n = min(size, count)
    var buf = [UInt8](repeating: 0, count: n)
    var got = 0
    while got < n {
        let r = buf.withUnsafeMutableBytes { pread(fd, $0.baseAddress! + got, n - got, off_t(size - n + got)) }
        if r < 0 { if errno == EINTR { continue }; return nil }
        if r == 0 { break }
        got += r
    }
    return Array(buf[0..<got])
}

func readFileBytes(_ path: String, max: Int = 1 << 31) throws -> [UInt8] {
    let fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
    guard fd >= 0 else { throw VaultError("cannot read \(path): \(String(cString: strerror(errno)))") }
    defer { close(fd) }
    var st = stat()
    if fstat(fd, &st) == 0, st.st_size > max { throw VaultError("\(path) is too large") }      // before reading any of it
    var out = [UInt8]()
    var chunk = [UInt8](repeating: 0, count: 1 << 16)
    while true {
        let n = read(fd, &chunk, chunk.count)
        if n < 0 {
            if errno == EINTR { continue }
            throw VaultError("cannot read \(path)")
        }
        if n == 0 { break }
        out.append(contentsOf: chunk[0..<n])
        if out.count > max { throw VaultError("\(path) is too large") }
    }
    wipe(&chunk)
    return out
}

/// The first `max` bytes of a file (all of it when shorter), however long the file is.
func readFilePrefix(_ path: String, max: Int) throws -> [UInt8] {
    let fd = open(path, O_RDONLY | O_CLOEXEC)
    guard fd >= 0 else { throw VaultError("cannot read \(path)") }
    defer { close(fd) }
    var out = [UInt8](repeating: 0, count: max)
    var got = 0
    while got < max {
        let n = out.withUnsafeMutableBytes { p in read(fd, p.baseAddress! + got, max - got) }
        if n < 0 { if errno == EINTR { continue }; throw VaultError("cannot read \(path)") }
        if n == 0 { break }
        got += n
    }
    return Array(out[0..<got])
}

/// Remove a folder of this process's own making and everything in it (no links followed).
func removeTree(_ path: String) {
    try? FileManager.default.removeItem(atPath: path)
}

func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
    var off = 0
    while off < bytes.count {
        let n = bytes.withUnsafeBytes { p in write(fd, p.baseAddress! + off, bytes.count - off) }
        if n < 0 {
            if errno == EINTR { continue }
            return false
        }
        off += n
    }
    return true
}

/// writeAll that gives up at an absolute deadline, however slowly the other side reads: each write waits at most a
/// second (and never past the deadline), and one that times out is tried again only while time is left.
func writeAllBefore(_ fd: Int32, _ bytes: [UInt8], _ deadline: Moment) -> Bool {
    var off = 0
    while off < bytes.count {
        let left = deadline.timeIntervalSinceNow
        guard left > 0 else { return false }
        let wait = min(left, 1)
        var tv = timeval(tv_sec: Int(wait), tv_usec: Int32((wait - wait.rounded(.down)) * 1_000_000))
        if tv.tv_sec == 0 && tv.tv_usec < 1000 { tv.tv_usec = 1000 }
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        let n = bytes.withUnsafeBytes { p in write(fd, p.baseAddress! + off, bytes.count - off) }
        if n < 0 {
            if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
            return false
        }
        off += n
    }
    return true
}

/// Write a file atomically (temporary file in the same folder, fsync, rename), mode 0600.
/// Write a file so that, after a crash or power loss, it holds either the old contents or
/// the new, and once this returns the new contents and the rename are on disk: the data goes
/// to a temp file flushed with F_FULLFSYNC (plain fsync on macOS may leave it in the drive's
/// cache), is renamed over the file, and the folder is flushed the same way.
func writeFileAtomic(_ path: String, _ bytes: [UInt8]) throws {
    let tmp = path + ".tmp-\(getpid())"
    unlink(tmp)
    let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw VaultError("cannot write \(tmp): \(String(cString: strerror(errno)))") }
    let ok = writeAll(fd, bytes) && fullSync(fd)
    close(fd)
    guard ok, rename(tmp, path) == 0 else {
        unlink(tmp)
        throw VaultError("cannot write \(path)")
    }
    guard syncFolder(of: path) else { throw VaultError("cannot flush the folder of \(path)") }
    testTrace("durable " + path)
}

/// Test builds only: append a line to $MCOMP_VAULT_TEST_TRACE (the order of durable writes).
func testTrace(_ line: String) {
    #if MCOMP_VAULT_TESTING
    guard let p = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_TRACE"], !p.isEmpty else { return }
    let fd = open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0o600)
    guard fd >= 0 else { return }
    _ = writeAll(fd, Array((line + "\n").utf8))
    close(fd)
    #endif
}

/// Flush a file descriptor to stable storage (F_FULLFSYNC, falling back to fsync).
func fullSync(_ fd: Int32) -> Bool {
    if fcntl(fd, F_FULLFSYNC) == 0 { return true }
    return fsync(fd) == 0
}

/// Flush a path's folder, so a rename into it is durable.
func syncFolder(of path: String) -> Bool {
    let dir = (path as NSString).deletingLastPathComponent
    let fd = open(dir.isEmpty ? "." : dir, O_RDONLY | O_CLOEXEC | O_DIRECTORY)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    return fullSync(fd)
}

/// Run body while holding an flock on path (made 0600 if missing).
func withFileLock<T>(_ path: String, _ body: () throws -> T) throws -> T {
    let fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw VaultError("cannot open the lock \(path)") }
    defer { close(fd) }
    while flock(fd, LOCK_EX) != 0 {
        if errno != EINTR { throw VaultError("cannot lock \(path)") }
    }
    defer { flock(fd, LOCK_UN) }
    return try body()
}

// MARK: - time

/// Now in UTC, RFC 3339 with microseconds ("2026-11-17T18:04:05.123456Z"), as the events stream writes times.
func auditTime() -> String {
    var tv = timeval()
    gettimeofday(&tv, nil)
    var t = time_t(tv.tv_sec)
    var g = tm()
    gmtime_r(&t, &g)
    return String(format: "%04d-%02d-%02dT%02d:%02d:%02d.%06dZ", Int(g.tm_year) + 1900, Int(g.tm_mon) + 1, Int(g.tm_mday),
                  Int(g.tm_hour), Int(g.tm_min), Int(g.tm_sec), Int(tv.tv_usec))
}

/// A moment on the clock that only goes forward: setting the Mac's date doesn't move it, and it goes on while the Mac sleeps.
/// Whatever ends after a time is measured on it: the unlock, tokens, requests, purchases, every wait. A Date is for people to
/// read, and for what's kept with one in a file. Its functions are named as Date's.
struct Moment: Comparable, Sendable {
    private let at: TimeInterval        // seconds since this Mac started

    /// Now.
    init() { at = Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9 }
    private init(at: TimeInterval) { self.at = at }
    static let distantPast = Moment(at: -.infinity), distantFuture = Moment(at: .infinity)

    static func < (a: Moment, b: Moment) -> Bool { a.at < b.at }
    func addingTimeInterval(_ s: TimeInterval) -> Moment { Moment(at: at + s) }
    func timeIntervalSince(_ m: Moment) -> TimeInterval { at - m.at }
    var timeIntervalSinceNow: TimeInterval { timeIntervalSince(Moment()) }
    /// When that is by the Mac's date.
    var date: Date { Date().addingTimeInterval(timeIntervalSinceNow) }
}

func isoTime(_ m: Moment) -> String { isoTime(m.date) }
func isoTime(_ d: Date = Date()) -> String {
    let f = ISO8601DateFormatter()
    f.timeZone = TimeZone.current
    f.formatOptions = [.withInternetDateTime]
    return f.string(from: d)
}

func clockTime(_ m: Moment) -> String { clockTime(m.date) }
func clockTime(_ d: Date = Date()) -> String {
    let f = DateFormatter()
    f.dateFormat = "HH:mm:ss"
    return f.string(from: d)
}

/// "90s", "30m", "2h", "7d" -> seconds (each caller sets its own maximum).
func parseDuration(_ s: String) -> Int? {
    guard let unit = s.last, let n = Int(s.dropLast()), n > 0, n <= 1_000_000 else { return nil }
    switch unit {
    case "s": return n
    case "m": return n * 60
    case "h": return n * 3600
    case "d": return n * 86400
    default: return nil
    }
}

// MARK: - JSON

func jsonLine(_ obj: [String: Any]) -> String {
    guard let d = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes]) else {
        return "{}"
    }
    return String(decoding: d, as: UTF8.self)
}

func jsonPretty(_ obj: Any) -> String {
    guard let d = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]) else {
        return "{}"
    }
    return String(decoding: d, as: UTF8.self)
}

func parseJSONObject(_ bytes: [UInt8]) -> [String: Any]? {
    (try? JSONSerialization.jsonObject(with: Data(bytes))) as? [String: Any]
}

// MARK: - validation

/// Whether PATTERN finds something in S. A pattern's last `$` means the very end: on its own it can match before a line break at
/// the end too, and a name, an id or a value is never taken with one.
func matches(_ s: String, _ pattern: String) -> Bool {
    let toEnd = pattern.hasSuffix("$") && !pattern.hasSuffix("\\$")
    return s.range(of: toEnd ? pattern.dropLast() + "\\z" : pattern, options: .regularExpression) != nil
}

/// Secret, VM, session and profile names: letters, digits, '.', '_', '-'; not starting with '-'.
func validName(_ s: String) -> Bool { matches(s, "^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$") && s != "." && s != ".." }

func validUser(_ s: String) -> Bool { matches(s, "^[a-z_][a-z0-9_-]{0,31}$") }

/// Canonical origin for a secret: https://host[:port]; http://127.0.0.1:PORT and
/// http://localhost:PORT only for testing. nil when it isn't one.
func canonicalOrigin(_ input: String) -> String? {
    var s = input.lowercased()
    guard let sep = s.range(of: "://") else { return nil }
    let scheme = String(s[..<sep.lowerBound])
    s = String(s[sep.upperBound...])
    if s.hasSuffix("/") { s.removeLast() }
    if s.isEmpty || s.contains("/") || s.contains("?") || s.contains("#") || s.contains("@") || s.contains("[") {
        return nil
    }
    var host = s
    var port: Int?
    if let c = s.lastIndex(of: ":") {
        host = String(s[..<c])
        let p = String(s[s.index(after: c)...])
        guard !p.isEmpty, p.count <= 5, p.allSatisfy({ $0.isASCII && $0.isNumber }), let n = Int(p), n >= 1, n <= 65535 else {
            return nil
        }
        port = n
    }
    guard host.count <= 253, !host.hasSuffix(".") else { return nil }
    let labels = host.split(separator: ".", omittingEmptySubsequences: false)
    for l in labels {
        guard !l.isEmpty, l.count <= 63, !l.hasPrefix("-"), !l.hasSuffix("-"),
              l.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }) else { return nil }
    }
    switch scheme {
    case "https":
        return "https://" + host + ((port == nil || port == 443) ? "" : ":\(port!)")
    case "http":
        guard host == "127.0.0.1" || host == "localhost", let p = port else { return nil }
        return "http://" + host + (p == 80 ? "" : ":\(p)")
    default:
        return nil
    }
}

/// host[:port] an API key can go to: what a site's can be (canonicalOrigin), a port from 1 to 65535 included (the
/// system's networking wraps a bigger one: 70000 reaches port 4464).
func validAPIHost(_ s: String) -> Bool { !s.hasSuffix("/") && canonicalOrigin("https://" + s) != nil }

// MARK: - arguments

struct Args {
    var positional: [String] = []
    var values: [String: [String]] = [:]
    var flags: Set<String> = []

    func last(_ k: String) -> String? { values[k]?.last }
    func all(_ k: String) -> [String] { values[k] ?? [] }
    func has(_ k: String) -> Bool { flags.contains(k) }
}

// Command lines are read by their declarations: vault/ArgSpecs.swift (parseArgs(_:form:), parseArgs(_:command:)).

// MARK: - audit log

/// Strings (also inside arrays and objects) made safe to print with clean().
func cleanAll(_ v: Any, max: Int = 300) -> Any {
    if let s = v as? String { return clean(s, max: max) }
    if let a = v as? [Any] { return a.map { cleanAll($0, max: max) } }
    if let d = v as? [String: Any] { return d.mapValues { cleanAll($0, max: max) } }
    return v
}

// The audit log is a hash chain: every event carries seq (one more than the event before),
// ts, prev (the previous event's hash) and hash = sha256 of its canonical JSON without
// "hash". Canonical JSON is what Python's json.dumps(sort_keys=True, separators=(",", ":"),
// ensure_ascii=True) writes, so scripts/verify-audit.py can recompute every hash. Each
// event also goes to macOS's unified log (subsystem io.metavert.metacomputer.vault), which
// a normal user can't edit, and from the unlock process to any audit sinks (Sinks.swift).

let zeroHash = String(repeating: "0", count: 64)

/// JSON as Python writes it with sort_keys, compact separators and ensure_ascii.
func canonicalJSON(_ v: Any) -> String {
    if let s = v as? String { return canonicalString(s) }
    if let n = v as? NSNumber {
        if CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue ? "true" : "false" }
        return String(n.int64Value)
    }
    if let a = v as? [Any] { return "[" + a.map(canonicalJSON).joined(separator: ",") + "]" }
    if let d = v as? [String: Any] {
        return "{" + d.keys.sorted { Array($0.unicodeScalars.map { $0.value }).lexicographicallyPrecedes($1.unicodeScalars.map { $0.value }) }
            .map { canonicalString($0) + ":" + canonicalJSON(d[$0]!) }.joined(separator: ",") + "}"
    }
    return "null"
}

/// A JSON value with its numbers kept as written (their text, never a Double), for comparing untrusted documents exactly.
indirect enum LexJSON {
    case obj([(String, LexJSON)]), arr([LexJSON]), str(String), num(String), lit(String)
}

/// JSON text as LexJSON; nil when it isn't one JSON value, names a key twice in an object, or nests deeper than 64.
func parseLexJSON(_ b: [UInt8]) -> LexJSON? {
    var i = 0
    func ws() { while i < b.count, b[i] == 0x20 || b[i] == 0x09 || b[i] == 0x0A || b[i] == 0x0D { i += 1 } }
    func str() -> String? {
        guard i < b.count, b[i] == 0x22 else { return nil }
        var j = i + 1, esc = false
        while j < b.count {
            if esc { esc = false } else if b[j] == 0x5C { esc = true } else if b[j] == 0x22 { break }
            j += 1
        }
        guard j < b.count, let s = (try? JSONSerialization.jsonObject(with: Data(b[i...j]), options: [.fragmentsAllowed])) as? String else { return nil }
        i = j + 1
        return s
    }
    func val(_ depth: Int) -> LexJSON? {
        guard depth < 64 else { return nil }
        ws()
        guard i < b.count else { return nil }
        switch b[i] {
        case 0x7B, 0x5B:
            let object = b[i] == 0x7B
            i += 1
            var pairs: [(String, LexJSON)] = [], items: [LexJSON] = [], keys = Set<String>()
            ws()
            if i < b.count, b[i] == (object ? 0x7D : 0x5D) { i += 1; return object ? .obj(pairs) : .arr(items) }
            while true {
                ws()
                if object {
                    guard let k = str(), keys.insert(k).inserted else { return nil }
                    ws()
                    guard i < b.count, b[i] == 0x3A else { return nil }
                    i += 1
                    guard let v = val(depth + 1) else { return nil }
                    pairs.append((k, v))
                } else {
                    guard let v = val(depth + 1) else { return nil }
                    items.append(v)
                }
                ws()
                guard i < b.count else { return nil }
                if b[i] == 0x2C { i += 1; continue }
                if b[i] == (object ? 0x7D : 0x5D) { i += 1; return object ? .obj(pairs) : .arr(items) }
                return nil
            }
        case 0x22:
            return str().map { .str($0) }
        default:
            var j = i
            while j < b.count, (0x30...0x39).contains(b[j]) || [0x2D, 0x2B, 0x2E, 0x65, 0x45].contains(b[j]) || (0x61...0x7A).contains(b[j]) { j += 1 }
            let tok = String(decoding: b[i..<j], as: UTF8.self)
            guard j > i else { return nil }
            i = j
            if ["true", "false", "null"].contains(tok) { return .lit(tok) }
            return matches(tok, "^-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?$") ? .num(tok) : nil
        }
    }
    guard let v = val(0) else { return nil }
    ws()
    return i == b.count ? v : nil
}

/// LexJSON in one canonical form: keys sorted, numbers as written (so 1.0 and 1 differ, and nothing is rounded).
func lexCanonical(_ v: LexJSON) -> String {
    switch v {
    case .obj(let pairs):
        return "{" + pairs.sorted { Array($0.0.unicodeScalars.map { $0.value }).lexicographicallyPrecedes($1.0.unicodeScalars.map { $0.value }) }
            .map { canonicalString($0.0) + ":" + lexCanonical($0.1) }.joined(separator: ",") + "}"
    case .arr(let items): return "[" + items.map(lexCanonical).joined(separator: ",") + "]"
    case .str(let s): return canonicalString(s)
    case .num(let n): return n
    case .lit(let l): return l
    }
}

func canonicalString(_ s: String) -> String {
    var out = "\""
    for u in s.utf16 {
        switch u {
        case 0x22: out += "\\\""
        case 0x5C: out += "\\\\"
        case 0x0A: out += "\\n"
        case 0x0D: out += "\\r"
        case 0x09: out += "\\t"
        case 0x08: out += "\\b"
        case 0x0C: out += "\\f"
        case 0x20...0x7E: out.unicodeScalars.append(Unicode.Scalar(UInt8(u)))
        default: out += String(format: "\\u%04x", u)
        }
    }
    return out + "\""
}

func eventHash(_ e: [String: Any]) -> String {
    var x = e
    x["hash"] = nil
    return sha256Hex(Array(canonicalJSON(x).utf8))
}

/// A record's number, from 1 to 2^53 (above it, a program that reads JSON numbers as doubles can't tell two apart). nil for
/// anything else, which no record of the vault's has: a made-up number never overflows a count. Any program of yours can add a
/// line to the log, so a number past 2^52 counts only in a record with the vault's own creation MAC (`macKey`: its audit key,
/// nil where it isn't at hand), or when it's one more than the highest before it in the log (`following`): made-up lines get past
/// 2^52 only one by one, and the vault's records after them always have numbers left, those written while it's locked too. A
/// fraction is left out: auditLineAsWritten shows it.
func auditSeq(_ e: [String: Any], macKey: [UInt8]?, following: Int = 0) -> Int? {
    guard let n = e["seq"] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue >= 1, n.doubleValue <= 9007199254740992 else { return nil }
    let seq = n.intValue                    // (compared as it is from here on: as a double, 2^53 + 1 is 2^53)
    if seq <= 1 << 52 { return seq }
    guard seq <= 1 << 53 else { return nil }
    if seq == following + 1 { return seq }
    guard let k = macKey, let mac = e["mac"] as? String, mac == auditRecordMAC(k, e) else { return nil }
    return seq
}

/// Whether a log line's bytes are exactly the record it reads as, in the form audit() writes: another program that reads
/// the line (a sink's, say) then sees the same record. A key given twice, a space, a number written another way (16.9 for
/// 16) read here as if they weren't there.
func auditLineAsWritten(_ line: [UInt8], _ e: [String: Any]) -> Bool { line == Array(canonicalJSON(e).utf8) }

/// A record stays small whatever a caller puts in it: a list keeps its first 32 items (how many more there
/// were goes in `<key>_more`), and a record still over 64 KiB keeps only the fields that say what it was.
func boundAuditRecord(_ r: [String: Any]) -> [String: Any] {
    var out = r
    for (k, v) in r {
        if let a = v as? [Any], a.count > 32 {
            out[k] = Array(a.prefix(32))
            out[k + "_more"] = a.count - 32
        }
    }
    guard canonicalJSON(out).utf8.count > 64 << 10 else { return out }
    var small: [String: Any] = ["truncated": true]
    for k in ["op", "result", "name", "vm", "use", "request_id", "event", "approval", "reason", "requester"] {
        if let v = out[k] { small[k] = v }
    }
    return small
}

/// The end of the audit log: the highest number near it (`seq`: a copy of an old line at the end doesn't bring the numbers
/// back), the last record's own (`last`), and the hash the next record links to. A last line that isn't a record (from an earlier
/// build without a chain, or from another program) counts by the hash of its bytes. `macKey`: see auditSeq.
func lastAuditEvent(_ path: String, macKey: [UInt8]?) -> (seq: Int, last: Int, hash: String) {
    // Read further back until a record is found: one longer than what was read, or with that much after it that isn't one, is
    // never taken for none.
    var size = 1 << 18
    while true {
        guard let bytes = readTail(path, size), !bytes.isEmpty else { return (0, 0, zeroHash) }
        let further = bytes.count == size && size < 1 << 30
        var lines = bytes.split(separator: 0x0A, omittingEmptySubsequences: true)
        if further && !lines.isEmpty { lines.removeFirst() }         // a partial first line
        var top = 0, last = 0
        var hash: String?           // the last line's; nil when that isn't a record
        for l in lines {
            let e = parseJSONObject(Array(l)) ?? [:], n = auditSeq(e, macKey: macKey, following: top)
            if let n { (top, last) = (max(top, n), n) }
            hash = n == nil ? nil : e["hash"] as? String
        }
        if top > 0 || !further { return (top, last, hash ?? lines.last.map { sha256Hex(Array($0)) } ?? zeroHash) }
        size *= 4
    }
}

/// The audit log is read whole (its chain checked) only up to this size.
let auditReadMax = 1 << 30
/// What everything that reads it says when it can't.
let auditUnreadable = "audit.jsonl here can't be read, or is over 1 GiB"
/// Longer than any record of the vault's: boundAuditRecord keeps one within 64 KiB, and the chain's own fields add a few
/// hundred bytes.
let auditLineMax = 128 << 10

/// Whether the audit log is there and can be read (one over auditReadMax isn't).
func auditReadable(_ path: String) -> Bool {
    var st = stat()
    return lstat(path, &st) == 0 && st.st_size <= auditReadMax && readTail(path, 1) != nil
}

/// The audit log's highest seq; nil when the log can't be read or isn't there: never taken for one with nothing in it.
func lastAuditSeq(_ path: String, macKey: [UInt8]?) -> Int? {
    auditReadable(path) ? lastAuditEvent(path, macKey: macKey).seq : nil
}

/// Append one event (metadata only, never a value) to audit.jsonl (0600) and the unified log.
/// With `macKey` (the vault's audit key: only a process holding the vault key has it), the
/// record carries `mac`, HMAC-SHA256 over its canonical JSON without `mac` and `hash`: the
/// unlock process checks it before it signs the record for a sink. Without one (a refusal
/// written while the vault is locked), the record is unauthenticated. Its number is above every
/// one in the log, every one a sink has had and `above`: a sink passes over a number it has had,
/// so a log that was cut back or deleted, or that ends in a copy of an old line, never gives a
/// new record one of those. Returns the stored record, or nil when it couldn't be written (the
/// caller decides whether to go on).
@discardableResult
func audit(_ paths: Paths, _ record: [String: Any], macKey: [UInt8]? = nil, above: Int = 0) -> [String: Any]? {
    var r = boundAuditRecord((cleanAll(record) as? [String: Any]) ?? [:])
    r["ts"] = auditTime()
    r["id"] = UUID().uuidString.lowercased()   // the CloudEvents id: receivers drop repeated deliveries by it
    for k in ["time", "mac", "hash", "seq", "prev"] { r[k] = nil }
    var stored: [String: Any]?
    var why = "can't lock the audit log"
    _ = try? withFileLock(paths.dir + "/audit.lock") {
        let end = lastAuditEvent(paths.audit, macKey: macKey)
        r["seq"] = max(end.seq, above, highestSent(paths, macKey: macKey)) + 1
        r["prev"] = end.hash
        if let k = macKey { r["mac"] = auditRecordMAC(k, r) }
        r["hash"] = eventHash(r)
        let line = canonicalJSON(r)
        let fd = open(paths.audit, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { why = "can't open audit.jsonl: \(String(cString: strerror(errno)))"; return }
        defer { close(fd) }
        var st = stat()
        let before = fstat(fd, &st) == 0 ? st.st_size : -1
        // A line left half written (the power went, or the writer was killed) is ended first, so it doesn't take this
        // record with it.
        let ended = readTail(paths.audit, 1).map { $0.isEmpty || $0 == [0x0A] } ?? true
        guard writeAll(fd, Array(((ended ? "" : "\n") + line + "\n").utf8)), fullSync(fd) else {
            why = "can't write audit.jsonl: \(String(cString: strerror(errno)))"
            if before >= 0 { _ = ftruncate(fd, before) }   // no half line for the chain to trip over
            return
        }
        unifiedLog(line)
        stored = r
    }
    if stored == nil { unifiedLog("audit record NOT written (\(why)): " + canonicalJSON(r)) }
    return stored
}

/// The creation MAC of an audit record: over its canonical JSON without `mac` and `hash`.
func auditRecordMAC(_ key: [UInt8], _ r: [String: Any]) -> String {
    var x = r
    x["mac"] = nil
    x["hash"] = nil
    return hmacSHA256Hex(key: key, data: Array(canonicalJSON(x).utf8))
}

/// Every audit event in the unified log too: `log show --predicate 'subsystem == "io.metavert.metacomputer.vault"'`.
func unifiedLog(_ line: String) {
    #if MCOMP_VAULT_TESTING
    let subsystem = "io.metavert.metacomputer.vault.test"
    #else
    let subsystem = "io.metavert.metacomputer.vault"
    #endif
    Logger(subsystem: subsystem, category: "audit").log("\(line, privacy: .public)")
}

// MARK: - who is asking

struct ProcEntry {
    let pid: pid_t
    let ppid: pid_t
    let name: String
    let start: Double
}

/// Whether a process runs in the foreground of a terminal, as the kernel reports it: it has a controlling terminal,
/// and its process group is that terminal's foreground group. Attribution only: any program of yours can start one in
/// a pseudo-terminal it makes.
func inTerminalForeground(_ pid: pid_t) -> Bool {
    var k = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard pid > 1, sysctl(&mib, 4, &k, &size, nil, 0) == 0, size > 0, k.kp_proc.p_pid == pid else { return false }
    guard k.kp_proc.p_flag & P_CONTROLT != 0, k.kp_eproc.e_tdev != -1 else { return false }   // -1: NODEV
    return k.kp_eproc.e_tpgid > 0 && k.kp_eproc.e_tpgid == k.kp_eproc.e_pgid
}

func procEntry(_ pid: pid_t) -> ProcEntry? {
    var k = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard sysctl(&mib, 4, &k, &size, nil, 0) == 0, size > 0, k.kp_proc.p_pid == pid else { return nil }
    let name = withUnsafeBytes(of: k.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    let st = k.kp_proc.p_un.__p_starttime
    return ProcEntry(pid: pid, ppid: k.kp_eproc.e_ppid, name: name, start: Double(st.tv_sec) + Double(st.tv_usec) / 1e6)
}

/// When a process started (seconds, microseconds) and whose it is: with its pid, that names one process (a pid used
/// again later has another start). nil when there's no such process.
func procStartUID(_ pid: pid_t) -> (sec: UInt64, usec: UInt64, uid: uid_t)? {
    var b = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &b, size) == size else { return nil }
    return (b.pbi_start_tvsec, b.pbi_start_tvusec, b.pbi_uid)
}

/// A folder (or plain file) of this user's that nobody else can use: not a link, owned by this user, no group or other
/// access bits.
func privatePath(_ path: String, folder: Bool) -> Bool {
    var st = stat()
    guard lstat(path, &st) == 0 else { return false }
    return (st.st_mode & S_IFMT) == (folder ? S_IFDIR : S_IFREG) && st.st_uid == getuid() && st.st_mode & 0o077 == 0
}

func procCwd(_ pid: pid_t) -> String? {
    var vpi = proc_vnodepathinfo()
    guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vpi, Int32(MemoryLayout<proc_vnodepathinfo>.size)) > 0 else { return nil }
    let s = withUnsafeBytes(of: vpi.pvi_cdir.vip_path) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    return s.isEmpty ? nil : s
}

func procArgs(_ pid: pid_t) -> [String] {
    return procArgsOrNil(pid) ?? []
}

/// A process's arguments, exactly (KERN_PROCARGS2: what the process left there, so a program that renamed itself shows
/// its new name first), or nil when they can't be read (another account's process, a zombie, no such process).
func procArgsOrNil(_ pid: pid_t) -> [String]? {
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    var size = 0
    guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
    var buf = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size > 4 else { return nil }
    let argc = Int(buf.withUnsafeBytes { $0.load(as: Int32.self) })
    guard argc > 0 else { return nil }
    var i = 4
    while i < size && buf[i] != 0 { i += 1 }
    while i < size && buf[i] == 0 { i += 1 }
    var out: [String] = []
    while out.count < argc && i < size {
        let a = i
        while i < size && buf[i] != 0 { i += 1 }
        out.append(String(decoding: buf[a..<i], as: UTF8.self))
        i += 1
    }
    return out.isEmpty ? nil : out
}

/// An interpreter whose arguments couldn't be read: it may be an agent, so it counts as one, and as no single session
/// (lib/owners.py UNKNOWN_AGENT).
let unknownAgent = "unidentified agent"

/// The agent session a process is, if any: by its own executable's name (agentExecutables), node running a script
/// whose name starts with an agent's prefix (agentNodeScripts: its first two arguments), else what it executes
/// (agentKindOf), or unknownAgent. The tables are the agents' own (coding-agents/<name>/recognition.json), compiled in by
/// scripts/build-vault.sh (lib/agentkit/recognition.py swift), as lib/owners.py reads them.
func agentKind(_ p: pid_t, _ e: ProcEntry) -> String? {
    if let k = agentExecutables[e.name] { return k }
    if e.name == "node" {
        let args = procArgs(p).dropFirst().prefix(2)
        if let k = agentNodeScripts.first(where: { pre in args.contains { URL(fileURLWithPath: $0).lastPathComponent.hasPrefix(pre.0) } }) {
            return k.1
        }
    }
    var unreadable = false
    #if MCOMP_VAULT_TESTING
    // tests/test_vault_ops.py: a stand-in interpreter of this name whose arguments can't be read
    unreadable = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_UNREADABLE_ARGS"] == e.name
    #endif
    return agentKindOf(e.name, exe: processPath(p), args: { unreadable ? nil : procArgsOrNil(p) }, cwd: { procCwd(p) })
}

/// os.path.basename: what follows the last "/".
func pathBase(_ s: String) -> String {
    return s.split(separator: "/", omittingEmptySubsequences: false).last.map(String.init) ?? s
}

/// os.path.dirname, as far as the folders go: what comes before the last "/" ("" without one).
func pathDir(_ s: String) -> String {
    guard let i = s.lastIndex(of: "/") else { return "" }
    return String(s[..<i])
}

/// An app whose agent runs inside the app (agentApps): its executables in its bundle (bundle, a regular expression
/// searched in the path), or a helper of its (helper, matched against the file name) in a folder of its own (a path
/// component that is or starts with one of folders, case aside).
struct AgentApp: Sendable {
    let kind: String
    let bundle: String
    let helper: String
    let folders: [String]
}

/// An agent process that runs all of its conversations (sharedAgentKinds): always, or with no readable arguments, a
/// title (argv[0]'s file name) in titles, or one of subcommands among the arguments after the first (only the first
/// `within` of them, when it's set). label names it in records; under, in the question.
struct SharedAgentKind: Sendable {
    let label: String
    let under: String
    let always: Bool
    let titles: [String]
    let subcommands: [String]
    let within: Int?
}

/// The interpreters' options that take a value, preload or carry code, and bun's and deno's commands: lib/owners.py
/// NODE_VALUE_FLAGS, NODE_PRELOAD_FLAGS, NODE_CODE_FLAGS, DENO_VALUE_FLAGS, PYTHON_VALUE_FLAGS, BUN_COMMANDS,
/// DENO_COMMANDS, SCRIPT_COMMANDS. (The agents' own words are in the generated tables: agentNames, agentApps,
/// agentPathWords, agentModules, agentPackageWords, agentPackageFolders, agentPackages.)
let nodeValueFlags: Set<String> = [
    "-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--input-type", "--title",
    "--env-file", "--env-file-if-exists", "--watch-path", "--redirect-warnings", "--secure-heap", "--secure-heap-min",
    "--openssl-config", "--icu-data-dir", "--diagnostic-dir", "--report-dir", "--report-directory", "--report-filename",
    "--report-signal", "--cpu-prof-dir", "--cpu-prof-name", "--cpu-prof-interval", "--heap-prof-dir",
    "--heap-prof-name", "--heap-prof-interval", "--disable-warning", "--experimental-config-file", "--inspect-port",
    "--debug-port", "--max-http-header-size", "--experimental-sea-config", "--test-name-pattern", "--test-reporter",
    "--test-reporter-destination", "--localstorage-file", "--trace-event-categories", "--trace-event-file-pattern",
    "--tls-cipher-list", "--tls-keylog", "--use-largepages", "--watch-kill-signal", "--dns-result-order",
    "--disable-proto", "--unhandled-rejections", "--experimental-default-type", "--stack-size", "--max-old-space-size",
    "--max-semi-space-size",
    "--preload", "--cwd", "--config", "--tsconfig-override", "-d", "--define", "-l", "--main-fields", "--extension-order"]
let nodePreloadFlags: Set<String> = ["-r", "--require", "--import", "--loader", "--experimental-loader", "--preload"]
let nodeCodeFlags: Set<String> = ["-e", "--eval", "-p", "--print", "--run"]
let denoValueFlags: Set<String> = ["-c", "--config", "--import-map", "--location", "--seed", "--cert", "--lock", "--ext",
                                   "-L", "--log-level"]
let pythonValueFlags: Set<String> = ["--check-hash-based-pycs"]
let bunCommands: Set<String> = ["run", "x", "exec", "test", "build", "install", "i", "add", "remove", "rm", "update",
                                "create", "init", "pm", "link", "unlink", "upgrade", "repl", "outdated", "publish", "patch"]
let denoCommands: Set<String> = ["run", "serve", "test", "bench", "check", "compile", "eval", "repl", "task", "install",
                                 "uninstall", "fmt", "lint", "info", "doc", "upgrade", "types", "completions", "coverage",
                                 "init", "jupyter", "publish", "add", "remove", "outdated", "clean", "lsp", "vendor"]
let scriptCommands: Set<String> = ["run", "serve", "test", "bench", "check", "compile"]

/// The agent a process is by a name (its kernel name or its executable's path), as lib/owners.py agent_kind: its own
/// executable's file name, a version file of its installer's (.../FOLDER/1.2.3), a program's file name, or an app's.
func nameKind(_ s: String) -> String? {
    let base = pathBase(s)
    if let k = agentExecutables[base] { return k }
    for (folder, kind) in agentVersionFolders
    where matches(s, "/" + NSRegularExpression.escapedPattern(for: folder) + "/[0-9]+\\.[0-9]+\\.[0-9]+[^/]*$") {
        return kind
    }
    return agentNames[base] ?? appAgent(s)
}

/// Whether a folder on the path is an app's own, as lib/owners.py app_folder: a component that is or starts with one
/// of prefixes, case aside, never the word inside another name.
func appFolder(_ path: String, _ prefixes: [String]) -> Bool {
    path.split(separator: "/").contains { c in
        let l = c.lowercased()
        return prefixes.contains { l.hasPrefix($0) }
    }
}

/// The agent whose app an executable is, as lib/owners.py app_agent: one in the app's bundle, or a helper of its in a
/// folder of the app's own (appFolder).
func appAgent(_ path: String) -> String? {
    for app in agentApps {
        if matches(path, app.bundle) { return app.kind }
        if matches(pathBase(path), app.helper) && appFolder(pathDir(path), app.folders) { return app.kind }
    }
    return nil
}

func pathAgent(_ path: String) -> String? {
    if let a = agentNames[pathBase(path)] { return a }
    return agentPathWords.first(where: { path.contains($0.0) })?.1
}

/// The agent whose package a text names, as lib/owners.py package_agent.
func packageAgent(_ text: String, folder: Bool = false) -> String? {
    if let w = agentPackageWords.first(where: { text.contains($0.0) }) { return w.1 }
    let parts = text.components(separatedBy: "/")
    let folders = folder ? parts : Array(parts.dropLast())
    for (name, agent, helpers) in agentPackageFolders where folders.contains(name) {
        let helper = !helpers.isEmpty && parts.indices.contains { i in
            parts[i] == name && Array(parts[min(i + 1, parts.count)..<min(i + 1 + helpers.count, parts.count)]) == helpers
        }
        if !helper { return agent }
    }
    return nil
}

func realOrSelf(_ path: String) -> String {
    guard let r = realpath(path, nil) else { return path }
    defer { free(r) }
    return String(cString: r)
}

func isDirectory(_ path: String) -> Bool {
    var dir: ObjCBool = false
    return FileManager.default.fileExists(atPath: path, isDirectory: &dir) && dir.boolValue
}

func fileAgent(_ path: String) -> String? {
    let real = realOrSelf(path)
    return pathAgent(path) ?? pathAgent(real) ?? packageAgent(real, folder: isDirectory(real))
}

/// The agent a process is, from what it executes, as lib/owners.py process_agent: its kernel name, then its executable
/// (the realpath of its text image: a native gemini, a single-file build), then for an interpreter (by either) the
/// program it runs (interpreterAgent; args() nil: they can't be read, which counts as an agent: unknownAgent).
func agentKindOf(_ name: String, exe: String?, args: () -> [String]?, cwd: @escaping () -> String?) -> String? {
    if let k = nameKind(name) { return k }
    if let x = exe, let k = nameKind(x) { return k }
    let interp: String? = isInterpreter(name) ? name : (exe.map(pathBase).flatMap { isInterpreter($0) ? $0 : nil })
    guard let interp = interp else { return nil }
    guard let a = args() else { return unknownAgent }
    let low = interp.lowercased()
    let kind = low.hasPrefix("python") ? "python" : (low == "bun" || low == "deno" ? low : "node")
    return interpreterAgent(a, cwd: cwd, kind: kind)
}

/// A process the kernel names after an interpreter (node, bun, python): the agent is told by what it runs.
func isInterpreter(_ name: String) -> Bool {
    let n = pathBase(name)
    return n == "node" || n == "nodejs" || n == "bun" || n == "deno" || n == "Python" || matches(n, "^python[0-9.]*$")
}

/// What an interpreter's argument names, resolved against the process's working folder (lib/owners.py _resolve).
enum Resolved { case file(String), missing, unreadable }

func resolveArg(_ arg: String, cwd: () -> String?, kind: String) -> Resolved {
    var path = arg
    if !arg.hasPrefix("/") {
        guard let w = cwd(), !w.isEmpty else { return .unreadable }
        path = w.hasSuffix("/") ? w + arg : w + "/" + arg
    }
    for p in [path] + (kind == "python" || kind == "exact" ? [] : [path + ".js", path + ".mjs", path + ".cjs"])
    where FileManager.default.fileExists(atPath: p) {
        return .file(p)
    }
    return .missing
}

/// lib/owners.py _package_rule: an agent's package named by any argument, or by what one naming a file resolves to.
func packageRule(_ args: ArraySlice<String>, cwd: () -> String?) -> String? {
    for a in args {
        var values = [a]
        if let eq = a.firstIndex(of: "=") { values.append(String(a[a.index(after: eq)...])) }
        for v in values where !v.isEmpty {
            if let got = packageAgent(v) { return got }
            if v.hasPrefix("-") || v.utf8.count > 4096 { continue }
            if case .file(let p) = resolveArg(v, cwd: cwd, kind: "exact") {
                let real = realOrSelf(p)
                if let got = packageAgent(real, folder: isDirectory(real)) { return got }
            }
        }
    }
    return nil
}

/// lib/owners.py _preload_agent: a file a preload names, or its package.
func preloadAgent(_ spec: String, cwd: () -> String?, kind: String) -> String? {
    if spec.hasPrefix(".") || spec.hasPrefix("/"), case .file(let p) = resolveArg(spec, cwd: cwd, kind: kind) {
        return fileAgent(p)
    }
    let parts = spec.components(separatedBy: "/")
    let key = spec.hasPrefix("@") ? parts.prefix(2).joined(separator: "/") : (parts.first ?? "")
    return agentPackages[key]
}

func scriptAt(_ arg: String, cwd: () -> String?, kind: String) -> String? {
    guard case .file(let p) = resolveArg(arg, cwd: cwd, kind: kind) else { return unknownAgent }
    return fileAgent(p)
}

/// The agent an interpreter's exact arguments run, else nil, or unknownAgent when it can't be told: as lib/owners.py
/// script_agent, step for step. Its title (argv[0]); an agent's package named by any argument or by what one naming
/// an existing file resolves to; then the program in its place: a preload, python's -m module, or the script (the first
/// argument that isn't an option or the value of an option known to take one). Code is no script. Unknown when the
/// script's place names no file, the working folder can't be read for a relative one, or the program is standard input.
func interpreterAgent(_ argv: [String], cwd: @escaping () -> String?, kind: String) -> String? {
    guard let first0 = argv.first else { return nil }
    if let t = agentNames[pathBase(first0)] { return t }
    if let got = packageRule(argv.dropFirst(), cwd: cwd) { return got }
    var i = 1, command = false
    let n = argv.count
    while i < n {
        let a = argv[i]
        if a == "-" { return unknownAgent }
        if a == "--" { return i + 1 < n ? scriptAt(argv[i + 1], cwd: cwd, kind: kind) : nil }
        if a.hasPrefix("-") {
            let eqIndex = a.firstIndex(of: "=")
            let flag = eqIndex.map { String(a[..<$0]) } ?? a
            let value = eqIndex.map { String(a[a.index(after: $0)...]) } ?? ""
            if kind == "python" {
                if !a.hasPrefix("--") {
                    let chars = Array(a)
                    var j = 1
                    while j < chars.count {
                        if chars[j] == "W" || chars[j] == "X" {
                            if j + 1 >= chars.count { i += 1 }
                            break
                        }
                        if chars[j] == "c" || chars[j] == "m" {
                            let rest = String(chars[(j + 1)...])
                            let v = !rest.isEmpty ? rest : (i + 1 < n ? argv[i + 1] : "")
                            return chars[j] == "m" ? agentModules[v.components(separatedBy: ".").first ?? ""] : nil
                        }
                        j += 1
                    }
                } else if pythonValueFlags.contains(flag) && eqIndex == nil {
                    i += 1
                }
            } else {
                let body = a.dropFirst()
                if nodeCodeFlags.contains(flag)
                    || (!a.hasPrefix("--") && kind != "deno" && a.count > 2 && (body.contains("e") || body.contains("p"))) {
                    return nil
                }
                if nodePreloadFlags.contains(flag) && kind != "deno" {
                    let spec = eqIndex != nil ? value : (i + 1 < n ? argv[i + 1] : "")
                    if !spec.isEmpty, let got = preloadAgent(spec, cwd: cwd, kind: kind) { return got }
                }
                if eqIndex == nil && (kind == "deno" ? denoValueFlags : nodeValueFlags).contains(flag) { i += 1 }
            }
            i += 1
            continue
        }
        if (kind == "bun" || kind == "deno") && !command && (kind == "bun" ? bunCommands : denoCommands).contains(a) {
            command = true
            if !scriptCommands.contains(a) { return nil }
            i += 1
            continue
        }
        return scriptAt(a, cwd: cwd, kind: kind)
    }
    return nil
}

/// An agent process that runs all of its conversations, whose requests therefore name no one session (an app server, a
/// gateway, an editor's agent server: sharedAgentKinds, the agents' own). Arguments that can't be read count as shared:
/// unknown never names a session. The label it returns names the process in the vault's question and records.
func sharedAgentProcess(_ kind: String, _ p: pid_t) -> String? {
    if kind == unknownAgent { return "an unidentified agent's process" }
    guard let s = sharedAgentKinds[kind] else { return nil }
    if s.always { return s.label }
    let args = procArgs(p)
    if args.isEmpty { return s.label }
    let title = args.first.map { URL(fileURLWithPath: $0).lastPathComponent } ?? ""
    if s.titles.contains(title) { return s.label }
    let rest = s.within.map { Array(args.dropFirst().prefix($0)) } ?? Array(args.dropFirst())
    return s.subcommands.contains(where: { rest.contains($0) }) ? s.label : nil
}

/// Who sent a request: the client process and the nearest agent session process above it (Claude Code, Codex,
/// OpenClaw, Hermes Agent, Gemini CLI or Antigravity CLI; agentKind), with its start time and working folder (the project). The fields keep their older names (claudePID):
/// they mean that agent session. Attribution only: any process running as you can arrange the same ancestry.
struct Requester {
    let clientPID: pid_t
    let clientExe: String
    let claudePID: pid_t?
    let claudeStart: Double?
    let project: String?
    var agent: String? = nil        // "Claude Code", "Codex", "OpenClaw", "Hermes Agent", "Gemini CLI", "Antigravity CLI": what claudePID is;
                                    // with no claudePID, the shared process it came from ("Codex app server", ...)
    // What the client says about whom it asks for (`--on-behalf-pid`): the Claude Code process it names.
    // Shown and recorded, never used to decide anything (project limits, rules and grants use the fields above).
    var claimedClaudePID: pid_t? = nil
    var claimedProject: String? = nil
    var claimedClientPID: pid_t? = nil
    // A shared agent process (sharedAgentProcess: Codex's app server, an OpenClaw or Hermes Agent gateway, an
    // unidentified agent's process; no single session): that process itself, with its start time. A purchase it starts
    // is bound to it (PaymentServer.ownPurchase); nothing else uses it.
    var hostPID: pid_t? = nil
    var hostStart: Double? = nil

    static func of(_ pid: pid_t) -> Requester {
        let exe = pid > 0 ? (processPath(pid).map { URL(fileURLWithPath: $0).lastPathComponent } ?? "?") : "?"
        var p = pid
        for _ in 0..<64 {
            guard p > 1, let e = procEntry(p) else { break }
            // Claude Code from the native installer runs as its version file (.../claude/versions/2.1.325).
            if p != pid, let kind = agentKind(p, e) {
                if let shared = sharedAgentProcess(kind, p) {
                    // Codex's app server, OpenClaw's and Hermes Agent's gateways run every conversation in this one
                    // process: it names no single session, so it gets none of a session's answers, project rules or
                    // tokens (each use asks). Arguments that can't be read count the same way: unknown never names a
                    // session.
                    return Requester(clientPID: pid, clientExe: exe, claudePID: nil, claudeStart: nil, project: nil,
                                     agent: shared, hostPID: p, hostStart: e.start)
                }
                let cwd = procCwd(p).map { realPath($0) ?? $0 }
                return Requester(clientPID: pid, clientExe: exe, claudePID: p, claudeStart: e.start, project: cwd, agent: kind)
            }
            p = e.ppid
        }
        return Requester(clientPID: pid, clientExe: exe, claudePID: nil, claudeStart: nil, project: nil)
    }

    /// Who asked, with what the client says about whom it asks for (`on_behalf_pid`) kept beside it as an
    /// unverified claim. The claim is attribution only: anything running as you can name any live process,
    /// so it never satisfies a project limit, an unattended rule or a grant; those see the client itself.
    static func of(_ pid: pid_t, onBehalf: pid_t?) -> Requester {
        var direct = of(pid)
        guard let ob = onBehalf, ob > 1, ob != pid, procEntry(ob) != nil else { return direct }
        let c = of(ob)
        guard c.claudePID != nil, c.claudePID != direct.claudePID else { return direct }
        direct.claimedClaudePID = c.claudePID
        direct.claimedProject = c.project
        direct.claimedClientPID = ob
        return direct
    }

    /// Is that Claude Code process still the same one (same pid, same start)?
    var claudeAlive: Bool {
        guard let p = claudePID, let s = claudeStart, let e = procEntry(p) else { return false }
        return abs(e.start - s) < 0.001
    }

    var record: [String: Any] {
        var d: [String: Any] = ["client_pid": Int(clientPID), "client": clientExe]
        if let p = claudePID { d["claude_pid"] = Int(p) }
        if let a = agent, a != recordDefaultAgent { d["agent"] = a }    // a record without one is the default's
        if let pr = project { d["project"] = pr }
        if let c = claimedClaudePID {
            var b: [String: Any] = ["claude_pid": Int(c), "verified": false]
            if let pr = claimedProject { b["project"] = pr }
            if let cp = claimedClientPID { b["client_pid"] = Int(cp) }
            d["on_behalf"] = b
        }
        return d
    }

    /// One printable line (a folder or program name can hold a newline or terminal codes).
    var describe: String {
        let claim = claimedClaudePID.map { ", for an agent session in \(tildePath(claimedProject ?? "?")) (pid \($0)) as it says (unverified)" } ?? ""
        if let p = claudePID {
            return clean("\(agent ?? recordDefaultAgent) in \(tildePath(project ?? "?")) (pid \(p))" + claim, max: 300)
        }
        if let a = agent, let s = sharedAgentKinds.values.first(where: { $0.label == a }) {
            return clean("\(clientExe) (pid \(clientPID)) under \(s.under), whose conversations share one process"
                         + " (no session's answers apply)" + claim, max: 300)
        }
        if agent == "an unidentified agent's process" {
            return clean("\(clientExe) (pid \(clientPID)) under an interpreter whose arguments couldn't be read, counted as an"
                         + " agent (no session's answers apply)" + claim, max: 300)
        }
        return clean("\(clientExe) (pid \(clientPID)), not from \(agentSessionLabels)" + claim, max: 300)
    }
}

func tildePath(_ p: String) -> String {
    let h = homeDirectory()
    return p == h ? "~" : (p.hasPrefix(h + "/") ? "~" + p.dropFirst(h.count) : p)
}

/// The path with every symbolic link resolved, as the kernel reports a process's folder
/// (/tmp/x -> /private/tmp/x); nil when it doesn't exist.
func realPath(_ p: String) -> String? {
    guard let r = realpath(p, nil) else { return nil }
    defer { free(r) }
    return String(cString: r)
}

/// Is folder inside (or equal to) one of the given folders?
func insideAny(_ folder: String, _ roots: [String]) -> Bool {
    roots.contains { folder == $0 || folder.hasPrefix($0.hasSuffix("/") ? $0 : $0 + "/") }
}

/// Printable text on one line, at most max characters. Anything that could move the
/// cursor, change colours or reorder text on a terminal goes: C0 and C1 controls, DEL,
/// format characters (bidi overrides, zero-width), line and paragraph separators,
/// private-use and unassigned code points. Tabs and newlines become spaces, the rest '?'.
/// Every string that came from the VM, a client or the system is passed through this
/// before it's printed in the unlock terminal, written to the audit log or sent back.
func clean(_ s: String, max: Int = 300) -> String {
    var out = String.UnicodeScalarView()
    var n = 0
    for u in s.unicodeScalars {
        if n >= max { break }
        switch u.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .surrogate, .unassigned:
            out.append(u == "\n" || u == "\r" || u == "\t" ? " " : "?")
        default:
            out.append(u)
        }
        n += 1
    }
    let r = String(out)
    return s.unicodeScalars.count > max ? r + "..." : r
}

/// Keep a message short, printable and on one line (terminal, results, audit log).
func oneLine(_ s: String, max: Int = 300) -> String { clean(s, max: max) }

/// A size the VM can steer (an API answer through the proxy, a sealed session's archive), as one of a few fixed values:
/// the smallest of 0, 1 KiB, 64 KiB, 1 MiB, 16 MiB, 256 MiB, 4 GiB and 1 TiB that holds it. An exact count could spell a
/// value the VM was given, a few bytes per request; one of eight values carries three bits at most.
func sizeBound(_ n: Int) -> Int {
    for b in [0, 1 << 10, 1 << 16, 1 << 20, 1 << 24, 1 << 28, 1 << 32] where n <= b { return b }
    return 1 << 40
}

/// A count the VM can steer (requests made with a token), as one of a few words.
func countClass(_ n: Int) -> String {
    n <= 0 ? "none" : n < 10 ? "1-9" : n < 100 ? "10-99" : "100 or more"
}

/// A client's text (a selector) inside a question: printable, runs of spaces collapsed, short.
func promptText(_ s: String, max: Int) -> String {
    clean(clean(s, max: 4096).split(whereSeparator: { $0 == " " }).joined(separator: " "), max: max)
}

/// No core dumps (they would hold the decrypted vault) and no debugger, even one of yours.
func hardenProcess() {
    var rl = rlimit(rlim_cur: 0, rlim_max: 0)
    _ = setrlimit(RLIMIT_CORE, &rl)
    typealias PtraceFn = @convention(c) (Int32, pid_t, UnsafeMutableRawPointer?, Int32) -> Int32
    if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "ptrace") {   // RTLD_DEFAULT
        _ = unsafeBitCast(sym, to: PtraceFn.self)(31, 0, nil, 0)              // PT_DENY_ATTACH
    }
}
