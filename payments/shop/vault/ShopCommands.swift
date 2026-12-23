// mcomp-vault, the Shop rail (payments/shop/; README.md there): its commands, and the Shop CLI the user pins
// (SECURITY.md, "Paying for things"; docs/payments.md).
//
// Shopify's stores ask agents not to script their checkout forms, so purchases there go through the user's own Shop
// account instead: Shopify's `shop` CLI, which the user pins here in their own terminal and the vault alone runs,
// confined (ShopServer.swift), to read and complete a checkout (`shop-complete`) or to bring a spend request's
// single-use card into the vault (`shop-card`). `spend-resolve` settles by hand a completion whose charge the vault
// couldn't record (the spending record itself is the core's: PaymentServer.swift).
import CryptoKit
import Darwin
import Foundation

// MARK: - client commands

/// `shop-complete CHECKOUT --vm VM --shop DOMAIN --instrument FILE|- [--account SHOP]`: the vault reads the Shop checkout
/// with the CLI the user pinned, asks (the shop entry's policy), reads it again and completes it only if it's unchanged
/// (Server: opShopComplete). The instrument is the exact object the checkout offered, from a file or stdin.
func cmdShopComplete(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: shop-complete CHECKOUT --vm VM --shop DOMAIN --instrument FILE|- [--account SHOP]"
    let a = try parseArgs(argv, command: "shop-complete")
    guard a.positional.count == 1, matches(a.positional[0], "^[A-Za-z0-9:/._?=&-]{1,300}$"), let vm = a.last("vm"), validName(vm),
          let shop = a.last("shop"), matches(shop, "^[a-z0-9]([a-z0-9-]{0,62}\\.)+[a-z]{2,24}$"), let src = a.last("instrument") else { throw usageError(usage) }
    if let acct = a.last("account") { guard validName(acct) else { throw usageError(usage) } }
    let raw = src == "-" ? Array(FileHandle.standardInput.readData(ofLength: 64 << 10)) : try readFileBytes(absolutePath(src), max: 64 << 10)
    guard let v = parseLexJSON(raw), case .obj = v, let text = String(bytes: raw, encoding: .utf8) else {
        throw usageError("--instrument: one JSON object, exactly as the checkout offered it (from a file or stdin)")
    }
    // As written: the vault compares it with the checkout's instruments by its exact text and passes it on unchanged.
    var req: [String: Any] = ["op": "shop_complete", "vm": vm, "checkout": a.positional[0], "shop": shop, "instrument_text": text]
    if let acct = a.last("account") { req["name"] = acct }
    try useOptions(a, &req)
    let res: [String: Any]
    do { res = try request(paths, req, timeout: 600, cancellable: true) } catch ClientError.locked {
        return lockedUse(paths, "shop_complete", ["vm": vm, "origin": "https://" + shop])
    }
    printResult(res, ["ok", "name", "label", "origin", "total", "approval", "caps", "outcome", "charged", "verified", "spending_recorded", "warning", "order", "continue_url", "handoff", "request_id", "reason"])
    return exitFor(res)
}

/// `shop-card NAME --spend-request ID [--wait 90]`: the single-use card Shop issued for a spend request the user approved
/// in Shop, read by the unlock process straight from the file the pinned Shop CLI writes (Server: opShopCard).
func cmdShopCard(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: shop-card NAME --spend-request ID [--wait 90]   (the vault runs the Shop CLI you pinned with `shop-cli set`)"
    let a = try parseArgs(argv, command: "shop-card")
    guard a.positional.count == 1, validName(a.positional[0]), let sr = a.last("spend-request"), matches(sr, "^[A-Za-z0-9_-]{8,80}$") else { throw usageError(usage) }
    let wait = Int(a.last("wait") ?? "90") ?? -1
    guard wait >= 0, wait <= 120 else { throw usageError("--wait: seconds to wait for your approval in Shop (0-120)") }
    var req: [String: Any] = ["op": "shop_card", "name": a.positional[0], "spend_request": sr, "wait": wait]
    try useOptions(a, &req)
    let res: [String: Any]
    do { res = try request(paths, req, timeout: 420, cancellable: true) } catch ClientError.locked {
        return lockedUse(paths, "shop_card", ["name": a.positional[0]])
    }
    printResult(res, ["ok", "name", "label", "origin", "caps", "single_use", "reason"])
    return exitFor(res)
}

// MARK: - Shop's CLI, pinned by the user

/// The `shop` CLI the user pinned in their own terminal, everything Node can load when the vault runs it: the runtime
/// (node) and the libraries it loads that aren't the system's, the CLI's entry script and every file of its package,
/// each by its SHA-256; and the one file of the user's the CLI may use, its sign-in (`auth_file`). The vault runs
/// nothing else for Shop, and runs it confined (shopConfinementArgs): module loading held to the package, nothing of
/// your home but that file. A pin made before confinement (`confined` missing) is refused until it's made again.
struct ShopCLIPin: Codable {
    var runtime: String
    var script: String
    var root: String
    var runtime_sha: String
    var tree_sha: String
    var set: String
    var libs: [String: String]?
    var auth_file: String?
    var confined: Int?
}

/// A hash over every regular file and link in a package folder (sorted paths, each file's SHA-256, each link's target),
/// with the folder's own checks; nil when it's too big or something in it isn't safe. A link must stay inside the
/// package (its target's own file is hashed then): one that leads out of it would let changes outside the pin in.
func packageTreeHash(_ root: String) -> (String?, String?) {
    guard let en = FileManager.default.enumerator(atPath: root), let realRoot = realPath(root) else { return (nil, "\(root) can't be read") }
    var lines: [String] = []
    var total = 0
    while let rel = en.nextObject() as? String {
        guard lines.count < 5000 else { return (nil, "the CLI's package has more than 5000 files") }
        let full = root + "/" + rel
        var st = stat()
        guard lstat(full, &st) == 0 else { return (nil, "\(full) can't be read") }
        guard st.st_uid == getuid() || st.st_uid == 0, st.st_mode & 0o002 == 0, st.st_mode & 0o020 == 0 || st.st_gid == 80 || st.st_gid == 0 else {
            return (nil, "\(full) can be changed by others")
        }
        switch st.st_mode & S_IFMT {
        case S_IFREG:
            total += Int(st.st_size)
            guard total <= 256 << 20, let b = try? readFileBytes(full, max: 256 << 20) else { return (nil, "the CLI's package is too large or unreadable") }
            lines.append("f " + rel + " " + sha256Hex(b))
        case S_IFLNK:
            let target = (try? FileManager.default.destinationOfSymbolicLink(atPath: full)) ?? "?"
            guard let real = realPath(full), real == realRoot || real.hasPrefix(realRoot + "/") else {
                return (nil, "\(full) is a link out of the package (to \(target)): the vault can't pin what it leads to")
            }
            lines.append("l " + rel + " " + target)
        case S_IFDIR: continue
        default: return (nil, "\(full) isn't a regular file")
        }
    }
    return (sha256Hex(Array(lines.sorted().joined(separator: "\n").utf8)), nil)
}

/// (libraries named by load commands, the weak ones among them, run paths) of a Mach-O program or library, for this Mac's
/// architecture (a universal file's matching slice); nil when it isn't one this reads.
func machOLoads(_ path: String) -> ([String], Set<String>, [String])? {
    guard let head = try? readFilePrefix(path, max: 4 << 20), head.count >= 32 else { return nil }
    func u32(_ b: [UInt8], _ o: Int, big: Bool = false) -> UInt32? {
        guard o >= 0, o + 4 <= b.count else { return nil }
        let v = UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
        return big ? v.byteSwapped : v
    }
    #if arch(arm64)
    let myCPU: UInt32 = 0x0100000C
    #else
    let myCPU: UInt32 = 0x01000007
    #endif
    var b = head
    if u32(head, 0, big: true) == 0xCAFEBABE {                     // universal: find this Mac's slice
        guard let nfat = u32(head, 4, big: true), nfat > 0, nfat < 16 else { return nil }
        var off: Int? = nil
        for i in 0..<Int(nfat) {
            let e = 8 + i * 20
            if u32(head, e, big: true) == myCPU, let o = u32(head, e + 8, big: true) { off = Int(o) }
        }
        guard let o = off, let fd = Optional(open(path, O_RDONLY | O_CLOEXEC)), fd >= 0 else { return nil }
        defer { close(fd) }
        var buf = [UInt8](repeating: 0, count: 1 << 20)
        let n = buf.withUnsafeMutableBytes { pread(fd, $0.baseAddress!, 1 << 20, off_t(o)) }
        guard n > 32 else { return nil }
        b = Array(buf[0..<n])
    }
    guard u32(b, 0) == 0xFEEDFACF, u32(b, 4) == myCPU, let ncmds = u32(b, 16), let size = u32(b, 20), 32 + Int(size) <= b.count else { return nil }
    var libs: [String] = [], weak: Set<String> = [], rpaths: [String] = []
    var o = 32
    for _ in 0..<Int(ncmds) {
        guard let cmd = u32(b, o), let cmdsize = u32(b, o + 4), cmdsize >= 8, o + Int(cmdsize) <= 32 + Int(size) else { return nil }
        func str(_ at: Int) -> String? {
            guard let so = u32(b, o + at), Int(so) < Int(cmdsize) else { return nil }
            let s = b[(o + Int(so))..<(o + Int(cmdsize))].prefix { $0 != 0 }
            return String(bytes: s, encoding: .utf8)
        }
        switch cmd {
        case 0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023:       // LC_LOAD_DYLIB, _WEAK_, LC_REEXPORT_, LC_LAZY_LOAD_, _UPWARD_
            guard let s = str(8) else { return nil }
            libs.append(s)
            if cmd == 0x80000018 { weak.insert(s) }
        case 0x8000001C:                                           // LC_RPATH
            guard let s = str(8) else { return nil }
            rpaths.append(s)
        default: break
        }
        o += Int(cmdsize)
    }
    return (libs, weak, rpaths)
}

/// Every library outside the system's (/usr/lib, /System: sealed) that a program loads, and theirs, resolved the way the
/// loader finds them (@rpath, @loader_path, @executable_path), by the path it loads each from: (path: SHA-256), or why
/// not. A library someone could swap or plant (Homebrew's are yours) is part of what Node runs, so it's pinned too.
func dylibClosure(_ exe: String) -> ([String: String]?, String?) {
    let exeDir = (exe as NSString).deletingLastPathComponent
    var out: [String: String] = [:]
    var queue: [(String, [String])] = [(exe, [])]
    var visited: Set<String> = []
    func system(_ p: String) -> Bool { p.hasPrefix("/usr/lib/") || p.hasPrefix("/System/") }
    while let (file, inherited) = queue.popLast() {
        guard visited.insert(file).inserted else { continue }
        guard visited.count < 200 else { return (nil, "the runtime loads more than 200 libraries") }
        guard let (libs, weak, rp) = machOLoads(file) else { return (nil, "\(file) isn't a program or library this can read") }
        let loaderDir = (file as NSString).deletingLastPathComponent
        func expand(_ s: String) -> String {
            s.replacingOccurrences(of: "@loader_path", with: loaderDir).replacingOccurrences(of: "@executable_path", with: exeDir)
        }
        let rpaths = rp.map(expand) + inherited
        for lib in libs {
            if system(lib) { continue }
            let cands = lib.hasPrefix("@rpath/") ? rpaths.map { $0 + "/" + lib.dropFirst("@rpath/".count) } : [expand(lib)]
            guard let hit = cands.first(where: { fileExists($0) }) else {
                if weak.contains(lib) { continue }
                return (nil, "can't find \(lib), which \(file) loads")
            }
            let load = (hit as NSString).standardizingPath
            guard let real = realPath(load) else { return (nil, "\(load) can't be read") }
            if system(real) { continue }
            if out[load] == nil {
                if let w = runPathProblem(real) { return (nil, w) }
                guard let bytes = try? readFileBytes(real, max: 512 << 20) else { return (nil, "\(real) can't be read") }
                out[load] = sha256Hex(bytes)
                queue.append((real, rpaths))
            }
        }
    }
    return (out, nil)
}

/// Why the pinned CLI may not run now (moved, changed since it was pinned, not safe, pinned before confinement), or nil.
func verifyShopPin(_ pin: ShopCLIPin) -> String? {
    guard pin.confined == 1, let auth = pin.auth_file, auth.hasPrefix("/") else {
        return "Shop's CLI was pinned by an older version, before the vault ran it confined: run `metacomputer secrets shop-cli set` again, in your own terminal"
    }
    for f in [pin.runtime, pin.script] { if let w = runPathProblem(f) { return "Shop's CLI can't run: \(w)" } }
    if let w = runPathProblem(pin.root) { return "Shop's CLI can't run: \(w)" }
    guard let rb = try? readFileBytes(pin.runtime, max: 512 << 20), sha256Hex(rb) == pin.runtime_sha else {
        return "Shop's CLI can't run: its runtime (\(pin.runtime)) changed since it was pinned (run `metacomputer secrets shop-cli set` again, in your own terminal)"
    }
    let (libs, lwhy) = dylibClosure(pin.runtime)
    guard let l = libs, l == (pin.libs ?? [:]) else {
        return "Shop's CLI can't run: " + (lwhy ?? "the libraries its runtime loads changed since it was pinned (after an update, run `metacomputer secrets shop-cli set` again, in your own terminal)")
    }
    let (h, why) = packageTreeHash(pin.root)
    guard let hh = h, hh == pin.tree_sha else {
        return "Shop's CLI can't run: " + (why ?? "its files changed since it was pinned (after an update, run `metacomputer secrets shop-cli set` again, in your own terminal)")
    }
    return nil
}

/// Node's arguments that confine the pinned CLI, before its script: no native addons, and a preload (a data: URL, so no
/// file of it can be changed) that registers module hooks holding every module Node resolves or loads, in the main
/// thread and every worker, to Node's own (node:) or a file inside the pinned package; anything else stops the CLI. A
/// Node without module.registerHooks (older than 22.15) can't do this: the preload exits with status 97 and the vault
/// refuses rather than run it unconfined.
func shopConfinementArgs(root: String) -> [String] {
    let rootJSON = jsonLine(["r": (realPath(root) ?? root) + "/"])
    let js = """
    import * as mod from "node:module";
    import { fileURLToPath } from "node:url";
    const ROOT = (\(rootJSON)).r;
    if (typeof mod.registerHooks !== "function") { process.stderr.write("metacomputer-confinement: no module.registerHooks\\n"); process.exit(97); }
    const ok = (u) => typeof u === "string" && (u.startsWith("node:") || (u.startsWith("file:") && (() => { try { return fileURLToPath(u).startsWith(ROOT); } catch { return false; } })()));
    const refuse = () => { process.stderr.write("metacomputer-confinement: a module outside the pinned package\\n"); process.exit(98); };
    mod.registerHooks({
      resolve(s, c, next) { const r = next(s, c); if (!ok(r.url)) refuse(); return r; },
      load(u, c, next) { if (!ok(u)) refuse(); return next(u, c); },
    });
    """
    return ["--no-addons", "--import", "data:text/javascript;base64," + Data(js.utf8).base64EncodedString()]
}

/// macOS's sandbox-exec (root's, in /usr/bin), which runs a program under a Seatbelt profile.
func sandboxExecPath() -> String {
    #if MCOMP_VAULT_TESTING
    // Test builds: a stand-in path in the stand-in CLI's folder (tests/test_vault_payments.py: no sandbox-exec, so no run).
    if let d = ProcessInfo.processInfo.environment["MCOMP_VAULT_TEST_SHOP_SPY"],
       let p = try? String(contentsOfFile: d + "/sandbox-exec", encoding: .utf8) { return p.trimmingCharacters(in: .whitespacesAndNewlines) }
    #endif
    return "/usr/bin/sandbox-exec"
}

/// A path as a Seatbelt (SBPL) string, or nil when it can't be written as one safely.
func sbplString(_ p: String) -> String? {
    guard p.hasPrefix("/"), !p.contains("\""), !p.contains("\\"),
          !p.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else { return nil }
    return "\"" + p + "\""
}

/// The Seatbelt profile the pinned Shop CLI runs under (sandbox-exec -p, so no file of it can be changed), on top of
/// Node's module hooks: everything is denied but what the CLI needs. It may read and map the pinned runtime and the
/// libraries it loads (by the paths they load from and their real paths), read the pinned package, read and write
/// its own folder and the sign-in file (with the temporary files beside it that Shop's CLI writes it through), and
/// the system's own libraries and frameworks (system.sb); look up files' metadata (its credential store checks every
/// folder above the sign-in file); and connect to one TCP port on loopback, the run's own proxy (ShopProxy, which
/// reaches public hosts on 443 only): no other address, local or not, and no Unix socket. It may run no program, not
/// even another copy of itself, and fork nothing. nil when a path can't be written into the profile.
func shopSandboxProfile(_ pin: ShopCLIPin, run: String, proxyPort: UInt16, extraRW: [String] = []) -> String? {
    guard let auth = pin.auth_file, let rt = realPath(pin.runtime), let root = realPath(pin.root), let runReal = realPath(run) else { return nil }
    let authDirGiven = (auth as NSString).deletingLastPathComponent
    let authDir = realPath(authDirGiven) ?? authDirGiven
    let authFile = authDir + "/" + (auth as NSString).lastPathComponent
    var loads = [rt, pin.runtime]
    for l in (pin.libs ?? [:]).keys.sorted() {
        loads.append(l)
        if let r = realPath(l) { loads.append(r) }
    }
    let rx = authDir.map { c -> String in c.isLetter || c.isNumber || c == "/" || c == " " || c == "_" ? String(c) : "\\" + String(c) }.joined()
    guard let rtS = sbplString(rt), let rootS = sbplString(root), let runS = sbplString(runReal), let authS = sbplString(authFile),
          let authDirS = sbplString(authDir), !rx.contains("\""), sbplString(authDir + "/x") != nil else { return nil }
    var lits: [String] = []
    for l in Array(Set(loads)).sorted() { guard let s = sbplString(l) else { return nil }; lits.append("(literal \(s))") }
    var p = """
    (version 1)
    (deny default)
    (import "system.sb")
    (allow file-read-metadata)
    (allow process-exec (literal \(rtS)))
    (allow file-read* file-map-executable \(lits.joined(separator: " ")))
    (allow file-read* (subpath \(rootS)))
    (allow file-read* file-write* (subpath \(runS)))
    (allow file-read* file-write* (literal \(authS)) (regex #"^\(rx)/\\.shop-auth-[0-9a-f]{32}\\.tmp$"))
    (allow file-read-data (literal \(authDirS)))
    (allow network-outbound (remote tcp "localhost:\(proxyPort)"))
    (allow system-socket)
    (allow sysctl-read)
    (allow signal (target self))
    (allow mach-lookup (global-name "com.apple.dnssd.service") (global-name "com.apple.SystemConfiguration.DNSConfiguration")
      (global-name "com.apple.SystemConfiguration.configd") (global-name "com.apple.trustd.agent"))
    (allow ipc-posix-shm-read-data (ipc-posix-name "apple.shm.notification_center"))

    """
    for e in extraRW { guard let s = sbplString(realPath(e) ?? e) else { return nil }; p += "(allow file-read* file-write* (subpath \(s)))\n" }
    return p
}

/// The first `name` on the PATH of this (the user's own) terminal.
func whichOnPath(_ name: String) -> String? {
    for d in (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":") {
        let f = String(d) + "/" + name
        if access(f, X_OK) == 0 { return f }
    }
    return nil
}

/// Where Shop's CLI keeps its sign-in for this terminal, as it finds it itself: SHOP_AUTH_FILE, else
/// $XDG_CONFIG_HOME/shop-node-wasm/credentials.json, else ~/.config/shop-node-wasm/credentials.json.
func shopAuthFileFromEnvironment() -> String? {
    let env = ProcessInfo.processInfo.environment
    func normal(_ p: String?) -> String? {
        guard let p, p.hasPrefix("/"), p.count > 1, (p as NSString).standardizingPath == p, !p.hasSuffix("/") else { return nil }
        return p
    }
    if let f = normal(env["SHOP_AUTH_FILE"]) { return f }
    if let x = normal(env["XDG_CONFIG_HOME"]) { return x + "/shop-node-wasm/credentials.json" }
    return normal(env["HOME"] ?? homeDirectory()).map { $0 + "/.config/shop-node-wasm/credentials.json" }
}

/// `shop-cli set [--cli PATH] [--runtime PATH] [--auth-file PATH]` (the user, in their own terminal): pin Shopify's
/// `shop` CLI, its runtime and the libraries that loads (by default `shop` and `node` from this terminal's PATH), and the
/// sign-in file it may use | `shop-cli show`.
func cmdShopCLI(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: shop-cli set [--cli PATH] [--runtime PATH] [--auth-file PATH] | shop-cli show   (your own terminal)"
    guard let sub = argv.first, ["set", "show"].contains(sub) else { throw usageError(usage) }
    let a = try parseArgs(Array(argv.dropFirst()), command: "shop-cli")
    try requireTTY("shop-cli \(sub)")
    installPromptSignalHandlers()
    if sub == "show" {
        let (key, p) = try unlockKey(paths)
        key.wipeKey()
        guard let pin = p.shop_cli else { oprint("No Shop CLI pinned (metacomputer secrets shop-cli set)."); return Exit.ok }
        oprint("Shop CLI: \(pin.runtime) \(pin.script) (package \(pin.root), sign-in \(pin.auth_file ?? "-"), pinned \(pin.set))"
               + (verifyShopPin(pin).map { "; \($0)" } ?? "; unchanged since"))
        return Exit.ok
    }
    guard let cliGiven = a.last("cli") ?? whichOnPath("shop") else {
        throw VaultError("no shop CLI on this terminal's PATH: npm install --global @shopify/shop, or give --cli PATH")
    }
    guard let script = realPath(absolutePath(cliGiven)) else { throw VaultError("\(cliGiven) can't be read") }
    // The runtime: given, or from the script's first line (#!/usr/bin/env node: node on this terminal's PATH).
    var runtimeGiven = a.last("runtime")
    if runtimeGiven == nil {
        let head = String(decoding: (try? readFilePrefix(script, max: 256)) ?? [], as: UTF8.self).split(separator: "\n").first.map(String.init) ?? ""
        if head.hasPrefix("#!/usr/bin/env ") { runtimeGiven = whichOnPath(String(head.dropFirst("#!/usr/bin/env ".count)).trimmingCharacters(in: .whitespaces)) }
        else if head.hasPrefix("#!/") { runtimeGiven = String(head.dropFirst(2)).split(separator: " ").first.map(String.init) }
    }
    guard let rg = runtimeGiven, let runtime = realPath(absolutePath(rg)) else { throw VaultError("can't tell which runtime runs \(script): give --runtime PATH (node)") }
    guard (runtime as NSString).lastPathComponent.hasPrefix("node") else {
        throw VaultError("not pinned: the vault runs Shop's CLI only with Node, confined (\(runtime) isn't node): give --runtime PATH")
    }
    guard let auth = a.last("auth-file").map({ (absolutePath($0) as NSString).standardizingPath }) ?? shopAuthFileFromEnvironment() else {
        throw VaultError("can't tell where Shop's CLI keeps its sign-in: give --auth-file PATH")
    }
    // The package folder: the nearest folder above the script with a package.json (at most 4 up), else the script's own.
    var root = (script as NSString).deletingLastPathComponent
    var probe = root
    for _ in 0..<4 {
        if fileExists(probe + "/package.json") { root = probe; break }
        probe = (probe as NSString).deletingLastPathComponent
    }
    guard script.hasPrefix(root + "/") else { throw VaultError("not pinned: \(script) isn't inside its package \(root)") }
    for f in [runtime, script, root] { if let w = runPathProblem(f) { throw VaultError("not pinned: \(w)") } }
    let rb = try readFileBytes(runtime, max: 512 << 20)
    let (libs, lwhy) = dylibClosure(runtime)
    guard let l = libs else { throw VaultError("not pinned: \(lwhy ?? "the runtime's libraries can't be read")") }
    let (tree, why) = packageTreeHash(root)
    guard let t = tree else { throw VaultError("not pinned: \(why ?? "the package can't be read")") }
    let pin = ShopCLIPin(runtime: runtime, script: script, root: root, runtime_sha: sha256Hex(rb), tree_sha: t, set: isoTime(),
                         libs: l, auth_file: auth, confined: 1)
    oprint("About to pin Shop's CLI for the vault:\n  runtime  \(runtime) (and \(l.count) of its libraries)\n  CLI      \(script)\n  package  \(root)\n  sign-in  \(auth) (the only file of yours it may use)")
    let (key, _) = try unlockKey(paths)
    defer { key.wipeKey() }
    try updateVault(paths, key) { p in p.shop_cli = pin }
    audit(paths, ["op": "shop_cli", "result": "ok", "runtime": runtime, "script": script, "tree": String(t.prefix(16)), "libs": l.count], macKey: vaultAuditKey(paths, key))
    oprint("Pinned. The vault runs only this, confined: modules only from this package, no add-ons, a home of its own with only the sign-in file above, a fixed command and a clean environment. It refuses it once any of these files change (run this again after updating Node or the CLI).")
    return Exit.ok
}

/// `spend-resolve` (the user, in their own terminal): Shop completions whose outcome the vault couldn't record, which block
/// purchases until settled. No arguments: list them, each with the exact command that settles it, and say whether
/// spend-pending.jsonl holds records the vault can't verify (those block every purchase). `NAME`, `--shop-defaults` or
/// `--reservation ID`, with `--extra AMOUNT`: settle those, recording AMOUNT (what Shop charged beyond what was reserved,
/// in the caps' currency; default 0) after you checked the order in Shop; their records in the pending file go too. Which
/// completions each one settles is the core's (vault/PaymentServer.swift accountMarkerSelection), and so is the rule that
/// each is settled once: only those still open when the vault is written are, and AMOUNT goes in only with them.
/// `--discard-pending`: remove spend-pending.jsonl after you checked it (nothing in it is imported).
func cmdSpendResolve(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: spend-resolve [NAME | --shop-defaults | --reservation ID] [--extra AMOUNT] | spend-resolve --discard-pending   (your own terminal)"
    let a = try parseArgs(argv, command: "spend-resolve")
    let chosen = a.positional.count + (a.has("shop-defaults") ? 1 : 0) + (a.last("reservation") != nil ? 1 : 0)
    guard a.positional.count <= 1, chosen <= 1, !(a.has("discard-pending") && chosen > 0), a.last("extra") == nil || chosen == 1 else {
        throw usageError(usage)
    }
    try requireTTY("spend-resolve")
    installPromptSignalHandlers()
    let (key, p) = try unlockKey(paths)
    defer { key.wipeKey() }
    let journal = paths.dir + "/spend-pending.jsonl"
    if chosen == 0 && !a.has("discard-pending") {
        let open = p.unresolved ?? []
        if open.isEmpty { oprint("No Shop completion is waiting to be settled.") }
        for m in open {
            oprint("  \(UnlockServer.accountMarkerOwner(p, m)): a Shop completion reserved \(formatMoney(m.amount, m.currency)) at \(m.origin), \(isoTime(Date(timeIntervalSince1970: m.t))); what Shop charged isn't recorded. Once you've checked the order in Shop: \(UnlockServer.accountResolveCommand(p, m)) [--extra AMOUNT]")
        }
        if fileExists(journal) { oprint("spend-pending.jsonl is there: the unlocked vault records what in it it can verify; anything else blocks every purchase until you run `spend-resolve --discard-pending`.") }
        return Exit.ok
    }
    if a.has("discard-pending") {
        guard fileExists(journal) else { oprint("No spend-pending.jsonl."); return Exit.ok }
        scrubFile(journal)
        unlink(journal)
        audit(paths, ["op": "spend_resolve", "result": "ok", "discarded_pending": true], macKey: vaultAuditKey(paths, key))
        oprint("Removed spend-pending.jsonl. Completions still waiting to be settled (if any) block their entry until `spend-resolve NAME`.")
        return Exit.ok
    }
    // Which completions: the core's (by a stored entry's name, the defaults, or one reservation's id).
    let sel = UnlockServer.accountMarkerSelection(p, name: a.positional.first, defaults: a.has("shop-defaults"), reservation: a.last("reservation"))
    guard let ids = sel.ids, let label = sel.label else { throw VaultError(sel.why ?? "nothing to settle") }
    guard !ids.isEmpty else { oprint("Nothing of \(label)'s is waiting to be settled."); return Exit.ok }
    let cur = sel.currency ?? "USD"
    var extra = 0
    if let x = a.last("extra") {
        guard let v = parseMajorAmount(x, currency: cur), v >= 0, v <= 1_000_000_000 else { throw usageError("--extra: an amount in \(cur), 0 or more") }
        extra = v
    }
    let now = Date().timeIntervalSince1970
    let tags = Set(ids)
    // Only those still open as the vault is written are settled (the unlocked vault may have recorded an outcome
    // meanwhile), and the extra amount goes in only with them: never twice for one completion.
    var mine: [UnresolvedSpend] = []
    try updateVault(paths, key) { q in
        mine = (q.unresolved ?? []).filter { tags.contains($0.purchase) }
        guard let first = mine.first else { return }
        q.unresolved = (q.unresolved ?? []).filter { !tags.contains($0.purchase) }
        if extra > 0 {
            q.spend = (q.spend ?? []).filter { $0.t >= now - Double(maxCapPeriod) }
                + [SpendEntry(card: first.card, origin: first.origin, amount: extra, currency: cur, t: now, purchase: "resolved:" + first.purchase)]
        }
    }
    guard !mine.isEmpty else { oprint("Nothing of \(label)'s is waiting to be settled (it was settled meanwhile)."); return Exit.ok }
    // Its records in the pending file are settled now: they go; any other line stays.
    if let b = try? readFileBytes(journal, max: 1 << 20) {
        let keep = String(decoding: b, as: UTF8.self).split(separator: "\n").filter { l in
            guard let r = try? JSONDecoder().decode(PendingSpendRecord.self, from: Data(l.utf8)) else { return true }
            return !tags.contains(r.purchase)
        }
        if keep.isEmpty { unlink(journal) } else { try? writeFileAtomic(journal, Array((keep.joined(separator: "\n") + "\n").utf8)) }
    }
    let recName = a.positional.first ?? (a.has("shop-defaults") ? "--shop-defaults" : "--reservation")
    let recLabel = a.positional.first.map { p.secrets[$0]?.card_label ?? $0 } ?? (a.has("shop-defaults") ? "your Shop account" : label)
    audit(paths, ["op": "spend_resolve", "result": "ok", "name": recName, "label": recLabel, "settled": mine.count,
                  "extra": formatMoney(extra, cur), "event": "payment.resolved"], macKey: vaultAuditKey(paths, key))
    oprint("Settled \(mine.count) Shop completion(s) of \(label)" + (extra > 0 ? ", with \(formatMoney(extra, cur)) recorded beyond what was reserved." : ", with nothing beyond what was reserved."))
    return Exit.ok
}
