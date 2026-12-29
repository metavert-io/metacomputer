// mcomp-vault, the Shop rail (payments/shop/; README.md there): its type, through which the vault finds its commands,
// requests, help lines and selftest checks (vault/PaymentRails.swift).
import Darwin
import Foundation

enum ShopRail: PaymentRail {
    static var name: String { "shop" }
    static var argSpecs: [String: ArgSpec] {
        ["shop-complete": ArgSpec(values: Set(["vm", "shop", "instrument", "account"]).union(useOpts), words: 1...1),
         "shop-card": ArgSpec(values: Set(["spend-request", "wait"]).union(useOpts), words: 1...1),
         "shop-cli set": ArgSpec(values: ["cli", "runtime", "auth-file"]),
         "shop-cli show": ArgSpec(),
         "spend-resolve": ArgSpec(values: ["extra", "reservation"], flags: ["discard-pending", "shop-defaults"], words: 0...1)]
    }
    static var subcommandCommands: Set<String> { ["shop-cli"] }
    static func run(_ cmd: String, _ paths: Paths, _ argv: [String]) throws -> Int32? {
        switch cmd {
        case "shop-complete": return try cmdShopComplete(paths, argv)
        case "shop-cli": return try cmdShopCLI(paths, argv)
        case "spend-resolve": return try cmdSpendResolve(paths, argv)
        case "shop-card": return try cmdShopCard(paths, argv)
        default: return nil
        }
    }
    static var ops: Set<String> { ["shop_complete", "shop_card"] }
    static func serve(_ server: UnlockServer, _ op: String, _ req: [String: Any], _ who: Requester) -> [String: Any]? {
        switch op {
        case "shop_complete": return server.opShopComplete(req, who)
        case "shop_card": return server.opShopCard(req, who)
        default: return nil
        }
    }
    static var withdrawableOps: Set<String> { ["shop_complete", "shop_card"] }
    static var lockedUses: Set<String> { ["shop_complete", "shop_card"] }
    static var successEvents: [String: String] { ["shop_card": "payment.card"] }
    static var help: [RailHelp] {
        [RailHelp(section: .yourTerminal, order: 20,
                  text: "  shop-cli set [--cli PATH] [--runtime PATH] [--auth-file PATH] | shop-cli show\n"
                      + "                                         pin Shopify's shop CLI (and node) for the vault: the only one it runs\n"
                      + "  spend-resolve [NAME | --shop-defaults | --reservation ID] [--extra AMOUNT] | spend-resolve --discard-pending\n"
                      + "                                         Shop completions the vault couldn't record: list them (each with the command\n"
                      + "                                         that settles it), settle an entry's, the defaults' or one by its id by hand\n"
                      + "                                         (after checking the order in Shop), or drop records the vault can't verify\n"),
         RailHelp(section: .anywhere, order: 10,
                  text: "  shop-complete CHECKOUT --vm VM --shop DOMAIN --instrument FILE|- [--account SHOP]\n"
                      + "                                         a Shop checkout through your Shop account: read, approved, read again (unchanged),\n"
                      + "                                         then completed by the vault with the Shop CLI you set\n"
                      + "  shop-card NAME --spend-request ID [--wait 90]\n"
                      + "                                         a Shop spend request's single-use card, read by the vault from Shop's CLI file\n")]
    }
    static var selftests: [(order: Int, run: (RailCheck) -> Void)] { [(400, shopSelftest)] }
}

/// The proxy's address checks and its shutdown, and the exact JSON a checkout is compared by.
private func shopSelftest(_ check: RailCheck) {
    func v6(_ s: String) -> [UInt8] { var a = in6_addr(); _ = inet_pton(AF_INET6, s, &a); return withUnsafeBytes(of: a) { Array($0) } }
    let ownV4: Set<[UInt8]> = [[93, 184, 215, 14]]
    check("proxy addresses: an IPv4 address written as IPv6 (mapped, NAT64, compatible) is checked as IPv4, and this Mac's own in any form is refused",
          canonicalAddress(v6("::ffff:93.184.215.14")) == [93, 184, 215, 14] && !proxyDestinationAllowed(v6("::ffff:93.184.215.14"), own: ownV4)
          && !proxyDestinationAllowed([93, 184, 215, 14], own: ownV4) && !proxyDestinationAllowed(v6("::ffff:10.0.0.1"), own: [])
          && !proxyDestinationAllowed(v6("64:ff9b::a00:1"), own: []) && !proxyDestinationAllowed(v6("::127.0.0.1"), own: [])
          && !proxyDestinationAllowed(v6("::ffff:127.0.0.1"), own: []) && !proxyDestinationAllowed(v6("::1"), own: [])
          && !proxyDestinationAllowed(v6("fe80::1"), own: []) && !proxyDestinationAllowed(v6("fd00::1"), own: [])
          && proxyDestinationAllowed(v6("::ffff:8.8.8.8"), own: []) && proxyDestinationAllowed([8, 8, 8, 8], own: [])
          && proxyDestinationAllowed(v6("2606:4700::1"), own: []) && !proxyDestinationAllowed(v6("2606:4700::1"), own: [v6("2606:4700::1")]))
    let open6 = ["2606:4700::1", "2a00:1450:4001::1", "2001:4860:4860::8888", "2400:cb00::1", "64:ff9b::808:808"]
    let shut6 = ["2002:c0a8:101::1", "2002:7f00:1::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:2::1", "fec0::1", "64:ff9b:1::808:808",
                 "64:ff9b:1::a00:1", "::ffff:0:10.0.0.1", "::ffff:0:8.8.8.8", "2001:db8::1", "3fff::1", "5f00::1", "100::1", "ff0e::1"]
    check("proxy addresses: of IPv6, public ranges only (6to4, Teredo, site-local and the forms translated to IPv4 are refused, but for the "
          + "well-known NAT64's with a public address)", (open6 + shut6).allSatisfy { v6($0) != v6("::") }
          && open6.allSatisfy { proxyDestinationAllowed(v6($0), own: []) } && !shut6.contains { proxyDestinationAllowed(v6($0), own: []) })
    #if MCOMP_VAULT_TESTING
    // A worker closes its socket while stop() runs, and a new socket takes its number: stop() leaves that one alone.
    var reused = false, pairsWork = false
    if let px = ShopProxy() {
        px.start()
        let cl = socket(AF_INET, SOCK_STREAM, 0)
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = px.port.bigEndian
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(cl, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        var tracked: [Int32] = []
        for _ in 0..<200 where tracked.isEmpty { tracked = px.testLiveFDs; if tracked.isEmpty { usleep(10_000) } }
        var pairs: [[Int32]] = []
        px.testBetween = {
            close(cl)                                          // the client goes; its worker closes its own socket
            for _ in 0..<300 where !px.testLiveFDs.isEmpty { usleep(10_000) }
            for _ in 0..<4 {
                var sv: [Int32] = [-1, -1]
                if socketpair(AF_UNIX, SOCK_STREAM, 0, &sv) == 0 {
                    var one: Int32 = 1
                    for f in sv { setsockopt(f, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size)) }
                    pairs.append(sv)
                }
            }
        }
        px.stop()
        reused = !tracked.isEmpty && pairs.contains { $0.contains(where: tracked.contains) }
        pairsWork = !pairs.isEmpty && pairs.allSatisfy { p in var b: UInt8 = 7; return write(p[0], &b, 1) == 1 && read(p[1], &b, 1) == 1 }
        for p in pairs { close(p[0]); close(p[1]) }
    }
    check("proxy shutdown: a socket a worker closed while stop() ran, its number now another socket's, isn't shut (sockets are held as objects, each closed once)",
          reused && pairsWork)
    #endif
    let big1 = parseLexJSON(Array(#"{"q": 18446744073709551616, "f": 1.10}"#.utf8)), big2 = parseLexJSON(Array(#"{"f":1.10,"q":18446744073709551617}"#.utf8))
    check("exact JSON: numbers by their text (two integers past 64 bits differ), keys in order, a key twice refused",
          big1.map(lexCanonical) == #"{"f":1.10,"q":18446744073709551616}"# && big2.map(lexCanonical) != big1.map(lexCanonical)
          && parseLexJSON(Array(#"{"a":1,"a":2}"#.utf8)) == nil && parseLexJSON(Array("[1,]".utf8)) == nil)
}
