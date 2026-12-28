// mcomp-vault, the Shop rail (payments/shop/; README.md there): the only network the pinned Shop CLI's sandbox lets
// it reach.
import Darwin
import Foundation

// MARK: - Shop's network: a CONNECT proxy to public hosts on 443 only

/// Whether IPv4 bytes (network order) are a public unicast address: never "this network", private, shared (CGNAT),
/// loopback, link-local, IETF protocol, documentation, benchmarking, multicast or reserved ranges.
func publicV4(_ b: [UInt8]) -> Bool {
    guard b.count == 4 else { return false }
    switch (b[0], b[1], b[2]) {
    case (0, _, _), (10, _, _), (127, _, _): return false
    case (100, let x, _) where x & 0xC0 == 64: return false
    case (169, 254, _): return false
    case (172, let x, _) where x & 0xF0 == 16: return false
    case (192, 168, _), (192, 0, 0), (192, 0, 2), (198, 51, 100), (203, 0, 113): return false
    case (198, let x, _) where x & 0xFE == 18: return false
    case (let a, _, _) where a >= 224: return false
    default: return true
    }
}

/// Whether IPv6 bytes are a public unicast address: never unspecified, loopback, link-local, unique-local, multicast,
/// documentation, discard, or an IPv4 address in IPv6 form (mapped, NAT64) that isn't public itself.
func publicV6(_ b: [UInt8]) -> Bool {
    guard b.count == 16 else { return false }
    if b.allSatisfy({ $0 == 0 }) || (b[0..<15].allSatisfy({ $0 == 0 }) && b[15] == 1) { return false }
    if b[0] == 0xFE && b[1] & 0xC0 == 0x80 { return false }           // fe80::/10
    if b[0] & 0xFE == 0xFC { return false }                            // fc00::/7
    if b[0] == 0xFF { return false }                                   // ff00::/8
    if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8 { return false }     // 2001:db8::/32
    if b[0] == 0x01 && b[1..<8].allSatisfy({ $0 == 0 }) { return false }                  // 100::/64
    if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xFF && b[11] == 0xFF { return publicV4(Array(b[12..<16])) }   // ::ffff:a.b.c.d
    if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B { return publicV4(Array(b[12..<16])) }        // 64:ff9b::/96
    if b[0..<12].allSatisfy({ $0 == 0 }) { return false }              // ::a.b.c.d (deprecated compatible form)
    return true
}

/// An address in one form for every check: an IPv4 address written as IPv6 (mapped ::ffff:a.b.c.d, NAT64 64:ff9b::a.b.c.d,
/// or the old compatible ::a.b.c.d) becomes its four IPv4 bytes; anything else stays as it is.
func canonicalAddress(_ b: [UInt8]) -> [UInt8] {
    guard b.count == 16 else { return b }
    if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xFF && b[11] == 0xFF { return Array(b[12..<16]) }
    if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B && b[4..<12].allSatisfy({ $0 == 0 }) { return Array(b[12..<16]) }
    if b[0..<12].allSatisfy({ $0 == 0 }) && !(b[12..<15].allSatisfy({ $0 == 0 }) && b[15] <= 1) { return Array(b[12..<16]) }
    return b
}

/// Whether the proxy may connect to an address: public (publicV4/publicV6, on its canonical form) and not one of this
/// Mac's own (compared in canonical form too, so ::ffff:<an own IPv4> is this Mac).
func proxyDestinationAllowed(_ bytes: [UInt8], own: Set<[UInt8]>) -> Bool {
    let c = canonicalAddress(bytes)
    guard c.count == 4 ? publicV4(c) : publicV6(c) else { return false }
    return !own.contains(c)
}

/// This Mac's own addresses (every interface's), as bytes.
func ownAddresses() -> Set<[UInt8]> {
    var out = Set<[UInt8]>()
    var ifa: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifa) == 0, let first = ifa else { return out }
    defer { freeifaddrs(ifa) }
    var p: UnsafeMutablePointer<ifaddrs>? = first
    while let cur = p {
        if let sa = cur.pointee.ifa_addr { if let b = addressBytes(sa) { out.insert(canonicalAddress(b)) } }
        p = cur.pointee.ifa_next
    }
    return out
}

/// An address's bytes (4 for IPv4, 16 for IPv6), or nil for another family.
func addressBytes(_ sa: UnsafePointer<sockaddr>) -> [UInt8]? {
    switch Int32(sa.pointee.sa_family) {
    case AF_INET:
        return sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { s in withUnsafeBytes(of: s.pointee.sin_addr) { Array($0) } }
    case AF_INET6:
        return sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { s in withUnsafeBytes(of: s.pointee.sin6_addr) { Array($0) } }
    default: return nil
    }
}

/// One of the proxy's sockets, held as an object: stop() shuts it and its worker closes it, each under its lock, so a
/// shutdown never reaches a descriptor number the socket no longer owns (one closed and handed to something else).
final class ProxySocket {
    let fd: Int32
    private let lock = NSLock()
    private var closed = false
    init(_ fd: Int32) { self.fd = fd }
    /// Wakes whatever waits on it (poll returns): only while it's still open.
    func shut() {
        lock.lock()
        defer { lock.unlock() }
        if !closed { shutdown(fd, SHUT_RDWR) }
    }
    /// Closed once, whoever asks first.
    func close() {
        lock.lock()
        defer { lock.unlock() }
        if !closed {
            closed = true
            _ = Darwin.close(fd)
        }
    }
    /// `body` with the descriptor while it's open (under the lock, so it can't be closed meanwhile); nil once closed.
    func withOpen<T>(_ body: (Int32) -> T) -> T? {
        lock.lock()
        defer { lock.unlock() }
        return closed ? nil : body(fd)
    }
}

/// The only network the sandbox lets the pinned Shop CLI reach: a CONNECT proxy on 127.0.0.1 (a port of its own, for one
/// run), given to the CLI as HTTPS_PROXY with a secret of that run's in its userinfo, which Node sends as
/// Proxy-Authorization (Shop's CLI uses Node's proxy support for every request); a request without it gets 407, so
/// nothing else on this Mac can use it. It tunnels only to port 443 of public addresses: it resolves a name itself,
/// refuses loopback, private, link-local, shared and other special ranges and this Mac's own addresses, whatever form
/// they're written in (canonicalAddress), and connects to the address it checked. Nothing but CONNECT is served. At most
/// 8 connections at once and 256 MiB each way per connection; every read and write has a deadline (10 s for the request,
/// 60 s without progress after); stop() shuts every socket it has, so no worker outlives the run. `testAllow`: test
/// builds only, host:port pairs it also allows (a stand-in merchant); `testOwn`: test builds, addresses treated as own.
final class ShopProxy {
    let listener: ProxySocket
    let port: UInt16
    let token = randomBytes(24).map { String(format: "%02x", $0) }.joined()
    let testAllow: Set<String>
    private let lock = NSLock()
    private var stopped = false
    private var live = [ObjectIdentifier: ProxySocket]()
    private var active = 0
    #if MCOMP_VAULT_TESTING
    var testBetween: (() -> Void)?            // selftest: runs in stop() after it has taken the sockets, before it shuts them
    var testLiveFDs: [Int32] { lock.lock(); defer { lock.unlock() }; return live.values.map { $0.fd } }
    #endif
    private let own: Set<[UInt8]>
    static let maxConnections = 8
    static let maxBytes = 256 << 20

    var url: String { "http://mc:\(token)@127.0.0.1:\(port)" }

    init?(testAllow: Set<String> = [], testOwn: Set<[UInt8]> = []) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = 0
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ok = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } } == 0
        guard ok, listen(fd, 16) == 0 else { close(fd); return nil }
        var got = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &got) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        listener = ProxySocket(fd)
        port = UInt16(bigEndian: got.sin_port)
        self.testAllow = testAllow
        self.own = ownAddresses().union(testOwn.map(canonicalAddress))
    }

    var isStopped: Bool { lock.lock(); defer { lock.unlock() }; return stopped }

    /// Registers a socket so stop() can shut it (refused once stopped; a client also past the connection cap).
    private func track(_ sock: ProxySocket, client: Bool) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if stopped || (client && active >= ShopProxy.maxConnections) { return false }
        if client { active += 1 }
        live[ObjectIdentifier(sock)] = sock
        return true
    }

    /// Forgets a socket and closes it (once: ProxySocket.close).
    private func untrack(_ sock: ProxySocket, client: Bool) {
        lock.lock()
        if client { active -= 1 }
        live[ObjectIdentifier(sock)] = nil
        lock.unlock()
        sock.close()
    }

    func start() {
        Thread.detachNewThread { [self] in
            while !isStopped {
                // The listener is used only while it's open, under its lock: stop() closes it in between, never during.
                guard let c = listener.withOpen({ fd -> Int32 in
                    var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                    guard poll(&pfd, 1, 200) > 0 else { return -1 }
                    return accept(fd, nil, nil)
                }) else { break }
                guard c >= 0 else { continue }
                prepare(c)
                let sock = ProxySocket(c)
                guard track(sock, client: true) else {
                    _ = put(c, Array("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".utf8)[...], wait: 500)
                    sock.close()
                    continue
                }
                Thread.detachNewThread { [self] in handle(sock) }
            }
        }
    }

    /// Ends the run's network: the listener and every connection (each worker's poll returns at once and it ends). Each
    /// socket is shut through its object, so one a worker has already closed is left alone, whatever now has its number.
    func stop() {
        lock.lock()
        stopped = true
        let all = Array(live.values)
        lock.unlock()
        #if MCOMP_VAULT_TESTING
        testBetween?()
        #endif
        for sock in all { sock.shut() }
        listener.close()
    }

    private func prepare(_ fd: Int32) {
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
    }

    /// All of `bytes` to a non-blocking socket, each wait for room at most `wait` seconds; false on error, stop or timeout.
    private func put(_ fd: Int32, _ bytes: ArraySlice<UInt8>, wait: Int32 = 60_000) -> Bool {
        var off = bytes.startIndex
        while off < bytes.endIndex {
            if isStopped { return false }
            let n = bytes[off...].withUnsafeBytes { write(fd, $0.baseAddress!, $0.count) }
            if n > 0 { off += n; continue }
            guard n < 0, errno == EAGAIN || errno == EINTR else { return false }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&pfd, 1, wait) > 0, pfd.revents & Int16(POLLOUT) != 0 else { return false }
        }
        return true
    }

    private func handle(_ sock: ProxySocket) {
        defer { untrack(sock, client: true) }
        let c = sock.fd                               // this worker's own: only it closes it (untrack, at the end)
        // The request: one CONNECT line and its headers, within 8 KiB and 10 s.
        var head = [UInt8]()
        var buf = [UInt8](repeating: 0, count: 4096)
        let deadline = Moment().addingTimeInterval(10)
        var end: Int? = nil
        while end == nil, head.count < 8192, Moment() < deadline, !isStopped {
            var pfd = pollfd(fd: c, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, 500) >= 0 else { return }
            if pfd.revents == 0 { continue }
            let n = read(c, &buf, buf.count)
            if n < 0 && (errno == EAGAIN || errno == EINTR) { continue }
            guard n > 0 else { return }
            head += buf[0..<n]
            if let r = head.firstRange(of: [0x0D, 0x0A, 0x0D, 0x0A]) { end = r.upperBound }
        }
        func refuse(_ code: String, _ extra: String = "") { _ = put(c, Array("HTTP/1.1 \(code)\r\n\(extra)Content-Length: 0\r\nConnection: close\r\n\r\n".utf8)[...], wait: 2_000) }
        guard let e = end else { refuse("400 Bad Request"); return }
        let lines = String(decoding: head[0..<e], as: UTF8.self).components(separatedBy: "\r\n")
        // This run's secret, as Node sends the proxy URL's userinfo.
        let want = "Basic " + Data("mc:\(token)".utf8).base64EncodedString()
        let given = lines.dropFirst().first { $0.lowercased().hasPrefix("proxy-authorization:") }
            .map { String($0.dropFirst("proxy-authorization:".count)).trimmingCharacters(in: .whitespaces) } ?? ""
        guard constantTimeEqual(given, want) else { refuse("407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"metacomputer\"\r\n"); return }
        let parts = (lines.first ?? "").split(separator: " ")
        guard parts.count == 3, parts[0] == "CONNECT", parts[2].hasPrefix("HTTP/1.") else { refuse("405 Method Not Allowed"); return }
        let target = String(parts[1])
        guard let colon = target.lastIndex(of: ":"), let port = Int(target[target.index(after: colon)...]), (1...65535).contains(port) else {
            refuse("400 Bad Request"); return
        }
        var host = String(target[..<colon])
        if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        guard !host.isEmpty, host.count <= 253, host.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || ".-:".contains($0)) }) else {
            refuse("400 Bad Request"); return
        }
        let testAllowed = testAllow.contains(target)
        guard port == 443 || testAllowed else { refuse("403 Forbidden"); return }
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &res) == 0, let first = res else { refuse("502 Bad Gateway"); return }
        defer { freeaddrinfo(res) }
        var s: Int32 = -1
        var upstream: ProxySocket?
        var checked = false
        var ai: UnsafeMutablePointer<addrinfo>? = first
        while let a = ai, s < 0, !isStopped {
            ai = a.pointee.ai_next
            guard let sa = a.pointee.ai_addr, let bytes = addressBytes(sa) else { continue }
            guard testAllowed || proxyDestinationAllowed(bytes, own: own) else { continue }
            checked = true
            let fd = socket(a.pointee.ai_family, SOCK_STREAM, 0)
            guard fd >= 0 else { continue }
            prepare(fd)
            let up = ProxySocket(fd)
            guard track(up, client: false) else { up.close(); return }
            var ok = connect(fd, sa, a.pointee.ai_addrlen) == 0
            if !ok && errno == EINPROGRESS {
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                var err: Int32 = 0
                var len = socklen_t(MemoryLayout<Int32>.size)
                ok = poll(&pfd, 1, 10_000) > 0 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0
            }
            if ok { upstream = up; s = fd } else { untrack(up, client: false) }
        }
        guard s >= 0, let upSock = upstream else { refuse(checked ? "502 Bad Gateway" : "403 Forbidden"); return }
        defer { untrack(upSock, client: false) }
        guard put(c, Array("HTTP/1.1 200 Connection established\r\n\r\n".utf8)[...]) else { return }
        if e < head.count { guard put(s, head[e...]) else { return } }
        // Both ways until either side is done, 60 s pass with nothing, a side has sent its 256 MiB, or the run ends.
        var fds = [pollfd(fd: c, events: Int16(POLLIN), revents: 0), pollfd(fd: s, events: Int16(POLLIN), revents: 0)]
        var big = [UInt8](repeating: 0, count: 65536)
        var moved = [0, 0]
        while !isStopped {
            fds[0].revents = 0
            fds[1].revents = 0
            guard poll(&fds, 2, 60_000) > 0 else { return }
            for (i, f) in fds.enumerated() where f.revents != 0 {
                let n = read(f.fd, &big, big.count)
                if n < 0 && (errno == EAGAIN || errno == EINTR) { continue }
                guard n > 0 else { return }
                moved[i] += n
                guard moved[i] <= ShopProxy.maxBytes, put(i == 0 ? s : c, big[0..<n]) else { return }
            }
        }
    }
}
