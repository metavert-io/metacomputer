// mcomp-vault, the Web Bot Auth rail (payments/web-bot-auth/; README.md there; SECURITY.md, "Paying for things").
//
// Web Bot Auth (an IETF draft: HTTP Message Signatures, RFC 9421, with an Ed25519 key whose directory the user hosts) is
// off unless the user turns it on: then the vault's requests to merchants (payments/merchant-rules/) and `wba sign`'s
// carry a signature naming that directory. The key is sealed in the vault (its store's `wba`, vault/Store.swift).
import CryptoKit
import Darwin
import Foundation


struct WebBotAuthKey: Codable {
    var key: String                     // base64: the Ed25519 private key (raw, 32 bytes)
    var agent: String                   // https://host[/path]: where the user hosts the key directory (the Signature-Agent)
    var on: Bool                        // signing on (off until `wba on`)
    var created: String
}

/// The JWK thumbprint (RFC 7638, SHA-256, base64url) of an Ed25519 public key: its keyid.
func ed25519Thumbprint(_ pub: [UInt8]) -> String {
    base64url(Array(SHA256.hash(data: Array("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"\(base64url(pub))\"}".utf8))))
}

/// An RFC 9421 signature base: each covered component on its line, then @signature-params.
func signatureBase(_ components: [(String, String)], params: String) -> String {
    components.map { "\"\($0.0)\": \($0.1)" }.joined(separator: "\n") + "\n\"@signature-params\": " + params
}

/// The three headers a request to `authority` carries: Signature-Agent, Signature-Input and Signature (tag web-bot-auth,
/// covering @authority and signature-agent, valid `ttl` seconds), or nil when the key is damaged.
func wbaSignatureHeaders(_ k: WebBotAuthKey, authority: String, now: Date = Date(), ttl: Int = 60, tag: String = "web-bot-auth") -> [String: String]? {
    guard let raw = Data(base64Encoded: k.key), let sk = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else { return nil }
    let created = Int(now.timeIntervalSince1970)
    let kid = ed25519Thumbprint(Array(sk.publicKey.rawRepresentation))
    let agent = "\"\(k.agent)\""
    let covered = tag == "web-bot-auth" ? "(\"@authority\" \"signature-agent\")" : "(\"@authority\")"
    let params = covered + ";created=\(created);keyid=\"\(kid)\";alg=\"ed25519\";expires=\(created + ttl);nonce=\"\(base64url(randomBytes(32)))\";tag=\"\(tag)\""
    var comps = [("@authority", authority.lowercased())]
    if tag == "web-bot-auth" { comps.append(("signature-agent", agent)) }
    guard let sig = try? sk.signature(for: Array(signatureBase(comps, params: params).utf8)) else { return nil }
    var h = ["Signature-Input": "sig1=" + params, "Signature": "sig1=:" + Data(sig).base64EncodedString() + ":"]
    if tag == "web-bot-auth" { h["Signature-Agent"] = agent }
    return h
}

/// The key directory the user hosts at their agent URL's /.well-known/http-message-signatures-directory.
func wbaDirectory(_ k: WebBotAuthKey) -> [String: Any]? {
    guard let raw = Data(base64Encoded: k.key), let sk = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else { return nil }
    return ["keys": [["kty": "OKP", "crv": "Ed25519", "x": base64url(Array(sk.publicKey.rawRepresentation))]]]
}

/// `wba init --agent https://… [--replace] | on | off` (the user, in their own terminal) and `wba status | directory [--headers] | sign URL`
/// (anyone, while the vault is unlocked).
func cmdWebBotAuth(_ paths: Paths, _ argv: [String]) throws -> Int32 {
    let usage = "usage: wba init --agent https://your.site [--replace] | wba on | wba off   (your own terminal)\n"
        + "       wba status | wba directory [--headers] | wba sign https://site   (while unlocked)"
    guard let sub = argv.first else { throw usageError(usage) }
    let a = try parseArgs(Array(argv.dropFirst()), command: "wba")
    switch sub {
    case "init", "on", "off":
        guard a.positional.isEmpty else { throw usageError(usage) }
        var agent: String?
        if sub == "init" {
            guard let ag = a.last("agent"), let u = URL(string: ag), u.scheme == "https", let h = u.host, !h.isEmpty, u.query == nil, u.fragment == nil,
                  ag.count <= 200, clean(ag, max: 200) == ag, !ag.contains("\""), !ag.contains("\\") else {
                throw usageError("--agent: the https:// address of the site where you'll host the key directory, like https://agent.example.com")
            }
            agent = ag.hasSuffix("/") ? String(ag.dropLast()) : ag
        }
        try requireTTY("wba \(sub)")
        installPromptSignalHandlers()
        let (key, existing) = try unlockKey(paths)
        defer { key.wipeKey() }
        if sub == "init" {
            if existing.wba != nil && !a.has("replace") { throw VaultError("there's a Web Bot Auth key already: add --replace to make a new one (sites that registered the old one must get the new one)") }
            var sk = Curve25519.Signing.PrivateKey().rawRepresentation
            defer { wipe(&sk) }
            let k = WebBotAuthKey(key: sk.base64EncodedString(), agent: agent!, on: false, created: isoTime())
            try updateVault(paths, key) { p in p.wba = k }
            let pub = Array((try? Curve25519.Signing.PrivateKey(rawRepresentation: sk))?.publicKey.rawRepresentation ?? Data())
            audit(paths, ["op": "wba", "result": "ok", "change": existing.wba == nil ? "init" : "replace", "keyid": ed25519Thumbprint(pub), "agent": agent!],
                  macKey: vaultAuditKey(paths, key))
            oprint("Made a Web Bot Auth key (keyid \(ed25519Thumbprint(pub))). It's off until `metacomputer secrets wba on`.")
            oprint("Host its directory at \(agent!)/.well-known/http-message-signatures-directory (`metacomputer secrets wba directory --headers`")
            oprint("prints it while the vault is unlocked), then register that address with the sites that ask for it (docs/payments.md).")
            return Exit.ok
        }
        guard existing.wba != nil else { throw VaultError("no Web Bot Auth key yet: `metacomputer secrets wba init --agent https://your.site` first") }
        try updateVault(paths, key) { p in p.wba?.on = sub == "on" }
        audit(paths, ["op": "wba", "result": "ok", "change": sub], macKey: vaultAuditKey(paths, key))
        oprint(sub == "on" ? "Web Bot Auth is on: the vault's requests to merchants, and `wba sign`, carry a signature naming \(existing.wba!.agent)."
               : "Web Bot Auth is off: nothing is signed.")
        return Exit.ok
    case "status", "directory", "sign":
        var req: [String: Any] = ["op": "wba", "what": sub]
        if sub == "sign" {
            guard a.positional.count == 1, let u = URL(string: a.positional[0]), let s = u.scheme, ["https", "http"].contains(s), let h = u.host,
                  let o = canonicalOrigin("\(s)://\(h)" + (u.port.map { ":\($0)" } ?? "")) else { throw usageError("usage: wba sign https://site/path") }
            req["origin"] = o
        } else if a.last("days") != nil && !a.has("headers") {
            throw usageError("--days goes with --headers (how long the directory's signature lasts)")
        } else if a.has("headers") {
            req["headers"] = true
            let days = Int(a.last("days") ?? "30") ?? 0
            guard days >= 1, days <= 90 else { throw usageError("--days: 1-90") }
            req["days"] = days
        }
        let res: [String: Any]
        do { res = try request(paths, req, timeout: 15) } catch ClientError.locked {
            eprint("mcomp-vault: \(lockedHint(paths))")
            return Exit.locked
        }
        if a.has("json") || sub != "status" { oprint(jsonPretty((cleanAll(res, max: 2000) as? [String: Any]) ?? [:])); return exitFor(res) }
        oprint(clean("Web Bot Auth: \(res["state"] ?? "?")" + ((res["keyid"] as? String).map { ", keyid \($0)" } ?? "")
                     + ((res["agent"] as? String).map { ", directory at \($0)/.well-known/http-message-signatures-directory" } ?? ""), max: 400))
        return exitFor(res)
    default:
        throw usageError(usage)
    }
}

// MARK: - while unlocked

extension UnlockServer {
    func opWBA(_ req: [String: Any], _ who: Requester) -> [String: Any] {
        guard let p = try? load() else { return failed("cannot read the vault") }
        guard let k = p.wba, let raw = Data(base64Encoded: k.key), let sk = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else {
            return (req["what"] as? String) == "status" ? ["ok": true, "status": "ok", "state": "none"]
                : failed("no Web Bot Auth key yet: the user makes one with `metacomputer secrets wba init --agent https://their.site`, in their own terminal")
        }
        let kid = ed25519Thumbprint(Array(sk.publicKey.rawRepresentation))
        switch req["what"] as? String {
        case "status":
            return ["ok": true, "status": "ok", "state": k.on ? "on" : "off", "keyid": kid, "agent": k.agent]
        case "directory":
            var out: [String: Any] = ["ok": true, "status": "ok", "keyid": kid, "agent": k.agent,
                                      "url": k.agent + "/.well-known/http-message-signatures-directory", "directory": wbaDirectory(k) ?? [:]]
            if req["headers"] as? Bool == true, let days = (req["days"] as? NSNumber)?.intValue, (1...90).contains(days),
               let u = URL(string: k.agent), let h = u.host {
                var hdr = wbaSignatureHeaders(k, authority: h + (u.port.map { ":\($0)" } ?? ""), ttl: days * 86400, tag: "http-message-signatures-directory") ?? [:]
                hdr["Content-Type"] = "application/http-message-signatures-directory+json"
                out["headers"] = hdr
                out["valid_days"] = days
            }
            return out
        case "sign":
            guard k.on else { return denied("Web Bot Auth is off: the user turns it on with `metacomputer secrets wba on`, in their own terminal") }
            guard let o = req["origin"] as? String, canonicalOrigin(o) == o, let h = wbaSignatureHeaders(k, authority: originAuthority(o)) else { return failed("bad request") }
            record(["op": "wba_sign", "result": "ok", "origin": o, "keyid": kid, "requester": who.record])
            return ["ok": true, "status": "ok", "origin": o, "keyid": kid, "headers": h, "valid_s": 60]
        default:
            return failed("bad request")
        }
    }
}

// MARK: - the rail

enum WebBotAuthRail: PaymentRail {
    static var name: String { "web-bot-auth" }
    static var argSpecs: [String: ArgSpec] {
        ["wba init": ArgSpec(values: ["agent"], flags: ["replace"]),
         "wba on": ArgSpec(),
         "wba off": ArgSpec(),
         "wba status": ArgSpec(flags: ["json"]),
         "wba directory": ArgSpec(values: ["days"], flags: ["headers"]),
         "wba sign": ArgSpec(words: 1...1)]
    }
    static var subcommandCommands: Set<String> { ["wba"] }
    static func run(_ cmd: String, _ paths: Paths, _ argv: [String]) throws -> Int32? {
        cmd == "wba" ? try cmdWebBotAuth(paths, argv) : nil
    }
    static var ops: Set<String> { ["wba"] }
    static func serve(_ server: UnlockServer, _ op: String, _ req: [String: Any], _ who: Requester) -> [String: Any]? {
        op == "wba" ? server.opWBA(req, who) : nil
    }
    static var help: [RailHelp] {
        [RailHelp(section: .yourTerminal, order: 30,
                  text: "  wba init --agent https://your.site [--replace] | wba on | wba off\n"
                      + "                                         a Web Bot Auth key (off until `wba on`): see docs/payments.md\n"),
         RailHelp(section: .anywhere, order: 30, text: "  wba status | wba directory [--headers] | wba sign https://site\n")]
    }
    static var selftests: [(order: Int, run: (RailCheck) -> Void)] { [(200, webBotAuthSelftest)] }
}

/// RFC 9421's Ed25519 example (Web Bot Auth's signatures), and a JWK thumbprint.
private func webBotAuthSelftest(_ check: RailCheck) {
    // RFC 9421, B.2.6: the Ed25519 example (test-key-ed25519), which Web Bot Auth's signatures use.
    let der = Array(Data(base64Encoded: "MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF") ?? Data())
    let base = signatureBase([("date", "Tue, 20 Apr 2021 02:07:55 GMT"), ("@method", "POST"), ("@path", "/foo"), ("@authority", "example.com"),
                              ("content-type", "application/json"), ("content-length", "18")],
                             params: "(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"")
    // (CryptoKit's Ed25519 signatures are randomized, so the RFC's signature is checked with the key, not compared.)
    let rfcKey = der.count == 48 ? try? Curve25519.Signing.PrivateKey(rawRepresentation: der.suffix(32)) : nil
    let rfcSig = Data(base64Encoded: "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==") ?? Data()
    let mine = rfcKey.flatMap { try? $0.signature(for: Array(base.utf8)) } ?? Data()
    check("RFC 9421 B.2.6 Ed25519 signature base and key", rfcKey.map { $0.publicKey.isValidSignature(rfcSig, for: Array(base.utf8))
          && $0.publicKey.isValidSignature(mine, for: Array(base.utf8)) && !$0.publicKey.isValidSignature(rfcSig, for: Array((base + " ").utf8)) } == true)
    check("JWK thumbprint (RFC 8037 appendix A.3)", ed25519Thumbprint(base64urlDecode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo") ?? [])
          == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
}
