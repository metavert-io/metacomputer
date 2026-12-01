// mcomp-vault: payment rails, each a folder of its own (payments/<rail>/; payments/README.md), compiled in with the
// vault's own files by scripts/build-vault.sh, which also writes the registry, `paymentRails` (lib/paykit/registry.py's
// order; lib/paykit/vault.py swift).
//
// The core stays here: cards, caps and the spending record, approval per purchase, the agent card and typing into a
// checkout (Payments.swift, PaymentServer.swift). It reaches a rail's commands, requests, help and selftest through this
// interface, never by the rail's name, and only where it has no word of its own: a command or request the core has is
// the core's, so a rail can never take one over. A rail's Swift is the vault's code all the same (it runs in this
// process, with the unlocked vault): the vault's reviewers review it.
import Foundation

/// Where a rail's lines go in `mcomp-vault help`: with the commands run in your own terminal, or with those that work
/// from anywhere while the vault is unlocked.
enum RailHelpSection: Sendable { case yourTerminal, anywhere }

/// A rail's lines in `mcomp-vault help`.
struct RailHelp: Sendable {
    let section: RailHelpSection
    let order: Int          // its place among every rail's lines in that section: lower first
    let text: String        // whole lines, each ending in a newline
}

/// A selftest check: its name and whether it passed.
typealias RailCheck = (String, Bool) -> Void

/// What a payment rail brings to the vault. Every member is static: a rail is its type, named in the registry.
protocol PaymentRail {
    /// Its folder's name (payments/<name>).
    static var name: String { get }
    /// Its commands' forms, by name as ArgSpecs.swift names them ("COMMAND", "COMMAND SUB"): runMain checks a command
    /// line against them as against the core's own. A form whose command is the core's is never taken.
    static var argSpecs: [String: ArgSpec] { get }
    /// Its commands whose first word is a subcommand (`ap2 sign`): their form is "COMMAND SUB".
    static var subcommandCommands: Set<String> { get }
    /// Runs one of its commands (after runMain has checked the command line): nil when `cmd` isn't one of its own.
    static func run(_ cmd: String, _ paths: Paths, _ argv: [String]) throws -> Int32?
    /// The requests it serves in the unlock process.
    static var ops: Set<String> { get }
    /// Serves one of its requests: nil when `op` isn't one of its own.
    static func serve(_ server: UnlockServer, _ op: String, _ req: [String: Any], _ who: Requester) -> [String: Any]?
    /// Its requests a requester may withdraw while they run (Server.swift's withdrawableOps): some of its ops.
    static var withdrawableOps: Set<String> { get }
    /// The audit event a request of its records when it succeeds (PaymentServer.swift payFinish), by the request's op.
    static var successEvents: [String: String] { get }
    /// Its lines in `mcomp-vault help`.
    static var help: [RailHelp] { get }
    /// Its selftest checks, in groups, each with its place in the payments' listing (lower first; the core's own
    /// checks come before every rail's).
    static var selftests: [(order: Int, run: (RailCheck) -> Void)] { get }
}

/// What a rail without one of these brings: nothing.
extension PaymentRail {
    static var subcommandCommands: Set<String> { [] }
    static var ops: Set<String> { [] }
    static func serve(_ server: UnlockServer, _ op: String, _ req: [String: Any], _ who: Requester) -> [String: Any]? { nil }
    static var withdrawableOps: Set<String> { [] }
    static var successEvents: [String: String] { [:] }
    static var help: [RailHelp] { [] }
    static var selftests: [(order: Int, run: (RailCheck) -> Void)] { [] }
}

// MARK: - the core's side: every rail, through the registry

/// The command words the core's own forms have (ArgSpecs.swift's coreArgSpecs): never a rail's.
private func coreCommandWords() -> Set<String> {
    Set(coreArgSpecs.keys.map { String($0.split(separator: " ")[0]) })
}

/// The rails' forms, less any whose command the core has; when two rails declare one form, the first in the registry's.
func railArgSpecs() -> [String: ArgSpec] {
    let core = coreCommandWords()
    var out: [String: ArgSpec] = [:]
    for r in paymentRails {
        for (k, s) in r.argSpecs where !core.contains(String(k.split(separator: " ")[0])) && out[k] == nil { out[k] = s }
    }
    return out
}

/// The rails' commands that take a subcommand, less the core's own words.
func railSubcommandCommands() -> Set<String> {
    let core = coreCommandWords()
    return paymentRails.reduce(into: Set<String>()) { $0.formUnion($1.subcommandCommands.subtracting(core)) }
}

/// The rail that has command `cmd` (the first in the registry), or nil.
private func railWithCommand(_ cmd: String) -> (any PaymentRail.Type)? {
    if coreCommandWords().contains(cmd) { return nil }
    return paymentRails.first { r in r.argSpecs.keys.contains { $0 == cmd || $0.hasPrefix(cmd + " ") } }
}

/// runMain's last resort: a rail's command, run by its rail; nil when no rail has it.
func runRailCommand(_ cmd: String, _ paths: Paths, _ argv: [String]) throws -> Int32? {
    guard let r = railWithCommand(cmd) else { return nil }
    return try r.run(cmd, paths, argv)
}

/// The rail that serves request `op` (the first in the registry), or nil.
private func railWithOp(_ op: String) -> (any PaymentRail.Type)? {
    paymentRails.first { $0.ops.contains(op) }
}

/// The rails' requests a requester may withdraw (each rail's own, among its ops).
func railWithdrawableOps() -> Set<String> {
    var out = Set<String>()
    for r in paymentRails { out.formUnion(r.withdrawableOps.filter { railWithOp($0).map(ObjectIdentifier.init) == ObjectIdentifier(r) }) }
    return out
}

/// The audit event a successful request records, from the rail that serves it; nil for any other.
func railSuccessEvent(_ op: String) -> String? {
    railWithOp(op)?.successEvents[op]
}

extension UnlockServer {
    /// The dispatch's last resort: a rail's request, served by its rail; nil when no rail serves it.
    func serveRail(_ op: String, _ req: [String: Any], _ who: Requester) -> [String: Any]? {
        railWithOp(op)?.serve(self, op, req, who)
    }
}

/// Every rail's lines in one section of `mcomp-vault help`, in their order (then the registry's). `also`: lines the core
/// still has for rails without a folder yet, each with its order (interim: they move to their rails).
func railHelp(_ section: RailHelpSection, also core: [(Int, String)] = []) -> String {
    var all: [(Int, Int, String)] = core.map { ($0.0, -1, $0.1) }
    for (i, r) in paymentRails.enumerated() {
        for h in r.help where h.section == section { all.append((h.order, i, h.text)) }
    }
    return all.sorted { ($0.0, $0.1) < ($1.0, $1.1) }.map { $0.2 }.joined()
}

/// Every rail's selftest checks, group by group in their order (then the registry's). `also`: groups the core still has
/// for rails without a folder yet, each with its order (interim: they move to their rails).
func railSelftests(_ check: RailCheck, also core: [(Int, (RailCheck) -> Void)] = []) {
    var all: [(Int, Int, (RailCheck) -> Void)] = core.map { ($0.0, -1, $0.1) }
    for (i, r) in paymentRails.enumerated() {
        for g in r.selftests { all.append((g.order, i, g.run)) }
    }
    for g in all.sorted(by: { ($0.0, $0.1) < ($1.0, $1.1) }) { g.2(check) }
}
