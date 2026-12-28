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
    /// Its commands whose first word is a subcommand (`COMMAND SUB ...`): their forms are "COMMAND SUB".
    static var subcommandCommands: Set<String> { get }
    /// Runs one of its commands (after runMain has checked the command line): nil when `cmd` isn't one of its own.
    static func run(_ cmd: String, _ paths: Paths, _ argv: [String]) throws -> Int32?
    /// The requests it serves in the unlock process.
    static var ops: Set<String> { get }
    /// Serves one of its requests: nil when `op` isn't one of its own.
    static func serve(_ server: UnlockServer, _ op: String, _ req: [String: Any], _ who: Requester) -> [String: Any]?
    /// Its requests a requester may withdraw while they run (Server.swift's withdrawableOps): some of its ops.
    static var withdrawableOps: Set<String> { get }
    /// Its requests whose refusal its commands record while the vault is locked (Sinks.swift's lockedUses): some of its ops.
    static var lockedUses: Set<String> { get }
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
    static var lockedUses: Set<String> { [] }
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

/// The rail that serves request `op` (the first in the registry), or nil: never for one of the core's own requests
/// (Server.swift coreOps), whatever a rail declares.
private func railWithOp(_ op: String, in rails: [any PaymentRail.Type] = paymentRails) -> (any PaymentRail.Type)? {
    if coreOps.contains(op) { return nil }
    return rails.first { $0.ops.contains(op) }
}

/// The rails' requests a requester may withdraw: each rail's own (among its ops, and served by it), never a core
/// request (a rail can't make one of the core's withdrawable).
func railWithdrawableOps(in rails: [any PaymentRail.Type] = paymentRails) -> Set<String> {
    var out = Set<String>()
    for r in rails {
        out.formUnion(r.withdrawableOps.subtracting(coreOps).filter { railWithOp($0, in: rails).map(ObjectIdentifier.init) == ObjectIdentifier(r) })
    }
    return out
}

/// The rails' requests whose refusal a locked client may record: each rail's own, as above.
func railLockedUses(in rails: [any PaymentRail.Type] = paymentRails) -> Set<String> {
    var out = Set<String>()
    for r in rails {
        out.formUnion(r.lockedUses.filter { railWithOp($0, in: rails).map(ObjectIdentifier.init) == ObjectIdentifier(r) })
    }
    return out
}

/// The audit event a successful request records, from the rail that serves it; nil for any other, and always for a
/// core request (its event is the core's: payFinish).
func railSuccessEvent(_ op: String, in rails: [any PaymentRail.Type] = paymentRails) -> String? {
    if coreOps.contains(op) { return nil }
    return railWithOp(op, in: rails)?.successEvents[op]
}

extension UnlockServer {
    /// The dispatch's last resort: a rail's request, served by its rail; nil when no rail serves it.
    func serveRail(_ op: String, _ req: [String: Any], _ who: Requester) -> [String: Any]? {
        railWithOp(op)?.serve(self, op, req, who)
    }
}

/// Every rail's lines in one section of `mcomp-vault help`, in their order (then the registry's).
func railHelp(_ section: RailHelpSection) -> String {
    var all: [(Int, Int, String)] = []
    for (i, r) in paymentRails.enumerated() {
        for h in r.help where h.section == section { all.append((h.order, i, h.text)) }
    }
    return all.sorted { ($0.0, $0.1) < ($1.0, $1.1) }.map { $0.2 }.joined()
}

/// Every rail's selftest checks, group by group in their order (then the registry's).
func railSelftests(_ check: RailCheck) {
    var all: [(Int, Int, (RailCheck) -> Void)] = []
    for (i, r) in paymentRails.enumerated() {
        for g in r.selftests { all.append((g.order, i, g.run)) }
    }
    for g in all.sorted(by: { ($0.0, $0.1) < ($1.0, $1.1) }) { g.2(check) }
}

#if MCOMP_VAULT_TESTING
/// A rail that declares core requests as its own (and one of its own), for `_payment_rails`' probe: test builds only.
private enum CoreOpsProbeTestRail: PaymentRail {
    static var name: String { "core-ops-probe" }
    static var argSpecs: [String: ArgSpec] { [:] }
    static func run(_ cmd: String, _ paths: Paths, _ argv: [String]) throws -> Int32? { nil }
    static var ops: Set<String> { ["lock", "pay", "status", "probe_op"] }
    static var withdrawableOps: Set<String> { ["lock", "pay", "status", "probe_op"] }
    static var lockedUses: Set<String> { ["lock", "pay", "status", "probe_op"] }
    static var successEvents: [String: String] { ["lock": "probe.lock", "pay": "probe.pay", "status": "probe.status", "probe_op": "probe.op"] }
}

/// `mcomp-vault _payment_rails` (test builds only; tests/test_payments.py): the rails' declarations as the vault
/// evaluates them, and what the dispatch makes of them. The core's requests and command words; each rail's commands,
/// requests, withdrawable requests, locked uses and success events; for every request any rail names, the rail that
/// serves it ("": none) and its success event (""); the requests a requester may withdraw; the uses whose refusal a
/// locked client may record. "probe": the same with a rail appended that declares core requests (lock, pay, status) as
/// its own, which the core keeps.
func cmdPaymentRails() -> Int32 {
    func evaluated(_ rails: [any PaymentRail.Type]) -> [String: Any] {
        var each: [[String: Any]] = []
        var served: [String: Any] = [:], events: [String: Any] = [:]
        for r in rails {
            each.append(["name": r.name, "type": String(describing: r), "ops": r.ops.sorted(), "withdrawable": r.withdrawableOps.sorted(),
                         "locked": r.lockedUses.sorted(), "success_events": r.successEvents,
                         "commands": Set(r.argSpecs.keys.map { String($0.split(separator: " ")[0]) }).sorted()])
            for op in r.ops.union(r.withdrawableOps).union(r.lockedUses).union(r.successEvents.keys) {
                served[op] = railWithOp(op, in: rails)?.name ?? ""
                events[op] = railSuccessEvent(op, in: rails) ?? ""
            }
        }
        return ["rails": each, "served": served, "success_events": events, "rail_withdrawable": railWithdrawableOps(in: rails).sorted(),
                "rail_locked": railLockedUses(in: rails).sorted()]
    }
    var out = evaluated(paymentRails)
    out["core_ops"] = coreOps.sorted()
    out["core_commands"] = coreCommandWords().sorted()
    out["core_withdrawable"] = coreWithdrawableOps.sorted()
    out["withdrawable"] = withdrawableOps.sorted()
    out["core_locked"] = coreLockedUses.sorted()
    out["locked"] = lockedUses.sorted()
    out["rail_commands"] = Set(railArgSpecs().keys.map { String($0.split(separator: " ")[0]) }).sorted()
    out["probe"] = evaluated(paymentRails + [CoreOpsProbeTestRail.self])
    oprint(jsonLine(out))
    return Exit.ok
}
#endif
