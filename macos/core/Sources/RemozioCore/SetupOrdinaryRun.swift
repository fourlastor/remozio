import Foundation

enum SetupOrdinaryRun {
    /// Selection reads protected progress. Each reconciled step can advance only once.
    static func execute<Step>(ordinary: Bool, next: () throws -> Step?, phase: (Step) -> SetupPhaseStatus.Phase,
                              perform: (Step) throws -> Bool) throws -> SetupRunWire.Outcome {
        guard ordinary else { return .retainedUnsupported }
        var previous: UInt64 = 0
        while let step = try next() {
            let current = phase(step).rawValue
            guard current > previous else { throw AdministrativeSetupError.staleProgress }
            guard try perform(step) else { return .incomplete }
            previous = current
        }
        return .completed
    }
}

/// Keeps the original verified connection available for rechecks without preventing invalidation.
final class SetupRunConnectionProof: @unchecked Sendable {
    private weak var connection: NSXPCConnection?
    private let invocation: XPCInvocationGuard
    private let policy: XPCPeerPolicy
    private let peer: XPCPeerCredentials

    init(connection: NSXPCConnection, invocation: XPCInvocationGuard, policy: XPCPeerPolicy, peer: XPCPeerCredentials) {
        self.connection = connection
        self.invocation = invocation
        self.policy = policy
        self.peer = peer
    }

    func verify() throws -> XPCPeerCredentials {
        guard let connection else { throw XPCPeerPolicyError.wrongConnection }
        try invocation.requireRetainedConnection(connection, peer: peer, policy: policy)
        return peer
    }
}

final class SetupRunOutcomeCell: @unchecked Sendable {
    private let lock = NSLock()
    private var value: SetupRunWire.Outcome?
    func write(_ outcome: SetupRunWire.Outcome) { lock.withLock { value = outcome } }
    func read() -> SetupRunWire.Outcome? { lock.withLock { value } }
}
