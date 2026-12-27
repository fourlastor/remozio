import Foundation
import Security

/// The driver supplies local observations from an authenticated connection. None of these fields comes from a health reply.
struct MachineUpdateRetainedSetupHealthPeer: Equatable, Sendable {
    let connectionID: UUID
    let process: RetainedSetupProcessIdentity
    let declaration: InstallationService
    let executablePath: String
    let code: AuthorityCodeEntry
}

/// A driver authenticates the peer's code policy, exact job, and process incarnation on its one connection.
/// It enforces the exchange deadline and retires the connection on loss or cancellation.
protocol MachineUpdateRetainedSetupHealthConnection: AnyObject, Sendable {
    func authenticate(_ pin: MachineUpdateRetainedSetupHealthPin, until deadline: ContinuousClock.Instant) async throws -> MachineUpdateRetainedSetupHealthPeer
    func exchange(_ request: Data, until deadline: ContinuousClock.Instant) async throws -> Data
    func close()
}

/// A one-use health check. Its result carries no authority to register jobs, write policy, or reopen admission.
actor MachineUpdateRetainedSetupHealthClient {
    private let pin: MachineUpdateRetainedSetupHealthPin
    private let connection: any MachineUpdateRetainedSetupHealthConnection
    private let requireReadScope: @Sendable () throws -> Void
    private let now: @Sendable () -> ContinuousClock.Instant
    private var used = false

    init(pin: MachineUpdateRetainedSetupHealthPin, connection: any MachineUpdateRetainedSetupHealthConnection,
        requireReadScope: @escaping @Sendable () throws -> Void,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.pin = pin
        self.connection = connection
        self.requireReadScope = requireReadScope
        self.now = now
    }

    deinit { if !used { connection.close() } }

    func check() async throws {
        _ = try await check(challenge: MachineUpdateRetainedSetupHealthEvidence.activationChallenge,
            verify: MachineUpdateRetainedSetupHealthEvidence.verifyActivationReply)
    }

    #if DEBUG
    /// Records a fixture peer and its signed scope. It grants no permission to retain a marker or change policy.
    struct OwnedCompletionObservation: Equatable, Sendable {
        let peer: MachineUpdateRetainedSetupHealthPeer
        let requirement: MachineUpdateRetainedSetupHealthEvidence.Requirement
    }

    func checkCompletionOwned() async throws -> OwnedCompletionObservation {
        try MachineUpdateRetainedSetupHealthEvidence.requireOwnedCompletion(pin.requirement)
        let peer = try await check(challenge: MachineUpdateRetainedSetupHealthEvidence.completionChallengeOwned,
            verify: MachineUpdateRetainedSetupHealthEvidence.verifyCompletionReplyOwned)
        return OwnedCompletionObservation(peer: peer, requirement: pin.requirement)
    }
    #endif

    private func check(challenge: (Data, MachineUpdateRetainedSetupHealthEvidence.Requirement) throws -> Data,
        verify: (Data, Data, MachineUpdateRetainedSetupHealthEvidence.Requirement) throws -> Void) async throws
        -> MachineUpdateRetainedSetupHealthPeer {
        guard !used else { throw MachineUpdateRoleChallengeError.unavailable }
        used = true
        defer { connection.close() }
        try Task.checkCancellation()
        let deadline = now().advanced(by: .seconds(5))
        try requireReadScope()
        let peer = try await connection.authenticate(pin, until: deadline)
        guard peer.declaration == pin.declaration, peer.executablePath == pin.executablePath,
              peer.code == pin.requirement.code else { throw XPCPeerPolicyError.wrongPeer }
        try requireCurrent(until: deadline)
        let request = try challenge(Self.makeNonce(), pin.requirement)
        let response = try await connection.exchange(request, until: deadline)
        try requireCurrent(until: deadline)
        guard try await connection.authenticate(pin, until: deadline) == peer else { throw XPCPeerPolicyError.wrongPeer }
        try verify(request, response, pin.requirement)
        try requireCurrent(until: deadline)
        return peer
    }

    static func makeNonce() throws -> Data {
        var nonce = Data(count: 32)
        let status = nonce.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw MachineUpdateRoleChallengeError.randomFailure }
        return nonce
    }

    private func requireCurrent(until deadline: ContinuousClock.Instant) throws {
        try Task.checkCancellation()
        try requireReadScope()
        guard now() < deadline else { throw MachineUpdateConsumerHealthChannelError.timedOut }
    }
}
