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
        var nonce = Data(count: 32)
        let status = nonce.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw MachineUpdateRoleChallengeError.randomFailure }
        let request = try MachineUpdateRetainedSetupHealthEvidence.activationChallenge(nonce: nonce, expected: pin.requirement)
        let response = try await connection.exchange(request, until: deadline)
        try requireCurrent(until: deadline)
        guard try await connection.authenticate(pin, until: deadline) == peer else { throw XPCPeerPolicyError.wrongPeer }
        try MachineUpdateRetainedSetupHealthEvidence.verifyActivationReply(request: request, response: response,
            expected: pin.requirement)
        try requireCurrent(until: deadline)
    }

    private func requireCurrent(until deadline: ContinuousClock.Instant) throws {
        try Task.checkCancellation()
        try requireReadScope()
        guard now() < deadline else { throw MachineUpdateConsumerHealthChannelError.timedOut }
    }
}
