import Darwin
import Foundation
import Synchronization

/// The driver owns one connection. This file does not start or register the installed endpoints.
final class NativeRetainedSetupHealthConnection: MachineUpdateRetainedSetupHealthConnection, Sendable {
    private typealias Pin = MachineUpdateRetainedSetupHealthPin
    private typealias Peer = MachineUpdateRetainedSetupHealthPeer
    private enum Result: Sendable { case peer(Peer), reply(Data) }

    private let pin: Pin
    private let wire: any MachineUpdateConsumerHealthDriver
    private let operation: Operation
    private let inspect: @Sendable (ContinuousClock.Instant) throws -> Peer
    private let completionScope: NativeRetainedSetupCompletionHealthScope?
    private let completionUsed = Mutex(false)

    convenience init(serviceName: String, pin: MachineUpdateRetainedSetupHealthPin) throws {
        try self.init(serviceName: serviceName, pin: pin, completionScope: nil)
    }

    convenience init(completion scope: NativeRetainedSetupCompletionHealthScope) throws {
        guard scope.side == .setup else { throw XPCPeerPolicyError.wrongPeer }
        let name = try MachineUpdateRetainedSetupHealthService.authority(accountID: scope.pin.requirement.binding.accountID)
        guard scope.pin.job.machServices.contains(name) else { throw XPCPeerPolicyError.wrongPeer }
        try scope.requireCurrent()
        try self.init(serviceName: name, pin: scope.pin, completionScope: scope)
    }

    private init(serviceName: String, pin: MachineUpdateRetainedSetupHealthPin,
        completionScope: NativeRetainedSetupCompletionHealthScope?) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let paths = try RuntimePreparationPaths(accountID: pin.requirement.binding.accountID)
        guard GatewayWakeEndpointConfiguration.validServiceName(serviceName),
              serviceName.hasPrefix(paths.namespace + ".") else { throw MachineUpdateRoleChallengeError.changedScope }
        let connection = NSXPCConnection(machServiceName: serviceName, options: .privileged)
        let policy = pin.policy
        policy.configure(connection)
        let wire = NativeMachineUpdateConsumerHealthDriver(connection: connection,
            inspectPeer: { try policy.verifyCredentials(connection) })
        let observation = NativeObservation(connection: connection, pin: pin)
        self.pin = pin
        self.wire = wire
        self.completionScope = completionScope
        operation = Operation(wire: wire)
        inspect = { try observation.inspect(until: $0) }
    }

    private final class NativeObservation: @unchecked Sendable {
        private let connection: NSXPCConnection
        private let pin: Pin
        private let connectionID = UUID()

        init(connection: NSXPCConnection, pin: Pin) {
            self.connection = connection
            self.pin = pin
        }

        func inspect(until deadline: ContinuousClock.Instant) throws -> Peer {
            let credentials = try pin.policy.verifyCredentials(connection)
            let target = "system/" + pin.declaration.label
            let remaining = ContinuousClock.now.duration(to: deadline).components
            let milliseconds = min(5, max(0, remaining.seconds)) * 1000 + remaining.attoseconds / 1_000_000_000_000_000
            guard milliseconds >= 10 else { throw MachineUpdateConsumerHealthChannelError.timedOut }
            let loaded = try BoundedNativeCommand.run(executable: "/bin/launchctl", arguments: ["print", target],
                timeoutMilliseconds: UInt64(min(milliseconds, 5_000)))
            guard case .matching(let pid?) = try RuntimeJobStopSession.classify(loaded, job: pin.job),
                  pid == credentials.processID else { throw XPCPeerPolicyError.wrongPeer }
            let witness = try RuntimeJobProcessObservation.open(job: pin.job, code: pin.requirement.code, processID: pid)
            let process = try witness.retainedSetupIdentity()
            guard try pin.policy.verifyCredentials(connection) == credentials,
                  try !witness.hasExited(), ContinuousClock.now < deadline else { throw XPCPeerPolicyError.wrongPeer }
            return Peer(connectionID: connectionID, process: process, declaration: pin.declaration,
                executablePath: pin.executablePath, code: pin.requirement.code)
        }
    }

    /// An owned connection exercises the wire and deadline. It cannot establish native job or code identity.
    init(pin: MachineUpdateRetainedSetupHealthPin, wire: any MachineUpdateConsumerHealthDriver,
        inspect: @escaping @Sendable (ContinuousClock.Instant) throws -> MachineUpdateRetainedSetupHealthPeer) {
        self.pin = pin
        self.wire = wire
        self.inspect = inspect
        completionScope = nil
        operation = Operation(wire: wire)
    }

    func authenticate(_ expected: MachineUpdateRetainedSetupHealthPin,
        until deadline: ContinuousClock.Instant) async throws -> MachineUpdateRetainedSetupHealthPeer {
        guard expected.requirement == pin.requirement, expected.declaration == pin.declaration,
              expected.executablePath == pin.executablePath else { throw XPCPeerPolicyError.wrongPeer }
        let greeting = try pin.requirement.encoded
        let inspect = inspect, wire = wire
        let result = try await operation.perform(.hello, deadline: deadline) { reply in
            guard case .greeting(1, let bytes) = reply, bytes == greeting else {
                throw MachineUpdateConsumerHealthChannelError.invalidReply
            }
            try wire.requirePeer()
            let peer = try inspect(deadline)
            try wire.requirePeer()
            return .peer(peer)
        }
        guard case .peer(let peer) = result else { throw MachineUpdateConsumerHealthChannelError.invalidReply }
        return peer
    }

    func exchange(_ request: Data, until deadline: ContinuousClock.Instant) async throws -> Data {
        let wire = wire
        try wire.requirePeer()
        let result = try await operation.perform(.check(request), deadline: deadline) { reply in
            try wire.requirePeer()
            guard case .response(let bytes?) = reply else { throw MachineUpdateConsumerHealthChannelError.invalidReply }
            return .reply(bytes)
        }
        guard case .reply(let bytes) = result else { throw MachineUpdateConsumerHealthChannelError.invalidReply }
        return bytes
    }

    /// Pins one native session to the prepared record. The Setup worker keeps its own thread-bound storage loans.
    func beginCompletionWrite(until deadline: ContinuousClock.Instant) async throws -> NativeRetainedSetupCompletionWriteLoan {
        guard let scope = completionScope, scope.side == .setup else { throw JournalLeaseError.invalidated }
        guard completionUsed.withLock({ used in
            guard !used else { return false }
            used = true; return true
        }) else { throw MachineUpdateRoleChallengeError.unavailable }
        do {
            try scope.requireCurrent()
            let before = try await authenticate(pin, until: deadline)
            let request = try MachineUpdateRetainedSetupHealthEvidence.completionChallenge(
                nonce: MachineUpdateRetainedSetupHealthClient.makeNonce(), expected: pin.requirement)
            let reply = try await exchange(request, until: deadline)
            try MachineUpdateRetainedSetupHealthEvidence.verifyCompletionReply(request: request, response: reply, expected: pin.requirement)
            guard try await authenticate(pin, until: deadline) == before else { throw XPCPeerPolicyError.wrongPeer }
            try scope.requireCurrent()
            return NativeRetainedSetupCompletionWriteLoan(owner: self, peer: before, requirement: pin.requirement,
                challengeDigest: MachineUpdateActivationRecord.digest(request), deadline: deadline)
        } catch {
            close()
            throw error
        }
    }

    func applyCompletionFloor(_ record: MachineUpdateRetainedSetupCompletionIntentRecord,
        loan: NativeRetainedSetupCompletionWriteLoan) async throws {
        defer { close() }
        try loan.requireCurrent()
        guard try loan.takeWrite(for: record, owner: self), try inspect(loan.deadline) == loan.peer else {
            throw XPCPeerPolicyError.wrongPeer
        }
        let request = try RetainedSetupCompletionWriteRequest.encode(challengeDigest: loan.challengeDigest, record: record)
        let reply = try await exchange(request, until: loan.deadline)
        try loan.requireCurrent()
        guard reply == MachineUpdateActivationRecord.digest(request),
              try inspect(loan.deadline) == loan.peer else { throw XPCPeerPolicyError.wrongPeer }
    }

    fileprivate func requireCompletionPeer() throws { try wire.requirePeer() }

    /// Lends one native proof while the signed connection remains current. Fixture drivers cannot use this path.
    func withCompletionProof<Value: Sendable>(
        _ body: @Sendable (NativeRetainedSetupCompletionHealthProof) async throws -> Value) async throws -> Value {
        guard let scope = completionScope else { throw JournalLeaseError.invalidated }
        guard completionUsed.withLock({ used in
            guard !used else { return false }
            used = true; return true
        }) else { throw MachineUpdateRoleChallengeError.unavailable }
        defer { close() }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        try Task.checkCancellation(); try scope.requireCurrent()
        let before = try await authenticate(pin, until: deadline)
        try scope.requireCurrent()
        let request = try MachineUpdateRetainedSetupHealthEvidence.completionChallenge(
            nonce: MachineUpdateRetainedSetupHealthClient.makeNonce(), expected: pin.requirement)
        let reply = try await exchange(request, until: deadline)
        try MachineUpdateRetainedSetupHealthEvidence.verifyCompletionReply(request: request, response: reply, expected: pin.requirement)
        guard try await authenticate(pin, until: deadline) == before else { throw XPCPeerPolicyError.wrongPeer }
        let proof = NativeRetainedSetupCompletionHealthProof(peer: before, requirement: pin.requirement, deadline: deadline) {
            try scope.requireCurrent()
            try self.wire.requirePeer()
            guard try self.inspect(deadline) == before else { throw XPCPeerPolicyError.wrongPeer }
            try self.wire.requirePeer()
        }
        defer { proof.expire() }
        try proof.requireCurrent()
        let result = try await body(proof)
        try proof.requireCurrent(); return result
    }

    func close() {
        wire.close()
        let operation = operation
        Task { await operation.close() }
    }

    deinit { close() }

    private actor Operation {
        private struct Pending {
            let id: UUID
            let deadline: ContinuousClock.Instant
            let continuation: CheckedContinuation<Result, any Error>
            let timer: Task<Void, Never>
        }

        private let wire: any MachineUpdateConsumerHealthDriver
        private var started = false
        private var closed = false
        private var pending: Pending?

        init(wire: any MachineUpdateConsumerHealthDriver) { self.wire = wire }

        func perform(_ call: MachineUpdateConsumerHealthCall, deadline: ContinuousClock.Instant,
            accept: @escaping @Sendable (MachineUpdateConsumerHealthReply) throws -> Result) async throws -> Result {
            guard !closed else { throw MachineUpdateConsumerHealthChannelError.closed }
            guard pending == nil else { throw MachineUpdateConsumerHealthChannelError.busy }
            let id = UUID()
            let wire = wire
            let result: Result
            do {
                result = try await withTaskCancellationHandler {
                    try Task.checkCancellation()
                    guard ContinuousClock.now < deadline else { throw MachineUpdateConsumerHealthChannelError.timedOut }
                    return try await withCheckedThrowingContinuation { continuation in
                        let timer = Task { [weak self] in
                            do { try await ContinuousClock().sleep(until: deadline) } catch { return }
                            await self?.expire(id)
                        }
                        pending = Pending(id: id, deadline: deadline, continuation: continuation, timer: timer)
                        if !started {
                            started = true
                            wire.start { [weak self] in Task { await self?.close() } }
                        }
                        wire.invoke(call) { [weak self] reply in
                            Task.detached { [weak self] in
                                let result = Swift.Result { try accept(reply) }
                                await self?.complete(id, result)
                            }
                        }
                    }
                } onCancel: { [weak self] in
                    wire.close()
                    Task { await self?.close(CancellationError()) }
                }
            } catch {
                try Task.checkCancellation()
                throw error
            }
            try Task.checkCancellation()
            guard !closed else { throw MachineUpdateConsumerHealthChannelError.closed }
            return result
        }

        private func expire(_ id: UUID) {
            guard pending?.id == id else { return }
            close(MachineUpdateConsumerHealthChannelError.timedOut)
        }

        private func complete(_ id: UUID, _ result: Swift.Result<Result, any Error>) {
            guard let pending, pending.id == id, !closed else { return }
            guard ContinuousClock.now < pending.deadline else { expire(id); return }
            switch result {
            case .success(let answer):
                self.pending = nil
                pending.timer.cancel()
                pending.continuation.resume(returning: answer)
            case .failure(let error):
                close(error)
            }
        }

        func close(_ error: any Error = MachineUpdateConsumerHealthChannelError.closed) {
            guard !closed else { return }
            closed = true
            let pending = pending
            self.pending = nil
            pending?.timer.cancel()
            wire.close()
            pending?.continuation.resume(throwing: error)
        }
    }
}

/// The signed prepared reply supplies this loan. Its cheap in-transaction check never reopens either store.
final class NativeRetainedSetupCompletionWriteLoan: Sendable {
    fileprivate let owner: NativeRetainedSetupHealthConnection
    fileprivate let peer: MachineUpdateRetainedSetupHealthPeer
    fileprivate let challengeDigest: Data
    fileprivate let deadline: ContinuousClock.Instant
    var expiresAt: ContinuousClock.Instant { deadline }
    private let requirement: MachineUpdateRetainedSetupHealthEvidence.Requirement
    private enum State { case prepared, writing(MachineUpdateRetainedSetupCompletionIntentRecord), spent }
    private let state = Mutex(State.prepared)

    fileprivate init(owner: NativeRetainedSetupHealthConnection, peer: MachineUpdateRetainedSetupHealthPeer,
        requirement: MachineUpdateRetainedSetupHealthEvidence.Requirement, challengeDigest: Data,
        deadline: ContinuousClock.Instant) {
        self.owner = owner; self.peer = peer; self.requirement = requirement
        self.challengeDigest = challengeDigest; self.deadline = deadline
    }

    func requireCurrent() throws {
        guard ContinuousClock.now < deadline else { throw JournalLeaseError.invalidated }
        try owner.requireCompletionPeer()
        guard ContinuousClock.now < deadline else { throw JournalLeaseError.invalidated }
    }

    func prepare(_ record: MachineUpdateRetainedSetupCompletionIntentRecord,
        boundary: AuthorityJournal.MachineUpdatePolicyBoundary) throws -> MachineUpdateRetainedSetupCompletionIntentRecord {
        try requireCurrent()
        guard try MachineUpdateRetainedSetupHealthScope.completionBoundaryDigest(record) == requirement.completionBoundaryDigest,
              record.binding == requirement.binding, record.activationPlanDigest == requirement.activationPlanDigest,
              record.inventoryDigest == requirement.inventoryDigest else { throw XPCPeerPolicyError.wrongPeer }
        let writing = try record.preparingWrite(expected: boundary, incarnation: peer.process)
        try state.withLock { state in
            guard case .prepared = state else { throw JournalLeaseError.invalidated }
            state = .writing(writing)
        }
        return writing
    }

    fileprivate func takeWrite(for record: MachineUpdateRetainedSetupCompletionIntentRecord,
        owner: NativeRetainedSetupHealthConnection) throws -> Bool {
        guard owner === self.owner else { return false }
        return try state.withLock { state in
            guard case .writing(let exact) = state, exact == record else { throw JournalLeaseError.invalidated }
            state = .spent
            return true
        }
    }
}

/// The unsigned command uses the authenticated XPC session and the digest of its checked challenge.
enum RetainedSetupCompletionWriteRequest {
    private static let prefix = Data("Remozio/RetainedSetupCompletionApply/v1\0".utf8)

    static func encode(challengeDigest: Data, record: MachineUpdateRetainedSetupCompletionIntentRecord) throws -> Data {
        guard challengeDigest.count == 32, record.phase == .writing else { throw MachineUpdateRoleChallengeError.changedScope }
        return try prefix + challengeDigest + MachineUpdateActivationRecord.digest(record.encoded)
    }

    static func recordDigest(_ request: Data, challengeDigest: Data) throws -> Data {
        guard challengeDigest.count == 32, request.count == prefix.count + 64,
              request.starts(with: prefix + challengeDigest) else { throw MachineUpdateRoleChallengeError.changedScope }
        return Data(request.suffix(32))
    }
}

/// A live read proof. It neither owns the connection nor authorizes a write.
final class NativeRetainedSetupCompletionHealthProof: Sendable {
    private let active = Mutex(true)
    private let deadline: ContinuousClock.Instant
    private let peer: MachineUpdateRetainedSetupHealthPeer
    private let verify: @Sendable () throws -> Void
    let requirement: MachineUpdateRetainedSetupHealthEvidence.Requirement

    fileprivate init(peer: MachineUpdateRetainedSetupHealthPeer,
        requirement: MachineUpdateRetainedSetupHealthEvidence.Requirement, deadline: ContinuousClock.Instant,
        verify: @escaping @Sendable () throws -> Void) {
        self.peer = peer; self.requirement = requirement; self.deadline = deadline; self.verify = verify
    }

    func currentIncarnation() throws -> RetainedSetupProcessIdentity {
        try requireCurrent(); return peer.process
    }

    fileprivate func requireCurrent() throws {
        try Task.checkCancellation()
        guard active.withLock({ $0 }), ContinuousClock.now < deadline else { throw JournalLeaseError.invalidated }
        try verify()
        try Task.checkCancellation()
        guard active.withLock({ $0 }), ContinuousClock.now < deadline else { throw JournalLeaseError.invalidated }
    }

    fileprivate func expire() { active.withLock { $0 = false } }
}
