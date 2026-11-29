import Foundation

/// One endpoint belongs to one accepted connection. Its owner activates and registers the listener in a later step.
final class RetainedSetupHealthXPCEndpoint: NSObject, MachineUpdateConsumerHealthXPCProtocol, @unchecked Sendable {
    private typealias Evidence = MachineUpdateRetainedSetupHealthEvidence
    typealias CompletionWrite = @Sendable (Data, () throws -> Void) throws -> Void
    private enum State { case new, greeted, checking, checked, finished, applying, applied, closed }
    private let lock = NSRecursiveLock()
    private let pin: MachineUpdateRetainedSetupHealthPin
    private let verifyInvocation: () throws -> Void
    private let validateScope: () throws -> Void
    private let answer: (Data) throws -> Data
    private let verifyAnswer: (Data, Data, MachineUpdateRetainedSetupHealthEvidence.Requirement) throws -> Void
    private let onHandshake: @Sendable () -> Void
    private let onDrained: @Sendable () -> Void
    private let completionWrite: CompletionWrite?
    private var checkedCompletion: (digest: Data, deadline: ContinuousClock.Instant)?
    private var state = State.new

    static func authority(connection: NSXPCConnection, pin: MachineUpdateRetainedSetupHealthPin, setup: AuthorityCodeEntry,
        signer: EnclaveAuthorityRequestSigner, sign: @escaping @Sendable (Data) throws -> Data,
        validateScope: @escaping @Sendable () throws -> Void,
        onHandshake: @escaping @Sendable () -> Void = {}, onClose: @escaping @Sendable () -> Void = {},
        onDrained: @escaping @Sendable () -> Void = {}) throws -> Self {
        let expected = pin.requirement
        guard expected.role == .authority, expected.completionBoundaryDigest == nil, expected.promotionDigest == nil,
              expected.binding.macID == signer.macID,
              expected.binding.accountID == signer.accountID, expected.publicKey == signer.publicKey else {
            throw MachineUpdateRoleChallengeError.changedScope
        }
        return try native(connection: connection, pin: pin, setup: setup, validateScope: validateScope,
            onHandshake: onHandshake, onClose: onClose, onDrained: onDrained, answer: { bytes in
            try Evidence.answerActivation(bytes, expected: expected, sign: sign)
        })
    }

    static func transport(connection: NSXPCConnection, pin: MachineUpdateRetainedSetupHealthPin, setup: AuthorityCodeEntry,
        identity: MachineUpdateTransportHealthKey.LiveIdentity, publicKeyInfo: Data,
        validateScope: @escaping @Sendable () throws -> Void,
        onHandshake: @escaping @Sendable () -> Void = {}, onClose: @escaping @Sendable () -> Void = {},
        onDrained: @escaping @Sendable () -> Void = {}) throws -> Self {
        let expected = pin.requirement
        guard expected.role == .transport, expected.completionBoundaryDigest == nil, expected.promotionDigest == nil else {
            throw MachineUpdateRoleChallengeError.changedScope
        }
        return try native(connection: connection, pin: pin, setup: setup, validateScope: validateScope,
            onHandshake: onHandshake, onClose: onClose, onDrained: onDrained, answer: { bytes in
            try identity.answerRetainedSetupActivation(bytes, expected: expected, publicKeyInfo: publicKeyInfo,
                verifyCurrent: validateScope)
        })
    }

    /// A separate read-only completion endpoint. Its caller owns listener registration and service lifetime.
    static func completionAuthority(connection: NSXPCConnection, scope: NativeRetainedSetupCompletionHealthScope,
        signer: EnclaveAuthorityRequestSigner, completionWrite: CompletionWrite? = nil,
        onHandshake: @escaping @Sendable () -> Void,
        onClose: @escaping @Sendable () -> Void) throws -> Self {
        let expected = scope.pin.requirement
        guard scope.side == .authority else { throw XPCPeerPolicyError.wrongPeer }
        try scope.requireCurrent()
        try Evidence.requireCompletion(expected)
        guard expected.binding.macID == signer.macID, expected.binding.accountID == signer.accountID,
              expected.publicKey == signer.publicKey else { throw MachineUpdateRoleChallengeError.changedScope }
        return try native(connection: connection, pin: scope.pin, setup: scope.setup, validateScope: scope.requireCurrent,
            onHandshake: onHandshake, onClose: onClose, onDrained: {}, verifyAnswer: Evidence.verifyCompletionReply,
            completionWrite: completionWrite, answer: { try Evidence.answerCompletion($0, expected: expected, sign: signer.sign) })
    }

    private static func native(connection: NSXPCConnection, pin: MachineUpdateRetainedSetupHealthPin, setup: AuthorityCodeEntry,
        validateScope: @escaping @Sendable () throws -> Void, onHandshake: @escaping @Sendable () -> Void,
        onClose: @escaping @Sendable () -> Void, onDrained: @escaping @Sendable () -> Void,
        verifyAnswer: @escaping (Data, Data, MachineUpdateRetainedSetupHealthEvidence.Requirement) throws -> Void =
            MachineUpdateRetainedSetupHealthEvidence.verifyActivationReply,
        completionWrite: CompletionWrite? = nil, answer: @escaping (Data) throws -> Data) throws -> Self {
        guard setup.role == .setupController, setup.active else { throw XPCPeerPolicyError.wrongPeer }
        try validateScope()
        let policy = try XPCPeerPolicy(teamID: setup.teamID, componentIdentifier: setup.identifier,
            approvedCodeDirectoryHashes: [setup.codeDirectoryHash], expectedUserID: 0)
        policy.configure(connection)
        let peer = XPCInvocationGuard(connection: connection, policy: policy)
        let endpoint = Self(pin: pin, verifyInvocation: { _ = try peer.verifyInvocation() },
            validateScope: validateScope, onHandshake: onHandshake, onDrained: onDrained,
            verifyAnswer: verifyAnswer, completionWrite: completionWrite, answer: answer)
        try peer.observeConnectionLifetime { [weak endpoint] in endpoint?.connectionDidClose(); onClose() }
        endpoint.exportHealth(on: connection)
        return endpoint
    }

    func exportHealth(on connection: NSXPCConnection) {
        connection.exportedInterface = NSXPCInterface(with: MachineUpdateConsumerHealthXPCProtocol.self)
        connection.exportedObject = self
    }

    /// Owned checks cover the protocol without assuming native peer authentication.
    init(pin: MachineUpdateRetainedSetupHealthPin, verifyInvocation: @escaping () throws -> Void,
        validateScope: @escaping () throws -> Void, onHandshake: @escaping @Sendable () -> Void = {},
        onDrained: @escaping @Sendable () -> Void = {},
        verifyAnswer: @escaping (Data, Data, MachineUpdateRetainedSetupHealthEvidence.Requirement) throws -> Void =
            MachineUpdateRetainedSetupHealthEvidence.verifyActivationReply,
        completionWrite: CompletionWrite? = nil, answer: @escaping (Data) throws -> Data) {
        self.pin = pin
        self.verifyInvocation = verifyInvocation
        self.validateScope = validateScope
        self.answer = answer
        self.completionWrite = completionWrite
        self.verifyAnswer = verifyAnswer
        self.onHandshake = onHandshake
        self.onDrained = onDrained
        super.init()
    }

    func healthHello(reply: @escaping @Sendable (UInt64, Data?) -> Void) {
        let greeting: Data? = lock.withLock {
            do {
                try verifyInvocation()
                try validateScope()
                switch state {
                case .new: state = .greeted; onHandshake()
                case .checked: state = .finished
                default: throw MachineUpdateRoleChallengeError.unavailable
                }
                return try pin.requirement.encoded
            } catch { state = .closed; return nil }
        }
        reply(greeting == nil ? 0 : 1, greeting)
    }

    func checkUpdateHealth(_ payload: Data, reply: @escaping @Sendable (Data?) -> Void) {
        let result: Data? = lock.withLock {
            do {
                try verifyInvocation()
                if state == .finished, let completionWrite, let checked = checkedCompletion {
                    func verify() throws {
                        guard ContinuousClock.now < checked.deadline, state == .applying else {
                            throw MachineUpdateRoleChallengeError.unavailable
                        }
                        try verifyInvocation()
                    }
                    let digest = try RetainedSetupCompletionWriteRequest.recordDigest(payload, challengeDigest: checked.digest)
                    state = .applying
                    try verify()
                    try completionWrite(digest, verify)
                    try verify()
                    state = .applied
                    return MachineUpdateActivationRecord.digest(payload)
                }
                try validateScope()
                guard state == .greeted else { throw MachineUpdateRoleChallengeError.unavailable }
                state = .checking
                let expected = pin.requirement
                guard try Evidence.decodeRequestedRequirement(payload) == expected else {
                    throw MachineUpdateRoleChallengeError.changedScope
                }
                let bytes = try answer(payload)
                try verifyAnswer(payload, bytes, expected)
                try verifyInvocation()
                try validateScope()
                guard state == .checking else { throw MachineUpdateRoleChallengeError.unavailable }
                if completionWrite != nil {
                    try Evidence.requireCompletion(expected)
                    checkedCompletion = (MachineUpdateActivationRecord.digest(payload), .now.advanced(by: .seconds(5)))
                }
                state = .checked
                return bytes
            } catch { state = .closed; return nil }
        }
        reply(result)
    }

    func connectionDidClose() {
        let completed = lock.withLock {
            let completed = state == .finished || state == .applied
            state = .closed
            return completed
        }
        if completed { onDrained() }
    }

    func close() { lock.withLock { state = .closed } }
    func closeAndWait() async throws { close() }
}

extension RetainedSetupHealthXPCEndpoint: MachineUpdateHealthEndpoint {}
