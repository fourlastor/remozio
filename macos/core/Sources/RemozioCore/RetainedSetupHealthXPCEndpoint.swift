import Foundation

/// One endpoint belongs to one accepted connection. Its owner activates and registers the listener in a later step.
final class RetainedSetupHealthXPCEndpoint: NSObject, MachineUpdateConsumerHealthXPCProtocol, @unchecked Sendable {
    private typealias Evidence = MachineUpdateRetainedSetupHealthEvidence
    private enum State { case new, greeted, checking, checked, finished, closed }
    private let lock = NSRecursiveLock()
    private let pin: MachineUpdateRetainedSetupHealthPin
    private let verifyInvocation: () throws -> Void
    private let validateScope: () throws -> Void
    private let answer: (Data) throws -> Data
    private var state = State.new

    static func authority(connection: NSXPCConnection, pin: MachineUpdateRetainedSetupHealthPin, setup: AuthorityCodeEntry,
        signer: EnclaveAuthorityRequestSigner, validateScope: @escaping @Sendable () throws -> Void) throws -> Self {
        let expected = pin.requirement
        guard expected.role == .authority, expected.binding.macID == signer.macID,
              expected.binding.accountID == signer.accountID, expected.publicKey == signer.publicKey else {
            throw MachineUpdateRoleChallengeError.changedScope
        }
        return try native(connection: connection, pin: pin, setup: setup, validateScope: validateScope, answer: { bytes in
            try Evidence.answerActivation(bytes, expected: expected, sign: signer.sign)
        })
    }

    static func transport(connection: NSXPCConnection, pin: MachineUpdateRetainedSetupHealthPin, setup: AuthorityCodeEntry,
        identity: MachineUpdateTransportHealthKey.LiveIdentity, publicKeyInfo: Data,
        validateScope: @escaping @Sendable () throws -> Void) throws -> Self {
        let expected = pin.requirement
        guard expected.role == .transport else { throw MachineUpdateRoleChallengeError.changedScope }
        return try native(connection: connection, pin: pin, setup: setup, validateScope: validateScope, answer: { bytes in
            try identity.answerRetainedSetupActivation(bytes, expected: expected, publicKeyInfo: publicKeyInfo,
                verifyCurrent: validateScope)
        })
    }

    private static func native(connection: NSXPCConnection, pin: MachineUpdateRetainedSetupHealthPin, setup: AuthorityCodeEntry,
        validateScope: @escaping @Sendable () throws -> Void, answer: @escaping (Data) throws -> Data) throws -> Self {
        guard setup.role == .setupController, setup.active else { throw XPCPeerPolicyError.wrongPeer }
        try validateScope()
        let policy = try XPCPeerPolicy(teamID: setup.teamID, componentIdentifier: setup.identifier,
            approvedCodeDirectoryHashes: [setup.codeDirectoryHash], expectedUserID: 0)
        policy.configure(connection)
        let peer = XPCInvocationGuard(connection: connection, policy: policy)
        let endpoint = Self(pin: pin, verifyInvocation: { _ = try peer.verifyInvocation() },
            validateScope: validateScope, answer: answer)
        try peer.observeConnectionLifetime { [weak endpoint] in endpoint?.close() }
        connection.exportedInterface = NSXPCInterface(with: MachineUpdateConsumerHealthXPCProtocol.self)
        connection.exportedObject = endpoint
        return endpoint
    }

    /// Owned checks cover the protocol without assuming native peer authentication.
    init(pin: MachineUpdateRetainedSetupHealthPin, verifyInvocation: @escaping () throws -> Void,
        validateScope: @escaping () throws -> Void, answer: @escaping (Data) throws -> Data) {
        self.pin = pin
        self.verifyInvocation = verifyInvocation
        self.validateScope = validateScope
        self.answer = answer
        super.init()
    }

    func healthHello(reply: @escaping @Sendable (UInt64, Data?) -> Void) {
        let greeting: Data? = lock.withLock {
            do {
                try verifyInvocation()
                try validateScope()
                switch state {
                case .new: state = .greeted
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
                try validateScope()
                guard state == .greeted else { throw MachineUpdateRoleChallengeError.unavailable }
                state = .checking
                let expected = pin.requirement
                guard try Evidence.decodeRequestedRequirement(payload) == expected else {
                    throw MachineUpdateRoleChallengeError.changedScope
                }
                let bytes = try answer(payload)
                try Evidence.verifyActivationReply(request: payload, response: bytes, expected: expected)
                try verifyInvocation()
                try validateScope()
                guard state == .checking else { throw MachineUpdateRoleChallengeError.unavailable }
                state = .checked
                return bytes
            } catch { state = .closed; return nil }
        }
        reply(result)
    }

    func close() { lock.withLock { state = .closed } }
}
