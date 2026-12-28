import CryptoKit
import Darwin
import Foundation
import RemozioProtocol
import Security

public enum AuthorityPairingChannelError: Error, Equatable {
    case wrongAccount, closed, busy, unsupportedVersion, invalidMessage, timedOut
    case setupDiscoveryUnavailable
}

/// Public parameters from the authenticated Root endpoint. They grant no enrollment or command authority.
public struct AuthorityPairingContext: Sendable, CustomStringConvertible {
    public let macID: Data
    public let accountID: Data
    public let authorityPublicKey: Data
    public let transportPublicKey: Data
    public let minimumEnvelopeVersion: UInt64
    public let lifetimeMilliseconds: UInt64
    public var description: String { "AuthorityPairingContext(redacted)" }
    /// Export only the pins obtained after the authenticated local Root handshake. This creates no setup attempt.
    public func invitation(label: String) throws -> PairingInvitation {
        try PairingInvitation(macID: macID, accountID: accountID, label: label,
            authorityPublicKey: authorityPublicKey, transportPublicKey: transportPublicKey,
            minimumEnvelopeVersion: minimumEnvelopeVersion)
    }
    static func decode(_ bytes: Data, macID: Data, accountID: Data) throws -> Self {
        let limits = try CBORLimits(maxBytes: 512, maxDepth: 1, maxItems: 15)
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits), Set(fields.keys) == Set(UInt64(0)...6),
              fields[0] == .unsigned(1), fields[1] == .bytes(macID), fields[2] == .bytes(accountID),
              case .bytes(let authority) = fields[3], case .bytes(let transport) = fields[4],
              case .unsigned(let minimum) = fields[5], minimum == 1,
              case .unsigned(let lifetime) = fields[6], (1...300_000).contains(lifetime),
              authority.count == 65, transport.count == 65, authority != transport,
              (try? P256.Signing.PublicKey(x963Representation: authority)) != nil,
              (try? P256.Signing.PublicKey(x963Representation: transport)) != nil,
              try DeterministicCBOR.encode(.map(fields), limits: limits) == bytes else { throw AuthorityPairingChannelError.invalidMessage }
        return Self(macID: macID, accountID: accountID, authorityPublicKey: authority, transportPublicKey: transport,
            minimumEnvelopeVersion: minimum, lifetimeMilliseconds: lifetime)
    }
}

enum AuthorityPairingCommitRejection: Error {
    case expired
}

/// The negotiated selector gives these lengths and tags their meaning.
enum AuthorityPairingCommitReply {
    static let capabilityVersion: UInt64 = 6

    case receipt(Data)
    case expired(setupID: Data, digest: Data)

    func encode() -> Data {
        switch self {
        case .receipt(let signature): Data([1]) + signature
        case .expired(let setupID, let digest): Data([2]) + setupID + digest
        }
    }

    static func decode(_ bytes: Data) throws -> Self {
        switch (bytes.first, bytes.count) {
        case (1, 65):
            return .receipt(Data(bytes.dropFirst()))
        case (2, 49):
            return .expired(setupID: Data(bytes.dropFirst().prefix(16)), digest: Data(bytes.suffix(32)))
        default:
            throw AuthorityPairingChannelError.invalidMessage
        }
    }
}

/// Values above every setup version report why Root opened no rendezvous.
enum AuthorityPairingSetupHelloReply {
    static let unavailableInterface: UInt64 = 65_536
}

struct InstalledPairingNegotiation: Sendable {
    let rendezvousID: Data
    let requiresLAN: Bool
    let requiresDecisionProof: Bool
}

enum PairingClientCall: Sendable {
    case hello, context, stage(Data, Data), commit(Data, Data, Data, Data), cancel
    case commitDual(Data, Data, PairingPhoneProof, Data)
    case commitWithResult(Data, Data, PairingPhoneProof, Data)
    case setupHello, openV2(String, PairedPhoneSelection?, rendezvousID: Data?), stageV2(Data, UUID, Data)
    case phoneManagementHello, versionedPhoneManagementHello(UInt64)
    case managePhone(PairedPhoneOperation, Data, Data)
}

enum PairingClientReply: Sendable {
    case version(UInt64), setupVersion(UInt64, Data?), bytes(Data?), cancelled(Bool), failed
}
protocol PairingClientDriver: Sendable {
    func start(closed: @escaping @Sendable () -> Void)
    func invoke(_ call: PairingClientCall, onSend: () -> Void, reply: @escaping @Sendable (PairingClientReply) -> Void)
    func close()
}
private final class NativePairingClientDriver: PairingClientDriver, @unchecked Sendable {
    private let connection: NSXPCConnection
    private let policy: XPCPeerPolicy
    init(configuration: AuthorityPresenceClientConfiguration) {
        policy = configuration.rootPolicy
        connection = NSXPCConnection(machServiceName: configuration.serviceName, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: AuthorityAppXPCProtocol.self)
        policy.configure(connection)
    }
    func start(closed: @escaping @Sendable () -> Void) {
        connection.interruptionHandler = closed; connection.invalidationHandler = closed; connection.activate()
    }
    func invoke(_ call: PairingClientCall, onSend: () -> Void, reply: @escaping @Sendable (PairingClientReply) -> Void) {
        if case .hello = call {} else {
            do { _ = try policy.verifyCredentials(connection) } catch { reply(.failed); return }
        }
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in reply(.failed) }) as? any AuthorityAppXPCProtocol else {
            reply(.failed); return
        }
        onSend()
        switch call {
        case .hello: proxy.pairingHello { [self] in checked(.version($0), reply: reply) }
        case .context: proxy.pairingContext { [self] in checked(.bytes($0), reply: reply) }
        case .stage(let proposal, let authorization):
            proxy.stagePairing(proposal, authorization: authorization) { [self] in checked(.bytes($0), reply: reply) }
        case .commit(let setup, let digest, let proof, let authorization):
            proxy.commitPairing(setup, confirmedDigest: digest, biometricProof: proof, authorization: authorization) {
                [self] in checked(.bytes($0), reply: reply)
            }
        case .commitDual(let setup, let digest, let proof, let authorization):
            guard let decision = proof.decision else { reply(.failed); return }
            proxy.commitPairingWithDecisionProof(setup, confirmedDigest: digest, biometricProof: proof.biometric,
                decisionProof: decision, authorization: authorization) { [self] in checked(.bytes($0), reply: reply) }
        case .commitWithResult(let setup, let digest, let proof, let authorization):
            proxy.commitPairingWithResult(setup, confirmedDigest: digest, biometricProof: proof.biometric,
                decisionProof: proof.decision, authorization: authorization) { [self] in checked(.bytes($0), reply: reply) }
        case .setupHello:
            proxy.pairingSetupHello(maximumVersion: 5) { [self] in checked(.setupVersion($0, $1), reply: reply) }
        case let .openV2(label, selection, rendezvousID):
            guard let rendezvousID else { reply(.failed); return }
            do {
                proxy.openInstalledPairingV2(label, rendezvousID: rendezvousID, predecessor: try selection?.encode()) {
                    [self] in checked(.bytes($0), reply: reply)
                }
            } catch { reply(.failed) }
        case let .stageV2(proposal, connectionID, authorization):
            proxy.stageInstalledPairingV2(proposal, connectionID: AuthorityPairingProofWire.bytes(connectionID), authorization: authorization) {
                [self] in checked(.bytes($0), reply: reply)
            }
        case .cancel: proxy.cancelPairing { [self] in checked(.cancelled($0), reply: reply) }
        case .phoneManagementHello: proxy.pairedPhoneHello { [self] in checked(.version($0), reply: reply) }
        case .versionedPhoneManagementHello(let maximumVersion):
            proxy.pairedPhoneHello(maximumVersion: maximumVersion) { [self] in checked(.version($0), reply: reply) }
        case .managePhone(let operation, let selection, let authorization):
            proxy.managePairedPhone(operation.rawValue, selection: selection, authorization: authorization) {
                [self] in checked(.bytes($0), reply: reply)
            }
        }
    }
    private func checked(_ value: PairingClientReply, reply: @Sendable (PairingClientReply) -> Void) {
        do { _ = try policy.verifyCredentials(connection); reply(value) } catch { reply(.failed) }
    }
    func close() { connection.invalidate() }
    deinit { connection.invalidate() }
}
private final class PairingClientLifetime: @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private var closed = false
    func close() { lock.withLock { closed = true } }
    func ifOpen(_ body: () -> Void) -> Bool { lock.withLock { guard !closed else { return false }; body(); return true } }
}

/// Authenticated local pairing client. Start before exporting administrator rights. This actor never prompts or retries a commit.
public actor AuthorityPairingChannel {
    private enum State { case new, opening, open, closed }
    private let driver: any PairingClientDriver
    private let macID: Data
    private let accountID: Data
    private let timeout: UInt64
    private let verifyAccount: @Sendable () throws -> Void
    private let onClose: @Sendable () -> Void
    private let lifetime = PairingClientLifetime()
    private var state = State.new
    private var context: AuthorityPairingContext?
    private var staged: PairingTranscript?
    private var usesCommitResult = false
    private var managesPhones = false
    private var canListExpiredRePairs = false
    private var authorizingPhoneMutation = false
    private var pending: (id: UUID, continuation: CheckedContinuation<PairingClientReply, any Error>)?
    private var timer: Task<Void, Never>?

    /// The configuration must come from verified Root-owned installation metadata.
    public init(configuration: AuthorityPresenceClientConfiguration, onClose: @escaping @Sendable () -> Void = {}) throws {
        guard getuid() == configuration.ownerUID, geteuid() == configuration.ownerUID else { throw AuthorityPairingChannelError.wrongAccount }
        let processID = getpid(), ownerUID = configuration.ownerUID
        driver = NativePairingClientDriver(configuration: configuration)
        macID = configuration.macID; accountID = configuration.accountID; timeout = configuration.timeoutMilliseconds; self.onClose = onClose
        verifyAccount = {
            guard getpid() == processID, getuid() == ownerUID, geteuid() == ownerUID else { throw AuthorityPairingChannelError.wrongAccount }
        }
    }
    // Component drivers cannot establish native Root identity, code signing or administrator consent.
    init(driver: any PairingClientDriver, macID: Data, accountID: Data, timeoutMilliseconds: UInt64 = 5000,
         verifyAccount: @escaping @Sendable () throws -> Void = {}, onClose: @escaping @Sendable () -> Void = {}) {
        self.driver = driver; self.macID = macID; self.accountID = accountID; timeout = timeoutMilliseconds
        self.verifyAccount = verifyAccount; self.onClose = onClose
    }
    deinit { timer?.cancel(); driver.close() }
    public func start() async throws -> AuthorityPairingContext {
        guard state == .new else { throw AuthorityPairingChannelError.closed }
        state = .opening
        do {
            guard case .version(1) = try await perform(.hello) else { throw AuthorityPairingChannelError.unsupportedVersion }
            let context = try AuthorityPairingContext.decode(bytes(await perform(.context)), macID: macID, accountID: accountID)
            self.context = context; state = .open; return context
        } catch { close(); throw error }
    }
    public func pairedPhones() async throws -> PairedPhoneSnapshot {
        try await requirePhoneManagement()
        return try PairedPhoneSnapshot.decode(bytes(await perform(.managePhone(.list, Data(), Data()))),
            macID: macID, accountID: accountID)
    }

    public func pairedPhonesForRePair() async throws -> PairedPhoneSnapshot {
        try await requirePhoneManagement()
        return try PairedPhoneSnapshot.decode(bytes(await perform(.managePhone(.listForRePair, Data(), Data()))),
            macID: macID, accountID: accountID, includeRePair: true)
    }

    public func pairedPhonesWithRepairNotices() async throws -> PairedPhoneSnapshot {
        try await pairedPhoneManagementSnapshot(maximumVersion: 4)
    }

    public func pairedPhonesForManagement() async throws -> PairedPhoneSnapshot {
        try await pairedPhoneManagementSnapshot(maximumVersion: 5)
    }

    private func pairedPhoneManagementSnapshot(maximumVersion: UInt64) async throws -> PairedPhoneSnapshot {
        // Root drops the commit result agreement on every phone management hello.
        usesCommitResult = false
        guard case .version(let version) = try await perform(.versionedPhoneManagementHello(maximumVersion)),
              (1...maximumVersion).contains(version) else { throw AuthorityPairingChannelError.unsupportedVersion }
        managesPhones = true
        if version < 4 { return try await pairedPhonesForRePair() }
        let includesRestrictions = version >= 5
        let operation: PairedPhoneOperation = includesRestrictions ? .listWithRePairRestrictions : .listWithRepairNotices
        return try PairedPhoneSnapshot.decode(bytes(await perform(.managePhone(operation, Data(), Data()))),
            macID: macID, accountID: accountID, includeRePair: true, includeRepairNotices: true,
            includeRePairRestrictions: includesRestrictions)
    }

    func requiresNewPairing(_ selection: PairedPhoneSelection) async throws -> Bool {
        try requireScope(selection)
        return try await pairedPhonesForManagement().phonesRequiringNewPairing.contains(selection.phone.phoneID)
    }

    public func canRePair(_ selection: PairedPhoneSelection) async throws -> Bool {
        try requireScope(selection)
        try await requirePhoneManagement()
        let value = try bytes(await perform(.managePhone(.validateRePair, selection.encode(), Data())))
        guard value == Data([0]) || value == Data([1]) else { close(); throw AuthorityPairingChannelError.invalidMessage }
        return value == Data([1])
    }

    public func gatewayRevocationStatus() async throws -> GatewayRevocationStatus {
        try await pairedPhones().gatewayRevocationStatus
    }

    /// Call after explicit confirmation. The rights live only through this single mutation.
    public func revokePhone(_ selection: PairedPhoneSelection) async throws -> PhoneRevocationStatus {
        guard managesPhones, state == .open, !authorizingPhoneMutation else { throw AuthorityPairingChannelError.closed }
        try requireScope(selection)
        return try await withPhoneAdministrator { channel, authorization in
            try await channel.revokePhone(selection, authorization: authorization)
        }
    }

    func revokePhone(_ selection: PairedPhoneSelection, authorization: Data) async throws -> PhoneRevocationStatus {
        try requireScope(selection)
        guard managesPhones, authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
            throw AuthorityPairingChannelError.invalidMessage
        }
        return try decodeStatus(bytes(await perform(.managePhone(.revoke, selection.encode(), authorization))))
    }

    /// Independently reads the exact epoch. A lost mutation response is never replayed.
    public func revocationStatus(_ selection: PairedPhoneSelection) async throws -> PhoneRevocationStatus {
        try requireScope(selection)
        try await requirePhoneManagement()
        return try decodeStatus(bytes(await perform(.managePhone(.status, selection.encode(), Data()))))
    }

    func negotiateExpiredRePairList() async throws {
        usesCommitResult = false
        guard case .version(2) = try await perform(.versionedPhoneManagementHello(2)) else {
            throw AuthorityPairingChannelError.unsupportedVersion
        }
        managesPhones = true
        canListExpiredRePairs = true
    }

    func expiredRePairs() async throws -> [ExpiredRePairRecord] {
        guard canListExpiredRePairs else { throw AuthorityPairingChannelError.unsupportedVersion }
        let reply = try await perform(.managePhone(.listExpiredRePairs, Data(), Data()))
        do {
            return try ExpiredRePairSnapshot.decode(bytes(reply), macID: macID, accountID: accountID).records
        } catch {
            close()
            throw error
        }
    }

    func discardExpiredRePair(_ record: ExpiredRePairRecord,
                              administrator: (any MacPairingAdministrator)? = nil) async throws {
        var submitted = false
        do {
            guard record.macID == macID, record.accountID == accountID else {
                throw AuthorityPairingChannelError.wrongAccount
            }
            try await requirePhoneManagement()
            try await withPhoneAdministrator(administrator) { channel, authorization in
                guard authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AuthorityPairingChannelError.invalidMessage
                }
                let reply = try await channel.perform(.managePhone(.discardExpiredRePair, record.selection, authorization),
                    onSend: { submitted = true })
                guard try channel.bytes(reply) == Data([1]) else {
                    channel.close()
                    throw AuthorityPairingChannelError.invalidMessage
                }
            }
        } catch SetupAdministratorAuthorizationError.cancelled where !submitted {
            throw SetupAdministratorAuthorizationError.cancelled
        } catch {
            throw submitted ? ExpiredRePairDiscardError.replyUnconfirmed : .notSubmitted
        }
    }

    private func withPhoneAdministrator<Value>(
        _ administrator: (any MacPairingAdministrator)? = nil,
        _ operation: (isolated AuthorityPairingChannel, Data) async throws -> Value
    ) async throws -> Value {
        guard state == .open, !authorizingPhoneMutation else { throw AuthorityPairingChannelError.closed }
        authorizingPhoneMutation = true
        defer { authorizingPhoneMutation = false }
        let administrator = administrator ?? NativePairingAdministrator()
        do {
            let authorization = try await administrator.authorization()
            try Task.checkCancellation()
            let value = try await operation(self, authorization)
            await administrator.close()
            return value
        } catch {
            await administrator.close()
            throw error
        }
    }

    func requirePhoneManagement() async throws {
        if managesPhones { return }
        usesCommitResult = false
        guard case .version(1) = try await perform(.phoneManagementHello) else {
            throw AuthorityPairingChannelError.unsupportedVersion
        }
        managesPhones = true
    }

    private func requireScope(_ selection: PairedPhoneSelection) throws {
        guard selection.macID == macID, selection.accountID == accountID else { throw AuthorityPairingChannelError.wrongAccount }
    }

    private func decodeStatus(_ data: Data) throws -> PhoneRevocationStatus {
        guard data.count == 1, let value = data.first, let status = PhoneRevocationStatus(rawValue: UInt64(value)) else {
            close()
            throw AuthorityPairingChannelError.invalidMessage
        }
        return status
    }

    /// Forward re-pair claims or adapt ordinary phone claims to the legacy local staging format.
    /// The placeholder fields never leave local XPC. Only Root's returned transcript can be confirmed or signed.
    public func stage(_ proposal: PairingPhoneProposal, authorization: Data) async throws -> PairingTranscript {
        guard state == .open, let context else { throw AuthorityPairingChannelError.closed }
        if proposal.replacement != nil {
            return try await stage(proposal, bytes: proposal.encode(), authorization: authorization)
        }
        var nonce = proposal.phone.nonce; nonce[0] ^= 1
        let mac = try ChannelOffer(role: .mac, scope: proposal.phone.scope, nonce: nonce, envelopeVersions: [1],
            requests: [], auditVersions: [])
        let local = try PairingTranscript(setupID: Data(count: 16), challenge: Data(count: 32), phone: proposal.phone, mac: mac,
            minimumEnvelopeVersion: context.minimumEnvelopeVersion,
            selectedEnvelopeVersion: CompatibilityPolicy.envelopeVersion(local: [1], peer: proposal.phone.envelopeVersions,
                trustedMinimum: context.minimumEnvelopeVersion), macAuthorityKey: context.authorityPublicKey,
            macTransportKey: context.transportPublicKey, transportKey: proposal.transportKey,
            decisionKey: proposal.decisionKey, biometricKey: proposal.biometricKey, enrollmentTag: Data(count: 32),
            replacement: nil, expectedTrustRevision: Data(count: 16), issuedAtUnixMillis: 0, expiresAtUnixMillis: 1,
            phoneName: proposal.phoneName)
        return try await stage(local, authorization: authorization)
    }
    /// Retain and show the returned transcript. The proposal's Mac-generated fields are replaced by Root.
    public func stage(_ proposal: PairingTranscript, authorization: Data) async throws -> PairingTranscript {
        guard proposal.replacement == nil else { throw AuthorityPairingChannelError.invalidMessage }
        let claims = try PairingPhoneProposal(phone: proposal.phone, transportKey: proposal.transportKey,
            decisionKey: proposal.decisionKey, biometricKey: proposal.biometricKey, phoneName: proposal.phoneName)
        return try await stage(claims, bytes: proposal.encode(), authorization: authorization)
    }

    func negotiateInstalledPairing() async throws -> InstalledPairingNegotiation? {
        let compatibility: PairingClientReply
        let commitResultVersion = AuthorityPairingCommitReply.capabilityVersion
        usesCommitResult = false
        do { compatibility = try await perform(.versionedPhoneManagementHello(commitResultVersion)) }
        catch AuthorityPairingChannelError.closed { throw AuthorityPairingChannelError.setupDiscoveryUnavailable }
        // Version 2 has no setup hello. Older Authorities can close the connection on this probe.
        switch compatibility {
        case .version(2):
            managesPhones = true
            return nil
        case .version(let maximum) where (3...commitResultVersion).contains(maximum):
            let negotiation: InstalledPairingNegotiation?
            switch try await perform(.setupHello) {
            case .setupVersion(1, nil): negotiation = nil
            case .setupVersion(AuthorityPairingSetupHelloReply.unavailableInterface, nil):
                throw TransportPairingControlError.unavailableInterface
            case .setupVersion(let version, let id?) where (2...5).contains(version) && id.count == 16:
                negotiation = InstalledPairingNegotiation(rendezvousID: id, requiresLAN: version == 3 || version == 5,
                    requiresDecisionProof: version >= 4)
            default: throw AuthorityPairingChannelError.invalidMessage
            }
            // This hello also covers phone management. A second hello before the commit would make Root
            // drop the commit result agreement, and Root would then refuse every re-pair.
            managesPhones = true
            usesCommitResult = maximum == commitResultVersion
            return negotiation
        default: throw AuthorityPairingChannelError.unsupportedVersion
        }
    }

    func openV2(label: String, predecessor: PairedPhoneSelection?, rendezvousID: Data? = nil) async throws -> PairingInvitationV2 {
        guard state == .open, staged == nil else { throw AuthorityPairingChannelError.closed }
        return try PairingInvitationV2.decode(bytes(await perform(.openV2(label, predecessor, rendezvousID: rendezvousID))))
    }

    func stageV2(_ proposal: PairingPhoneProposal, connection: UUID, authorization: Data) async throws -> PairingTranscript {
        try await stage(proposal, bytes: proposal.encode(), connection: connection, authorization: authorization)
    }

    private func stage(_ proposal: PairingPhoneProposal, bytes proposalBytes: Data, connection: UUID? = nil,
                       authorization: Data) async throws -> PairingTranscript {
        guard state == .open, let context, staged == nil else { throw AuthorityPairingChannelError.closed }
        guard proposal.phone.scope.macID == macID, proposal.phone.scope.accountID == accountID,
              authorization.count == MemoryLayout<AuthorizationExternalForm>.size else { throw AuthorityPairingChannelError.invalidMessage }
        do {
            let call = connection.map { PairingClientCall.stageV2(proposalBytes, $0, authorization) }
                ?? .stage(proposalBytes, authorization)
            let transcript = try PairingTranscript.decode(bytes(await perform(call)))
            do { try proposal.validate(transcript) } catch { throw AuthorityPairingChannelError.invalidMessage }
            guard transcript.macAuthorityKey == context.authorityPublicKey, transcript.macTransportKey == context.transportPublicKey,
                  transcript.minimumEnvelopeVersion == context.minimumEnvelopeVersion,
                  transcript.expiresAtUnixMillis - transcript.issuedAtUnixMillis == context.lifetimeMilliseconds else {
                throw AuthorityPairingChannelError.invalidMessage
            }
            staged = transcript; return transcript
        } catch AuthorityPairingChannelError.busy { throw AuthorityPairingChannelError.busy }
        catch { close(); throw error }
    }
    /// Call only after human transcript confirmation. A lost reply is ambiguous; use the phone's durable receipt recovery.
    public func commit(confirmedDigest: Data, biometricProof: Data, authorization: Data) async throws -> Data {
        try await commit(confirmedDigest: confirmedDigest, biometricProof: biometricProof, authorization: authorization, onSend: {})
    }

    func commit(confirmedDigest: Data, biometricProof: Data, authorization: Data,
                onSend: @Sendable () -> Void) async throws -> Data {
        guard biometricProof.count == 64 else { throw AuthorityPairingChannelError.invalidMessage }
        return try await commit(confirmedDigest: confirmedDigest, phoneProof: .init(biometric: biometricProof),
                                authorization: authorization, onSend: onSend)
    }

    func commit(confirmedDigest: Data, phoneProof: PairingPhoneProof, authorization: Data,
                onSend: @Sendable () -> Void) async throws -> Data {
        guard state == .open, let staged, let context else { throw AuthorityPairingChannelError.closed }
        guard confirmedDigest.count == 32, try confirmedDigest == staged.digest(),
              authorization.count == MemoryLayout<AuthorizationExternalForm>.size else { throw AuthorityPairingChannelError.invalidMessage }
        guard pending == nil else { throw AuthorityPairingChannelError.busy }
        self.staged = nil
        do {
            let useResult = usesCommitResult
            let call: PairingClientCall = if useResult {
                .commitWithResult(staged.setupID, confirmedDigest, phoneProof, authorization)
            } else if phoneProof.decision != nil {
                .commitDual(staged.setupID, confirmedDigest, phoneProof, authorization)
            } else {
                .commit(staged.setupID, confirmedDigest, phoneProof.biometric, authorization)
            }
            let response = try bytes(await perform(call, onSend: onSend))
            let receipt: Data
            if useResult {
                switch try AuthorityPairingCommitReply.decode(response) {
                case .receipt(let signature): receipt = signature
                case .expired(let setupID, let digest):
                    guard staged.replacement == nil, setupID == staged.setupID, digest == confirmedDigest else {
                        throw AuthorityPairingChannelError.invalidMessage
                    }
                    throw AuthorityPairingCommitRejection.expired
                }
            } else { receipt = response }
            guard receipt.count == 64, try staged.verify(signature: receipt, publicKey: context.authorityPublicKey, purpose: .macCommit) else {
                throw AuthorityPairingChannelError.invalidMessage
            }
            return receipt
        } catch { close(); throw error }
    }
    /// Cancels only the uncommitted setup. It does not revoke an enrollment or require a biometric.
    public func cancelStaged() async throws {
        guard case .cancelled(true) = try await perform(.cancel) else { close(); throw AuthorityPairingChannelError.invalidMessage }
        staged = nil
    }
    public nonisolated func abort() { lifetime.close(); driver.close(); Task { await self.close() } }
    public func close() { finish(.closed) }
    private func bytes(_ reply: PairingClientReply) throws -> Data {
        guard case .bytes(let value) = reply, let value, value.count <= 132_000 else { throw AuthorityPairingChannelError.invalidMessage }
        return value
    }
    private func perform(_ call: PairingClientCall, onSend: () -> Void = {}) async throws -> PairingClientReply {
        do { try verifyAccount() } catch { close(); throw error }
        try Task.checkCancellation()
        switch call {
        case .hello: guard state == .opening else { throw AuthorityPairingChannelError.closed }
        case .context: guard state == .opening else { throw AuthorityPairingChannelError.closed }
        case .setupHello, .openV2, .stageV2, .stage, .commit, .commitDual, .commitWithResult, .cancel, .phoneManagementHello, .versionedPhoneManagementHello, .managePhone:
            guard state == .open else { throw AuthorityPairingChannelError.closed }
        }
        guard pending == nil else { throw AuthorityPairingChannelError.busy }
        let lifetime = lifetime, driver = driver, id = UUID()
        let value = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                pending = (id, continuation)
                timer = Task { [weak self, timeout] in
                    do { try await Task.sleep(for: .milliseconds(timeout)) } catch { return }
                    await self?.expire(id)
                }
                if case .hello = call {
                    driver.start { [weak self] in lifetime.close(); Task { await self?.close() } }
                }
                let invoked = lifetime.ifOpen {
                    driver.invoke(call, onSend: onSend) { [weak self] value in
                        Task { await self?.complete(id, value: value) }
                    }
                }
                if !invoked { close() }
            }
        } onCancel: { [weak self] in lifetime.close(); driver.close(); Task { await self?.close() } }
        try Task.checkCancellation()
        guard state != .closed, lifetime.ifOpen({}) else { close(); throw AuthorityPairingChannelError.closed }
        return value
    }
    private func complete(_ id: UUID, value: PairingClientReply) {
        guard let previous = pending, previous.id == id else { return }
        guard lifetime.ifOpen({}) else { close(); return }
        if case .failed = value { finish(.closed); return }
        pending = nil; timer?.cancel(); timer = nil; previous.continuation.resume(returning: value)
    }
    private func expire(_ id: UUID) { if pending?.id == id { finish(.timedOut) } }
    private func finish(_ error: AuthorityPairingChannelError) {
        guard state != .closed else { return }
        state = .closed; context = nil; staged = nil; usesCommitResult = false
        lifetime.close(); timer?.cancel(); timer = nil
        let previous = pending; pending = nil; driver.close(); onClose(); previous?.continuation.resume(throwing: error)
    }
}
