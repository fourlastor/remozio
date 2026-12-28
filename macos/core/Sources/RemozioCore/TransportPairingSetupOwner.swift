import Darwin
import Foundation
import Network
import RemozioProtocol
import Security

protocol TransportPairingPeer: Sendable {
    var isClosed: Bool { get async }
    var provedConnection: UUID? { get async }
    var proofPublicationDeadline: ContinuousClock.Instant? { get async }
    func retireVerifiedProof()
    func proposal() async throws -> PairingPhoneProposal
    func stage(_ transcript: PairingTranscript) async throws
    func receiveProof() async throws -> Data
    func receivePhoneProof() async throws -> PairingPhoneProof
    func sendReceipt(_ signature: Data) async throws
    func abort()
    func close() async
}
extension TransportPairingPeer {
    var provedConnection: UUID? { get async { nil } }
    var proofPublicationDeadline: ContinuousClock.Instant? { get async { nil } }
    func retireVerifiedProof() {}
    func receivePhoneProof() async throws -> PairingPhoneProof {
        let biometric = try await receiveProof()
        return try .init(biometric: biometric)
    }
}
extension PairingSetupNetworkSession: TransportPairingPeer {}
protocol TransportPairingIngress: Sendable {
    func start() throws
    func close()
    func closeAndWait() async
}
private final class NativePairingIngress: TransportPairingIngress, @unchecked Sendable {
    let listener: PairingSetupListener
    init(listener: PairingSetupListener) { self.listener = listener }
    init(identity: SecIdentity, invitation: PairingInvitation, configuration: TransportPairingControlConfiguration,
         event: @escaping @Sendable (DirectListenerEvent) -> Void,
         handler: @escaping @Sendable (any TransportPairingPeer) async throws -> Void) throws {
        listener = try .init(identity: identity, invitation: invitation,
            maximumConnections: PairingSetupListener.connectionLimit(candidates: configuration.maximumCandidates),
            handshakeTimeoutMilliseconds: configuration.timeoutMilliseconds,
            setupTimeoutMilliseconds: configuration.setupTimeoutMilliseconds, event: event, handler: { try await handler($0) })
    }
    func start() throws { try listener.start() }
    func close() { listener.close() }
    func closeAndWait() async { await listener.closeAndWait() }
}
private final class PairingIdentityHolder: @unchecked Sendable {
    let identity: SecIdentity
    init(_ identity: SecIdentity) { self.identity = identity }
}
private final class PairingControlLifetime: @unchecked Sendable {
    private let lock = NSLock()
    private var closed = false
    private var aborts: [UUID: @Sendable () -> Void] = [:]
    var active: Bool { lock.withLock { !closed } }
    func register(_ id: UUID, abort: @escaping @Sendable () -> Void) -> Bool {
        lock.withLock { guard !closed else { return false }; aborts[id] = abort; return true }
    }
    func remove(_ id: UUID) { lock.withLock { aborts[id] = nil } }
    func close() {
        let actions = lock.withLock { () -> [@Sendable () -> Void] in
            guard !closed else { return [] }; closed = true
            let values = Array(aborts.values); aborts.removeAll(); return values
        }
        for action in actions { action() }
    }
}

/// Re-pair exports for one Mac and account hold their predecessor until native I/O drains.
final class TransportRePairAdmission: @unchecked Sendable {
    private let lock = NSLock()
    private var reservations: [DeliveryRecipient: [UUID: AsyncStream<Void>.Continuation]] = [:]

    func reserve(_ predecessor: DeliveryRecipient) throws {
        try lock.withLock {
            guard reservations[predecessor] == nil else { throw TransportPairingControlError.busy }
            reservations[predecessor] = [:]
        }
    }

    func release(_ predecessor: DeliveryRecipient) {
        let waiters = lock.withLock { reservations.removeValue(forKey: predecessor) }
        if let waiters {
            for continuation in waiters.values { continuation.finish() }
        }
    }

    func waitForDrain(_ predecessor: DeliveryRecipient) async throws {
        let waiter = AsyncStream<Void>.makeStream(), id = UUID()
        let waiting = lock.withLock {
            guard reservations[predecessor] != nil else { return false }
            reservations[predecessor]?[id] = waiter.continuation
            return true
        }
        if waiting {
            defer { lock.withLock { reservations[predecessor]?[id] = nil } }
            for await _ in waiter.stream {}
        }
        try Task.checkCancellation()
    }
}

/// One signed app connection owns one temporary setup listener. No method can stage or commit Root enrollment.
public actor TransportPairingSetupOwner {
    typealias OpenProofClient = @Sendable (ApprovalTransportConfiguration, Data, @escaping @Sendable () -> Void)
        async throws -> AuthorityPairingProofClient
    typealias PrepareProofClient = @Sendable (ApprovalTransportConfiguration, Data, @escaping @Sendable () -> Void)
        async throws -> AuthorityPairingProofClient.Prepared
    /// Waits until the direct listener accepts a phone that Root registered, for at most the given milliseconds.
    typealias AwaitAcceptance = @Sendable (ChannelScope, UInt64) async -> Void
    typealias Factory = @Sendable (PairingInvitation, @escaping @Sendable (DirectListenerEvent) -> Void,
        @escaping @Sendable (any TransportPairingPeer) async throws -> Void) throws -> any TransportPairingIngress
    private final class Entry {
        let id: UUID
        let peer: any TransportPairingPeer
        let proposal: PairingPhoneProposal
        var phase = TransportPairingPhase.proposed
        var proof: PairingPhoneProof?
        init(id: UUID, peer: any TransportPairingPeer, proposal: PairingPhoneProposal) {
            self.id = id; self.peer = peer; self.proposal = proposal
        }
        var bytes: Data { var value = id.uuid; return withUnsafeBytes(of: &value) { Data($0) } }
    }
    private let configuration: TransportPairingControlConfiguration
    private let factory: Factory
    private let awaitAcceptance: AwaitAcceptance?
    private let verifyAccount: @Sendable () throws -> Void
    private let openProofClient: OpenProofClient
    private let prepareProofClient: PrepareProofClient
    private let installedIdentity: PairingIdentityHolder?
    private let installedAuthority: ApprovalTransportConfiguration?
    private var preparedProof: (id: Data, link: AuthorityPairingProofClient.Prepared)?
    private let publicationTime: @Sendable () -> ContinuousClock.Instant
    private let lifetime = PairingControlLifetime()
    private var invitation: PairingInvitation?
    private var rePair: RePairInvitation?
    private var requiresProof = false
    private var proofClient: AuthorityPairingProofClient?
    private var openingProofLink = false
    private let rePairAdmission: TransportRePairAdmission
    private var rePairReservation: DeliveryRecipient?
    private var ingress: (any TransportPairingIngress)?
    private var port: UInt16?
    var listenerLocalEndpoint: NWEndpoint? { (ingress as? NativePairingIngress)?.listener.requiredLocalEndpoint }
    private var opening: CheckedContinuation<UInt16, any Error>?
    private var openingTimer: Task<Void, Never>?
    private var entries: [UUID: Entry] = [:]
    private var readers: [UUID: Task<Void, Never>] = [:]
    private var drainTask: Task<Void, Never>?
    private var started = false
    private var closed = false
    nonisolated var supportsInstalledV2: Bool { installedAuthority != nil && installedIdentity != nil }

    private static func prepareNativeProof(_ configuration: ApprovalTransportConfiguration, _ id: Data,
                                           _ onClose: @escaping @Sendable () -> Void) async throws -> AuthorityPairingProofClient.Prepared {
        try await AuthorityPairingProofClient.prepare(configuration: configuration, rendezvousID: id, onClose: onClose)
    }

    public init(configuration: TransportPairingControlConfiguration, identity: SecIdentity) throws {
        try self.init(configuration: configuration, identity: identity, rePairAdmission: TransportRePairAdmission())
    }

    init(configuration: TransportPairingControlConfiguration, identity: SecIdentity,
         rePairAdmission: TransportRePairAdmission, installedAuthority: ApprovalTransportConfiguration? = nil,
         awaitAcceptance: AwaitAcceptance? = nil) throws {
        try DedicatedServiceAccount.requireCurrent(serviceUID: configuration.transportUID, ownerUID: configuration.ownerUID)
        self.configuration = configuration
        self.awaitAcceptance = awaitAcceptance
        self.rePairAdmission = rePairAdmission
        openProofClient = AuthorityPairingProofClient.open(configuration:windowID:onClose:)
        prepareProofClient = Self.prepareNativeProof
        publicationTime = { ContinuousClock.now }
        let holder = PairingIdentityHolder(identity), processID = getpid(), uid = configuration.transportUID
        installedIdentity = holder
        self.installedAuthority = installedAuthority
        factory = { invitation, event, handler in
            try NativePairingIngress(identity: holder.identity, invitation: invitation, configuration: configuration, event: event, handler: handler)
        }
        verifyAccount = {
            guard getpid() == processID, getuid() == uid, geteuid() == uid else { throw TransportPairingControlError.wrongAccount }
        }
    }
    // Logical ingress controls cannot prove native code signing, role accounts or TLS identity.
    init(configuration: TransportPairingControlConfiguration, rePairAdmission: TransportRePairAdmission = TransportRePairAdmission(),
         factory: @escaping Factory, verifyAccount: @escaping @Sendable () throws -> Void = {},
         openProofClient: @escaping OpenProofClient = AuthorityPairingProofClient.open(configuration:windowID:onClose:),
         installedAuthority: ApprovalTransportConfiguration? = nil, installedIdentity: SecIdentity? = nil,
         prepareProofClient: @escaping PrepareProofClient = TransportPairingSetupOwner.prepareNativeProof,
         publicationTime: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now },
         awaitAcceptance: AwaitAcceptance? = nil) {
        self.awaitAcceptance = awaitAcceptance
        self.configuration = configuration; self.factory = factory; self.verifyAccount = verifyAccount
        self.rePairAdmission = rePairAdmission; self.openProofClient = openProofClient; self.publicationTime = publicationTime
        self.installedIdentity = installedIdentity.map(PairingIdentityHolder.init)
        self.installedAuthority = installedAuthority
        self.prepareProofClient = prepareProofClient
    }
    deinit { openingTimer?.cancel(); lifetime.close() }
    public func begin(_ invitation: PairingInvitation) async throws -> UInt16 {
        guard preparedProof == nil, !openingProofLink else { throw TransportPairingControlError.busy }
        return try await begin(invitation, rePair: nil)
    }

    public func begin(rePair: RePairInvitation) async throws -> UInt16 {
        guard preparedProof == nil, !openingProofLink else { throw TransportPairingControlError.busy }
        return try await begin(rePair.invitation, rePair: rePair)
    }

    func waitForRePairDrain(_ invitation: RePairInvitation) async throws {
        try active()
        guard !started else { throw TransportPairingControlError.busy }
        let predecessor = try rePairPredecessor(invitation)
        try await rePairAdmission.waitForDrain(predecessor)
        try active()
    }

    private func rePairPredecessor(_ invitation: RePairInvitation) throws -> DeliveryRecipient {
        guard invitation.invitation.macID == configuration.macID, invitation.invitation.accountID == configuration.accountID,
              invitation.invitation.minimumEnvelopeVersion == 1 else { throw TransportPairingControlError.invalidMessage }
        return DeliveryRecipient(phoneID: invitation.predecessor.phoneID, enrollmentEpoch: invitation.predecessor.epoch)
    }

    func prepareInstalledV2(_ rendezvousID: Data) async throws {
        try active()
        guard rendezvousID.count == 16, !started, !openingProofLink, preparedProof == nil, proofClient == nil,
              let installedAuthority, installedAuthority.macID == configuration.macID,
              installedAuthority.accountID == configuration.accountID, installedAuthority.serviceUID == configuration.transportUID else {
            throw TransportPairingControlError.invalidMessage
        }
        openingProofLink = true
        defer { openingProofLink = false }
        let prepared = try await prepareProofClient(installedAuthority, rendezvousID, { [weak self] in self?.abort() })
        do {
            try active()
            preparedProof = (rendezvousID, prepared)
        } catch { prepared.close(); throw error }
    }

    func beginInstalledV2(_ window: MacPairingV2PublicWindow, rendezvousID: Data, requiresLAN: Bool = false,
                          requiresDecisionProof: Bool = false) async throws -> UInt16 {
        try active()
        guard !started, !openingProofLink, proofClient == nil, let installedIdentity,
              let preparedProof, preparedProof.id == rendezvousID else { throw TransportPairingControlError.invalidMessage }
        openingProofLink = true
        defer { self.preparedProof = nil; openingProofLink = false }
        let binding = try await preparedProof.link.finish(windowID: window.id)
        let client = binding.client
        do {
            try active()
            proofClient = client
            guard requiresLAN == (binding.lan != nil) else { throw TransportPairingControlError.invalidMessage }
            let route: PairingLANRoute?
            if let lan = binding.lan {
                route = try await PairingLANRoute.resolve(lan.scope, timeoutMilliseconds: configuration.timeoutMilliseconds)
            } else { route = nil }
            try active()
            let ingress = PairingSetupV2Ingress(windowID: window.id, lifetimeMilliseconds: window.lifetimeMilliseconds, authority: client)
            return try await beginV2(window, identity: installedIdentity.identity, ingress: ingress, lanRoute: route,
                                     lanBinding: binding.lan, requiresDecisionProof: requiresDecisionProof)
        } catch { client.close(); throw error }
    }

    // Component fixtures can supply their own proof reservation owner.
    func beginV2(_ window: MacPairingV2PublicWindow, identity: SecIdentity,
                 reserve: @escaping @Sendable (PairingSetupV2Proof) throws -> Void,
                 disconnect: @escaping @Sendable (UUID) -> Void) async throws -> UInt16 {
        let ingress = PairingSetupV2Ingress(windowID: window.id, lifetimeMilliseconds: window.lifetimeMilliseconds,
                                            reserve: reserve, disconnect: disconnect)
        return try await beginV2(window, identity: identity, ingress: ingress)
    }

    /// The prepared native path still requires a separate installed v2 activation.
    func beginV2(_ window: MacPairingV2PublicWindow, identity: SecIdentity,
                 authorityConfiguration: ApprovalTransportConfiguration) async throws -> UInt16 {
        try active()
        guard !started, !openingProofLink, proofClient == nil, configuration.macID == authorityConfiguration.macID,
              configuration.accountID == authorityConfiguration.accountID,
              configuration.transportUID == authorityConfiguration.serviceUID else { throw TransportPairingControlError.invalidMessage }
        openingProofLink = true
        defer { openingProofLink = false }
        let holder = PairingIdentityHolder(identity)
        let client = try await openProofClient(authorityConfiguration, window.id, { [weak self] in self?.abort() })
        do {
            try active()
            guard !started, proofClient == nil else { throw TransportPairingControlError.busy }
            proofClient = client
            let ingress = PairingSetupV2Ingress(windowID: window.id, lifetimeMilliseconds: window.lifetimeMilliseconds,
                                                   authority: client)
            return try await beginV2(window, identity: holder.identity, ingress: ingress)
        } catch {
            client.close()
            throw error
        }
    }

    private func beginV2(_ window: MacPairingV2PublicWindow, identity: SecIdentity,
                         ingress: PairingSetupV2Ingress, lanRoute: PairingLANRoute? = nil, lanBinding: PairingLANBinding? = nil,
                         requiresDecisionProof: Bool = false) async throws -> UInt16 {
        let holder = PairingIdentityHolder(identity)
        let rePair = window.replacement.map { RePairInvitation(invitation: window.invitation, predecessor: $0) }
        return try await begin(window.invitation, rePair: rePair, v2Factory: { [configuration] invitation, event, handler in
            let listener = try PairingSetupListener(identity: holder.identity, invitation: invitation,
                binding: lanRoute == nil ? .loopback : .localNetwork, maximumConnections: 4, handshakeTimeoutMilliseconds: 3_000,
                setupTimeoutMilliseconds: configuration.setupTimeoutMilliseconds, v2: ingress, lanRoute: lanRoute, lanBinding: lanBinding,
                requiresDecisionProof: requiresDecisionProof, event: event, handler: { try await handler($0) })
            return NativePairingIngress(listener: listener)
        })
    }

    private func begin(_ invitation: PairingInvitation, rePair: RePairInvitation?, v2Factory: Factory? = nil) async throws -> UInt16 {
        try active()
        guard !started, invitation.macID == configuration.macID, invitation.accountID == configuration.accountID,
              invitation.minimumEnvelopeVersion == 1 else { throw TransportPairingControlError.invalidMessage }
        if let rePair {
            let predecessor = try rePairPredecessor(rePair)
            try rePairAdmission.reserve(predecessor)
            rePairReservation = predecessor
        }
        started = true; self.invitation = invitation; self.rePair = rePair
        requiresProof = v2Factory != nil
        do {
            let listener = try (v2Factory ?? factory)(invitation, { [weak self] event in Task { await self?.changed(event) } },
                { [weak self] peer in guard let self else { peer.abort(); return }; try await self.accept(peer) })
            ingress = listener
            guard lifetime.register(UUID(), abort: { listener.close() }) else { throw TransportPairingControlError.closed }
            let value = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    opening = continuation
                    openingTimer = Task { [weak self, configuration] in
                        do { try await Task.sleep(for: .milliseconds(Int64(configuration.timeoutMilliseconds))) } catch { return }
                        await self?.openingExpired()
                    }
                    do { try listener.start() } catch { settleOpening(.failure(error)) }
                }
            } onCancel: { self.abort() }
            try active(); return value
        } catch { await closeAndWait(); throw error }
    }
    public func snapshot() throws -> TransportPairingSnapshot {
        try active(); guard let port else { throw TransportPairingControlError.closed }
        return try .init(port: port, candidates: entries.values.sorted { $0.bytes.lexicographicallyPrecedes($1.bytes) }.map {
            try .init(id: $0.bytes, proposal: $0.proposal, phase: $0.phase, phoneProof: $0.proof)
        })
    }
    public func stage(candidateID: Data, transcript: PairingTranscript) async throws {
        let entry = try current(candidateID)
        guard entry.phase == .proposed, let invitation else { throw TransportPairingControlError.busy }
        try entry.proposal.validate(transcript); try invitation.validateMacClaims(in: transcript)
        entry.phase = .sendingTranscript
        do {
            try await entry.peer.stage(transcript); try active(); try retained(entry)
            entry.phase = .awaitingProof
            let id = entry.id
            let reader = Task { [weak self, peer = entry.peer] in
                do { let proof = try await peer.receivePhoneProof(); await self?.received(id, proof: proof) }
                catch { await self?.finish(id) }
            }
            readers[id] = reader
            Task { [weak self] in await reader.value; await self?.readerEnded(id) }
        } catch { await finish(entry.id); throw error }
    }
    /// The app supplies only a receipt from its existing durable Root commit. This write is never repeated.
    /// The receipt tells the phone to connect, so the direct listener takes the new key first. That wait is limited:
    /// the pairing is already committed, and a slow listener must not lose the receipt.
    public func deliverReceipt(candidateID: Data, signature: Data) async throws {
        let entry = try current(candidateID)
        guard entry.phase == .proofReady, signature.count == 64 else { throw TransportPairingControlError.invalidMessage }
        entry.phase = .sendingReceipt
        do {
            if let awaitAcceptance {
                // The app waits timeoutMilliseconds for this whole call, so leave time to send the receipt.
                await awaitAcceptance(entry.proposal.phone.scope, min(2000, configuration.timeoutMilliseconds / 2))
                try active(); try retained(entry)
            }
            try await entry.peer.sendReceipt(signature); try active(); try retained(entry)
            entry.phase = .receiptSent
        } catch { await finish(entry.id); throw error }
    }
    public func cancel(candidateID: Data) async throws { let entry = try current(candidateID); await finish(entry.id) }
    public nonisolated func abort() { lifetime.close(); Task { await self.closeAndWait() } }
    /// Stop native I/O first, then await the actual proof readers and listener handlers.
    public func closeAndWait() async {
        if let drainTask { await drainTask.value; return }
        lifetime.close(); closed = true; settleOpening(.failure(TransportPairingControlError.closed))
        let listener = ingress; ingress = nil; listener?.close()
        preparedProof?.link.close(); preparedProof = nil
        proofClient?.close(); proofClient = nil
        let task = Task { await self.drain(listener) }
        drainTask = task
        await task.value
    }
    private func drain(_ listener: (any TransportPairingIngress)?) async {
        for id in Array(entries.keys) { await finish(id) }
        let tasks = Array(readers.values)
        for task in tasks { task.cancel(); await task.value }
        await listener?.closeAndWait()
        readers.removeAll(); invitation = nil; rePair = nil; port = nil
        if let predecessor = rePairReservation {
            rePairReservation = nil
            rePairAdmission.release(predecessor)
        }
    }
    private func active() throws {
        try verifyAccount(); try Task.checkCancellation()
        guard !closed, lifetime.active else { throw TransportPairingControlError.closed }
    }
    private func current(_ bytes: Data) throws -> Entry {
        try active(); guard bytes.count == 16, let entry = entries.values.first(where: { $0.bytes == bytes }) else {
            throw TransportPairingControlError.invalidMessage
        }; return entry
    }
    private func retained(_ entry: Entry) throws {
        guard entries[entry.id] === entry else { throw TransportPairingControlError.closed }
    }
    private func changed(_ event: DirectListenerEvent) {
        guard !closed, lifetime.active else { return }
        switch event {
        case .ready(let value): port = value; settleOpening(.success(value))
        case .failed, .stopped: abort()
        }
    }
    private func settleOpening(_ result: Result<UInt16, any Error>) {
        let previous = opening; opening = nil; openingTimer?.cancel(); openingTimer = nil; previous?.resume(with: result)
    }
    private func openingExpired() { settleOpening(.failure(TransportPairingControlError.timedOut)); abort() }
    private func accept(_ peer: any TransportPairingPeer) async throws {
        let provedConnection = await peer.provedConnection
        let id = provedConnection ?? UUID()
        let limit = requiresProof ? 1 : configuration.maximumCandidates
        defer { if provedConnection != nil { peer.retireVerifiedProof() } }
        do {
            try active()
            guard requiresProof == (provedConnection != nil), entries.count < limit, let invitation else {
                throw TransportPairingControlError.busy
            }
            let proposal = try await peer.proposal()
            let proofDeadline = await peer.proofPublicationDeadline
            try active()
            guard entries.count < limit, entries[id] == nil,
                  (rePair?.matches(proposal) ?? (proposal.replacement == nil)),
                  proposal.phone.scope.macID == invitation.macID, proposal.phone.scope.accountID == invitation.accountID else {
                throw TransportPairingControlError.invalidMessage
            }
            try PairingSetupNetworkSession.requirePublicationDeadline(proofDeadline, at: publicationTime())
            guard lifetime.register(id, abort: { peer.abort() }) else { throw TransportPairingControlError.closed }
            entries[id] = Entry(id: id, peer: peer, proposal: proposal)
            while let entry = entries[id], entry.phase != .receiptSent, !(await peer.isClosed) {
                try active(); try await Task.sleep(for: .milliseconds(100))
            }
        } catch {
            await finish(id); peer.abort(); await peer.close(); throw error
        }
        await finish(id)
    }
    private func received(_ id: UUID, proof: PairingPhoneProof) async {
        guard lifetime.active, let entry = entries[id], entry.phase == .awaitingProof else {
            await finish(id); return
        }
        entry.proof = proof; entry.phase = .proofReady
    }
    private func readerEnded(_ id: UUID) { readers[id] = nil }
    private func finish(_ id: UUID) async {
        guard let entry = entries.removeValue(forKey: id) else { return }
        lifetime.remove(id); entry.peer.abort(); readers[id]?.cancel()
        await entry.peer.close()
    }
}
