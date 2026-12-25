import CryptoKit
import Foundation
import Synchronization
import XCTest
import RemozioProtocol
@testable import RemozioCore

// Software keys and logical IPC only. This fixture proves no installed service identity or Root authorization.
struct TransportPairingFixture {
    let authority = P256.Signing.PrivateKey(), macTransport = P256.Signing.PrivateKey()
    let transport = P256.Signing.PrivateKey(), decision = P256.Signing.PrivateKey(), biometric = P256.Signing.PrivateKey()
    let configuration: TransportPairingControlConfiguration
    let proposal: PairingPhoneProposal
    let transcript: PairingTranscript
    let invitation: PairingInvitation
    init(timeout: UInt64 = 5000, rePair: Bool = false) throws {
        configuration = try .init(macID: Data(repeating: 1, count: 16), accountID: Data(repeating: 2, count: 16),
            ownerUID: 501, transportUID: 20002, serviceName: "dev.remozio.fixture.pairing", teamID: "ABCDE12345",
            appIdentifier: "dev.sebastiano.remozio.macos", appHashes: [Data(repeating: 1, count: 20)],
            transportIdentifier: "dev.sebastiano.remozio.macos.transport", transportHashes: [Data(repeating: 2, count: 20)], timeoutMilliseconds: timeout)
        let scope = try ChannelScope(macID: configuration.macID, accountID: configuration.accountID,
            phoneID: Data(repeating: 3, count: 16), enrollmentEpoch: Data(repeating: 4, count: 16))
        let replacement = try rePair ? PairingReplacement(phoneID: scope.phoneID, epoch: Data(repeating: 10, count: 16)) : nil
        let phone = try ChannelOffer(role: .phone, scope: scope, nonce: Data(repeating: 5, count: 32), envelopeVersions: [1], requests: [], auditVersions: [])
        let mac = try ChannelOffer(role: .mac, scope: scope, nonce: Data(repeating: 6, count: 32), envelopeVersions: [1], requests: [], auditVersions: [])
        proposal = try .init(phone: phone, transportKey: .init(keyID: Data(repeating: 7, count: 16), publicKey: transport.publicKey.x963Representation),
            decisionKey: .init(keyID: Data(repeating: 8, count: 16), publicKey: decision.publicKey.x963Representation),
            biometricKey: .init(keyID: Data(repeating: 9, count: 16), publicKey: biometric.publicKey.x963Representation),
            replacement: replacement)
        transcript = try .init(setupID: Data(repeating: 10, count: 16), challenge: Data(repeating: 11, count: 32), phone: phone, mac: mac,
            minimumEnvelopeVersion: 1, selectedEnvelopeVersion: 1, macAuthorityKey: authority.publicKey.x963Representation,
            macTransportKey: macTransport.publicKey.x963Representation, transportKey: proposal.transportKey,
            decisionKey: proposal.decisionKey, biometricKey: proposal.biometricKey, enrollmentTag: Data(repeating: 12, count: 32),
            replacement: replacement, expectedTrustRevision: Data(repeating: 13, count: 16), issuedAtUnixMillis: 1000, expiresAtUnixMillis: 2000)
        invitation = try .init(macID: configuration.macID, accountID: configuration.accountID, label: "Fixture",
            authorityPublicKey: authority.publicKey.x963Representation, transportPublicKey: macTransport.publicKey.x963Representation, minimumEnvelopeVersion: 1)
    }
    func proof() throws -> Data { try biometric.signature(for: transcript.signingInput(purpose: .phoneBiometric)).rawRepresentation }
    func receipt() throws -> Data { try authority.signature(for: transcript.signingInput(purpose: .macCommit)).rawRepresentation }
    func transportConfiguration() throws -> ApprovalTransportConfiguration {
        try .init(macID: configuration.macID, accountID: configuration.accountID, ownerUID: configuration.ownerUID,
            serviceUID: configuration.transportUID, authorityServiceName: "dev.remozio.fixture.authority", teamID: "ABCDE12345",
            authorityIdentifier: "dev.sebastiano.remozio.macos.authority", authorityHashes: [Data(repeating: 3, count: 20)],
            identityReference: Data([1]), identityPublicKeyInfo: macTransport.publicKey.derRepresentation)
    }
}
final class PairingControlIngressFixture: TransportPairingIngress, @unchecked Sendable {
    private let lock = NSLock()
    private var event: (@Sendable (DirectListenerEvent) -> Void)?
    private var handler: (@Sendable (any TransportPairingPeer) async throws -> Void)?
    private var tasks: [Task<Void, Never>] = []
    private var closed = false
    private(set) var starts = 0
    func prepare(event: @escaping @Sendable (DirectListenerEvent) -> Void,
                 handler: @escaping @Sendable (any TransportPairingPeer) async throws -> Void) {
        lock.withLock { self.event = event; self.handler = handler }
    }
    func start() throws { lock.withLock { starts += 1 }; report(.ready(port: 4321)) }
    func report(_ value: DirectListenerEvent) { let event = lock.withLock { self.event }; event?(value) }
    func accept(_ peer: any TransportPairingPeer) {
        lock.withLock {
            guard !closed, let handler else { peer.abort(); return }
            tasks.append(Task { do { try await handler(peer) } catch {} })
        }
    }
    func close() { lock.withLock { closed = true; for task in tasks { task.cancel() } } }
    func closeAndWait() async { close(); let tasks = lock.withLock { self.tasks }; for task in tasks { await task.value } }
    func owner(_ configuration: TransportPairingControlConfiguration,
               rePairAdmission: TransportRePairAdmission = TransportRePairAdmission(),
               awaitAcceptance: TransportPairingSetupOwner.AwaitAcceptance? = nil) -> TransportPairingSetupOwner {
        .init(configuration: configuration, rePairAdmission: rePairAdmission,
            factory: { [self] _, event, handler in prepare(event: event, handler: handler); return self },
            awaitAcceptance: awaitAcceptance)
    }
}
actor PairingControlPeerFixture: TransportPairingPeer {
    private let aborted = Mutex(false)
    let value: PairingPhoneProposal
    var proof: Data?
    let holdAfterAbort: Bool
    private var waiting: CheckedContinuation<Data, any Error>?
    private var closed = false
    var receipts: [Data] = []
    var stages = 0
    var reading: Bool { waiting != nil }
    var isClosed: Bool { aborted.withLock { $0 } }
    init(_ value: PairingPhoneProposal, proof: Data? = nil, holdAfterAbort: Bool = false) {
        self.value = value; self.proof = proof; self.holdAfterAbort = holdAfterAbort
    }
    func proposal() async throws -> PairingPhoneProposal { value }
    func stage(_ transcript: PairingTranscript) async throws { stages += 1 }
    func receiveProof() async throws -> Data {
        if let proof { return proof }
        return try await withCheckedThrowingContinuation { waiting = $0 }
    }
    func sendReceipt(_ signature: Data) async throws { receipts.append(signature) }
    nonisolated func abort() { aborted.withLock { $0 = true }; Task { await self.close() } }
    func close() async {
        guard !closed else { return }; closed = true
        if !holdAfterAbort { let old = waiting; waiting = nil; old?.resume(throwing: TransportPairingControlError.closed) }
    }
    func release(_ proof: Data) { let old = waiting; waiting = nil; old?.resume(returning: proof) }
}
final class PairingControlLocalDriver: TransportPairingDriver, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private var endpoint: TransportPairingXPCEndpoint?
    private var closed: (@Sendable () -> Void)?
    var holdReceipt = false
    var holdSnapshot = false
    var helloVersion: UInt64?
    var snapshotOverride: Data?
    var calls: [String] = []
    private var lateReceipt: (@Sendable (TransportPairingReply) -> Void)?
    private var lateSnapshot: (@Sendable (TransportPairingReply) -> Void)?
    init(owner: TransportPairingSetupOwner) {
        endpoint = TransportPairingXPCEndpoint(owner: owner, verify: {}, invalidate: { [weak self] in self?.invalidated() })
    }
    func start(closed: @escaping @Sendable () -> Void) { lock.withLock { self.closed = closed } }
    func invoke(_ call: TransportPairingCall, reply: @escaping @Sendable (TransportPairingReply) -> Void) {
        lock.withLock {
            guard let endpoint else { reply(.failed); return }
            switch call {
            case .hello:
                calls.append("hello"); if let helloVersion { reply(.number(helloVersion)) } else { endpoint.setupHello { reply(.number($0)) } }
            case .waitForRePairDrain(let bytes):
                calls.append("rePairDrain")
                endpoint.waitForRePairSetupDrain(bytes) { reply(.flag($0)) }
            case .begin(let bytes): calls.append("begin"); endpoint.beginSetup(bytes) { reply(.number($0)) }
            case .v2Hello:
                calls.append("v2Hello")
                endpoint.setupV2Hello { reply(.number($0)) }
            case .prepareV2(let id):
                calls.append("prepareV2")
                endpoint.preparePairingV2(id) { reply(.flag($0)) }
            case let .beginV2(id, windowID, invitation, lifetime, requiresLAN, requiresDecisionProof):
                calls.append(requiresLAN ? "beginV2LAN" : "beginV2")
                let complete: @Sendable (UInt64) -> Void = { reply(.number($0)) }
                if requiresDecisionProof {
                    endpoint.beginDecisionProofSetup(id, windowID: windowID, invitation: invitation, lifetimeMilliseconds: lifetime,
                        requiresLAN: requiresLAN, reply: complete)
                } else if requiresLAN {
                    endpoint.beginPairingV2LAN(id, windowID: windowID, invitation: invitation, lifetimeMilliseconds: lifetime, reply: complete)
                } else {
                    endpoint.beginPairingV2(id, windowID: windowID, invitation: invitation, lifetimeMilliseconds: lifetime, reply: complete)
                }
            case .snapshot:
                calls.append("snapshot")
                if holdSnapshot { lateSnapshot = reply }
                else if let snapshotOverride { reply(.bytes(snapshotOverride)) }
                else { endpoint.setupCandidates { reply(.bytes($0)) } }
            case .stage(let id, let bytes): calls.append("stage"); endpoint.stageSetup(id, transcript: bytes) { reply(.flag($0)) }
            case .receipt(let id, let signature):
                calls.append("receipt")
                if holdReceipt { lateReceipt = reply; endpoint.deliverSetupReceipt(id, signature: signature) { _ in } }
                else { endpoint.deliverSetupReceipt(id, signature: signature) { reply(.flag($0)) } }
            case .cancel(let id): calls.append("cancel"); endpoint.cancelSetupCandidate(id) { reply(.flag($0)) }
            case .stop: calls.append("stop"); endpoint.stopSetup { reply(.flag($0)) }
            }
        }
    }
    func close() { let endpoint = lock.withLock { self.endpoint }; endpoint?.close() }
    private func invalidated() { let closed = lock.withLock { self.closed }; closed?() }
    func counts(_ name: String) -> Int { lock.withLock { calls.filter { $0 == name }.count } }
    func deliverLateSnapshot(_ bytes: Data) { let old = lock.withLock { let old = lateSnapshot; lateSnapshot = nil; return old }; old?(.bytes(bytes)) }
    func deliverLateReceipt() { let old = lock.withLock { let old = lateReceipt; lateReceipt = nil; return old }; old?(.flag(true)) }
}

final class TransportPairingControlTests: XCTestCase, @unchecked Sendable {
    func testPrepareV2RefusesTransportThatOnlySupportsV1() async throws {
        let fixture = try TransportPairingFixture(), ingress = PairingControlIngressFixture()
        let driver = PairingControlLocalDriver(owner: ingress.owner(fixture.configuration))
        let channel = TransportPairingChannel(configuration: fixture.configuration, driver: driver)
        defer { channel.abort() }
        do {
            try await channel.prepareV2(rendezvousID: Data(count: 16))
            XCTFail("A v1-only Transport accepted a v2 rendezvous")
        } catch TransportPairingControlError.unsupportedVersion {}
        XCTAssertEqual(driver.calls, ["hello", "v2Hello"])
        XCTAssertEqual(ingress.starts, 0)
    }

    private func until(_ condition: () async throws -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while !(try await condition()) {
            guard ContinuousClock.now < deadline else { throw TransportPairingControlError.timedOut }
            try await Task.sleep(for: .milliseconds(5))
        }
    }
    private func candidate(_ client: TransportPairingChannel) async throws -> TransportPairingCandidate {
        try await until { try await !client.current().candidates.isEmpty }
        let snapshot = try await client.current()
        return try XCTUnwrap(snapshot.candidates.first)
    }
    func testScopedBonjourRouteLossAfterWithdrawalFailsAndAbortsTransport() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let peer = PairingControlPeerFixture(f.proposal)
        let port = try await owner.begin(f.invitation)
        ingress.accept(peer)
        try await until { try await !owner.snapshot().candidates.isEmpty }

        let address = try XCTUnwrap(PairingLANRoute.Address(family: .ipv4, bytes: Data([192, 168, 5, 11])))
        let queue = DispatchQueue(label: "pairing-route-loss-fixture")
        let state = ScopedBonjourRouteFixture()
        let advertisement = PairingLANAdvertisement(queue: queue, register: { _, _, _, _, _, report in
            report(true)
            return { state.withdrawals.withLock { $0 += 1 } }
        })
        defer { queue.sync { advertisement.close() }; owner.abort() }
        queue.sync {
            advertisement.start(name: "R-fixture", index: 7, port: port, address: address,
                                isCurrent: { state.current.withLock { $0 } }) { event in
                if case .failed = event {
                    state.failures.withLock { $0 += 1 }
                    ingress.report(event)
                }
            }
            advertisement.withdraw()
        }
        XCTAssertEqual(state.withdrawals.withLock { $0 }, 1)
        XCTAssertEqual(state.failures.withLock { $0 }, 0)
        state.current.withLock { $0 = false }

        try await until { await peer.isClosed }
        XCTAssertEqual(state.failures.withLock { $0 }, 1)
        XCTAssertEqual(state.withdrawals.withLock { $0 }, 1)
        do { _ = try await owner.snapshot(); XCTFail("Route loss must close setup") }
        catch TransportPairingControlError.closed {}
        await owner.closeAndWait()
    }

    private final class ScopedBonjourRouteFixture: Sendable {
        let current = Mutex(true)
        let withdrawals = Mutex(0)
        let failures = Mutex(0)
    }

    func testProtectedMetadataAndStartupRoundTripPreserveExistingTransport() throws {
        let f = try TransportPairingFixture(), config = try TransportPairingControlConfiguration.decode(f.configuration.canonicalBytes)
        XCTAssertEqual(config.appPolicy.expectedUserID, 501); XCTAssertEqual(config.transportPolicy.expectedUserID, 20002)
        XCTAssertEqual(config.canonicalBytes, f.configuration.canonicalBytes)
        for port in [UInt16?.none, UInt16(4322)] {
            let value = try TransportPairingStartupConfiguration(transport: f.transportConfiguration(), control: config, relayPort: port)
            let decoded = try TransportPairingStartupConfiguration.decode(value.canonicalBytes)
            XCTAssertEqual(decoded.transport.canonicalBytes, try f.transportConfiguration().canonicalBytes)
            XCTAssertEqual(decoded.control.canonicalBytes, config.canonicalBytes); XCTAssertEqual(decoded.relayPort, port)
        }
        XCTAssertThrowsError(try TransportPairingStartupConfiguration(transport: f.transportConfiguration(), control: config, relayPort: 0))
        var fields: [UInt64: CBORValue]
        guard case .map(let parsed) = try DeterministicCBOR.decode(config.canonicalBytes, limits: .init(maxBytes: 4096, maxDepth: 2, maxItems: 128)) else { return XCTFail() }
        fields = parsed; fields[0] = .unsigned(2)
        XCTAssertThrowsError(try TransportPairingControlConfiguration.decode(DeterministicCBOR.encode(.map(fields), limits: .init(maxBytes: 4096, maxDepth: 2, maxItems: 128))))
        fields = parsed; fields[4] = fields[3]
        XCTAssertThrowsError(try TransportPairingControlConfiguration.decode(DeterministicCBOR.encode(.map(fields), limits: .init(maxBytes: 4096, maxDepth: 2, maxItems: 128))))
        fields = parsed; fields[14] = .null
        XCTAssertThrowsError(try TransportPairingControlConfiguration.decode(DeterministicCBOR.encode(.map(fields), limits: .init(maxBytes: 4096, maxDepth: 2, maxItems: 128))))
    }
    func testCandidateSnapshotsRejectContradictoryProofsAndDuplicateIDs() throws {
        let f = try TransportPairingFixture(), id = Data(repeating: 1, count: 16)
        let row = try TransportPairingCandidate(id: id, proposal: f.proposal, phase: .proposed, biometricProof: nil)
        let value = try TransportPairingSnapshot(port: 4321, candidates: [row])
        XCTAssertEqual(try TransportPairingSnapshot.decode(value.encode()).candidates.first?.id, id)
        XCTAssertThrowsError(try TransportPairingCandidate(id: id, proposal: f.proposal, phase: .proofReady, biometricProof: nil))
        XCTAssertThrowsError(try TransportPairingCandidate(id: id, proposal: f.proposal, phase: .proposed, biometricProof: f.proof()))
        XCTAssertThrowsError(try TransportPairingSnapshot(port: 4321, candidates: [row, row]))
        XCTAssertThrowsError(try TransportPairingSnapshot(port: 0, candidates: []))
        XCTAssertThrowsError(try TransportPairingSnapshot.decode(value.encode() + Data([0])))
    }
    func testSnapshotCarriesBothProofsWithoutChangingLegacyShape() throws {
        let fixture = try TransportPairingFixture()
        let id = Data(repeating: 1, count: 16)
        let biometric = try fixture.proof()
        let decision = try fixture.decision.signature(for: fixture.transcript.signingInput(purpose: .phoneDecision)).rawRepresentation
        let proof = try PairingPhoneProof(biometric: biometric, decision: decision)
        let candidate = try TransportPairingCandidate(id: id, proposal: fixture.proposal, phase: .proofReady, phoneProof: proof)
        let snapshot = try TransportPairingSnapshot(port: 4321, candidates: [candidate])
        let bytes = try snapshot.encode()
        let decoded = try TransportPairingSnapshot.decode(bytes)
        XCTAssertEqual(decoded.candidates.first?.phoneProof, proof)
        XCTAssertEqual(try decoded.encode(), bytes)
        let legacy = try TransportPairingCandidate(id: Data(repeating: 2, count: 16), proposal: fixture.proposal,
            phase: .proofReady, biometricProof: biometric)
        XCTAssertThrowsError(try TransportPairingSnapshot(port: 4321, candidates: [candidate, legacy]))
        let legacyBytes = try TransportPairingSnapshot(port: 4321, candidates: [legacy]).encode()
        XCTAssertNil(try TransportPairingSnapshot.decode(legacyBytes).candidates.first?.phoneProof?.decision)
    }
    func testLogicalAppControlTransfersOneVerifiedProofAndOneReceipt() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let driver = PairingControlLocalDriver(owner: owner), client = TransportPairingChannel(configuration: f.configuration, driver: driver)
        let port = try await client.start(invitation: f.invitation); XCTAssertEqual(port, 4321)
        let peer = PairingControlPeerFixture(f.proposal, proof: try f.proof()); ingress.accept(peer)
        let candidate = try await candidate(client)
        try await client.stage(candidateID: candidate.id, transcript: f.transcript)
        try await until { try await client.current().candidates.first?.phase == .proofReady }
        let receipt = try f.receipt(); try await client.deliverReceipt(candidateID: candidate.id, signature: receipt)
        do { try await client.deliverReceipt(candidateID: candidate.id, signature: receipt); XCTFail() } catch {}
        XCTAssertEqual(driver.counts("stage"), 1); XCTAssertEqual(driver.counts("receipt"), 1)
        let sent = await peer.receipts; XCTAssertEqual(sent, [receipt])
        await owner.closeAndWait(); await client.close()
    }
    func testReceiptWaitsUntilTheDirectListenerAcceptsTheNewPhone() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture()
        let asked = Mutex<[(ChannelScope, UInt64)]>([]), gate = AsyncStream<Void>.makeStream()
        let owner = ingress.owner(f.configuration, awaitAcceptance: { scope, limit in
            asked.withLock { $0.append((scope, limit)) }
            for await _ in gate.stream {}
        })
        let id = try await readyCandidate(f, ingress, owner), receipt = try f.receipt()
        let delivery = Task { try await owner.deliverReceipt(candidateID: id.candidate, signature: receipt) }
        try await until { asked.withLock { $0.count } == 1 }
        let early = await id.peer.receipts; XCTAssertTrue(early.isEmpty)
        let request = try XCTUnwrap(asked.withLock { $0.first })
        XCTAssertEqual(request.0, f.proposal.phone.scope)
        XCTAssertEqual(request.1, 2000)
        gate.continuation.finish(); try await delivery.value
        let sent = await id.peer.receipts; XCTAssertEqual(sent, [receipt])
        await owner.closeAndWait()
    }
    func testClosedSetupSendsNoReceiptAfterTheAcceptanceWait() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture()
        let waiting = Mutex(false), gate = AsyncStream<Void>.makeStream()
        let owner = ingress.owner(f.configuration, awaitAcceptance: { _, _ in
            waiting.withLock { $0 = true }
            for await _ in gate.stream {}
        })
        let id = try await readyCandidate(f, ingress, owner), receipt = try f.receipt()
        let delivery = Task { try await owner.deliverReceipt(candidateID: id.candidate, signature: receipt) }
        try await until { waiting.withLock { $0 } }
        await owner.closeAndWait(); gate.continuation.finish()
        do { try await delivery.value; XCTFail("Closed setup reported a sent receipt") } catch {}
        let sent = await id.peer.receipts; XCTAssertTrue(sent.isEmpty)
    }
    private func readyCandidate(_ f: TransportPairingFixture, _ ingress: PairingControlIngressFixture,
                                _ owner: TransportPairingSetupOwner) async throws -> (candidate: Data, peer: PairingControlPeerFixture) {
        _ = try await owner.begin(f.invitation)
        let peer = PairingControlPeerFixture(f.proposal, proof: try f.proof()); ingress.accept(peer)
        try await until { try await !owner.snapshot().candidates.isEmpty }
        let snapshot = try await owner.snapshot(), id = try XCTUnwrap(snapshot.candidates.first?.id)
        try await owner.stage(candidateID: id, transcript: f.transcript)
        try await until { try await owner.snapshot().candidates.first?.phase == .proofReady }
        return (id, peer)
    }
    func testRePairListenerRejectsOrdinaryAndForeignPredecessorCandidates() async throws {
        let f = try TransportPairingFixture(rePair: true)
        let predecessor = try XCTUnwrap(f.proposal.replacement)
        let ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let driver = PairingControlLocalDriver(owner: owner)
        let client = TransportPairingChannel(configuration: f.configuration, driver: driver)
        _ = try await client.start(rePair: RePairInvitation(invitation: f.invitation, predecessor: predecessor))

        let ordinary = try PairingPhoneProposal(phone: f.proposal.phone, transportKey: f.proposal.transportKey,
            decisionKey: f.proposal.decisionKey, biometricKey: f.proposal.biometricKey)
        let foreign = try PairingPhoneProposal(phone: f.proposal.phone, transportKey: f.proposal.transportKey,
            decisionKey: f.proposal.decisionKey, biometricKey: f.proposal.biometricKey,
            replacement: PairingReplacement(phoneID: predecessor.phoneID, epoch: Data(repeating: 11, count: 16)))
        for proposal in [ordinary, foreign] {
            let rejected = PairingControlPeerFixture(proposal)
            ingress.accept(rejected)
            try await until { await rejected.isClosed }
        }
        let empty = try await client.current()
        XCTAssertTrue(empty.candidates.isEmpty)
        let peer = PairingControlPeerFixture(f.proposal, proof: try f.proof())
        ingress.accept(peer)
        let selected = try await candidate(client)
        try await client.stage(candidateID: selected.id, transcript: f.transcript)
        try await until { try await client.current().candidates.first?.phase == .proofReady }
        let receipt = try f.receipt()
        try await client.deliverReceipt(candidateID: selected.id, signature: receipt)
        let sent = await peer.receipts
        XCTAssertEqual(sent, [receipt])
        try await client.stop()
    }
    func testLostReceiptReplyClosesWithoutRepeatingTheSubmission() async throws {
        let f = try TransportPairingFixture(timeout: 100), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let driver = PairingControlLocalDriver(owner: owner), client = TransportPairingChannel(configuration: f.configuration, driver: driver)
        _ = try await client.start(invitation: f.invitation)
        let peer = PairingControlPeerFixture(f.proposal, proof: try f.proof()); ingress.accept(peer)
        let candidate = try await candidate(client); try await client.stage(candidateID: candidate.id, transcript: f.transcript)
        try await until { try await client.current().candidates.first?.phase == .proofReady }
        driver.holdReceipt = true
        do { try await client.deliverReceipt(candidateID: candidate.id, signature: f.receipt()); XCTFail() } catch {}
        driver.deliverLateReceipt()
        do { try await client.deliverReceipt(candidateID: candidate.id, signature: f.receipt()); XCTFail() } catch {}
        XCTAssertEqual(driver.counts("receipt"), 1)
        let receipts = await peer.receipts; XCTAssertEqual(receipts.count, 1)
        await owner.closeAndWait()
    }
    func testUnknownControlVersionCannotStartTheNetworkListener() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let driver = PairingControlLocalDriver(owner: owner); driver.helloVersion = 2
        let client = TransportPairingChannel(configuration: f.configuration, driver: driver)
        do { _ = try await client.start(invitation: f.invitation); XCTFail() } catch {}
        XCTAssertEqual(driver.counts("begin"), 0); XCTAssertEqual(ingress.starts, 0)
        await owner.closeAndWait()
    }
    func testInvalidProofNeverReachesReceiptDelivery() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let driver = PairingControlLocalDriver(owner: owner), client = TransportPairingChannel(configuration: f.configuration, driver: driver)
        _ = try await client.start(invitation: f.invitation)
        let peer = PairingControlPeerFixture(f.proposal); ingress.accept(peer)
        let candidate = try await candidate(client); try await client.stage(candidateID: candidate.id, transcript: f.transcript)
        try await until { await peer.reading }; await peer.release(Data(count: 64))
        try await until { try await owner.snapshot().candidates.first?.phase == .proofReady }
        do { _ = try await client.current(); XCTFail() } catch {}
        XCTAssertEqual(driver.counts("receipt"), 0); await owner.closeAndWait()
    }
    func testConcurrentCloseWaitsForTheActualBlockedProofReader() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        _ = try await owner.begin(f.invitation)
        let peer = PairingControlPeerFixture(f.proposal, holdAfterAbort: true); ingress.accept(peer)
        try await until { try await !owner.snapshot().candidates.isEmpty }
        let snapshot = try await owner.snapshot()
        let id = try XCTUnwrap(snapshot.candidates.first?.id)
        try await owner.stage(candidateID: id, transcript: f.transcript); try await until { await peer.reading }
        let complete = Mutex(0)
        let first = Task { @Sendable in await owner.closeAndWait(); complete.withLock { $0 += 1 } }
        try await until { await peer.isClosed }
        let second = Task { @Sendable in await owner.closeAndWait(); complete.withLock { $0 += 1 } }
        try await Task.sleep(for: .milliseconds(40)); XCTAssertEqual(complete.withLock { $0 }, 0)
        try await peer.release(f.proof()); await first.value; await second.value
        XCTAssertEqual(complete.withLock { $0 }, 2)
        do { _ = try await owner.snapshot(); XCTFail() } catch {}
    }
    func testOrdinarySetupStartsWhileThePreviousRePairListenerDrains() async throws {
        let f = try TransportPairingFixture(rePair: true)
        let admission = TransportRePairAdmission()
        let firstIngress = PairingControlIngressFixture()
        let first = firstIngress.owner(f.configuration, rePairAdmission: admission)
        let envelope = RePairInvitation(invitation: f.invitation, predecessor: try XCTUnwrap(f.proposal.replacement))
        _ = try await first.begin(rePair: envelope)
        let oldPeer = PairingControlPeerFixture(f.proposal, holdAfterAbort: true)
        firstIngress.accept(oldPeer)
        try await until { try await !first.snapshot().candidates.isEmpty }
        let candidates = try await first.snapshot().candidates
        let candidate = try XCTUnwrap(candidates.first)
        try await first.stage(candidateID: candidate.id, transcript: f.transcript)
        try await until { await oldPeer.reading }
        defer { Task { await oldPeer.release(Data(count: 64)) } }
        first.abort()
        try await until { await oldPeer.isClosed }

        let ordinaryIngress = PairingControlIngressFixture()
        let ordinary = ordinaryIngress.owner(f.configuration, rePairAdmission: admission)
        let port = try await ordinary.begin(f.invitation)
        XCTAssertEqual(port, 4321)
        await ordinary.closeAndWait()

        let other = PairingControlIngressFixture().owner(f.configuration, rePairAdmission: admission)
        let otherPredecessor = try PairingReplacement(phoneID: envelope.predecessor.phoneID, epoch: Data(repeating: 11, count: 16))
        let otherPort = try await other.begin(rePair: RePairInvitation(invitation: f.invitation, predecessor: otherPredecessor))
        XCTAssertEqual(otherPort, 4321)
        await other.closeAndWait()

        let nextIngress = PairingControlIngressFixture()
        let next = nextIngress.owner(f.configuration, rePairAdmission: admission)
        do { _ = try await next.begin(rePair: envelope); XCTFail("Started a second listener for the same predecessor") }
        catch { XCTAssertEqual(error as? TransportPairingControlError, .busy) }

        let driver = PairingControlLocalDriver(owner: next)
        let client = TransportPairingChannel(configuration: f.configuration, driver: driver)
        let export = Task { try await client.start(rePair: envelope) }
        try await until { driver.counts("rePairDrain") == 1 }
        XCTAssertEqual(driver.counts("begin"), 0)
        await oldPeer.release(Data(count: 64))
        let secondPort = try await export.value
        XCTAssertEqual(secondPort, 4321)
        XCTAssertEqual(driver.counts("begin"), 1)
        try await client.stop()
    }

    func testRePairStopAcknowledgesOnlyAfterTheOldProofReaderDrains() async throws {
        let f = try TransportPairingFixture(rePair: true)
        let predecessor = try XCTUnwrap(f.proposal.replacement)
        let ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let driver = PairingControlLocalDriver(owner: owner)
        let client = TransportPairingChannel(configuration: f.configuration, driver: driver)
        _ = try await client.start(rePair: RePairInvitation(invitation: f.invitation, predecessor: predecessor))
        let peer = PairingControlPeerFixture(f.proposal, holdAfterAbort: true)
        ingress.accept(peer)
        let selected = try await candidate(client)
        try await client.stage(candidateID: selected.id, transcript: f.transcript)
        try await until { await peer.reading }
        let complete = Mutex(false)
        let stop = Task { @Sendable in
            try await client.stop()
            complete.withLock { $0 = true }
        }
        do {
            try await until { await peer.isClosed }
            XCTAssertFalse(complete.withLock { $0 })
        } catch {
            await peer.release(Data(count: 64))
            _ = try? await stop.value
            throw error
        }
        await peer.release(Data(count: 64))
        try await stop.value
        XCTAssertTrue(complete.withLock { $0 })
    }
    func testPeerExpiryRemovesTheCandidateAndCannotReopenTheOwner() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        _ = try await owner.begin(f.invitation)
        let peer = PairingControlPeerFixture(f.proposal); ingress.accept(peer)
        try await until { try await !owner.snapshot().candidates.isEmpty }
        peer.abort(); try await until { try await owner.snapshot().candidates.isEmpty }
        await owner.closeAndWait()
        do { _ = try await owner.begin(f.invitation); XCTFail() } catch {}
        XCTAssertEqual(ingress.starts, 1)
    }
    func testChangedProposalForAnExistingCandidateCannotReachStaging() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let driver = PairingControlLocalDriver(owner: owner), client = TransportPairingChannel(configuration: f.configuration, driver: driver)
        _ = try await client.start(invitation: f.invitation)
        let peer = PairingControlPeerFixture(f.proposal); ingress.accept(peer)
        let candidate = try await candidate(client)
        let phone = try ChannelOffer(role: .phone, scope: f.proposal.phone.scope, nonce: Data(repeating: 55, count: 32),
            envelopeVersions: [1], requests: [], auditVersions: [])
        let changed = try PairingPhoneProposal(phone: phone, transportKey: f.proposal.transportKey,
            decisionKey: f.proposal.decisionKey, biometricKey: f.proposal.biometricKey)
        driver.snapshotOverride = try TransportPairingSnapshot(port: 4321, candidates: [
            .init(id: candidate.id, proposal: changed, phase: .proposed, biometricProof: nil)]).encode()
        do { _ = try await client.current(); XCTFail() } catch {}
        XCTAssertEqual(driver.counts("stage"), 0); await owner.closeAndWait()
    }
    func testCallerCancellationSettlesAReadAndRejectsItsLateReply() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let driver = PairingControlLocalDriver(owner: owner), client = TransportPairingChannel(configuration: f.configuration, driver: driver)
        _ = try await client.start(invitation: f.invitation); driver.holdSnapshot = true
        let read = Task { try await client.current() }
        try await until { driver.counts("snapshot") == 1 }; read.cancel()
        do { _ = try await read.value; XCTFail() } catch {}
        driver.deliverLateSnapshot(try TransportPairingSnapshot(port: 4321, candidates: []).encode())
        do { _ = try await client.current(); XCTFail() } catch {}
        XCTAssertEqual(driver.counts("snapshot"), 1); await owner.closeAndWait()
    }
    func testUnderlyingByteChannelFailureReleasesAnUnstagedCandidate() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        _ = try await owner.begin(f.invitation)
        let proposal = try PairingSetupFrame.proposal(f.proposal).encode(), size = UInt32(proposal.count)
        let bytes = Data([UInt8(size >> 24), UInt8((size >> 16) & 255), UInt8((size >> 8) & 255), UInt8(size & 255)]) + proposal
        final class Driver: ByteConnectionDriver, @unchecked Sendable {
            let event = Mutex<(@Sendable (ByteConnectionEvent) -> Void)?>(nil)
            let bytes: Data
            init(_ bytes: Data) { self.bytes = bytes }
            func start(_ callback: @escaping @Sendable (ByteConnectionEvent) -> Void) { event.withLock { $0 = callback }; callback(.ready) }
            func receive(_ result: @escaping @Sendable (Data?, Bool, Bool) -> Void) { result(bytes, false, false) }
            func send(_ data: Data, result: @escaping @Sendable (Bool) -> Void) { result(false) }
            func cancel() {}
            func fail() { let callback = event.withLock { $0 }; callback?(.failed) }
        }
        let driver = Driver(bytes), channel = NetworkByteChannel(driver: driver)
        try await channel.start()
        let session = try await PairingSetupNetworkSession.acceptStarted(channel: channel, invitation: f.invitation,
            peerPoint: f.transport.publicKey.x963Representation, timeoutMilliseconds: 300000)
        ingress.accept(session)
        try await until { try await owner.snapshot().candidates.count == 1 }
        driver.fail()
        try await until { await session.isClosed }
        try await until { try await owner.snapshot().candidates.isEmpty }
        await owner.closeAndWait()
    }
    func testEndpointVerifiesTheOriginalInvocationBeforeSchedulingSetup() async throws {
        let f = try TransportPairingFixture(), ingress = PairingControlIngressFixture(), owner = ingress.owner(f.configuration)
        let checks = Mutex(0), closed = Mutex(0)
        let endpoint = TransportPairingXPCEndpoint(owner: owner, verify: { checks.withLock { $0 += 1 }; throw XPCPeerPolicyError.wrongConnection },
            invalidate: { closed.withLock { $0 += 1 } })
        let invitation = try f.invitation.encode()
        let result = await withCheckedContinuation { c in endpoint.beginSetup(invitation) { c.resume(returning: $0) } }
        XCTAssertEqual(result, 0); XCTAssertEqual(checks.withLock { $0 }, 1); XCTAssertEqual(closed.withLock { $0 }, 1)
        XCTAssertEqual(ingress.starts, 0); await endpoint.closeAndWait()
    }
}
