import CryptoKit
import Darwin
import Foundation
import RemozioProtocol
import SQLite3
import XCTest
@testable import RemozioCore

private func pushID(_ n: UInt8, _ count: Int = 16) -> Data { Data(repeating: n, count: count) }
final class PushSignCount: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    func increment() { lock.withLock { count += 1 } }
    var value: Int { lock.withLock { count } }
}

final class AuthorityPhonePushRegistrationTests: XCTestCase {
    private enum Failure: Error { case injected }
    final class Harness: @unchecked Sendable {
        let root: URL
        let key: P256.Signing.PrivateKey
        let clock = UUID()
        let db: JournalDatabase
        let writer: AuditEpochWriter
        let store: ContinuityStore
        let owner: ApprovalRequestCoordinator
        let binding: AuthorityPeerBinding
        let bindings: [AuthorityPeerBinding]
        let registration: GatewayRegistrationIdentity
        let signs = PushSignCount()
        let limits: CBORLimits
        init(configureGateway: Bool = true, enrollmentCount: Int = 1, gatewayLedgerEnabled: Bool = true, checkpointed: Bool = true,
             macID: Data = Data(repeating: 1, count: 16), accountID: Data = Data(repeating: 2, count: 16),
             gatewaySetup: (JournalTransaction, GatewayRegistrationIdentity, P256.Signing.PrivateKey, CBORLimits, UUID, AuditEpochWriter) throws -> Void = { _, _, _, _, _, _ in }) throws {
            precondition((1...8).contains(enrollmentCount))
            guard let canonical = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw Failure.injected }
            defer { free(canonical) }
            let root = URL(fileURLWithPath: String(cString: canonical)).appendingPathComponent(UUID().uuidString)
            self.root = root
            for (directory, names) in [("store", ["writer.lock", "journal.sqlite"]), ("continuity", ["writer.lock", "continuity.sqlite"])] {
                let path = root.appendingPathComponent(directory)
                try FileManager.default.createDirectory(at: path, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                for name in names {
                    let fd = Darwin.open(path.appendingPathComponent(name).path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
                    guard fd >= 0 else { throw Failure.injected }; Darwin.close(fd)
                }
            }
            key = P256.Signing.PrivateKey()
            limits = try .init(maxBytes: 4096, maxDepth: 12, maxItems: 256)
            let db = try JournalDatabase(lease: ProtectedJournalLease(anchor: root.path, relativeDirectory: "store", owner: getuid()),
                macID: macID, accountID: accountID, recordLimits: limits, descriptorLimits: limits, decisionLimits: limits,
                maximumConsumptions: 30, busyMilliseconds: 100, initialize: true,
                gatewayPolicy: gatewayLedgerEnabled ? GatewayAuthorityPolicy(payloadLimits: limits, signingLimits: limits, maximumControls: 30,
                    candidateLifetimeMillis: 1000, clockEpoch: clock) : nil)
            self.db = db
            let contract = try RequestContract(requestKind: .command, wireVersion: 1, schemaVersion: 1)
            let capabilities = ContractCapabilities(contracts: [contract: []])
            let revision = try db.write { try $0.configureApprovalAuthority(capabilities: capabilities, allowedContracts: [contract]) }
            let descriptor = try AuditEpochDescriptor.decode(DeterministicCBOR.encode(.map([
                0: .unsigned(1), 1: .bytes(macID), 2: .bytes(accountID), 3: .bytes(pushID(3)), 4: .unsigned(3),
                5: .unsigned(1), 6: .null, 7: .null, 8: .null]), limits: limits), limits: limits)
            let writer = try db.write { try $0.createEpoch(descriptor) }; self.writer = writer
            let identity = P256.Signing.PrivateKey()
            let enrollment = try StoredApprovalEnrollment(epoch: pushID(9), notificationTag: pushID(10, 32),
                identityPublicKey: identity.publicKey.x963Representation,
                approval: ApprovalEnrollment(phoneID: pushID(5), active: true, capabilities: capabilities, keys: [
                    EnrolledApprovalKey(id: pushID(6), keyClass: .biometric, publicKey: P256.Signing.PrivateKey().publicKey.x963Representation),
                    EnrolledApprovalKey(id: pushID(7), keyClass: .decision, publicKey: P256.Signing.PrivateKey().publicKey.x963Representation)]))
            var enrolled = try db.write { try $0.addApprovalEnrollment(enrollment, expectedTrustRevision: revision,
                eventID: pushID(30), receiptTimeMs: 900, writer: writer, expectedAuditHead: 0) }
            var enrolledValues = [enrollment]
            for index in 1..<enrollmentCount {
                let offset = UInt8(index * 10)
                let next = try StoredApprovalEnrollment(epoch: pushID(9 + offset), notificationTag: pushID(10 + offset, 32),
                    identityPublicKey: P256.Signing.PrivateKey().publicKey.x963Representation,
                    approval: ApprovalEnrollment(phoneID: pushID(5 + offset), active: true, capabilities: capabilities, keys: [
                        EnrolledApprovalKey(id: pushID(6 + offset), keyClass: .biometric, publicKey: P256.Signing.PrivateKey().publicKey.x963Representation),
                        EnrolledApprovalKey(id: pushID(7 + offset), keyClass: .decision, publicKey: P256.Signing.PrivateKey().publicKey.x963Representation)]))
                enrolled = try db.write { try $0.addApprovalEnrollment(next, expectedTrustRevision: enrolled,
                    eventID: pushID(30 + offset), receiptTimeMs: 900, writer: writer, expectedAuditHead: UInt64(index)) }
                enrolledValues.append(next)
            }
            let registration = try GatewayRegistrationIdentity(ownerID: pushID(40), macID: macID, accountID: accountID,
                gatewayID: pushID(41), lifecycleEpoch: pushID(42), rootPublicKey: key.publicKey.x963Representation)
            self.registration = registration
            if configureGateway {
                let setupKey = key, setupLimits = limits, setupClock = clock
                try db.write {
                    try $0.configureGatewayAuthority(registration)
                    try gatewaySetup($0, registration, setupKey, setupLimits, setupClock, writer)
                }
            }
            let bindingRevision = try db.read { try $0.approvalTrustSnapshot().revision }
            bindings = try enrolledValues.map { enrollment in
                try AuthorityPeerBinding(scope: ChannelScope(macID: macID, accountID: accountID, phoneID: enrollment.approval.phoneID, enrollmentEpoch: enrollment.epoch),
                    transportPublicKey: P256.Signing.PublicKey(x963Representation: enrollment.identityPublicKey).derRepresentation, revision: bindingRevision)
            }
            binding = bindings[0]
            let initial = try db.read { try CheckpointedJournal.checkpoint(transaction: $0, epoch: writer.epoch, generation: 1, authorityGeneration: 3) }
            let store = try ContinuityStore(lease: ProtectedContinuityLease(anchor: root.path, relativeDirectory: "continuity", owner: getuid()),
                macID: macID, accountID: accountID, initialize: initial)
            self.store = store
            if checkpointed {
            owner = try ApprovalRequestCoordinator(database: db, continuity: store, writer: writer, clockEpoch: clock,
                maximumRequests: 8, maximumRetainedBytes: 32768, requestLimits: limits, captureLimits: limits, decisionLimits: limits,
                signingLimits: limits, auditLimits: limits)
            } else {
                owner = try ApprovalRequestCoordinator(database: db, writer: writer, clockEpoch: clock,
                    maximumRequests: 8, maximumRetainedBytes: 32768, requestLimits: limits, captureLimits: limits, decisionLimits: limits,
                    signingLimits: limits, auditLimits: limits)
            }
        }
        deinit { owner.close(); try? db.close(); store.close(); try? FileManager.default.removeItem(at: root) }
        func offer(project: String = "project", token: String = "synthetic-token") throws -> PhonePushRegistrationFrame {
            try .offer(correlationID: pushID(50), offer: PhonePushTokenOffer(token: token, projectID: project, senderID: "123", packageName: "dev.sebastiano.remozio.android"))
        }
        func assertCheckpoint() throws {
            let state = try store.read(); XCTAssertNil(state.pending)
            XCTAssertEqual(state.committed, try db.read { try CheckpointedJournal.checkpoint(transaction: $0, epoch: writer.epoch,
                generation: state.committed.generation, authorityGeneration: state.committed.authorityGeneration) })
        }
        func failCheckpoint(finalize: Bool) throws {
            var connection: OpaquePointer?
            guard sqlite3_open(root.appendingPathComponent("continuity/continuity.sqlite").path, &connection) == SQLITE_OK, let connection else { throw Failure.injected }
            defer { sqlite3_close(connection) }
            let condition = finalize ? "NEW.pending IS NULL" : "NEW.pending IS NOT NULL"
            guard sqlite3_exec(connection, "CREATE TRIGGER fail_checkpoint BEFORE UPDATE ON continuity_v1 WHEN \(condition) BEGIN SELECT RAISE(ABORT,'injected'); END", nil, nil, nil) == SQLITE_OK else { throw Failure.injected }
        }
    }
    private func prepared(_ reply: PhonePushRegistrationFrame) throws -> PhonePushRegistrationMetadata {
        guard case .prepared(let id, let metadata) = reply else { throw Failure.injected }
        XCTAssertEqual(id, pushID(50)); return metadata
    }
    func testRelayRegistrationBindsTheTokenToTheInstallationRelaySenderID() throws {
        let h = try Harness()
        let endpoint = try PushRelayEndpoint("https://relay.example.com")
        try h.owner.updatePushRelay {
            _ = try $0.setEndpoint(endpoint)
            try $0.recordInfo(endpoint: endpoint, projectID: "project", packageName: "dev.sebastiano.remozio.android")
        }
        let provider = PushRelayRegistration(identity: try PushRelayBindingIdentity(ownerID: h.registration.ownerID,
            macID: h.registration.macID, accountID: h.registration.accountID, relaySenderID: pushID(77),
            lifecycleEpoch: h.registration.lifecycleEpoch))
        let metadata = try prepared(h.owner.pushRelayRegistration(h.offer(), binding: h.binding, provider: provider,
            now: .init(epoch: h.clock, milliseconds: 100), wall: 1000, validateTransport: { _ in }))
        XCTAssertEqual(metadata.relaySenderID, pushID(77), "The phone proves the installation's relay sender ID")
        XCTAssertNotEqual(metadata.relaySenderID, h.registration.gatewayID)
        XCTAssertEqual(metadata.macID, h.registration.macID)
    }

    // MARK: Relay registration security

    private func checkedRelay(_ h: Harness) throws -> PushRelayRegistration {
        let endpoint = try PushRelayEndpoint("https://relay.example.com")
        try h.owner.updatePushRelay {
            _ = try $0.setEndpoint(endpoint)
            try $0.recordInfo(endpoint: endpoint, projectID: "project", packageName: "dev.sebastiano.remozio.android")
        }
        return unchecked(h)
    }
    private func unchecked(_ h: Harness) -> PushRelayRegistration {
        PushRelayRegistration(identity: try! PushRelayBindingIdentity(ownerID: h.registration.ownerID, macID: h.registration.macID,
            accountID: h.registration.accountID, relaySenderID: pushID(77), lifecycleEpoch: h.registration.lifecycleEpoch))
    }
    private func send(_ h: Harness, _ provider: PushRelayRegistration, _ frame: PhonePushRegistrationFrame,
                      binding: AuthorityPeerBinding? = nil, wall: UInt64 = 1000,
                      validate: (JournalTransaction) throws -> Void = { _ in }) throws -> PhonePushRegistrationFrame {
        try h.owner.pushRelayRegistration(frame, binding: binding ?? h.binding, provider: provider,
            now: .init(epoch: h.clock, milliseconds: 100), wall: wall, validateTransport: validate)
    }
    private func outcome(_ reply: PhonePushRegistrationFrame) -> PhonePushRegistrationOutcome? {
        if case .outcome(_, let outcome) = reply { return outcome }; return nil
    }
    private func stored(_ h: Harness) throws -> PushRelayPhone? { try h.owner.pushRelaySnapshot().phones.first }
    private func storedCandidate(_ h: Harness) throws -> GatewayTokenCandidate {
        try GatewayTokenCandidate.decode(XCTUnwrap(stored(h)).candidate, limits: CBORLimits(maxBytes: 4096, maxDepth: 8, maxItems: 128))
    }
    private func challengeSent(_ h: Harness) throws {
        let phone = try XCTUnwrap(stored(h))
        try h.owner.updatePushRelay { _ = try $0.advance(phoneID: phone.phoneID, candidate: phone.candidate, from: .register, to: .challenge) }
    }
    private func proof(_ binding: GatewayTokenBinding) -> PhonePushRegistrationFrame {
        .proof(correlationID: pushID(51), proof: GatewayTokenProof(binding: binding))
    }

    func testRelayOfferNeedsACheckedRelayAndItsFirebaseProject() throws {
        let h = try Harness()
        XCTAssertEqual(outcome(try send(h, unchecked(h), h.offer())), .unavailable, "No token is taken before Check confirms the relay")
        let provider = try checkedRelay(h)
        XCTAssertEqual(outcome(try send(h, provider, h.offer(project: "other-project"))), .incompatible)
        let long = try PhonePushRegistrationFrame.offer(correlationID: pushID(50), offer: PhonePushTokenOffer(
            token: String(repeating: "t", count: PushRelayFields.maximumTokenBytes + 1), projectID: "project", senderID: "123",
            packageName: "dev.sebastiano.remozio.android"))
        XCTAssertEqual(outcome(try send(h, provider, long)), .incompatible)
        XCTAssertNil(try stored(h), "A refused offer stores no token")
        try h.assertCheckpoint()
    }

    func testStaleBindingForeignScopeAndRejectedTransportStoreNothing() throws {
        let h = try Harness(), provider = try checkedRelay(h)
        let stale = try AuthorityPeerBinding(scope: h.binding.scope, transportPublicKey: h.binding.transportPublicKey, revision: UUID())
        XCTAssertThrowsError(try send(h, provider, h.offer(), binding: stale), "A binding from an older trust revision is refused")
        let scope = h.binding.scope
        let foreign = try AuthorityPeerBinding(scope: ChannelScope(macID: pushID(99), accountID: scope.accountID, phoneID: scope.phoneID,
            enrollmentEpoch: scope.enrollmentEpoch), transportPublicKey: h.binding.transportPublicKey, revision: h.binding.revision)
        XCTAssertThrowsError(try send(h, provider, h.offer(), binding: foreign), "A binding for another Mac is refused")
        XCTAssertThrowsError(try send(h, provider, h.offer(), validate: { _ in throw Failure.injected }),
            "A Transport that fails validation cannot store a token")
        XCTAssertNil(try stored(h))
        try h.assertCheckpoint()
    }

    func testProofMustMatchTheStoredCandidateBeforeItExpires() throws {
        let h = try Harness(enrollmentCount: 2), provider = try checkedRelay(h)
        _ = try prepared(send(h, provider, h.offer()))
        let candidate = try storedCandidate(h), good = candidate.binding
        XCTAssertThrowsError(try send(h, provider, proof(good)), "No proof is taken before the relay sent the challenge")
        try challengeSent(h)
        let forged = try GatewayTokenBinding(ownerID: good.ownerID, macID: good.macID, accountID: good.accountID,
            relaySenderID: good.relaySenderID, lifecycleEpoch: good.lifecycleEpoch, phoneID: good.phoneID,
            enrollmentEpoch: good.enrollmentEpoch, candidateID: good.candidateID, tokenDigest: good.tokenDigest,
            challenge: Data(repeating: 0, count: 32), enrollmentTag: good.enrollmentTag)
        XCTAssertThrowsError(try send(h, provider, proof(forged)), "A proof without the delivered challenge is refused")
        XCTAssertThrowsError(try send(h, provider, proof(good), binding: h.bindings[1]), "Another phone cannot prove this candidate")
        XCTAssertThrowsError(try send(h, provider, proof(good), wall: candidate.expiresAtUnixMillis), "An expired candidate is refused")
        XCTAssertEqual(try stored(h)?.state, .challenge)
        XCTAssertEqual(outcome(try send(h, provider, proof(good))), .proofCommitted)
        XCTAssertEqual(try stored(h)?.state, .active)
        XCTAssertThrowsError(try send(h, provider, proof(good)), "A replayed proof does not activate the phone again")
        XCTAssertEqual(try stored(h)?.state, .active)
        try h.assertCheckpoint()
    }

    /// The phone keeps the last revision that it proved, and refuses a different candidate that is not newer.
    func testEveryNewCandidateHasAHigherRevisionThanTheLastOne() throws {
        let h = try Harness(), provider = try checkedRelay(h)
        let first = try prepared(send(h, provider, h.offer(), wall: 2000)).revision
        XCTAssertGreaterThan(first, 1, "Phones already hold revision 1 from earlier builds")
        let changed = try prepared(send(h, provider, h.offer(token: "changed-token"), wall: 1500)).revision
        XCTAssertGreaterThan(changed, first, "The clock moved back after the first offer")
        let row = try XCTUnwrap(stored(h))
        try h.owner.updatePushRelay { try $0.forget(phoneID: row.phoneID, candidate: row.candidate) }
        let again = try prepared(send(h, provider, h.offer(token: "changed-token"), wall: 3000)).revision
        XCTAssertGreaterThan(again, changed, "The Mac no longer has the earlier candidate")
    }

    func testCheckpointFailureWithholdsTheProofOutcome() throws {
        let h = try Harness(), provider = try checkedRelay(h)
        _ = try prepared(send(h, provider, h.offer()))
        try challengeSent(h)
        let good = try storedCandidate(h).binding
        try h.failCheckpoint(finalize: false)
        XCTAssertThrowsError(try send(h, provider, proof(good)), "No outcome is returned when the checkpoint fails")
        XCTAssertThrowsError(try stored(h), "A failed checkpoint retires the owner")
        let state = try h.db.read { try $0.withPushRelay { try $0?.phone(pushID(5)) }?.state }
        XCTAssertEqual(state, .challenge, "The phone does not become a wake target without a checkpoint")
    }
}
