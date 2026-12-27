import CryptoKit
import Darwin
import Foundation
import RemozioProtocol
import SQLite3
import XCTest
@testable import RemozioCore

final class GatewayDatabaseTests: XCTestCase {
    private let key = P256.Signing.PrivateKey()
    private let epoch = UUID()
    private let token = "synthetic-token"
    private var limits: CBORLimits { get throws { try CBORLimits(maxBytes: 2048, maxDepth: 8, maxItems: 128) } }
    private func id(_ n: UInt8, _ count: Int = 16) -> Data { Data(repeating: n, count: count) }
    private func identity(owner: UInt8 = 1) throws -> GatewayRegistrationIdentity {
        try GatewayRegistrationIdentity(ownerID: id(owner), macID: id(2), accountID: id(3), gatewayID: id(4),
            lifecycleEpoch: id(5), rootPublicKey: key.publicKey.x963Representation)
    }
    private func trust(head: UInt64, phone: UInt8 = 6, active: Bool = true, phoneEpoch: UInt8 = 7, snapshot: UUID = UUID()) throws -> GatewayCandidateTrust {
        try GatewayCandidateTrust(ownerID: id(1), macID: id(2), accountID: id(3), gatewayID: id(4), lifecycleEpoch: id(5),
            rootPublicKey: key.publicKey.x963Representation, active: true, revision: snapshot, appliedControlRevision: head,
            enrollment: GatewayPhoneEnrollment(phoneID: id(phone), epoch: id(phoneEpoch), tag: id(phone, 32), active: active))
    }
    private func candidate(_ n: UInt8 = 1, revision: UInt64 = 1, phone: UInt8 = 6, operation: UInt8? = nil,
                           issued: UInt64 = 1000, expires: UInt64 = 2000, challenge: UInt8? = nil, phoneEpoch: UInt8 = 7) throws -> GatewayTokenCandidate {
        try GatewayTokenCandidate(binding: GatewayTokenBinding(ownerID: id(1), macID: id(2), accountID: id(3), relaySenderID: id(4),
            lifecycleEpoch: id(5), phoneID: id(phone), enrollmentEpoch: id(phoneEpoch), candidateID: id(n),
            tokenDigest: Data(SHA256.hash(data: Data(token.utf8))), challenge: id(challenge ?? n, 32), enrollmentTag: id(phone, 32)),
            revision: revision, operationID: id(operation ?? n), issuedAtUnixMillis: issued, expiresAtUnixMillis: expires)
    }
    private func admit(_ db: GatewayDatabase, _ candidate: GatewayTokenCandidate? = nil, head: UInt64 = 0,
                       wall: UInt64 = 1000, monotonic: UInt64 = 100, clock: UUID? = nil, signature: Data? = nil,
                       active: Bool = true) throws -> GatewayCandidateAdmission {
        let candidate = try candidate ?? self.candidate(), payload = try candidate.encode(limits: limits)
        let input = try GatewayTokenCandidateSigningInput.make(wireVersion: 1, canonicalPayload: payload, payloadLimits: limits, inputLimits: limits)
        return try db.admitCandidate(canonicalPayload: payload, signature: signature ?? key.signature(for: input).rawRepresentation,
            wireVersion: 1, registrationToken: token, trust: trust(head: head, phone: candidate.binding.phoneID.first!, active: active, phoneEpoch: candidate.binding.enrollmentEpoch.first!),
            nowUnixMillis: wall, now: AuthorityMoment(epoch: clock ?? epoch, milliseconds: monotonic))
    }
    private func open(_ fixture: Fixture, initialize: Bool = false, owner: UInt8 = 1, maximum: Int = 10, pending: Int = 2,
                      lifetime: UInt64 = 1000, busy: UInt32 = 100, registration: GatewayRegistrationIdentity? = nil, migrate: Bool = false, probePolicy: GatewayProbePolicy? = nil, health: Bool = false,
                      reportTombstoneCapacityRefusal: ((String) -> Void)? = nil) throws -> GatewayDatabase {
        try GatewayDatabase(lease: fixture.lease(), identity: registration ?? identity(owner: owner), payloadLimits: limits, signingLimits: limits,
            maximumOperations: maximum, maximumPendingPerEnrollment: pending, maximumLifetimeMillis: lifetime,
            clockEpoch: epoch, busyMilliseconds: busy, initialize: initialize, migrateLegacyStore: migrate, probePolicy: probePolicy,
            readOnlyForUpdateHealth: health, reportTombstoneCapacityRefusal: reportTombstoneCapacityRefusal)
    }
    private func fails(_ expected: GatewayDatabaseError, _ action: () throws -> Any, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try action(), file: file, line: line) { XCTAssertEqual($0 as? GatewayDatabaseError, expected, file: file, line: line) }
    }

    func testOpenRejectsUnsupportedSchemaObjectsWithoutChangingTheStore() throws {
        let unsupportedObjects = [
            "CREATE TRIGGER fixture_trigger BEFORE UPDATE ON gateway_identity_v1 BEGIN SELECT 1; END",
            "CREATE VIEW fixture_view AS SELECT 1 AS value",
            "CREATE VIRTUAL TABLE fixture_search USING fts5(value)",
        ]
        for sql in unsupportedObjects {
            let fixture = try Fixture()
            let db = try open(fixture, initialize: true)
            _ = try admit(db)
            try db.close()
            try fixture.sql(sql)
            let file = URL(fileURLWithPath: fixture.path)
            let before = try Data(contentsOf: file)
            for health in [false, true] {
                XCTAssertThrowsError(try open(fixture, health: health), sql) {
                    XCTAssertEqual($0 as? GatewayDatabaseError, .incompatibleStore, sql)
                }
                XCTAssertEqual(try Data(contentsOf: file), before, sql)
                let lease = try fixture.lease()
                lease.close()
            }
        }
    }

    func testOpenAllowsAdditionalOrdinaryTablesAndIndexes() throws {
        let fixture = try Fixture()
        try open(fixture, initialize: true).close()
        try fixture.sql("CREATE TABLE fixture_auxiliary(value INTEGER)")
        try fixture.sql("CREATE INDEX fixture_auxiliary_value ON fixture_auxiliary(value)")
        let reopened = try open(fixture)
        defer { try? reopened.close() }
        XCTAssertEqual(try reopened.head(), 0)
    }

    func testCommittedReceiptHeadAndHistoricalRetrySurviveReopenWithoutPendingToken() throws {
        let fixture = try Fixture()
        XCTAssertThrowsError(try open(fixture))
        let db = try open(fixture, initialize: true), result = try admit(db)
        XCTAssertTrue(result.inserted); XCTAssertEqual(try db.head(), 1)
        XCTAssertEqual(try db.receipt(operationID: id(1))?.canonicalPayload, result.receipt.canonicalPayload)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 1)
        let retry = try admit(db, head: 1, wall: 99999, monotonic: 200)
        XCTAssertFalse(retry.inserted); XCTAssertEqual(retry.receipt.signature, result.receipt.signature)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1"), 1)
        try db.close()
        let reopened = try open(fixture)
        XCTAssertEqual(try reopened.head(), 1)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        XCTAssertFalse(try admit(reopened, head: 1, wall: 99999, monotonic: 0).inserted)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        XCTAssertEqual(String(reflecting: result.receipt), "GatewayCandidateReceipt(redacted)")
    }

    func testHeadEvidenceTracksAllControlKindsWithoutChangingState() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        let empty = try db.headEvidence()
        XCTAssertEqual(empty.revision, 0); XCTAssertNil(empty.receipt)
        XCTAssertEqual(empty.registration, try identity())
        let candidate = try candidate(), admission = try admit(db, candidate)
        let proposed = try db.headEvidence()
        guard case .candidate(let stored) = proposed.receipt else { return XCTFail("Expected candidate evidence") }
        XCTAssertEqual(proposed.revision, 1)
        XCTAssertEqual(stored.canonicalPayload, admission.receipt.canonicalPayload)
        XCTAssertEqual(stored.signature, admission.receipt.signature)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 1)
        let applied = try activate(db, activation(candidate), head: 1)
        let active = try db.headEvidence()
        guard case .recipient(let receipt) = active.receipt else { return XCTFail("Expected recipient evidence") }
        XCTAssertEqual(receipt.kind, .activation); XCTAssertEqual(active.revision, 2)
        XCTAssertEqual(receipt.signature, applied.receipt.signature)
        let removed = try revoke(db), revoked = try db.headEvidence()
        guard case .recipient(let tombstone) = revoked.receipt else { return XCTFail("Expected revocation evidence") }
        XCTAssertEqual(tombstone.kind, .phoneRevocation); XCTAssertEqual(revoked.revision, 3)
        XCTAssertEqual(revoked.receipt?.canonicalPayload, removed.receipt.canonicalPayload)
        XCTAssertEqual(revoked.receipt?.signature, removed.receipt.signature)
        XCTAssertEqual(revoked.receipt?.operationID, id(60))
        XCTAssertEqual(revoked.receipt?.revision, 3)
        XCTAssertEqual(String(reflecting: revoked), "GatewayHeadEvidence(redacted)")
        XCTAssertEqual(String(reflecting: try XCTUnwrap(revoked.receipt)), "GatewayControlReceipt(redacted)")
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_mappings_v2"), 0)
        try db.close()
        let reopened = try open(fixture), restored = try reopened.headEvidence()
        XCTAssertEqual(restored.revision, revoked.revision)
        XCTAssertEqual(restored.receipt?.signature, revoked.receipt?.signature)
        XCTAssertTrue(try reopened.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
    }

    func testHeadEvidencePreservesUnsignedSkippedRevisionsAndExpiredReceipts() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        let result = try admit(db, candidate(revision: .max))
        try db.expireCandidates(now: AuthorityMoment(epoch: epoch, milliseconds: 2000))
        let evidence = try db.headEvidence()
        XCTAssertEqual(evidence.revision, UInt64.max)
        XCTAssertEqual(evidence.receipt?.signature, result.receipt.signature)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        try db.close()
        let reopened = try open(fixture)
        XCTAssertEqual(try reopened.headEvidence().receipt?.canonicalPayload, result.receipt.canonicalPayload)
    }

    func testHeadEvidenceRejectsMissingMismatchedOrForgedLatestReceipt() throws {
        for sql in [
            "DELETE FROM gateway_candidates_v1",
            "UPDATE gateway_identity_v1 SET head=x'0000000000000000'",
            "UPDATE gateway_identity_v1 SET head=x'0000000000000002'",
            "UPDATE gateway_candidates_v1 SET signature=zeroblob(64)",
            "UPDATE gateway_candidates_v1 SET revision=x'0000000000000002'",
            "UPDATE gateway_candidates_v1 SET phone=zeroblob(16)"
        ] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true)
            _ = try admit(db); try fixture.sql(sql)
            fails(.corruptData) { try db.headEvidence() }
            fails(.unavailable) { try db.headEvidence() }
        }
        for sql in [
            "UPDATE gateway_recipients_v2 SET signature=zeroblob(64)",
            "UPDATE gateway_candidates_v1 SET revision=x'0000000000000002'",
            "UPDATE gateway_recipients_v2 SET operation=(SELECT operation FROM gateway_candidates_v1)"
        ] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
            _ = try admit(db, candidate); _ = try activate(db, activation(candidate), head: 1)
            try fixture.sql(sql)
            fails(.corruptData) { try db.headEvidence() }
            fails(.unavailable) { try db.head() }
        }
    }

    func testHeadEvidenceDoesNotAdvanceAfterFailedRecipientCommit() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
        _ = try admit(db, candidate)
        let before = try db.headEvidence()
        try fixture.sql("CREATE TRIGGER reject_head BEFORE UPDATE OF head ON gateway_identity_v1 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        XCTAssertThrowsError(try activate(db, activation(candidate), head: 1))
        let after = try db.headEvidence()
        XCTAssertEqual(after.revision, before.revision)
        XCTAssertEqual(after.receipt?.canonicalPayload, before.receipt?.canonicalPayload)
        XCTAssertEqual(after.receipt?.signature, before.receipt?.signature)
        try db.close()
        fails(.closed) { try db.headEvidence() }
    }

    func testOperationCandidateAndChallengeConflictsNeverAdvanceHead() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try admit(db)
        fails(.operationConflict) { try admit(db, candidate(2, revision: 2, operation: 1), head: 1) }
        fails(.operationConflict) { try admit(db, candidate(1, revision: 2, operation: 2, challenge: 2), head: 1) }
        fails(.operationConflict) { try admit(db, candidate(3, revision: 2, challenge: 1), head: 1) }
        XCTAssertEqual(try db.head(), 1)
        XCTAssertNil(try db.receipt(operationID: id(2)))
        XCTAssertTrue(try admit(db, candidate(2, revision: 2), head: 1).inserted)
    }

    func testCurrentTrustHeadAndSignatureAreRequiredEvenForDuplicates() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        fails(.headMismatch) { try admit(db, head: 1) }
        XCTAssertThrowsError(try admit(db, signature: Data(repeating: 0, count: 64)))
        XCTAssertThrowsError(try admit(db, active: false))
        XCTAssertThrowsError(try admit(db, wall: 2000))
        XCTAssertEqual(try db.head(), 0)
        _ = try admit(db)
        XCTAssertThrowsError(try admit(db, head: 1, signature: Data(repeating: 0, count: 64)))
        XCTAssertThrowsError(try admit(db, head: 1, active: false))
        fails(.headMismatch) { try admit(db, head: 0) }
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1"), 1)
    }

    func testExpiryClearsLogicalTokenWithoutRestoringItOnRetry() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true, pending: 1)
        _ = try admit(db)
        try db.expireCandidates(now: AuthorityMoment(epoch: epoch, milliseconds: 1099))
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 1)
        try db.expireCandidates(now: AuthorityMoment(epoch: epoch, milliseconds: 1100))
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        XCTAssertFalse(try admit(db, head: 1, wall: 2000, monotonic: 1100).inserted)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        XCTAssertTrue(try admit(db, candidate(2, revision: 2, issued: 2000, expires: 3000), head: 1, wall: 2000, monotonic: 1100).inserted)
        XCTAssertEqual(try db.head(), 2)
    }

    func testPerEnrollmentPendingQuotaAndTotalReceiptBound() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true, maximum: 3, pending: 1)
        _ = try admit(db)
        fails(.capacityExceeded) { try admit(db, candidate(2, revision: 2), head: 1) }
        XCTAssertEqual(try db.head(), 1)
        _ = try admit(db, candidate(2, revision: 2, phone: 9), head: 1)
        try db.expireCandidates(now: AuthorityMoment(epoch: epoch, milliseconds: 1100))
        _ = try admit(db, candidate(3, revision: 3, issued: 2000, expires: 3000), head: 2, wall: 2000, monotonic: 1100)
        fails(.capacityExceeded) { try admit(db, candidate(4, revision: 4, phone: 9, issued: 2000, expires: 3000), head: 3, wall: 2000, monotonic: 1100) }
        XCTAssertEqual(try db.head(), 3)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1"), 3)
        XCTAssertFalse(try admit(db, head: 3, wall: 2000, monotonic: 1100).inserted)
    }

    func testFailedHeadWriteRollsBackCandidateAndQuotaTogether() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true, pending: 1)
        try fixture.sql("CREATE TRIGGER reject_head BEFORE UPDATE OF head ON gateway_identity_v1 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        XCTAssertThrowsError(try admit(db))
        XCTAssertEqual(try db.head(), 0); XCTAssertNil(try db.receipt(operationID: id(1)))
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1"), 0)
        try fixture.sql("DROP TRIGGER reject_head")
        XCTAssertTrue(try admit(db).inserted)
    }

    func testUnsignedRevisionPersistsWithoutSignedNarrowing() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try admit(db, candidate(revision: .max))
        XCTAssertEqual(try db.head(), .max)
        XCTAssertEqual(try db.receipt(operationID: id(1))?.candidate.revision, .max)
        XCTAssertThrowsError(try admit(db, candidate(2, revision: .max), head: .max))
        try db.close()
        let reopened = try open(fixture)
        XCTAssertEqual(try reopened.head(), .max)
        XCTAssertFalse(try admit(reopened, candidate(revision: .max), head: .max).inserted)
    }

    func testScopeVersionAndReinitializationFailuresDoNotReplaceStore() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try admit(db); try db.close()
        fails(.wrongScope) { try open(fixture, owner: 42) }
        fails(.incompatibleStore) { try open(fixture, initialize: true) }
        try fixture.sql("PRAGMA user_version=99")
        fails(.incompatibleStore) { try open(fixture) }
        try fixture.sql("PRAGMA user_version=4")
        let reopened = try open(fixture)
        XCTAssertEqual(try reopened.head(), 1); try reopened.close()
        try fixture.sql("DROP TABLE gateway_candidates_v1")
        XCTAssertThrowsError(try open(fixture))
        XCTAssertThrowsError(try open(fixture, initialize: true))
    }

    func testEveryRegistrationFieldAndPinnedKeyRemainBoundToTheFile() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        try db.close()
        let fields = [id(1), id(2), id(3), id(4), id(5), key.publicKey.x963Representation]
        func identity(_ f: [Data]) throws -> GatewayRegistrationIdentity {
            try GatewayRegistrationIdentity(ownerID: f[0], macID: f[1], accountID: f[2], gatewayID: f[3], lifecycleEpoch: f[4], rootPublicKey: f[5])
        }
        for i in fields.indices {
            var changed = fields
            if i == 5 { changed[i] = P256.Signing.PrivateKey().publicKey.x963Representation }
            else { changed[i][0] ^= 1 }
            fails(.wrongScope) { try open(fixture, registration: identity(changed)) }
            changed[i] = Data()
            fails(.invalidConfiguration) { try identity(changed) }
        }
        let reopened = try open(fixture)
        XCTAssertEqual(try reopened.head(), 0)
    }

    func testCorruptSignedReceiptRetiresOwner() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try admit(db)
        try fixture.sql("UPDATE gateway_candidates_v1 SET signature=zeroblob(64)")
        fails(.corruptData) { try db.receipt(operationID: id(1)) }
        fails(.unavailable) { try db.head() }
    }

    func testClockChangesRetireOwnerAndRestartDoesNotRenewOldCandidates() throws {
        for changed in [AuthorityMoment(epoch: UUID(), milliseconds: 200), AuthorityMoment(epoch: epoch, milliseconds: 99)] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true)
            _ = try admit(db)
            fails(.invalidClock) { try db.expireCandidates(now: changed) }
            fails(.unavailable) { try db.head() }
            try db.close()
            let reopened = try open(fixture)
            XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
            XCTAssertTrue(try admit(reopened, candidate(2, revision: 2), head: 1, monotonic: 0).inserted)
        }
    }

    func testReplacementRetiresOwnerAndCloseReleasesLease() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        XCTAssertEqual(rename(fixture.path, fixture.path + ".old"), 0)
        try Fixture.file(fixture.path)
        XCTAssertThrowsError(try db.head())
        fails(.unavailable) { try db.head() }
        try db.close(); try db.close()
        fails(.closed) { try db.head() }
        try FileManager.default.removeItem(atPath: fixture.path)
        XCTAssertEqual(rename(fixture.path + ".old", fixture.path), 0)
        let reopened = try open(fixture)
        XCTAssertEqual(try reopened.head(), 0)
    }

    func testConfigurationAndMalformedFileFailuresReleaseLeaseWithoutReset() throws {
        let fixture = try Fixture()
        fails(.invalidConfiguration) { try open(fixture, initialize: true, maximum: 0) }
        fails(.invalidConfiguration) { try open(fixture, initialize: true, pending: 11) }
        fails(.invalidConfiguration) { try open(fixture, initialize: true, lifetime: 0) }
        fails(.invalidConfiguration) { try open(fixture, initialize: true, busy: 60001) }
        let malformed = Data("not a database".utf8)
        try malformed.write(to: URL(fileURLWithPath: fixture.path)); XCTAssertEqual(chmod(fixture.path, 0o600), 0)
        XCTAssertThrowsError(try open(fixture, initialize: true))
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: fixture.path)), malformed)
        let lease = try fixture.lease(); lease.close()
    }

    private func activation(_ candidate: GatewayTokenCandidate, revision: UInt64 = 2, operation: UInt8 = 50,
                            issued: UInt64 = 1000, expires: UInt64 = 2000) throws -> GatewayMappingActivation {
        try GatewayMappingActivation(binding: candidate.binding, revision: revision, operationID: id(operation),
            issuedAtUnixMillis: issued, expiresAtUnixMillis: expires)
    }
    private func revoke(_ db: GatewayDatabase, revision: UInt64 = 3, head: UInt64 = 2, operation: UInt8 = 60,
                        phone: UInt8 = 6, phoneEpoch: UInt8 = 7, active: Bool = false,
                        wall: UInt64 = 1000, monotonic: UInt64 = 100) throws -> GatewayRecipientApplication {
        let control = try GatewayPhoneRevocation(binding: GatewayPhoneEpochBinding(ownerID: id(1), macID: id(2), accountID: id(3),
            gatewayID: id(4), lifecycleEpoch: id(5), phoneID: id(phone), enrollmentEpoch: id(phoneEpoch)),
            revision: revision, operationID: id(operation), issuedAtUnixMillis: 1000, expiresAtUnixMillis: 2000)
        return try apply(db, payload: control.encode(limits: limits), kind: .phoneRevocation, head: head,
            phone: phone, phoneEpoch: phoneEpoch, active: active, wall: wall, monotonic: monotonic)
    }
    private func activate(_ db: GatewayDatabase, _ activation: GatewayMappingActivation, head: UInt64,
                          active: Bool = true, wall: UInt64 = 1000, monotonic: UInt64 = 100) throws -> GatewayRecipientApplication {
        try apply(db, payload: activation.encode(limits: limits), kind: .activation, head: head,
            phone: activation.binding.phoneID.first!, phoneEpoch: activation.binding.enrollmentEpoch.first!, active: active, wall: wall, monotonic: monotonic)
    }
    private func apply(_ db: GatewayDatabase, payload: Data, kind: GatewayRecipientKind, head: UInt64,
                       phone: UInt8 = 6, phoneEpoch: UInt8 = 7, active: Bool = true,
                       wall: UInt64 = 1000, monotonic: UInt64 = 100, signature: Data? = nil,
                       trusted: GatewayCandidateTrust? = nil, version: UInt64 = 1) throws -> GatewayRecipientApplication {
        let input = try GatewayRecipientSigningInput.make(wireVersion: 1, kind: kind, canonicalPayload: payload, payloadLimits: limits, inputLimits: limits)
        return try db.applyRecipient(canonicalPayload: payload, signature: signature ?? key.signature(for: input).rawRepresentation,
            wireVersion: version, kind: kind, trust: trusted ?? trust(head: head, phone: phone, active: active, phoneEpoch: phoneEpoch),
            nowUnixMillis: wall, now: AuthorityMoment(epoch: epoch, milliseconds: monotonic))
    }

    private func delayedRevocation(revision: UInt64 = 3, operation: UInt8 = 60,
                                   owner: UInt8 = 1, issued: UInt64 = 1000, expires: UInt64 = 2000) throws -> (Data, Data) {
        let binding = try GatewayPhoneEpochBinding(ownerID: id(owner), macID: id(2), accountID: id(3),
            gatewayID: id(4), lifecycleEpoch: id(5), phoneID: id(6), enrollmentEpoch: id(7))
        let value = try GatewayPhoneRevocation(binding: binding, revision: revision, operationID: id(operation),
            issuedAtUnixMillis: issued, expiresAtUnixMillis: expires)
        let payload = try value.encode(limits: limits)
        let input = try GatewayRecipientSigningInput.make(wireVersion: 1, kind: .phoneRevocation,
            canonicalPayload: payload, payloadLimits: limits, inputLimits: limits)
        return (payload, try key.signature(for: input).rawRepresentation)
    }

    private func recover(_ db: GatewayDatabase, _ control: (Data, Data), head: UInt64,
                         expectedHead: UInt64? = nil, active: Bool = false, phoneEpoch: UInt8 = 7,
                         phone: UInt8 = 6, wall: UInt64 = 2500) throws -> GatewayRecipientApplication {
        try db.recoverPhoneRevocation(canonicalPayload: control.0, signature: control.1, registration: identity(),
            phoneID: id(phone), enrollment: GatewayPhoneEnrollment(phoneID: id(phone), epoch: id(phoneEpoch), tag: id(phone, 32), active: active),
            expectedHead: expectedHead ?? head, nowUnixMillis: wall, now: AuthorityMoment(epoch: epoch, milliseconds: 100))
    }

    private func signedTombstone(_ kind: GatewayControlTombstone.GrantKind, revision: UInt64,
                                 operation: UInt8, registration: GatewayRegistrationIdentity? = nil,
                                 original: (Data, Data)? = nil) throws -> (Data, Data) {
        let control = try GatewayControlTombstone(registration: registration ?? identity(), revision: revision,
            originalKind: kind, operationID: id(operation),
            originalDigest: original.map { GatewayControlTombstone.digest(payload: $0.0, signature: $0.1) } ?? id(25, 32))
        let payload = try control.encode()
        return (payload, try key.signature(for: GatewayControlTombstone.signingInput(payload)).rawRepresentation)
    }

    private func abandon(_ db: GatewayDatabase, _ control: (Data, Data), after head: UInt64,
                         at milliseconds: UInt64 = 100) throws -> GatewayControlTombstoneApplication {
        try db.abandonGrant(canonicalPayload: control.0, signature: control.1, expectedHead: head, now: headMoment(milliseconds))
    }

    func testTombstonesCompleteSignedHistoryAndNeverApplyTheAbandonedGrants() throws {
        let f = try Fixture(), db = try open(f, initialize: true)
        XCTAssertEqual(try f.scalar("PRAGMA user_version"), 4)
        let candidateRecord = try signedTombstone(.candidate, revision: 1, operation: 1)
        let activationRecord = try signedTombstone(.activation, revision: 2, operation: 2)
        XCTAssertTrue(try abandon(db, candidateRecord, after: 0).inserted)
        XCTAssertTrue(try abandon(db, activationRecord, after: 1).inserted)
        XCTAssertEqual(try f.scalar("PRAGMA user_version"), 5)
        XCTAssertEqual(try f.scalar("SELECT count(*) FROM gateway_candidates_v1"), 0)
        XCTAssertEqual(try f.scalar("SELECT count(*) FROM gateway_recipients_v2"), 0)
        XCTAssertEqual(try f.scalar("SELECT count(*) FROM gateway_mappings_v2"), 0)
        let new = try candidate(3, revision: 3, phone: 8)
        _ = try admit(db, new, head: 2)
        _ = try activate(db, activation(new, revision: 4), head: 3)
        XCTAssertNotNil(try db.activeMapping(trust: trust(head: 4, phone: 8)))
        let retry = try abandon(db, activationRecord, after: 1)
        XCTAssertFalse(retry.inserted)
        XCTAssertEqual(retry.receipt.signature, activationRecord.1)

        let gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        let collector = try GatewayHistoryCollector(head: collectedHead(db, owner: owner, key: gateway), afterRevision: 0)
        let page = try owner.acceptHistory(historyReply(db, owner: owner, key: gateway, after: 0, through: 4), now: headMoment(1))
        let records = try XCTUnwrap(collector.accept(page)).records
        XCTAssertEqual(records.map(\.revision), [1, 2, 3, 4])
        XCTAssertEqual(records.map(\.kind), [GatewayControlTombstone.receiptKind, GatewayControlTombstone.receiptKind, 1, 2])
        XCTAssertEqual(records.first?.canonicalPayload, candidateRecord.0)
        XCTAssertEqual(records.first?.signature, candidateRecord.1)
        try db.close()
        let reopened = try open(f)
        XCTAssertEqual(try reopened.controlHistory(afterRevision: 0, throughRevision: 2, maximumRecords: 2).records.last?.signature, activationRecord.1)
        XCTAssertFalse(try abandon(reopened, activationRecord, after: 1).inserted)
        try reopened.close()
        let health = try open(f, health: true)
        XCTAssertEqual(try health.updateHealthEvidence().revision, 4)
        XCTAssertEqual(try health.controlHistory(afterRevision: 0, throughRevision: 1, maximumRecords: 1).records.first?.signature, candidateRecord.1)
        fails(.readOnly) { try abandon(health, activationRecord, after: 1) }
    }

    func testTombstoneRequiresExactPredecessorAndCannotReplaceAnAppliedGrant() throws {
        let f = try Fixture(), db = try open(f, initialize: true)
        let ahead = try signedTombstone(.activation, revision: 2, operation: 2)
        fails(.headMismatch) { try abandon(db, ahead, after: 1) }
        fails(.headMismatch) { try abandon(db, ahead, after: 0) }
        XCTAssertEqual(try db.head(), 0)
        XCTAssertEqual(try f.scalar("PRAGMA user_version"), 4)
        let original = try admit(db)
        let applied = try signedTombstone(.candidate, revision: 1, operation: 1,
            original: (original.receipt.canonicalPayload, original.receipt.signature))
        fails(.operationConflict) { try abandon(db, applied, after: 0) }
        let alias = try signedTombstone(.candidate, revision: 1, operation: 30)
        fails(.headMismatch) { try abandon(db, alias, after: 0) }
        XCTAssertTrue(try abandon(db, ahead, after: 1).inserted)
        let sameOperationDifferentType = try signedTombstone(.candidate, revision: 2, operation: 2)
        fails(.operationConflict) { try abandon(db, sameOperationDifferentType, after: 1) }
        XCTAssertThrowsError(try admit(db, candidate(3, revision: 3, operation: 2), head: 2)) {
            XCTAssertEqual($0 as? GatewayDatabaseError, .operationConflict)
        }
        XCTAssertEqual(try db.head(), 2)
    }

    func testTombstoneRejectsRevocationSubmissionWrongScopeAndInvalidSignature() throws {
        let f = try Fixture(), db = try open(f, initialize: true)
        let candidateRecord = try signedTombstone(.candidate, revision: 1, operation: 1)
        let foreign = try signedTombstone(.candidate, revision: 1, operation: 1, registration: identity(owner: 9))
        XCTAssertThrowsError(try abandon(db, foreign, after: 0))
        XCTAssertThrowsError(try abandon(db, (candidateRecord.0, Data(repeating: 0, count: 64)), after: 0))
        let wireLimits = try CBORLimits(maxBytes: 1024, maxDepth: 1, maxItems: 8)
        guard case var .array(fields) = try DeterministicCBOR.decode(candidateRecord.0, limits: wireLimits) else { return XCTFail() }
        for forbidden: UInt64 in [3, 4, 5, 6] {
            fields[3] = .unsigned(forbidden)
            let payload = try DeterministicCBOR.encode(.array(fields), limits: wireLimits)
            let signature = try key.signature(for: GatewayControlTombstone.signingInput(payload)).rawRepresentation
            XCTAssertThrowsError(try abandon(db, (payload, signature), after: 0))
        }
        XCTAssertEqual(try db.head(), 0)
        XCTAssertEqual(try f.scalar("PRAGMA user_version"), 4)
    }

    func testTombstoneRollbackLeavesV4ReadableAndPreservesCapacityLimit() throws {
        let f = try Fixture(), db = try open(f, initialize: true, maximum: 1, pending: 1)
        let first = try signedTombstone(.candidate, revision: 1, operation: 1)
        try f.sql("CREATE TRIGGER reject_head BEFORE UPDATE OF head ON gateway_identity_v1 BEGIN SELECT RAISE(ABORT, 'reject'); END")
        XCTAssertThrowsError(try abandon(db, first, after: 0))
        XCTAssertEqual(try db.head(), 0)
        XCTAssertEqual(try f.scalar("PRAGMA user_version"), 4)
        XCTAssertEqual(try f.scalar("SELECT count(*) FROM sqlite_schema WHERE name='gateway_control_tombstones_v5'"), 0)
        try f.sql("DROP TRIGGER reject_head")
        XCTAssertTrue(try abandon(db, first, after: 0).inserted)
        let second = try signedTombstone(.activation, revision: 2, operation: 2)
        XCTAssertTrue(try abandon(db, second, after: 1).inserted)
        let third = try signedTombstone(.candidate, revision: 3, operation: 3)
        fails(.capacityExceeded) { try abandon(db, third, after: 2) }
        XCTAssertFalse(try abandon(db, first, after: 0).inserted)
        XCTAssertEqual(try db.headEvidence().receipt?.signature, second.1)
    }

    func testTombstoneCapacityRefusalReportsOnlyRedactedCountsOnce() throws {
        let fixture = try Fixture()
        var reports: [String] = []
        let db = try open(fixture, initialize: true, maximum: 2, reportTombstoneCapacityRefusal: { reports.append($0) })
        _ = try admit(db)
        XCTAssertTrue(try revoke(db, revision: 2, head: 1).inserted)
        for revision: UInt8 in 3...5 {
            let control = try signedTombstone(.candidate, revision: UInt64(revision), operation: revision)
            XCTAssertTrue(try abandon(db, control, after: UInt64(revision - 1)).inserted)
        }
        let retained = try db.headEvidence()
        let refused = try signedTombstone(.candidate, revision: 6, operation: 6)
        fails(.headMismatch) { try abandon(db, refused, after: 4) }
        XCTAssertTrue(reports.isEmpty)

        fails(.capacityExceeded) { try abandon(db, refused, after: 5) }
        fails(.capacityExceeded) { try abandon(db, refused, after: 5) }
        XCTAssertEqual(reports, ["gateway_tombstone_refused reason=control_capacity_exceeded tombstones=3 ordinary_controls=1 limit=2"])
        XCTAssertEqual(try db.head(), 5)
        XCTAssertEqual(try db.headEvidence().receipt?.signature, retained.receipt?.signature)
    }

    func testDelayedRecoveryKeepsOriginalReceiptAfterAnotherPhoneAdvancesHead() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), first = try candidate()
        _ = try admit(db, first)
        _ = try activate(db, activation(first), head: 1)
        let original = try delayedRevocation()
        XCTAssertThrowsError(try revoke(db, wall: 2500)) {
            XCTAssertEqual($0 as? GatewayCandidateVerificationError, .expired)
        }
        let inserted = try recover(db, original, head: 2)
        XCTAssertTrue(inserted.inserted)
        XCTAssertEqual(inserted.receipt.canonicalPayload, original.0)
        XCTAssertEqual(inserted.receipt.signature, original.1)
        XCTAssertNil(try db.activeMapping(trust: trust(head: 3)))
        XCTAssertTrue(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        let second = try candidate(2, revision: 4, phone: 8, issued: 2500, expires: 3500)
        _ = try admit(db, second, head: 3, wall: 2500)
        _ = try activate(db, activation(second, revision: 5, operation: 51, issued: 2500, expires: 3500), head: 4, wall: 2500)
        let replay = try recover(db, original, head: 5, expectedHead: 2)
        XCTAssertFalse(replay.inserted)
        XCTAssertEqual(replay.receipt.operationID, id(60))
        XCTAssertEqual(replay.receipt.signature, original.1)
        XCTAssertNotNil(try db.activeMapping(trust: trust(head: 5, phone: 8)))
        XCTAssertEqual(try db.controlHistory(afterRevision: 0, throughRevision: 5, maximumRecords: 5).records.map(\.revision),
            [1, 2, 3, 4, 5])
    }

    func testDelayedRecoveryRejectsChangedPayloadForAnAcceptedOperation() throws {
        let f = try Fixture(), db = try open(f, initialize: true)
        let original = try delayedRevocation(revision: 1)
        let first = try recover(db, original, head: 0)
        XCTAssertTrue(first.inserted)
        let conflicting = try delayedRevocation(revision: 1, expires: 1999)
        fails(.operationConflict) { try recover(db, conflicting, head: 0) }
        XCTAssertEqual(try db.head(), 1)
        XCTAssertFalse(try recover(db, original, head: 0).inserted)
        XCTAssertEqual(try db.headEvidence().receipt?.canonicalPayload, original.0)
        XCTAssertEqual(try db.headEvidence().receipt?.signature, original.1)
    }

    func testDelayedRecoveryRejectsChangedHeadAndUnresolvedPredecessor() throws {
        let f = try Fixture(), db = try open(f, initialize: true)
        _ = try admit(db)
        let delayed = try delayedRevocation()
        fails(.headMismatch) { try recover(db, delayed, head: 1) }
        let next = try delayedRevocation(revision: 2)
        fails(.headMismatch) { try recover(db, next, head: 1, expectedHead: 0) }
        _ = try admit(db, candidate(3, revision: 4, phone: 8), head: 1)
        XCTAssertThrowsError(try recover(db, delayed, head: 4)) {
            XCTAssertEqual($0 as? GatewayCandidateVerificationError, .staleRevision)
        }
        XCTAssertEqual(try db.head(), 4)
        XCTAssertNil(try db.recipientReceipt(operationID: id(60)))
    }

    func testDelayedRecoveryRejectsActiveSignedEpochAndWrongPhoneOrSignature() throws {
        let f = try Fixture(), db = try open(f, initialize: true)
        let signed = try delayedRevocation(revision: 1)
        fails(.wrongScope) { try recover(db, signed, head: 0, active: true) }
        fails(.wrongScope) { try recover(db, signed, head: 0, phone: 8) }
        fails(.wrongScope) { try recover(db, delayedRevocation(revision: 1, owner: 9), head: 0) }
        XCTAssertThrowsError(try recover(db, (signed.0, id(0, 64)), head: 0)) {
            XCTAssertEqual($0 as? GatewayCandidateVerificationError, .invalidSignature)
        }
        XCTAssertThrowsError(try recover(db, signed, head: 0, wall: 999)) {
            XCTAssertEqual($0 as? GatewayCandidateVerificationError, .futureIssue)
        }
        XCTAssertThrowsError(try recover(db, delayedRevocation(revision: 1, expires: 2001), head: 0)) {
            XCTAssertEqual($0 as? GatewayCandidateVerificationError, .excessiveLifetime)
        }
        XCTAssertEqual(try db.head(), 0)
    }

    func testDelayedRecoveryPreservesOrdinaryExpiryAndUsesTheRevocationReserve() throws {
        let f = try Fixture(), db = try open(f, initialize: true, maximum: 2)
        let first = try candidate(); _ = try admit(db, first)
        XCTAssertThrowsError(try admit(db, candidate(2, revision: 2, phone: 8), head: 1, wall: 2500)) {
            XCTAssertEqual($0 as? GatewayCandidateVerificationError, .expired)
        }
        XCTAssertThrowsError(try activate(db, activation(first), head: 1, wall: 2500)) {
            XCTAssertEqual($0 as? GatewayCandidateVerificationError, .expired)
        }
        XCTAssertThrowsError(try applySubmission(db, submission(revision: 2), head: 1, wall: 2500))
        _ = try activate(db, activation(first), head: 1)
        let original = try delayedRevocation()
        XCTAssertTrue(try recover(db, original, head: 2).inserted)
        XCTAssertFalse(try recover(db, original, head: 2).inserted)
        XCTAssertEqual(try db.head(), 3)
        XCTAssertNil(try db.activeMapping(trust: trust(head: 3)))
    }

    func testDelayedRecoveryRollsBackHeadMappingAndReceiptTogether() throws {
        let f = try Fixture(), db = try open(f, initialize: true), first = try candidate()
        _ = try admit(db, first)
        _ = try activate(db, activation(first), head: 1)
        let signed = try delayedRevocation()
        try f.sql("CREATE TRIGGER refuse_delayed_head BEFORE UPDATE ON gateway_identity_v1 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        XCTAssertThrowsError(try recover(db, signed, head: 2))
        XCTAssertEqual(try db.head(), 2)
        XCTAssertNotNil(try db.activeMapping(trust: trust(head: 2)))
        XCTAssertFalse(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        XCTAssertNil(try db.recipientReceipt(operationID: id(60)))
        try f.sql("DROP TRIGGER refuse_delayed_head")
        XCTAssertTrue(try recover(db, signed, head: 2).inserted)
    }

    func testActivationConsumesCandidateAndMappingSurvivesRestartWithHistoricalReceipt() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
        _ = try admit(db, candidate)
        XCTAssertNil(try db.activeMapping(trust: trust(head: 1)))
        let control = try activation(candidate), result = try activate(db, control, head: 1)
        XCTAssertTrue(result.inserted); XCTAssertEqual(try db.head(), 2)
        let mapping = try XCTUnwrap(db.activeMapping(trust: trust(head: 2)))
        XCTAssertEqual(mapping.activation, control); XCTAssertEqual(mapping.registrationToken, token)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        XCTAssertEqual(String(reflecting: mapping), "GatewayActiveMapping(redacted)")
        XCTAssertEqual(String(reflecting: result.receipt), "GatewayRecipientReceipt(redacted)")
        XCTAssertEqual(try db.recipientReceipt(operationID: id(50))?.signature, result.receipt.signature)
        XCTAssertFalse(try activate(db, control, head: 2, wall: 9999).inserted)
        fails(.unavailableCandidate) { try activate(db, activation(candidate, revision: 3, operation: 51), head: 2) }
        try db.close()
        let reopened = try open(fixture)
        XCTAssertEqual(try reopened.activeMapping(trust: trust(head: 2))?.registrationToken, token)
        XCTAssertFalse(try activate(reopened, control, head: 2, wall: 9999, monotonic: 0).inserted)
        XCTAssertEqual(try reopened.head(), 2)
    }

    func testRevocationPersistsInvalidatesAllPendingAndCannotBeUndoneByLateControls() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), first = try candidate()
        _ = try admit(db, first); let activated = try activation(first); _ = try activate(db, activated, head: 1)
        let next = try candidate(2, revision: 3); _ = try admit(db, next, head: 2)
        let result = try revoke(db, revision: 4, head: 3)
        XCTAssertTrue(result.inserted); XCTAssertTrue(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        XCTAssertNil(try db.activeMapping(trust: trust(head: 4)))
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        XCTAssertFalse(try activate(db, activated, head: 4, active: false, wall: 9999).inserted)
        fails(.revokedEnrollment) { try activate(db, activation(next, revision: 5, operation: 51), head: 4) }
        fails(.revokedEnrollment) { try admit(db, candidate(3, revision: 5), head: 4) }
        XCTAssertFalse(try revoke(db, revision: 4, head: 4, wall: 9999).inserted)
        try db.close()
        let reopened = try open(fixture)
        XCTAssertTrue(try reopened.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        XCTAssertNil(try reopened.activeMapping(trust: trust(head: 4)))
        fails(.revokedEnrollment) { try admit(reopened, candidate(3, revision: 5), head: 4) }
    }

    func testRevocationBeforeAnyProbeBlocksThatEpochButNotOtherPhonesOrFreshEnrollment() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try revoke(db, revision: 1, head: 0)
        fails(.revokedEnrollment) { try admit(db, candidate(revision: 2), head: 1) }
        let other = try candidate(2, revision: 2, phone: 9); _ = try admit(db, other, head: 1)
        _ = try activate(db, activation(other, revision: 3, operation: 51), head: 2)
        let fresh = try candidate(3, revision: 4, phoneEpoch: 8); _ = try admit(db, fresh, head: 3)
        _ = try activate(db, activation(fresh, revision: 5, operation: 52), head: 4)
        _ = try revoke(db, revision: 6, head: 5, operation: 61)
        XCTAssertNotNil(try db.activeMapping(trust: trust(head: 6, phone: 9)))
        XCTAssertNotNil(try db.activeMapping(trust: trust(head: 6, phoneEpoch: 8)))
        XCTAssertNil(try db.activeMapping(trust: trust(head: 6)))
        XCTAssertTrue(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        XCTAssertFalse(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(8)))
    }

    func testNewEnvelopeCannotRenewOriginalCandidateDeadlineOrRestartIt() throws {
        for (wall, moment) in [(UInt64(1100), UInt64(1100)), (UInt64(2000), UInt64(100))] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
            _ = try admit(db, candidate)
            fails(.unavailableCandidate) { try activate(db, activation(candidate, issued: wall, expires: wall + 1000), head: 1, wall: wall, monotonic: moment) }
            XCTAssertEqual(try db.head(), 1)
        }
        let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
        _ = try admit(db, candidate); try db.close()
        let reopened = try open(fixture)
        fails(.unavailableCandidate) { try activate(reopened, activation(candidate), head: 1, monotonic: 0) }
    }

    func testReplacementKeepsOldMappingOnFailureAndRejectsOlderPendingCandidate() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), first = try candidate()
        _ = try admit(db, first); _ = try activate(db, activation(first), head: 1)
        let older = try candidate(2, revision: 3), newer = try candidate(3, revision: 4)
        _ = try admit(db, older, head: 2); _ = try admit(db, newer, head: 3)
        XCTAssertThrowsError(try activate(db, activation(newer, revision: 5, operation: 51), head: 4, active: false))
        XCTAssertEqual(try db.activeMapping(trust: trust(head: 4))?.activation.binding.candidateID, first.binding.candidateID)
        _ = try activate(db, activation(newer, revision: 5, operation: 51), head: 4)
        fails(.unavailableCandidate) { try activate(db, activation(older, revision: 6, operation: 52), head: 5) }
        XCTAssertEqual(try db.activeMapping(trust: trust(head: 5))?.activation.binding.candidateID, newer.binding.candidateID)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
    }

    func testOperationIDsAndRevisionsAreGlobalAcrossAllKinds() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
        _ = try admit(db, candidate)
        fails(.operationConflict) { try activate(db, activation(candidate, operation: 1), head: 1) }
        XCTAssertThrowsError(try activate(db, activation(candidate, revision: 1), head: 1))
        _ = try activate(db, activation(candidate), head: 1)
        fails(.operationConflict) { try admit(db, self.candidate(2, revision: 3, operation: 50), head: 2) }
        fails(.operationConflict) { try revoke(db, operation: 50) }
        fails(.operationConflict) { try activate(db, activation(candidate, revision: 3), head: 2) }
        XCTAssertEqual(try db.head(), 2)
        _ = try revoke(db, revision: .max)
        XCTAssertEqual(try db.head(), .max)
        XCTAssertEqual(try db.recipientReceipt(operationID: id(60))?.revision, .max)
    }

    func testRecipientLifetimeSignatureVersionAndCurrentTrustAreRequired() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
        _ = try admit(db, candidate); let payload = try activation(candidate).encode(limits: limits)
        XCTAssertThrowsError(try apply(db, payload: payload, kind: .activation, head: 1, wall: 999))
        XCTAssertThrowsError(try apply(db, payload: payload, kind: .activation, head: 1, wall: 2000))
        XCTAssertThrowsError(try activate(db, activation(candidate, expires: 2001), head: 1))
        XCTAssertThrowsError(try apply(db, payload: payload, kind: .activation, head: 1, signature: id(0, 64)))
        XCTAssertThrowsError(try apply(db, payload: payload, kind: .activation, head: 1, version: 2))
        fails(.headMismatch) { try apply(db, payload: payload, kind: .activation, head: 0) }
        fails(.wrongScope) { try apply(db, payload: payload, kind: .activation, head: 1, phone: 9) }
        fails(.wrongScope) { try apply(db, payload: payload, kind: .activation, head: 1, phoneEpoch: 8) }
        let wrong = try GatewayCandidateTrust(ownerID: id(42), macID: id(2), accountID: id(3), gatewayID: id(4), lifecycleEpoch: id(5),
            rootPublicKey: key.publicKey.x963Representation, active: true, revision: UUID(), appliedControlRevision: 1,
            enrollment: GatewayPhoneEnrollment(phoneID: id(6), epoch: id(7), tag: id(6, 32), active: true))
        fails(.wrongScope) { try apply(db, payload: payload, kind: .activation, head: 1, trusted: wrong) }
        XCTAssertEqual(try db.head(), 1)
        _ = try apply(db, payload: payload, kind: .activation, head: 1)
        XCTAssertThrowsError(try apply(db, payload: payload, kind: .activation, head: 2, signature: id(0, 64)))
    }

    func testActivationAndRevocationRollbackReceiptsHeadTokensAndMappingTogether() throws {
        for table in ["gateway_identity_v1", "gateway_mappings_v2", "gateway_candidates_v1"] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
            _ = try admit(db, candidate)
            let event = table == "gateway_mappings_v2" ? "INSERT" : "UPDATE"
            try fixture.sql("CREATE TRIGGER reject_write BEFORE \(event) ON \(table) BEGIN SELECT RAISE(ABORT,'fixture'); END")
            XCTAssertThrowsError(try activate(db, activation(candidate), head: 1))
            XCTAssertEqual(try db.head(), 1); XCTAssertNil(try db.recipientReceipt(operationID: id(50)))
            XCTAssertNil(try db.activeMapping(trust: trust(head: 1)))
            XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 1)
            try fixture.sql("DROP TRIGGER reject_write")
            _ = try activate(db, activation(candidate), head: 1)
            try fixture.sql("CREATE TRIGGER reject_delete BEFORE DELETE ON gateway_mappings_v2 BEGIN SELECT RAISE(ABORT,'fixture'); END")
            XCTAssertThrowsError(try revoke(db))
            XCTAssertEqual(try db.head(), 2); XCTAssertFalse(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
            XCTAssertNotNil(try db.activeMapping(trust: trust(head: 2)))
            XCTAssertNil(try db.recipientReceipt(operationID: id(60)))
            try fixture.sql("DROP TRIGGER reject_delete"); _ = try revoke(db)
        }
    }

    func testFirstRevocationSurvivesFullOrdinaryCapacity() throws {
        let f = try Fixture(), db = try open(f, initialize: true, maximum: 6)
        let first = try candidate(), other = try candidate(2, revision: 3, phone: 8)
        _ = try admit(db, first)
        _ = try activate(db, activation(first), head: 1)
        _ = try admit(db, other, head: 2)
        _ = try activate(db, activation(other, revision: 4, operation: 51), head: 3)
        let pending = try candidate(3, revision: 5)
        _ = try admit(db, pending, head: 4)
        _ = try applySubmission(db, submission(revision: 6), head: 5)
        XCTAssertEqual(try f.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 1)
        fails(.capacityExceeded) { try admit(db, candidate(4, revision: 7, phone: 9), head: 6) }
        fails(.capacityExceeded) { try activate(db, activation(pending, revision: 7, operation: 52), head: 6) }
        fails(.capacityExceeded) { try applySubmission(db, submission(.revocation, operation: 32, revision: 7), head: 6) }
        XCTAssertThrowsError(try revoke(db, revision: 7, head: 6, wall: 2500)) {
            XCTAssertEqual($0 as? GatewayCandidateVerificationError, .expired)
        }
        let removal = try delayedRevocation(revision: 7)
        fails(.wrongScope) { try recover(db, removal, head: 6, active: true) }
        let foreign = try delayedRevocation(revision: 7, owner: 9)
        fails(.wrongScope) { try recover(db, foreign, head: 6) }
        XCTAssertEqual(try db.head(), 6)

        let result: GatewayRecipientApplication
        do {
            result = try revoke(db, revision: 7, head: 6)
        } catch {
            XCTAssertEqual(error as? GatewayDatabaseError, .capacityExceeded)
            XCTAssertEqual(try db.head(), 6)
            XCTAssertNotNil(try db.activeMapping(trust: trust(head: 6)))
            XCTAssertNil(try db.recipientReceipt(operationID: id(60)))
            XCTAssertEqual(try f.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 1)
            throw error
        }
        XCTAssertTrue(result.inserted)
        XCTAssertEqual(try db.head(), 7)
        XCTAssertEqual(try db.headEvidence().receipt?.signature, result.receipt.signature)
        XCTAssertNil(try db.activeMapping(trust: trust(head: 7)))
        XCTAssertNotNil(try db.activeMapping(trust: trust(head: 7, phone: 8)))
        XCTAssertEqual(try f.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        XCTAssertFalse(try revoke(db, revision: 7, head: 7, wall: 2500).inserted)
    }

    func testTombstoneClosesFullBudgetGapBeforeProtectedRevocation() throws {
        let f = try Fixture(), db = try open(f, initialize: true, maximum: 2)
        let first = try candidate()
        _ = try admit(db, first)
        _ = try activate(db, activation(first), head: 1)
        let tombstone = try signedTombstone(.activation, revision: 3, operation: 3)
        let result: GatewayControlTombstoneApplication
        do {
            result = try abandon(db, tombstone, after: 2)
        } catch {
            XCTAssertEqual(error as? GatewayDatabaseError, .capacityExceeded)
            XCTAssertEqual(try db.head(), 2)
            XCTAssertEqual(try f.scalar("PRAGMA user_version"), 4)
            XCTAssertNotNil(try db.activeMapping(trust: trust(head: 2)))
            throw error
        }
        XCTAssertTrue(result.inserted)
        XCTAssertEqual(try db.head(), 3)
        let revocation = try revoke(db, revision: 4, head: 3)
        XCTAssertTrue(revocation.inserted)
        XCTAssertFalse(try abandon(db, tombstone, after: 2).inserted)
        XCTAssertEqual(try db.head(), 4)
        XCTAssertNil(try db.activeMapping(trust: trust(head: 4)))
        XCTAssertEqual(try db.controlHistory(afterRevision: 0, throughRevision: 4, maximumRecords: 4).records.map(\.revision),
            [1, 2, 3, 4])
    }

    func testLastFirstRevocationSlotSurvivesRollbackAndIsIndependentOfTombstones() throws {
        let f = try Fixture(), db = try open(f, initialize: true, maximum: 1, pending: 1)
        _ = try admit(db)
        // These rows exercise counting only. The actual admissions and retries below are signed.
        try f.sql("""
            WITH RECURSIVE rows(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM rows WHERE n<1022)
            INSERT INTO gateway_recipients_v2
            SELECT CAST(printf('%016d',n) AS BLOB),x'0000000000000003',CAST(printf('%016d',n) AS BLOB),
                   zeroblob(16),x'80',zeroblob(64),CAST(printf('%08d',n) AS BLOB) FROM rows
            """)
        let tombstone = try signedTombstone(.candidate, revision: 2, operation: 2)
        XCTAssertTrue(try abandon(db, tombstone, after: 1).inserted)
        XCTAssertTrue(try revoke(db, revision: 3, head: 2).inserted)

        try f.sql("CREATE TRIGGER reject_head BEFORE UPDATE OF head ON gateway_identity_v1 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        XCTAssertThrowsError(try revoke(db, revision: 4, head: 3, operation: 61, phoneEpoch: 8))
        XCTAssertNil(try db.recipientReceipt(operationID: id(61)))
        XCTAssertEqual(try db.head(), 3)
        try f.sql("DROP TRIGGER reject_head")
        let last = try revoke(db, revision: 4, head: 3, operation: 61, phoneEpoch: 8)
        XCTAssertTrue(last.inserted)
        XCTAssertTrue(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        XCTAssertTrue(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(8)))

        fails(.capacityExceeded) { try revoke(db, revision: 5, head: 4, operation: 62, phoneEpoch: 9) }
        fails(.capacityExceeded) { try revoke(db, revision: 5, head: 4, operation: 63) }
        let excess = try signedTombstone(.activation, revision: 5, operation: 3)
        fails(.capacityExceeded) { try abandon(db, excess, after: 4) }
        XCTAssertFalse(try abandon(db, tombstone, after: 1).inserted)
        XCTAssertFalse(try revoke(db, revision: 4, head: 4, operation: 61, phoneEpoch: 8).inserted)
        XCTAssertEqual(try db.head(), 4)
    }

    func testOrdinaryAndHealthReadersReopenFullV4AndReservedV5History() throws {
        let f = try Fixture(), db = try open(f, initialize: true, maximum: 2)
        let candidate = try candidate()
        _ = try admit(db, candidate)
        let activation = try activate(db, activation(candidate), head: 1)
        try db.close()

        let oldHealth = try open(f, maximum: 2, health: true)
        XCTAssertEqual(try oldHealth.updateHealthEvidence().receipt?.signature, activation.receipt.signature)
        try oldHealth.close()
        let writer = try open(f, maximum: 2)
        XCTAssertEqual(try f.scalar("PRAGMA user_version"), 4)
        let tombstone = try signedTombstone(.activation, revision: 3, operation: 3)
        XCTAssertTrue(try abandon(writer, tombstone, after: 2).inserted)
        let revocation = try revoke(writer, revision: 4, head: 3)
        try writer.close()

        let before = try Data(contentsOf: URL(fileURLWithPath: f.path))
        let health = try open(f, maximum: 2, health: true)
        XCTAssertEqual(try health.updateHealthEvidence().receipt?.signature, revocation.receipt.signature)
        try health.close()
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: f.path)), before)
        let reopened = try open(f, maximum: 2)
        XCTAssertEqual(try f.scalar("PRAGMA user_version"), 5)
        XCTAssertEqual(try reopened.head(), 4)
        let receipts = try reopened.controlHistory(afterRevision: 0, throughRevision: 4, maximumRecords: 4).records
        XCTAssertEqual(receipts.map(\.revision), [1, 2, 3, 4])
        XCTAssertEqual(receipts[2].signature, tombstone.1)
        XCTAssertNil(try reopened.activeMapping(trust: trust(head: 4)))
        // A full pre-reserve capacity check would refuse these same four retained rows.
        XCTAssertEqual(try f.scalar("SELECT (SELECT count(*) FROM gateway_candidates_v1) + (SELECT count(*) FROM gateway_recipients_v2) + (SELECT count(*) FROM gateway_control_tombstones_v5)"), 4)
        fails(.capacityExceeded) { try admit(reopened, self.candidate(5, revision: 5, phone: 8), head: 4) }
    }

    func testMaximumRevisionTombstoneFitsTheStorageEstimate() throws {
        let value = try GatewayControlTombstone(registration: identity(), revision: UInt64.max,
            originalKind: .activation, operationID: id(1), originalDigest: id(2, 32))
        XCTAssertEqual(try value.encode().count, 224)
        XCTAssertLessThanOrEqual(try value.encode().count + 64 + 16 + 8, 1024)
    }

    func testCombinedCapacityDoesNotEvictReceiptsOrTombstones() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true, maximum: 3)
        let candidate = try candidate(); _ = try admit(db, candidate); _ = try activate(db, activation(candidate), head: 1)
        _ = try revoke(db)
        _ = try applySubmission(db, submission(revision: 4), head: 3)
        fails(.capacityExceeded) { try admit(db, self.candidate(2, revision: 5, phone: 9), head: 4) }
        fails(.capacityExceeded) { try revoke(db, revision: 5, head: 4, operation: 61) }
        XCTAssertFalse(try revoke(db, head: 4, wall: 9999).inserted)
        XCTAssertTrue(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        XCTAssertEqual(try db.head(), 4)
    }

    func testCorruptRecipientSignatureTokenAndMappingRetireOwner() throws {
        for sql in ["UPDATE gateway_recipients_v2 SET signature=zeroblob(64)",
                    "UPDATE gateway_mappings_v2 SET token=x'616263'",
                    "UPDATE gateway_mappings_v2 SET enrollment=zeroblob(16)",
                    "UPDATE gateway_candidates_v1 SET signature=zeroblob(64)"] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
            _ = try admit(db, candidate); _ = try activate(db, activation(candidate), head: 1)
            try fixture.sql(sql)
            fails(.corruptData) { try db.activeMapping(trust: trust(head: 2)) }
            fails(.unavailable) { try db.head() }
        }
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try revoke(db, revision: 1, head: 0)
        try fixture.sql("UPDATE gateway_recipients_v2 SET signature=zeroblob(64)")
        fails(.corruptData) { try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)) }
        fails(.unavailable) { try db.head() }
    }

    func testExplicitLegacyMigrationPreservesCandidateReceiptAndHead() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        let receipt = try admit(db).receipt; try db.close()
        try fixture.sql("DROP TABLE gateway_submission_controls_v4; DROP TABLE gateway_probes_v3; DROP TABLE gateway_mappings_v2; DROP TABLE gateway_recipients_v2; PRAGMA user_version=1")
        fails(.incompatibleStore) { try open(fixture) }
        XCTAssertEqual(try fixture.scalar("PRAGMA user_version"), 1)
        let migrated = try open(fixture, migrate: true)
        XCTAssertEqual(try fixture.scalar("PRAGMA user_version"), 4)
        XCTAssertEqual(try migrated.head(), 1)
        XCTAssertEqual(try migrated.receipt(operationID: id(1))?.canonicalPayload, receipt.canonicalPayload)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        _ = try revoke(migrated, revision: 2, head: 1)
        try migrated.close()
        XCTAssertTrue(try open(fixture).isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
    }

    func testLegacyMigrationFailureRollsBackWithoutResettingHistory() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try admit(db); try db.close()
        try fixture.sql("DROP TABLE gateway_submission_controls_v4; DROP TABLE gateway_probes_v3; DROP TABLE gateway_mappings_v2; DROP TABLE gateway_recipients_v2; PRAGMA user_version=1; CREATE TABLE gateway_mappings_v2(block INTEGER)")
        XCTAssertThrowsError(try open(fixture, migrate: true))
        XCTAssertEqual(try fixture.scalar("PRAGMA user_version"), 1)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM sqlite_schema WHERE name='gateway_recipients_v2'"), 0)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1"), 1)
        try fixture.sql("DROP TABLE gateway_mappings_v2")
        let migrated = try open(fixture, migrate: true)
        XCTAssertEqual(try migrated.head(), 1)
    }

    func testFailedReplacementAndRevocationPreserveExistingMappingAndPendingToken() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), first = try candidate()
        _ = try admit(db, first); _ = try activate(db, activation(first), head: 1)
        let next = try candidate(2, revision: 3); _ = try admit(db, next, head: 2)
        try fixture.sql("CREATE TRIGGER reject_head BEFORE UPDATE OF head ON gateway_identity_v1 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        XCTAssertThrowsError(try activate(db, activation(next, revision: 4, operation: 51), head: 3))
        XCTAssertThrowsError(try revoke(db, revision: 4, head: 3))
        XCTAssertEqual(try db.head(), 3)
        XCTAssertEqual(try db.activeMapping(trust: trust(head: 3))?.activation.binding, first.binding)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 1)
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_recipients_v2"), 1)
        XCTAssertFalse(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        try fixture.sql("DROP TRIGGER reject_head")
        _ = try activate(db, activation(next, revision: 4, operation: 51), head: 3)
        XCTAssertEqual(try db.activeMapping(trust: trust(head: 4))?.activation.binding, next.binding)
    }

    func testActivationMatchesEveryRetainedCandidateFieldAndStoredToken() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
        _ = try admit(db, candidate)
        let payload = try activation(candidate).encode(limits: limits)
        guard case let .map(original) = try DeterministicCBOR.decode(payload, limits: limits),
              case let .map(binding) = original[1] else { return XCTFail() }
        for field in binding.keys {
            var nested = binding, changed = original
            guard case var .bytes(bytes) = nested[field] else { return XCTFail() }
            bytes[0] ^= 1; nested[field] = .bytes(bytes); changed[1] = .map(nested)
            let altered = try DeterministicCBOR.encode(.map(changed), limits: limits)
            XCTAssertThrowsError(try apply(db, payload: altered, kind: .activation, head: 1))
            XCTAssertEqual(try db.head(), 1)
        }
        let candidateInput = try GatewayTokenCandidateSigningInput.make(wireVersion: 1, canonicalPayload: candidate.encode(limits: limits),
            payloadLimits: limits, inputLimits: limits)
        XCTAssertThrowsError(try apply(db, payload: payload, kind: .activation, head: 1, signature: key.signature(for: candidateInput).rawRepresentation))
        try fixture.sql("UPDATE gateway_candidates_v1 SET token=x'616263'")
        fails(.corruptData) { try activate(db, activation(candidate), head: 1) }
        fails(.unavailable) { try db.head() }
    }

    func testMappingReadsRequireCurrentScopeAndRejectAnOlderStoredMapping() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), first = try candidate()
        _ = try admit(db, first); _ = try activate(db, activation(first), head: 1)
        XCTAssertNil(try db.activeMapping(trust: trust(head: 2, active: false)))
        XCTAssertNil(try db.activeMapping(trust: trust(head: 2, phone: 9)))
        XCTAssertNil(try db.activeMapping(trust: trust(head: 2, phoneEpoch: 8)))
        fails(.headMismatch) { try db.activeMapping(trust: trust(head: 1)) }
        let next = try candidate(2, revision: 3); _ = try admit(db, next, head: 2)
        _ = try activate(db, activation(next, revision: 4, operation: 51), head: 3)
        let oldOperation = id(50).map { String(format: "%02x", $0) }.joined()
        try fixture.sql("UPDATE gateway_mappings_v2 SET operation=x'\(oldOperation)'")
        fails(.corruptData) { try db.activeMapping(trust: trust(head: 4)) }
        fails(.unavailable) { try db.head() }
    }

    private func probePolicy(_ attempts: Int = 3, delay: UInt64 = 100, ttl: UInt32 = 30) throws -> GatewayProbePolicy {
        try GatewayProbePolicy(maximumAttempts: attempts, minimumRetryDelayMillis: delay, maximumTTLSeconds: ttl)
    }
    private func reserve(_ db: GatewayDatabase, operation: UInt8 = 1, head: UInt64 = 1, snapshot: UUID,
                         wall: UInt64 = 1000, moment: UInt64 = 100, active: Bool = true) throws -> GatewayProbeReservation {
        try db.reserveProbe(candidateOperationID: id(operation), trust: trust(head: head, active: active, snapshot: snapshot),
            nowUnixMillis: wall, now: AuthorityMoment(epoch: epoch, milliseconds: moment))
    }
    private func take(_ db: GatewayDatabase, _ ticket: GatewayProbeReservation, head: UInt64 = 1, snapshot: UUID,
                      wall: UInt64 = 1000, moment: UInt64 = 100, active: Bool = true) throws -> FCMTokenProbe {
        try db.takeProbe(ticket, trust: trust(head: head, active: active, snapshot: snapshot), nowUnixMillis: wall,
            now: AuthorityMoment(epoch: epoch, milliseconds: moment))
    }
    private func finish(_ db: GatewayDatabase, _ ticket: GatewayProbeReservation, _ outcome: GatewayProbeOutcome,
                        moment: UInt64 = 100) throws -> Bool {
        try db.finishProbe(ticket, outcome: outcome, now: AuthorityMoment(epoch: epoch, milliseconds: moment))
    }
    private func probeFails(_ expected: GatewayProbeError, _ body: () throws -> Any, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try body(), file: file, line: line) { XCTAssertEqual($0 as? GatewayProbeError, expected, file: file, line: line) }
    }

    func testProbeReservationAndDispatchAreSingleUseAndNeverActivateMapping() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true, probePolicy: probePolicy()), snapshot = UUID()
        let candidate = try candidate(); _ = try admit(db, candidate)
        let ticket = try reserve(db, snapshot: snapshot)
        XCTAssertEqual(ticket.number, 1); XCTAssertEqual(try db.probeProgress(candidateOperationID: id(1))?.status, .reserved)
        probeFails(.attemptInFlight) { try reserve(db, snapshot: snapshot) }
        probeFails(.staleReservation) { try finish(db, ticket, .accepted) }
        let message = try take(db, ticket, snapshot: snapshot)
        XCTAssertEqual(message.registrationToken, token); XCTAssertEqual(message.payload.challenge, candidate.binding.challenge)
        XCTAssertEqual(message.ttlSeconds, 1)
        XCTAssertEqual(try db.probeProgress(candidateOperationID: id(1))?.status, .dispatched)
        probeFails(.staleReservation) { try take(db, ticket, snapshot: snapshot) }
        XCTAssertTrue(try finish(db, ticket, .accepted))
        XCTAssertFalse(try finish(db, ticket, .terminal))
        XCTAssertEqual(try db.probeProgress(candidateOperationID: id(1))?.status, .accepted)
        probeFails(.finished) { try reserve(db, snapshot: snapshot) }
        XCTAssertNil(try db.activeMapping(trust: trust(head: 1)))
        XCTAssertEqual(try db.head(), 1)
        XCTAssertEqual(String(reflecting: ticket), "GatewayProbeReservation(redacted)")
        _ = try activate(db, activation(candidate), head: 1)
        XCTAssertNotNil(try db.activeMapping(trust: trust(head: 2)))
    }

    func testProbeRetryHonorsFloorProviderDelayBudgetAndLateCallbacks() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true, probePolicy: probePolicy(2)), snapshot = UUID()
        _ = try admit(db)
        let first = try reserve(db, snapshot: snapshot); _ = try take(db, first, snapshot: snapshot)
        XCTAssertTrue(try finish(db, first, .retry(minimumDelayMillis: 200)))
        XCTAssertEqual(try db.probeProgress(candidateOperationID: id(1))?.retryAtMilliseconds, 300)
        probeFails(.retryNotDue) { try reserve(db, snapshot: snapshot, moment: 299) }
        let second = try reserve(db, snapshot: snapshot, moment: 300)
        XCTAssertEqual(second.number, 2)
        XCTAssertFalse(try finish(db, first, .accepted, moment: 300))
        _ = try take(db, second, snapshot: snapshot, moment: 300)
        XCTAssertTrue(try finish(db, second, .retry(minimumDelayMillis: 0), moment: 300))
        XCTAssertEqual(try db.probeProgress(candidateOperationID: id(1))?.status, .terminal)
        probeFails(.finished) { try reserve(db, snapshot: snapshot, moment: 400) }
        XCTAssertEqual(try db.head(), 1)
        XCTAssertFalse(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 1)
    }

    func testProbeRetryCannotExtendCandidateOrOverflowClock() throws {
        for delay: UInt64 in [0, 1000, .max] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true, probePolicy: probePolicy()), snapshot = UUID()
            _ = try admit(db); let ticket = try reserve(db, snapshot: snapshot); _ = try take(db, ticket, snapshot: snapshot)
            XCTAssertTrue(try finish(db, ticket, .retry(minimumDelayMillis: delay)))
            let progress = try XCTUnwrap(db.probeProgress(candidateOperationID: id(1)))
            XCTAssertEqual(progress.status, delay == 0 ? .retryable : .terminal)
            XCTAssertEqual(progress.retryAtMilliseconds, delay == 0 ? 200 : nil)
        }
    }

    func testProbeTakeRechecksTrustRevocationActivationAndBothDeadlines() throws {
        for action in 0...5 {
            let fixture = try Fixture(), db = try open(fixture, initialize: true, probePolicy: probePolicy()), snapshot = UUID()
            let candidate = try candidate(); _ = try admit(db, candidate)
            let ticket = try reserve(db, snapshot: snapshot)
            switch action {
            case 0: probeFails(.staleReservation) { try take(db, ticket, snapshot: UUID()) }
            case 1: XCTAssertThrowsError(try take(db, ticket, snapshot: snapshot, active: false))
            case 2:
                _ = try revoke(db, revision: 2, head: 1)
                fails(.revokedEnrollment) { try take(db, ticket, head: 2, snapshot: snapshot) }
            case 3:
                _ = try activate(db, activation(candidate), head: 1)
                fails(.unavailableCandidate) { try take(db, ticket, head: 2, snapshot: snapshot) }
            case 4: fails(.unavailableCandidate) { try take(db, ticket, snapshot: snapshot, wall: 2000) }
            default: fails(.unavailableCandidate) { try take(db, ticket, snapshot: snapshot, moment: 1100) }
            }
            XCTAssertEqual(try db.probeProgress(candidateOperationID: id(1))?.status, .reserved)
        }
    }

    func testProbeCancellationBeforeDispatchIsTerminalAndProviderFailureDoesNotRevoke() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true, probePolicy: probePolicy()), snapshot = UUID()
        _ = try admit(db); let ticket = try reserve(db, snapshot: snapshot)
        XCTAssertTrue(try finish(db, ticket, .terminal))
        probeFails(.staleReservation) { try take(db, ticket, snapshot: snapshot) }
        probeFails(.finished) { try reserve(db, snapshot: snapshot) }
        XCTAssertFalse(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
        _ = try admit(db, candidate(2, revision: 2), head: 1)
        let next = try reserve(db, operation: 2, head: 2, snapshot: snapshot)
        _ = try take(db, next, head: 2, snapshot: snapshot)
        _ = try revoke(db, revision: 3, head: 2)
        XCTAssertTrue(try finish(db, next, .retry(minimumDelayMillis: 1)))
        XCTAssertEqual(try db.probeProgress(candidateOperationID: id(2))?.status, .terminal)
        XCTAssertTrue(try db.isPhoneRevoked(phoneID: id(6), enrollmentEpoch: id(7)))
    }

    func testRestartRetiresProbeReservationsWithoutRenewingCandidateOrBudget() throws {
        for dispatch in [false, true] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true, probePolicy: probePolicy()), snapshot = UUID()
            _ = try admit(db); let ticket = try reserve(db, snapshot: snapshot)
            if dispatch { _ = try take(db, ticket, snapshot: snapshot) }
            try db.close()
            let reopened = try open(fixture, probePolicy: probePolicy())
            XCTAssertEqual(try reopened.probeProgress(candidateOperationID: id(1))?.status, .terminal)
            XCTAssertEqual(try reopened.probeProgress(candidateOperationID: id(1))?.number, 1)
            probeFails(.staleReservation) { try take(reopened, ticket, snapshot: snapshot, moment: 0) }
            probeFails(.staleReservation) { try finish(reopened, ticket, .accepted, moment: 0) }
            fails(.unavailableCandidate) { try reserve(reopened, snapshot: snapshot, moment: 0) }
            XCTAssertEqual(try reopened.head(), 1)
        }
    }

    func testProbeWritesRollBackReservationDispatchAndOutcomeOnStorageFailure() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true, probePolicy: probePolicy()), snapshot = UUID()
        _ = try admit(db)
        try fixture.sql("CREATE TRIGGER reject_insert BEFORE INSERT ON gateway_probes_v3 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        XCTAssertThrowsError(try reserve(db, snapshot: snapshot))
        XCTAssertNil(try db.probeProgress(candidateOperationID: id(1)))
        try fixture.sql("DROP TRIGGER reject_insert")
        let ticket = try reserve(db, snapshot: snapshot)
        try fixture.sql("CREATE TRIGGER reject_update BEFORE UPDATE ON gateway_probes_v3 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        XCTAssertThrowsError(try take(db, ticket, snapshot: snapshot))
        XCTAssertEqual(try db.probeProgress(candidateOperationID: id(1))?.status, .reserved)
        try fixture.sql("DROP TRIGGER reject_update")
        _ = try take(db, ticket, snapshot: snapshot)
        try fixture.sql("CREATE TRIGGER reject_update BEFORE UPDATE ON gateway_probes_v3 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        XCTAssertThrowsError(try finish(db, ticket, .accepted))
        XCTAssertEqual(try db.probeProgress(candidateOperationID: id(1))?.status, .dispatched)
        try fixture.sql("DROP TRIGGER reject_update")
        XCTAssertTrue(try finish(db, ticket, .accepted))
    }

    func testProbePolicyDisabledUnknownCandidateAndCorruptionFailClosed() throws {
        for attempts in [0, 33] { XCTAssertThrowsError(try probePolicy(attempts)) }
        XCTAssertThrowsError(try probePolicy(delay: 0)); XCTAssertThrowsError(try probePolicy(ttl: 2_419_201))
        let fixture = try Fixture(), disabled = try open(fixture, initialize: true), snapshot = UUID()
        _ = try admit(disabled)
        probeFails(.disabled) { try reserve(disabled, snapshot: snapshot) }
        try disabled.close()
        let db = try open(fixture, probePolicy: probePolicy())
        fails(.unavailableCandidate) { try reserve(db, operation: 42, snapshot: snapshot) }
        _ = try admit(db, candidate(2, revision: 2), head: 1)
        let ticket = try reserve(db, operation: 2, head: 2, snapshot: snapshot)
        try fixture.sql("UPDATE gateway_probes_v3 SET number=zeroblob(8)")
        fails(.corruptData) { try take(db, ticket, head: 2, snapshot: snapshot) }
        fails(.unavailable) { try db.head() }
    }

    func testSchemaTwoMigrationKeepsActiveMappingAndStartsWithNoProbeAttempts() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), candidate = try candidate()
        _ = try admit(db, candidate); _ = try activate(db, activation(candidate), head: 1); try db.close()
        try fixture.sql("DROP TABLE gateway_submission_controls_v4; DROP TABLE gateway_probes_v3; PRAGMA user_version=2")
        fails(.incompatibleStore) { try open(fixture) }
        let migrated = try open(fixture, migrate: true, probePolicy: probePolicy())
        XCTAssertEqual(try fixture.scalar("PRAGMA user_version"), 4)
        XCTAssertEqual(try migrated.head(), 2)
        XCTAssertEqual(try migrated.activeMapping(trust: trust(head: 2))?.activation.binding, candidate.binding)
        XCTAssertNil(try migrated.probeProgress(candidateOperationID: id(1)))
    }

    private func headOwner(_ gatewayKey: P256.Signing.PrivateKey, lifetime: UInt64 = 100, maximum: Int = 8) throws -> GatewayHeadQueryOwner {
        try GatewayHeadQueryOwner(registration: identity(), gatewayPublicKey: gatewayKey.publicKey.x963Representation,
            clockEpoch: epoch, lifetimeMillis: lifetime, maximumQueries: maximum)
    }
    private func headMoment(_ ms: UInt64) -> AuthorityMoment { AuthorityMoment(epoch: epoch, milliseconds: ms) }
    private func headFails(_ expected: GatewayHeadReplyError, _ action: () throws -> Any,
                           file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try action(), file: file, line: line) {
            XCTAssertEqual($0 as? GatewayHeadReplyError, expected, file: file, line: line)
        }
    }
    private func resignHead(_ original: GatewayHeadReply, key: P256.Signing.PrivateKey,
                            change: (inout [UInt64: CBORValue]) throws -> Void) throws -> GatewayHeadReply {
        let limits = try CBORLimits(maxBytes: 70_000, maxDepth: 8, maxItems: 128)
        guard case var .map(fields) = try DeterministicCBOR.decode(original.canonicalPayload, limits: limits) else { fatalError() }
        try change(&fields)
        let payload = try DeterministicCBOR.encode(.map(fields), limits: limits)
        return GatewayHeadReply(canonicalPayload: payload,
            signature: try key.signature(for: Data("Remozio/GatewayHeadReply/v1\u{0}".utf8) + payload).rawRepresentation)
    }

    func testFreshHeadRepliesCoverEmptyCandidateActivationAndRevocation() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        let gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        func verify(_ revision: UInt64, kind: UInt64) throws {
            let query = try owner.makeQuery(now: headMoment(revision + 1))
            let reply = try db.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
            let accepted = try owner.accept(reply, now: headMoment(revision + 2))
            XCTAssertEqual(accepted.evidence.revision, revision)
            XCTAssertEqual(accepted.evidence.registration, try identity())
            XCTAssertEqual(accepted.receivedAt.milliseconds, revision + 2)
            switch accepted.evidence.receipt {
            case .candidate: XCTAssertEqual(kind, 1)
            case .recipient(let receipt): XCTAssertEqual(receipt.kind.rawValue, kind)
            case .submission(let receipt): XCTAssertEqual(receipt.control.kind.rawValue, kind)
            case .tombstone: XCTAssertEqual(kind, GatewayControlTombstone.receiptKind)
            case nil: XCTAssertEqual(kind, 0)
            }
            XCTAssertNil(reply.canonicalPayload.range(of: Data(token.utf8)))
            XCTAssertEqual(String(reflecting: reply), "GatewayHeadReply(redacted)")
            XCTAssertEqual(String(reflecting: accepted), "VerifiedGatewayHead(redacted)")
        }
        try verify(0, kind: 0)
        let candidate = try candidate(); _ = try admit(db, candidate); try verify(1, kind: 1)
        _ = try activate(db, activation(candidate), head: 1); try verify(2, kind: 2)
        _ = try revoke(db); try verify(3, kind: 3)
        XCTAssertEqual(try db.head(), 3)
    }

    func testHeadRepliesAreSingleUseAndBoundToOneOwnerQuery() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), gateway = P256.Signing.PrivateKey()
        let owner = try headOwner(gateway), other = try headOwner(gateway)
        let first = try owner.makeQuery(now: headMoment(1)), second = try owner.makeQuery(now: headMoment(1))
        XCTAssertNotEqual(first, second)
        let reply = try db.headReply(canonicalQuery: first) { try gateway.signature(for: $0).rawRepresentation }
        _ = try other.makeQuery(now: headMoment(1))
        headFails(.unknownQuery) { try other.accept(reply, now: headMoment(2)) }
        _ = try owner.accept(reply, now: headMoment(2))
        headFails(.unknownQuery) { try owner.accept(reply, now: headMoment(2)) }
        let next = try db.headReply(canonicalQuery: second) { try gateway.signature(for: $0).rawRepresentation }
        _ = try owner.accept(next, now: headMoment(2))
        headFails(.unknownQuery) { try headOwner(gateway).accept(next, now: headMoment(2)) }
    }

    func testHeadReplyRequiresGatewayPinDomainAndUntamperedBytes() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), gateway = P256.Signing.PrivateKey()
        let owner = try headOwner(gateway), query = try owner.makeQuery(now: headMoment(1))
        let wrong = try db.headReply(canonicalQuery: query) { try key.signature(for: $0).rawRepresentation }
        headFails(.invalidSignature) { try owner.accept(wrong, now: headMoment(2)) }
        let correct = try db.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
        let raw = GatewayHeadReply(canonicalPayload: correct.canonicalPayload,
            signature: try gateway.signature(for: correct.canonicalPayload).rawRepresentation)
        headFails(.invalidSignature) { try owner.accept(raw, now: headMoment(2)) }
        var tampered = correct.canonicalPayload; tampered[tampered.count - 1] ^= 1
        headFails(.invalidSignature) { try owner.accept(GatewayHeadReply(canonicalPayload: tampered, signature: correct.signature), now: headMoment(2)) }
        headFails(.invalidSignature) { try owner.accept(GatewayHeadReply(canonicalPayload: correct.canonicalPayload, signature: Data()), now: headMoment(2)) }
        _ = try owner.accept(correct, now: headMoment(2))
    }

    func testGatewaySignatureCannotForgeRootReceiptOrHead() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db)
        let owner = try headOwner(gateway), query = try owner.makeQuery(now: headMoment(1))
        let reply = try db.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
        for (field, value) in [(UInt64(4), CBORValue.unsigned(999)), (5, .unsigned(3)), (7, .bytes(Data(repeating: 1, count: 64)))] {
            let forged = try resignHead(reply, key: gateway) { $0[field] = value }
            headFails(.invalidReceipt) { try owner.accept(forged, now: headMoment(2)) }
        }
        let unrelated = try candidate(revision: 1, phone: 9)
        let foreignKey = P256.Signing.PrivateKey()
        let bytes = try unrelated.encode(limits: limits)
        let input = try GatewayTokenCandidateSigningInput.make(wireVersion: 1, canonicalPayload: bytes, payloadLimits: limits, inputLimits: limits)
        let forged = try resignHead(reply, key: gateway) { fields in
            fields[6] = .bytes(bytes); fields[7] = .bytes(try foreignKey.signature(for: input).rawRepresentation)
        }
        headFails(.invalidReceipt) { try owner.accept(forged, now: headMoment(2)) }
        _ = try owner.accept(reply, now: headMoment(2))
    }

    func testHeadScopeVersionAndExactFieldsAreCheckedAfterGatewaySignature() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), gateway = P256.Signing.PrivateKey()
        let owner = try headOwner(gateway), query = try owner.makeQuery(now: headMoment(1))
        let reply = try db.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
        let wrongScope = try resignHead(reply, key: gateway) { $0[2] = .bytes(try identity(owner: 9).encode()) }
        headFails(.wrongScope) { try owner.accept(wrongScope, now: headMoment(2)) }
        let future = try resignHead(reply, key: gateway) { $0[0] = .unsigned(2) }
        headFails(.unsupportedVersion) { try owner.accept(future, now: headMoment(2)) }
        let extra = try resignHead(reply, key: gateway) { $0[8] = .unsigned(1) }
        headFails(.invalidMessage) { try owner.accept(extra, now: headMoment(2)) }
        let emptyWithReceipt = try resignHead(reply, key: gateway) { $0[7] = .bytes(Data([1])) }
        headFails(.invalidReceipt) { try owner.accept(emptyWithReceipt, now: headMoment(2)) }
        _ = try owner.accept(reply, now: headMoment(2))
    }

    func testHeadQueryExpiryCapacityAndInvalidation() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), gateway = P256.Signing.PrivateKey()
        let owner = try headOwner(gateway, lifetime: 10, maximum: 1)
        let query = try owner.makeQuery(now: headMoment(1))
        headFails(.capacityExceeded) { try owner.makeQuery(now: headMoment(2)) }
        let reply = try db.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
        headFails(.expired) { try owner.accept(reply, now: headMoment(11)) }
        headFails(.unknownQuery) { try owner.accept(reply, now: headMoment(11)) }
        _ = try owner.makeQuery(now: headMoment(11))
        _ = try owner.makeQuery(now: headMoment(21)) // Expired slots are reclaimed without a reply.
        owner.invalidate()
        headFails(.stopped) { try owner.makeQuery(now: headMoment(21)) }
        headFails(.stopped) { try owner.accept(reply, now: headMoment(21)) }
        XCTAssertThrowsError(try headOwner(gateway, lifetime: 0))
        XCTAssertThrowsError(try headOwner(gateway, maximum: 65))
    }

    func testHeadQueryClockDiscontinuityStopsOwnerAndOverflowCannotIssueQuery() throws {
        let gateway = P256.Signing.PrivateKey()
        for next in [headMoment(9), AuthorityMoment(epoch: UUID(), milliseconds: 10)] {
            let owner = try headOwner(gateway)
            _ = try owner.makeQuery(now: headMoment(10))
            headFails(.invalidClock) { try owner.makeQuery(now: next) }
            headFails(.stopped) { try owner.makeQuery(now: headMoment(11)) }
        }
        let owner = try headOwner(gateway)
        headFails(.invalidClock) { try owner.makeQuery(now: headMoment(UInt64.max)) }
    }

    func testWrongQueryScopeAndClosedDatabaseNeverReachSigner() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), gateway = P256.Signing.PrivateKey()
        let foreign = try GatewayHeadQueryOwner(registration: identity(owner: 9), gatewayPublicKey: gateway.publicKey.x963Representation, clockEpoch: epoch)
        let query = try foreign.makeQuery(now: headMoment(1))
        var calls = 0
        headFails(.wrongScope) { try db.headReply(canonicalQuery: query) { _ in calls += 1; return Data(repeating: 0, count: 64) } }
        XCTAssertThrowsError(try db.headReply(canonicalQuery: Data(repeating: 0, count: 1025)) { _ in calls += 1; return Data() })
        try db.close()
        XCTAssertThrowsError(try db.headReply(canonicalQuery: query) { _ in calls += 1; return Data() })
        XCTAssertEqual(calls, 0)
    }

    func testAuthenticatedHistoricalReceiptRemainsEvidenceAfterExpiryAndReopen() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db); try db.close()
        let reopened = try open(fixture), owner = try headOwner(gateway)
        let query = try owner.makeQuery(now: headMoment(50_000))
        let reply = try reopened.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
        let accepted = try owner.accept(reply, now: headMoment(50_001))
        XCTAssertEqual(accepted.evidence.revision, 1)
        XCTAssertNil(try reopened.activeMapping(trust: trust(head: 1)))
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
    }

    private func collectedHead(_ db: GatewayDatabase, owner: GatewayHeadQueryOwner, key: P256.Signing.PrivateKey) throws -> VerifiedGatewayHead {
        let query = try owner.makeQuery(now: headMoment(1))
        let reply = try db.headReply(canonicalQuery: query) { try key.signature(for: $0).rawRepresentation }
        return try owner.accept(reply, now: headMoment(1))
    }
    private func collectionFails(_ error: GatewayHistoryCollectionError, _ action: () throws -> Any,
                                 file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try action(), file: file, line: line) {
            XCTAssertEqual($0 as? GatewayHistoryCollectionError, error, file: file, line: line)
        }
    }

    func testCollectorAnchorsMultiplePagesIncludingRevocationAndCompletesOnce() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        let proposed = try candidate(); _ = try admit(db, proposed)
        _ = try activate(db, activation(proposed), head: 1); _ = try revoke(db)
        let head = try collectedHead(db, owner: owner, key: gateway)
        let collector = try GatewayHistoryCollector(head: head, afterRevision: 0)
        let first = try owner.acceptHistory(historyReply(db, owner: owner, key: gateway, after: 0, through: 3, maximum: 2), now: headMoment(1))
        XCTAssertNil(try collector.accept(first)); XCTAssertEqual(collector.nextAfterRevision, 2)
        let last = try owner.acceptHistory(historyReply(db, owner: owner, key: gateway, after: 2, through: 3), now: headMoment(1))
        let result = try XCTUnwrap(collector.accept(last))
        XCTAssertEqual(result.records.map(\.revision), [1, 2, 3]); XCTAssertEqual(result.afterRevision, 0)
        XCTAssertEqual(result.head.evidence.receipt?.canonicalPayload, result.records.last?.canonicalPayload)
        XCTAssertNil(collector.nextAfterRevision)
        XCTAssertEqual(String(reflecting: result), "VerifiedGatewayHistory(redacted)")
        collectionFails(.stopped) { try collector.accept(last) }
        XCTAssertEqual(try db.head(), 3)
    }

    func testCollectorRejectsMissingRevisionAndCannotResumeAfterFailure() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        _ = try admit(db); _ = try admit(db, candidate(3, revision: 3), head: 1)
        let collector = try GatewayHistoryCollector(head: collectedHead(db, owner: owner, key: gateway), afterRevision: 0)
        let page = try owner.acceptHistory(historyReply(db, owner: owner, key: gateway, after: 0, through: 3), now: headMoment(1))
        collectionFails(.incompleteHistory) { try collector.accept(page) }
        XCTAssertNil(collector.nextAfterRevision)
        collectionFails(.stopped) { try collector.accept(page) }
    }

    func testCollectorRejectsOtherQueryOwnerEvenWithIdenticalPins() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        _ = try admit(db)
        let collector = try GatewayHistoryCollector(head: collectedHead(db, owner: owner, key: gateway), afterRevision: 0)
        let other = try headOwner(gateway)
        let page = try other.acceptHistory(historyReply(db, owner: other, key: gateway, after: 0, through: 1), now: headMoment(1))
        collectionFails(.wrongQueryOwner) { try collector.accept(page) }
    }

    func testCollectorRejectsRangeChangesRepeatedPagesAndEarlyTerminal() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        _ = try admit(db); _ = try admit(db, candidate(2, revision: 2), head: 1)
        let head = try collectedHead(db, owner: owner, key: gateway)
        let wrong = try owner.acceptHistory(historyReply(db, owner: owner, key: gateway, after: 1, through: 2), now: headMoment(1))
        collectionFails(.wrongRange) { try GatewayHistoryCollector(head: head, afterRevision: 0).accept(wrong) }
        let first = try owner.acceptHistory(historyReply(db, owner: owner, key: gateway, after: 0, through: 2, maximum: 1), now: headMoment(1))
        let collector = try GatewayHistoryCollector(head: head, afterRevision: 0)
        XCTAssertNil(try collector.accept(first))
        collectionFails(.wrongRange) { try collector.accept(first) }
        let original = try historyReply(db, owner: owner, key: gateway, after: 0, through: 2, maximum: 1)
        let early = try changeHistory(original, key: gateway) { $0[7] = .boolean(false) }
        let page = try owner.acceptHistory(early, now: headMoment(1))
        collectionFails(.incompleteHistory) { try GatewayHistoryCollector(head: head, afterRevision: 0).accept(page) }
        let emptyReply = try historyReply(db, owner: owner, key: gateway, after: 0, through: 2)
        let empty = try changeHistory(emptyReply, key: gateway) { $0[6] = .array([]) }
        let emptyPage = try owner.acceptHistory(empty, now: headMoment(1))
        collectionFails(.incompleteHistory) { try GatewayHistoryCollector(head: head, afterRevision: 0).accept(emptyPage) }
    }

    func testCollectorRejectsSignedHistoryThatConflictsWithAnchoredHead() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        _ = try admit(db)
        let head = try collectedHead(db, owner: owner, key: gateway)
        let original = try historyReply(db, owner: owner, key: gateway, after: 0, through: 1)
        let alternative = try candidate(challenge: 99), payload = try alternative.encode(limits: limits)
        let signature = try key.signature(for: GatewayTokenCandidateSigningInput.make(wireVersion: 1,
            canonicalPayload: payload, payloadLimits: limits, inputLimits: limits)).rawRepresentation
        let reply = try changeHistory(original, key: gateway) {
            $0[6] = .array([.map([0: .unsigned(1), 1: .bytes(payload), 2: .bytes(signature), 3: .unsigned(1)])])
        }
        let page = try owner.acceptHistory(reply, now: headMoment(1))
        collectionFails(.conflictingHead) { try GatewayHistoryCollector(head: head, afterRevision: 0).accept(page) }
    }

    func testCollectorRejectsOperationReuseAcrossIndependentlyVerifiedPages() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        _ = try admit(db); _ = try admit(db, candidate(2, revision: 2), head: 1)
        let collector = try GatewayHistoryCollector(head: collectedHead(db, owner: owner, key: gateway), afterRevision: 0)
        let first = try owner.acceptHistory(historyReply(db, owner: owner, key: gateway, after: 0, through: 2, maximum: 1), now: headMoment(1))
        XCTAssertNil(try collector.accept(first))
        let original = try historyReply(db, owner: owner, key: gateway, after: 1, through: 2)
        let duplicate = try candidate(2, revision: 2, operation: 1), payload = try duplicate.encode(limits: limits)
        let signature = try key.signature(for: GatewayTokenCandidateSigningInput.make(wireVersion: 1,
            canonicalPayload: payload, payloadLimits: limits, inputLimits: limits)).rawRepresentation
        let reply = try changeHistory(original, key: gateway) {
            $0[6] = .array([.map([0: .unsigned(1), 1: .bytes(payload), 2: .bytes(signature), 3: .unsigned(2)])])
        }
        let page = try owner.acceptHistory(reply, now: headMoment(1))
        collectionFails(.duplicateOperation) { try collector.accept(page) }
        XCTAssertNil(collector.nextAfterRevision)
    }

    func testCollectorComparesCanonicalReceiptRatherThanSignatureBytes() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        let proposed = try candidate(); _ = try admit(db, proposed)
        let head = try collectedHead(db, owner: owner, key: gateway)
        let original = try historyReply(db, owner: owner, key: gateway, after: 0, through: 1)
        let payload = try proposed.encode(limits: limits)
        let signature = try key.signature(for: GatewayTokenCandidateSigningInput.make(wireVersion: 1,
            canonicalPayload: payload, payloadLimits: limits, inputLimits: limits)).rawRepresentation
        let reply = try changeHistory(original, key: gateway) {
            $0[6] = .array([.map([0: .unsigned(1), 1: .bytes(payload), 2: .bytes(signature), 3: .unsigned(1)])])
        }
        let page = try owner.acceptHistory(reply, now: headMoment(1))
        XCTAssertNotNil(try GatewayHistoryCollector(head: head, afterRevision: 0).accept(page))
    }

    func testCollectorEnforcesTotalBoundsAndExplicitInvalidation() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        _ = try admit(db); _ = try admit(db, candidate(2, revision: 2), head: 1)
        let head = try collectedHead(db, owner: owner, key: gateway)
        collectionFails(.capacityExceeded) { try GatewayHistoryCollector(head: head, afterRevision: 0, maximumRecords: 1) }
        collectionFails(.invalidConfiguration) { try GatewayHistoryCollector(head: head, afterRevision: 2) }
        collectionFails(.invalidConfiguration) { try GatewayHistoryCollector(head: head, afterRevision: 0, maximumBytes: 0) }
        let page = try owner.acceptHistory(historyReply(db, owner: owner, key: gateway, after: 0, through: 2), now: headMoment(1))
        let exact = page.page.records.reduce(0) { $0 + $1.canonicalPayload.count + $1.signature.count }
        collectionFails(.capacityExceeded) { try GatewayHistoryCollector(head: head, afterRevision: 0, maximumBytes: exact - 1).accept(page) }
        XCTAssertNotNil(try GatewayHistoryCollector(head: head, afterRevision: 0, maximumBytes: exact).accept(page))
        let stopped = try GatewayHistoryCollector(head: head, afterRevision: 0); stopped.invalidate()
        XCTAssertNil(stopped.nextAfterRevision); collectionFails(.stopped) { try stopped.accept(page) }
    }

    func testCollectorAcceptsUnsignedMaximumAndRejectsOlderPages() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey(), owner = try headOwner(gateway)
        _ = try admit(db, candidate(revision: UInt64.max))
        let page = try owner.acceptHistory(historyReply(db, owner: owner, key: gateway, after: UInt64.max - 1, through: UInt64.max), now: headMoment(1))
        let head = try collectedHead(db, owner: owner, key: gateway)
        let collector = try GatewayHistoryCollector(head: head, afterRevision: UInt64.max - 1)
        XCTAssertEqual(try collector.accept(page)?.records.last?.revision, UInt64.max)
        let query = try owner.makeQuery(now: headMoment(2))
        let reply = try db.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
        let laterHead = try owner.accept(reply, now: headMoment(2))
        collectionFails(.invalidClock) { try GatewayHistoryCollector(head: laterHead, afterRevision: UInt64.max - 1).accept(page) }
    }

    private func historyReply(_ db: GatewayDatabase, owner: GatewayHeadQueryOwner, key: P256.Signing.PrivateKey,
                              after: UInt64, through: UInt64, maximum: Int = 16) throws -> GatewayControlHistoryReply {
        let query = try owner.makeHistoryQuery(afterRevision: after, throughRevision: through, maximumRecords: maximum, now: headMoment(1))
        return try db.controlHistoryReply(canonicalQuery: query) { try key.signature(for: $0).rawRepresentation }
    }
    private func changeHistory(_ original: GatewayControlHistoryReply, key: P256.Signing.PrivateKey,
                               change: (inout [UInt64: CBORValue]) throws -> Void) throws -> GatewayControlHistoryReply {
        let limits = try CBORLimits(maxBytes: 1_100_000, maxDepth: 6, maxItems: 512)
        guard case var .map(fields) = try DeterministicCBOR.decode(original.canonicalPayload, limits: limits) else { fatalError() }
        try change(&fields)
        let payload = try DeterministicCBOR.encode(.map(fields), limits: limits)
        return GatewayControlHistoryReply(canonicalPayload: payload,
            signature: try key.signature(for: Data("Remozio/GatewayControlHistory/v1\u{0}".utf8) + payload).rawRepresentation)
    }

    func testSignedHistoryPaginatesAllControlKindsWithoutExposingTokens() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey()
        let proposed = try candidate(); _ = try admit(db, proposed)
        _ = try activate(db, activation(proposed), head: 1); _ = try revoke(db)
        let owner = try headOwner(gateway)
        let first = try historyReply(db, owner: owner, key: gateway, after: 0, through: 3, maximum: 2)
        let page = try owner.acceptHistory(first, now: headMoment(1)).page
        XCTAssertEqual(page.records.map(\.revision), [1, 2]); XCTAssertTrue(page.hasMore); XCTAssertFalse(page.coversRequestedRange)
        XCTAssertNil(first.canonicalPayload.range(of: Data(token.utf8)))
        let second = try historyReply(db, owner: owner, key: gateway, after: 2, through: 3, maximum: 2)
        let last = try owner.acceptHistory(second, now: headMoment(1)).page
        XCTAssertEqual(last.records.map(\.revision), [3]); XCTAssertFalse(last.hasMore); XCTAssertTrue(last.coversRequestedRange)
        guard case .recipient(let revocation) = last.records[0] else { return XCTFail("Expected revocation") }
        XCTAssertEqual(revocation.kind, .phoneRevocation)
        XCTAssertEqual(try db.head(), 3)
        let complete = try historyReply(db, owner: owner, key: gateway, after: 0, through: 3)
        XCTAssertTrue(try owner.acceptHistory(complete, now: headMoment(1)).page.coversRequestedRange)
    }

    func testHistoryKeepsMissingRevisionsExplicit() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db); _ = try admit(db, candidate(3, revision: 3), head: 1)
        let owner = try headOwner(gateway)
        for (after, through, expected) in [(UInt64(0), UInt64(3), [UInt64(1), 3]), (1, 2, [])] {
            let reply = try historyReply(db, owner: owner, key: gateway, after: after, through: through)
            let page = try owner.acceptHistory(reply, now: headMoment(1)).page
            XCTAssertEqual(page.records.map(\.revision), expected)
            XCTAssertFalse(page.hasMore); XCTAssertFalse(page.coversRequestedRange)
        }
    }

    func testHistoryQueryDoesNotExpandWhenGatewayHeadAdvances() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db)
        let owner = try headOwner(gateway)
        let query = try owner.makeHistoryQuery(afterRevision: 0, throughRevision: 1, now: headMoment(1))
        _ = try admit(db, candidate(2, revision: 2), head: 1)
        let reply = try db.controlHistoryReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
        let page = try owner.acceptHistory(reply, now: headMoment(2)).page
        XCTAssertEqual(page.records.map(\.revision), [1]); XCTAssertTrue(page.coversRequestedRange)
        XCTAssertEqual(try db.head(), 2)
    }

    func testHistoryRequiresGatewaySignatureAndEachRootSignature() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db)
        let owner = try headOwner(gateway), reply = try historyReply(db, owner: owner, key: gateway, after: 0, through: 1)
        let wrongGateway = try changeHistory(reply, key: key) { _ in }
        headFails(.invalidSignature) { try owner.acceptHistory(wrongGateway, now: headMoment(2)) }
        let wrongRoot = try changeHistory(reply, key: gateway) { fields in
            guard case var .array(entries) = fields[6], case var .map(record) = entries[0] else { fatalError() }
            record[2] = .bytes(Data(repeating: 1, count: 64)); entries[0] = .map(record); fields[6] = .array(entries)
        }
        headFails(.invalidReceipt) { try owner.acceptHistory(wrongRoot, now: headMoment(2)) }
        _ = try owner.acceptHistory(reply, now: headMoment(2))
        headFails(.unknownQuery) { try owner.acceptHistory(reply, now: headMoment(2)) }
    }

    func testHistoryRejectsChangedRangesOrderingVersionsAndContinuationClaims() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db); _ = try admit(db, candidate(2, revision: 2), head: 1)
        let owner = try headOwner(gateway), reply = try historyReply(db, owner: owner, key: gateway, after: 0, through: 2, maximum: 2)
        let changedRange = try changeHistory(reply, key: gateway) { $0[5] = .unsigned(3) }
        headFails(.invalidMessage) { try owner.acceptHistory(changedRange, now: headMoment(2)) }
        let duplicate = try changeHistory(reply, key: gateway) { fields in
            guard case let .array(entries) = fields[6] else { fatalError() }
            fields[6] = .array([entries[0], entries[0]])
        }
        headFails(.invalidReceipt) { try owner.acceptHistory(duplicate, now: headMoment(2)) }
        let future = try changeHistory(reply, key: gateway) { $0[0] = .unsigned(2) }
        headFails(.unsupportedVersion) { try owner.acceptHistory(future, now: headMoment(2)) }
        let moreAfterEnd = try changeHistory(reply, key: gateway) { $0[7] = .boolean(true) }
        headFails(.invalidMessage) { try owner.acceptHistory(moreAfterEnd, now: headMoment(2)) }
        let noProgress = try changeHistory(reply, key: gateway) { $0[6] = .array([]); $0[7] = .boolean(true) }
        headFails(.invalidMessage) { try owner.acceptHistory(noProgress, now: headMoment(2)) }
        _ = try owner.acceptHistory(reply, now: headMoment(2))
    }

    func testHeadAndHistoryQueriesCannotConsumeEachOthersNonceOrSignature() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db)
        let owner = try headOwner(gateway)
        let query = try owner.makeQuery(now: headMoment(1))
        let head = try db.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
        let history = try historyReply(db, owner: owner, key: gateway, after: 0, through: 1)
        headFails(.invalidSignature) { try owner.accept(GatewayHeadReply(canonicalPayload: history.canonicalPayload, signature: history.signature), now: headMoment(2)) }
        headFails(.invalidSignature) { try owner.acceptHistory(GatewayControlHistoryReply(canonicalPayload: head.canonicalPayload, signature: head.signature), now: headMoment(2)) }
        guard case let .map(queryFields) = try DeterministicCBOR.decode(query, limits: limits) else { fatalError() }
        let stolenNonce = try changeHistory(history, key: gateway) { $0[3] = queryFields[3] }
        headFails(.unknownQuery) { try owner.acceptHistory(stolenNonce, now: headMoment(2)) }
        _ = try owner.accept(head, now: headMoment(2)); _ = try owner.acceptHistory(history, now: headMoment(2))
    }

    func testHistoryQueriesShareCapacityExpiryAndInvalidationWithHeadQueries() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db)
        let owner = try headOwner(gateway, lifetime: 10, maximum: 1)
        let reply = try historyReply(db, owner: owner, key: gateway, after: 0, through: 1)
        headFails(.capacityExceeded) { try owner.makeQuery(now: headMoment(1)) }
        headFails(.expired) { try owner.acceptHistory(reply, now: headMoment(11)) }
        _ = try owner.makeHistoryQuery(afterRevision: 0, throughRevision: 1, now: headMoment(11))
        owner.invalidate()
        headFails(.stopped) { try owner.acceptHistory(reply, now: headMoment(11)) }
        XCTAssertThrowsError(try db.controlHistory(afterRevision: 0, throughRevision: 1, maximumRecords: 17))
        XCTAssertThrowsError(try db.controlHistory(afterRevision: 1, throughRevision: 1, maximumRecords: 1))
        XCTAssertThrowsError(try db.controlHistory(afterRevision: 0, throughRevision: 2, maximumRecords: 1))
        XCTAssertEqual(try db.head(), 1)
    }

    func testHistoryPaginationUsesUnsignedRevisionsAndPreservesHistoricalDataAfterReopen() throws {
        let f = try Fixture(), db = try open(f, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db, candidate(revision: UInt64.max))
        try db.close()
        let reopened = try open(f), owner = try headOwner(gateway)
        let reply = try historyReply(reopened, owner: owner, key: gateway, after: UInt64.max - 1, through: UInt64.max)
        let page = try owner.acceptHistory(reply, now: headMoment(2)).page
        XCTAssertEqual(page.records.map(\.revision), [UInt64.max]); XCTAssertTrue(page.coversRequestedRange)
        XCTAssertEqual(try f.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
    }

    private func submission(_ kind: GatewaySubmissionKind = .rotation, credential: UInt8 = 30, operation: UInt8 = 31,
                            revision: UInt64 = 1, publicKey: Data? = nil, issued: UInt64 = 1000, expires: UInt64 = 2000) throws -> GatewaySubmissionControl {
        try GatewaySubmissionControl(kind: kind,
            binding: GatewaySubmissionBinding(ownerID: id(1), macID: id(2), accountID: id(3), gatewayID: id(4), lifecycleEpoch: id(5)),
            revision: revision, operationID: id(operation), issuedAtUnixMillis: issued, expiresAtUnixMillis: expires,
            credentialID: id(credential), publicKey: kind == .rotation ? publicKey ?? P256.Signing.PrivateKey().publicKey.x963Representation : nil)
    }
    private func submissionTrust(_ head: UInt64, active: Bool = true) throws -> GatewaySubmissionTrust {
        GatewaySubmissionTrust(registration: try identity(), active: active, revision: UUID(), appliedControlRevision: head)
    }
    private func applySubmission(_ db: GatewayDatabase, _ control: GatewaySubmissionControl, head: UInt64 = 0,
                                 wall: UInt64 = 1000, monotonic: UInt64 = 100, signingKey: P256.Signing.PrivateKey? = nil) throws -> GatewaySubmissionApplication {
        let payload = try control.encode(limits: limits)
        let input = try GatewaySubmissionSigningInput.make(wireVersion: 1, kind: control.kind, canonicalPayload: payload,
            payloadLimits: limits, inputLimits: limits)
        return try db.applySubmission(canonicalPayload: payload, signature: (signingKey ?? key).signature(for: input).rawRepresentation,
            wireVersion: 1, trust: submissionTrust(head), nowUnixMillis: wall, now: AuthorityMoment(epoch: epoch, milliseconds: monotonic))
    }

    func testSubmissionRotationRetiresOldIdentityAndLateRevocationLeavesReplacementActive() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        let first = try submission(), replacement = try submission(credential: 40, operation: 41, revision: 2)
        _ = try applySubmission(db, first)
        XCTAssertEqual(try db.activeSubmissionCredential(trust: submissionTrust(1))?.publicKey, first.publicKey)
        _ = try applySubmission(db, replacement, head: 1)
        _ = try applySubmission(db, submission(.revocation, operation: 42, revision: 3), head: 2)
        XCTAssertEqual(try db.activeSubmissionCredential(trust: submissionTrust(3))?.credentialID, id(40))
        fails(.revokedCredential) { try applySubmission(db, submission(operation: 43, revision: 4), head: 3) }
        fails(.retiredCredential) { try applySubmission(db, submission(credential: 40, operation: 44, revision: 4), head: 3) }
        _ = try applySubmission(db, submission(.revocation, credential: 40, operation: 45, revision: 4), head: 3)
        XCTAssertNil(try db.activeSubmissionCredential(trust: submissionTrust(4)))
        XCTAssertEqual(try db.head(), 4)
        XCTAssertFalse(try applySubmission(db, first, head: 4, wall: 99_999).inserted)
        XCTAssertNil(try db.activeSubmissionCredential(trust: submissionTrust(4)))
        try db.close()
        let reopened = try open(fixture)
        XCTAssertFalse(try applySubmission(reopened, replacement, head: 4, wall: 99_999, monotonic: 0).inserted)
        XCTAssertNil(try reopened.activeSubmissionCredential(trust: submissionTrust(4)))
        XCTAssertEqual(try reopened.submissionReceipt(operationID: id(31))?.canonicalPayload, try first.encode(limits: limits))
    }

    func testSubmissionUnknownRevocationIsRetainedAndCannotBeReenrolled() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try applySubmission(db, submission(.revocation))
        XCTAssertNil(try db.activeSubmissionCredential(trust: submissionTrust(1)))
        fails(.revokedCredential) { try applySubmission(db, submission(operation: 32, revision: 2), head: 1) }
        XCTAssertEqual(try db.head(), 1)
        _ = try applySubmission(db, submission(credential: 40, operation: 41, revision: 2), head: 1)
        XCTAssertEqual(try db.activeSubmissionCredential(trust: submissionTrust(2))?.credentialID, id(40))
    }

    func testSubmissionSharesOperationIdentityAndCapacityWithOtherControls() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true, maximum: 2)
        _ = try admit(db)
        fails(.operationConflict) { try applySubmission(db, submission(operation: 1, revision: 2), head: 1) }
        _ = try applySubmission(db, submission(revision: 2), head: 1)
        fails(.operationConflict) { try admit(db, candidate(2, revision: 3, operation: 31), head: 2) }
        fails(.operationConflict) { try revoke(db, revision: 3, head: 2, operation: 31) }
        _ = try revoke(db, revision: 3, head: 2)
        fails(.operationConflict) { try applySubmission(db, submission(.revocation, operation: 60, revision: 4), head: 3) }
        fails(.capacityExceeded) { try applySubmission(db, submission(.revocation, operation: 42, revision: 4), head: 3) }
        fails(.capacityExceeded) { try admit(db, candidate(3, revision: 4, phone: 8), head: 3) }
        XCTAssertFalse(try applySubmission(db, submissionReceiptControl(db, operation: 31), head: 3).inserted)
        XCTAssertEqual(try db.head(), 3)
    }
    private func submissionReceiptControl(_ db: GatewayDatabase, operation: UInt8) throws -> GatewaySubmissionControl {
        try XCTUnwrap(db.submissionReceipt(operationID: id(operation))).control
    }

    func testSubmissionFailuresDoNotMutateCredentialOrCounter() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        let first = try submission(), intruder = P256.Signing.PrivateKey()
        XCTAssertThrowsError(try applySubmission(db, first, signingKey: intruder))
        XCTAssertThrowsError(try applySubmission(db, first, wall: 999))
        XCTAssertThrowsError(try applySubmission(db, first, wall: 2000))
        XCTAssertThrowsError(try applySubmission(db, submission(expires: 2001)))
        XCTAssertThrowsError(try applySubmission(db, submission(publicKey: Data([4]) + Data(repeating: 0, count: 64))))
        fails(.headMismatch) { try applySubmission(db, first, head: 1) }
        XCTAssertEqual(try db.head(), 0); XCTAssertNil(try db.activeSubmissionCredential(trust: submissionTrust(0)))
        _ = try applySubmission(db, first)
        fails(.operationConflict) { try applySubmission(db, submission(.revocation), head: 1) }
        XCTAssertThrowsError(try applySubmission(db, submission(operation: 32), head: 1))
        fails(.wrongScope) { try db.activeSubmissionCredential(trust: submissionTrust(1, active: false)) }
        XCTAssertEqual(try db.activeSubmissionCredential(trust: submissionTrust(1))?.publicKey, first.publicKey)
    }

    func testSubmissionTransactionFailureRollsBackCredentialAndHeadTogether() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        let first = try submission(); _ = try applySubmission(db, first)
        try fixture.sql("CREATE TRIGGER fail_submission_head BEFORE UPDATE ON gateway_identity_v1 BEGIN SELECT RAISE(ABORT,'synthetic failure'); END")
        XCTAssertThrowsError(try applySubmission(db, submission(credential: 40, operation: 41, revision: 2), head: 1))
        XCTAssertEqual(try db.head(), 1)
        XCTAssertNil(try db.submissionReceipt(operationID: id(41)))
        XCTAssertEqual(try db.activeSubmissionCredential(trust: submissionTrust(1))?.credentialID, id(30))
        try fixture.sql("DROP TRIGGER fail_submission_head")
        _ = try applySubmission(db, submission(credential: 40, operation: 41, revision: 2), head: 1)
    }

    func testSubmissionStoredSignatureAndMetadataCorruptionStopTheOwner() throws {
        for sql in ["UPDATE gateway_submission_controls_v4 SET signature=zeroblob(64)",
                    "UPDATE gateway_submission_controls_v4 SET credential=zeroblob(16)",
                    "UPDATE gateway_submission_controls_v4 SET kind=zeroblob(8)",
                    "UPDATE gateway_submission_controls_v4 SET revision=zeroblob(8)"] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true)
            _ = try applySubmission(db, submission())
            try fixture.sql(sql)
            fails(.corruptData) { try db.activeSubmissionCredential(trust: submissionTrust(1)) }
            fails(.unavailable) { try db.head() }
        }
    }

    func testSubmissionFreshHeadAndHistoryIncludeBothKindsAlongsideRecipientControls() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), gateway = P256.Signing.PrivateKey()
        _ = try admit(db)
        _ = try applySubmission(db, submission(revision: 2), head: 1)
        _ = try revoke(db, revision: 3, head: 2)
        _ = try applySubmission(db, submission(.revocation, operation: 32, revision: 4), head: 3)
        try db.close()
        let reopened = try open(fixture), owner = try headOwner(gateway)
        let head = try collectedHead(reopened, owner: owner, key: gateway)
        XCTAssertEqual(head.evidence.receipt?.kind, 5)
        let collector = try GatewayHistoryCollector(head: head, afterRevision: 0)
        let first = try owner.acceptHistory(historyReply(reopened, owner: owner, key: gateway, after: 0, through: 4, maximum: 2), now: headMoment(1))
        XCTAssertNil(try collector.accept(first))
        let second = try owner.acceptHistory(historyReply(reopened, owner: owner, key: gateway, after: 2, through: 4), now: headMoment(1))
        XCTAssertEqual(try collector.accept(second)?.records.map(\.kind), [1, 4, 3, 5])
        XCTAssertNil(try reopened.activeSubmissionCredential(trust: submissionTrust(4)))
        let receipt = try XCTUnwrap(reopened.submissionReceipt(operationID: id(32)))
        XCTAssertEqual(String(reflecting: receipt), "GatewaySubmissionReceipt(redacted)")
    }

    func testSubmissionCorruptRevocationMetadataCannotRestoreRetiredCredential() throws {
        for sql in ["UPDATE gateway_submission_controls_v4 SET credential=zeroblob(16) WHERE kind=x'0000000000000005'",
                    "UPDATE gateway_submission_controls_v4 SET kind=zeroblob(8) WHERE kind=x'0000000000000005'"] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true)
            _ = try applySubmission(db, submission())
            _ = try applySubmission(db, submission(.revocation, operation: 32, revision: 2), head: 1)
            try fixture.sql(sql)
            fails(.corruptData) { try db.activeSubmissionCredential(trust: submissionTrust(2)) }
            fails(.unavailable) { try db.head() }
        }
    }

    func testSubmissionActiveCredentialSurvivesRestartAndHistoricalExpiry() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), control = try submission(revision: .max)
        let applied = try applySubmission(db, control); try db.close()
        let reopened = try open(fixture)
        XCTAssertFalse(try applySubmission(reopened, control, head: .max, wall: 99_999, monotonic: 0).inserted)
        let active = try XCTUnwrap(reopened.activeSubmissionCredential(trust: submissionTrust(.max)))
        XCTAssertEqual(active.publicKey, control.publicKey); XCTAssertEqual(active.receipt.signature, applied.receipt.signature)
        XCTAssertEqual(try reopened.headEvidence().revision, .max)
        XCTAssertEqual(String(reflecting: active), "GatewayActiveSubmissionCredential(redacted)")
    }

    func testGatewayReplySignatureCannotSubstituteForCredentialRootSignature() throws {
        for kind in [GatewaySubmissionKind.rotation, .revocation] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true), gateway = P256.Signing.PrivateKey()
            _ = try applySubmission(db, submission(kind))
            for mutation in 0..<3 {
                let owner = try headOwner(gateway), query = try owner.makeQuery(now: headMoment(1))
                let original = try db.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation }
                let forged = try resignHead(original, key: gateway) {
                    switch mutation {
                    case 0: $0[7] = .bytes(Data(repeating: 0, count: 64))
                    case 1: $0[5] = .unsigned(kind == .rotation ? 5 : 4)
                    default: $0[4] = .unsigned(2)
                    }
                }
                headFails(.invalidReceipt) { try owner.accept(forged, now: headMoment(2)) }
            }
            let owner = try headOwner(gateway)
            let original = try historyReply(db, owner: owner, key: gateway, after: 0, through: 1)
            let forged = try changeHistory(original, key: gateway) {
                guard case var .array(records) = $0[6], case var .map(record) = records[0] else { return XCTFail("Expected receipt") }
                record[2] = .bytes(Data(repeating: 0, count: 64)); records[0] = .map(record); $0[6] = .array(records)
            }
            headFails(.invalidReceipt) { try owner.acceptHistory(forged, now: headMoment(2)) }
            XCTAssertEqual(try db.head(), 1)
        }
    }

    func testSchemaThreeCredentialMigrationIsExplicitAndAtomic() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        let original = try admit(db).receipt; try db.close()
        try fixture.sql("DROP TABLE gateway_submission_controls_v4; PRAGMA user_version=3")
        fails(.incompatibleStore) { try open(fixture) }
        XCTAssertEqual(try fixture.scalar("PRAGMA user_version"), 3)
        let migrated = try open(fixture, migrate: true)
        XCTAssertEqual(try fixture.scalar("PRAGMA user_version"), 4)
        XCTAssertEqual(try migrated.head(), 1)
        XCTAssertEqual(try migrated.receipt(operationID: id(1))?.signature, original.signature)
        _ = try applySubmission(migrated, submission(revision: 2), head: 1)
        try migrated.close()
        XCTAssertEqual(try open(fixture).activeSubmissionCredential(trust: submissionTrust(2))?.credentialID, id(30))

        let blockedFixture = try Fixture(), blocked = try open(blockedFixture, initialize: true)
        _ = try admit(blocked); try blocked.close()
        try blockedFixture.sql("DROP TABLE gateway_submission_controls_v4; PRAGMA user_version=3; CREATE TABLE gateway_submission_controls_v4(block INTEGER)")
        XCTAssertThrowsError(try open(blockedFixture, migrate: true))
        XCTAssertEqual(try blockedFixture.scalar("PRAGMA user_version"), 3)
        XCTAssertEqual(try blockedFixture.scalar("SELECT count(*) FROM gateway_candidates_v1"), 1)
    }

    func testFreshMappingQuerySeparatesCurrentStateFromHistoricalActivationAcrossReopen() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), value = try candidate(), gateway = P256.Signing.PrivateKey()
        _ = try admit(db, value)
        let scope = try GatewayMappingScope(registration: identity(), binding: value.binding)
        func owner() throws -> GatewayMappingQueryOwner {
            try .init(scope: scope, gatewayPublicKey: gateway.publicKey.x963Representation, clockEpoch: epoch)
        }
        let missing = try owner(), query = try missing.query(now: headMoment(1))
        XCTAssertThrowsError(try db.headReply(canonicalQuery: query) { try gateway.signature(for: $0).rawRepresentation })
        XCTAssertEqual(try db.head(), 1)
        let absent = try db.mappingStateReply(query: query, trust: trust(head: 1)) { try gateway.signature(for: $0).rawRepresentation }
        XCTAssertNil(try missing.accept(absent, now: headMoment(2)).activation)
        let applied = try activate(db, activation(value), head: 1)
        let live = try owner(), liveQuery = try live.query(now: headMoment(3))
        let present = try db.mappingStateReply(query: liveQuery, trust: trust(head: 2)) { try gateway.signature(for: $0).rawRepresentation }
        XCTAssertEqual(try live.accept(present, now: headMoment(4)).activation?.operationID, applied.receipt.operationID)
        XCTAssertThrowsError(try live.accept(present, now: headMoment(5)))
        try db.close()
        let reopened = try open(fixture)
        let resumed = try owner(), resumedQuery = try resumed.query(now: headMoment(10_000))
        let retained = try reopened.mappingStateReply(query: resumedQuery, trust: trust(head: 2)) { try gateway.signature(for: $0).rawRepresentation }
        XCTAssertEqual(try resumed.accept(retained, now: headMoment(10_001)).activation?.operationID, applied.receipt.operationID)
        let current = try XCTUnwrap(reopened.activeMapping(trust: trust(head: 2)))
        XCTAssertTrue(try reopened.invalidateMapping(current, trust: trust(head: 2)))
        let invalidated = try owner(), invalidatedQuery = try invalidated.query(now: headMoment(10_002))
        let gone = try reopened.mappingStateReply(query: invalidatedQuery, trust: trust(head: 2)) { try gateway.signature(for: $0).rawRepresentation }
        XCTAssertNil(try invalidated.accept(gone, now: headMoment(10_003)).activation)
        XCTAssertNotNil(try reopened.recipientReceipt(operationID: applied.receipt.operationID))
    }
    func testFreshMappingQueryRejectsForgedRepliesWrongScopeAndMalformedClosedFrames() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), value = try candidate(), gateway = P256.Signing.PrivateKey()
        _ = try admit(db, value); _ = try activate(db, activation(value), head: 1)
        let scope = try GatewayMappingScope(registration: identity(), binding: value.binding)
        let limits = try CBORLimits(maxBytes: 8192, maxDepth: 1, maxItems: 32)
        for mutation in 0..<8 {
            let owner = try GatewayMappingQueryOwner(scope: scope, gatewayPublicKey: gateway.publicKey.x963Representation, clockEpoch: epoch)
            let query = try owner.query(now: headMoment(1))
            let reply = try db.mappingStateReply(query: query, trust: trust(head: 2)) { try gateway.signature(for: $0).rawRepresentation }
            guard case .map(var fields) = try DeterministicCBOR.decode(reply.canonicalPayload, limits: limits) else { return XCTFail() }
            switch mutation {
            case 0: fields[3] = .bytes(id(99, 32))
            case 1: fields[4] = .bytes(id(99))
            case 2: fields[7] = .bytes(id(99, 32))
            case 3: fields[10] = .bytes(Data(repeating: 0, count: 64))
            case 4: fields[8] = .unsigned(0)
            case 5: fields[11] = .null
            case 6: fields[0] = .unsigned(1)
            default: fields[8] = .unsigned(2)
            }
            let payload = try DeterministicCBOR.encode(.map(fields), limits: limits)
            let changed = GatewayMappingStateReply(canonicalPayload: payload,
                signature: try gateway.signature(for: GatewayMappingStateWire.signingInput(payload)).rawRepresentation)
            XCTAssertThrowsError(try owner.accept(changed, now: headMoment(2)))
            XCTAssertEqual(try owner.accept(reply, now: headMoment(3)).activation?.binding, value.binding)
        }
    }
    func testMappingQueryExpiryWrongKeyAndOldHeadReplyCannotConfirmAMapping() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true), value = try candidate(), gateway = P256.Signing.PrivateKey()
        _ = try admit(db, value); _ = try activate(db, activation(value), head: 1)
        let scope = try GatewayMappingScope(registration: identity(), binding: value.binding)
        for mutation in 0..<4 {
            let owner = try GatewayMappingQueryOwner(scope: scope, gatewayPublicKey: gateway.publicKey.x963Representation,
                clockEpoch: epoch, lifetimeMilliseconds: 10)
            let query = try owner.query(now: headMoment(1))
            let reply = try db.mappingStateReply(query: query, trust: trust(head: 2)) { try gateway.signature(for: $0).rawRepresentation }
            switch mutation {
            case 0: XCTAssertThrowsError(try owner.accept(reply, now: headMoment(11)))
            case 1: XCTAssertThrowsError(try owner.accept(reply, now: .init(epoch: UUID(), milliseconds: 2)))
            case 2:
                let invalid = GatewayMappingStateReply(canonicalPayload: reply.canonicalPayload,
                    signature: try P256.Signing.PrivateKey().signature(for: GatewayMappingStateWire.signingInput(reply.canonicalPayload)).rawRepresentation)
                XCTAssertThrowsError(try owner.accept(invalid, now: headMoment(2)))
            default:
                let headOwner = try self.headOwner(gateway), oldQuery = try headOwner.makeQuery(now: headMoment(1))
                let head = try db.headReply(canonicalQuery: oldQuery) { try gateway.signature(for: $0).rawRepresentation }
                XCTAssertThrowsError(try owner.accept(.init(canonicalPayload: head.canonicalPayload, signature: head.signature), now: headMoment(2)))
            }
        }
    }

    func testUpdateHealthOpenPreservesPendingTokenAndProbeBytes() throws {
        for dispatch in [false, true] {
            let fixture = try Fixture(), db = try open(fixture, initialize: true, probePolicy: probePolicy()), snapshot = UUID()
            _ = try admit(db); let ticket = try reserve(db, snapshot: snapshot)
            if dispatch { _ = try take(db, ticket, snapshot: snapshot) }
            let evidence = try db.headEvidence(), progress = try db.probeProgress(candidateOperationID: id(1))
            try db.close()
            let before = try Data(contentsOf: URL(fileURLWithPath: fixture.path))
            let health = try open(fixture, probePolicy: probePolicy(), health: true)
            let current = try health.updateHealthEvidence()
            XCTAssertEqual(current.revision, evidence.revision)
            XCTAssertEqual(current.receipt?.canonicalPayload, evidence.receipt?.canonicalPayload)
            XCTAssertEqual(current.receipt?.signature, evidence.receipt?.signature)
            let currentProgress = try health.probeProgress(candidateOperationID: id(1))
            XCTAssertEqual(currentProgress?.number, progress?.number)
            XCTAssertEqual(currentProgress?.status, progress?.status)
            XCTAssertEqual(currentProgress?.retryAtMilliseconds, progress?.retryAtMilliseconds)
            XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 1)
            XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: fixture.path)), before)
            try health.close()
            XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: fixture.path)), before)
            let normal = try open(fixture, probePolicy: probePolicy()); defer { try? normal.close() }
            XCTAssertEqual(try normal.probeProgress(candidateOperationID: id(1))?.status, .terminal)
            XCTAssertEqual(try normal.head(), evidence.revision)
            XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM gateway_candidates_v1 WHERE token IS NOT NULL"), 0)
        }
    }
    func testUpdateHealthModeRejectsWritesWithoutChangingTheStore() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try admit(db); try db.close()
        let before = try Data(contentsOf: URL(fileURLWithPath: fixture.path)), health = try open(fixture, health: true)
        defer { try? health.close() }
        fails(.readOnly) { try health.expireCandidates(now: .init(epoch: epoch, milliseconds: 99999)) }
        fails(.readOnly) { try admit(health, candidate(2, revision: 2), head: 1) }
        XCTAssertEqual(try health.updateHealthEvidence().revision, 1)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: fixture.path)), before)
    }
    func testUpdateHealthLeavesHotJournalForOrdinaryRecovery() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try admit(db); try db.close()
        let path = URL(fileURLWithPath: fixture.path), journal = URL(fileURLWithPath: fixture.path + "-journal")
        let crashed = try fixture.plantHotJournal()
        fails(.updateHealthRecoveryRequired) { try open(fixture, health: true) }
        XCTAssertEqual(try Data(contentsOf: path), crashed.database)
        XCTAssertEqual(try Data(contentsOf: journal), crashed.journal)

        let writer = try open(fixture)
        XCTAssertEqual(try writer.head(), 1)
        try writer.close()
        XCTAssertFalse(FileManager.default.fileExists(atPath: journal.path))
        XCTAssertEqual(try fixture.scalar("SELECT count(*) FROM crash_fixture WHERE bytes != zeroblob(4096)"), 0)

        let health = try open(fixture, health: true)
        defer { try? health.close() }
        XCTAssertEqual(try health.updateHealthEvidence().revision, 1)
    }

    func testUpdateHealthModeCannotInitializeOrMigrate() throws {
        let fixture = try Fixture(), empty = try Data(contentsOf: URL(fileURLWithPath: fixture.path))
        fails(.invalidConfiguration) { try open(fixture, initialize: true, health: true) }
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: fixture.path)), empty)
        let db = try open(fixture, initialize: true); _ = try admit(db); try db.close()
        let before = try Data(contentsOf: URL(fileURLWithPath: fixture.path))
        fails(.invalidConfiguration) { try open(fixture, migrate: true, health: true) }
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: fixture.path)), before)
        try fixture.sql("PRAGMA user_version=3")
        let legacy = try Data(contentsOf: URL(fileURLWithPath: fixture.path))
        fails(.incompatibleStore) { try open(fixture, health: true) }
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: fixture.path)), legacy)
        XCTAssertEqual(try fixture.scalar("PRAGMA user_version"), 3)
    }
    func testUpdateHealthOwnerKeepsTheExclusiveLeaseUntilClose() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true); try db.close()
        let health = try open(fixture, health: true)
        XCTAssertThrowsError(try fixture.lease()) { XCTAssertEqual($0 as? JournalLeaseError, .busy) }
        _ = try health.updateHealthEvidence(); try health.close(); try health.close()
        XCTAssertThrowsError(try health.updateHealthEvidence()) { XCTAssertEqual($0 as? GatewayDatabaseError, .closed) }
        let lease = try fixture.lease(); lease.close()
    }
    func testUpdateHealthEvidenceRejectsACorruptSignedHeadWithoutRepair() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true)
        _ = try admit(db); try db.close()
        try fixture.sql("UPDATE gateway_candidates_v1 SET signature=zeroblob(64)")
        let before = try Data(contentsOf: URL(fileURLWithPath: fixture.path)), health = try open(fixture, health: true)
        defer { try? health.close() }
        fails(.corruptData) { try health.updateHealthEvidence() }
        fails(.unavailable) { try health.updateHealthEvidence() }
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: fixture.path)), before)
    }
    func testUpdateHealthEvidenceRejectsAReplacedDatabaseAndRetainsItsLease() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true); try db.close()
        let health = try open(fixture, health: true), retained = fixture.path + ".original"
        defer { try? health.close() }
        XCTAssertEqual(rename(fixture.path, retained), 0)
        try Data(contentsOf: URL(fileURLWithPath: retained)).write(to: URL(fileURLWithPath: fixture.path))
        XCTAssertEqual(chmod(fixture.path, 0o600), 0)
        XCTAssertThrowsError(try health.updateHealthEvidence()) { XCTAssertEqual($0 as? JournalLeaseError, .identityChanged) }
        XCTAssertThrowsError(try fixture.lease()) { XCTAssertEqual($0 as? JournalLeaseError, .busy) }
        try health.close()
        let lease = try fixture.lease(); lease.close()
    }
    func testOrdinaryRuntimeCannotBePresentedAsAReadOnlyHealthOpen() throws {
        let fixture = try Fixture(), db = try open(fixture, initialize: true); defer { try? db.close() }
        fails(.invalidConfiguration) { try db.updateHealthEvidence() }
        XCTAssertEqual(try db.head(), 0)
    }

    final class Fixture {
        let root: URL
        var directory: String { root.appendingPathComponent("store").path }
        var path: String { directory + "/gateway.sqlite" }
        init() throws {
            guard geteuid() != 0 else { throw XCTSkip("Gateway fixture requires an unprivileged process") }
            guard let canonical = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw GatewayDatabaseError.storage(errno) }
            defer { free(canonical) }
            root = URL(fileURLWithPath: String(cString: canonical)).appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            try Self.file(directory + "/writer.lock"); try Self.file(path)
        }
        deinit { try? FileManager.default.removeItem(at: root) }
        func lease() throws -> ProtectedGatewayLease {
            try ProtectedGatewayLease(anchor: root.path, relativeDirectory: "store", serviceUID: geteuid(), ancestorUID: geteuid())
        }
        static func file(_ path: String) throws {
            let fd = Darwin.open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw GatewayDatabaseError.storage(errno) }; Darwin.close(fd)
        }
        func sql(_ sql: String) throws { try connection { if sqlite3_exec($0, sql, nil, nil, nil) != SQLITE_OK { throw GatewayDatabaseError.storage(sqlite3_errcode($0)) } } }
        func scalar(_ sql: String) throws -> Int64 {
            try connection { db in
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { throw GatewayDatabaseError.storage(sqlite3_errcode(db)) }
                defer { sqlite3_finalize(stmt) }
                guard sqlite3_step(stmt) == SQLITE_ROW else { throw GatewayDatabaseError.storage(sqlite3_errcode(db)) }
                return sqlite3_column_int64(stmt, 0)
            }
        }
        func plantHotJournal() throws -> (database: Data, journal: Data) {
            try sql("""
                CREATE TABLE crash_fixture (bytes BLOB);
                WITH RECURSIVE rows(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM rows WHERE n<32)
                INSERT INTO crash_fixture SELECT zeroblob(4096) FROM rows;
                """)
            let databaseURL = URL(fileURLWithPath: path), journalURL = URL(fileURLWithPath: path + "-journal")
            let committed = try Data(contentsOf: databaseURL)
            let crashed = try connection { db in
                let rc = sqlite3_exec(db, """
                    PRAGMA cache_size=4;
                    PRAGMA cache_spill=1;
                    BEGIN IMMEDIATE;
                    UPDATE crash_fixture SET bytes=CAST(replace(hex(bytes), '0', '1') AS BLOB);
                    """, nil, nil, nil)
                guard rc == SQLITE_OK else { throw GatewayDatabaseError.storage(rc) }
                return try (database: Data(contentsOf: databaseURL), journal: Data(contentsOf: journalURL))
            }
            XCTAssertNotEqual(crashed.database, committed)
            // Closing the fixture writer rolled back. Restore the exact disk image from before it closed.
            try crashed.database.write(to: databaseURL)
            try crashed.journal.write(to: journalURL)
            XCTAssertEqual(chmod(journalURL.path, 0o600), 0)
            return crashed
        }
        private func connection<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
            var db: OpaquePointer?
            let rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, nil)
            guard rc == SQLITE_OK, let db else { if let db { sqlite3_close(db) }; throw GatewayDatabaseError.storage(rc) }
            defer { sqlite3_close(db) }
            return try body(db)
        }
    }
}
