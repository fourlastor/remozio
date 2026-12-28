import Darwin
import Foundation
import XCTest
@testable import RemozioCore

final class GatewaySetupOwnerTests: XCTestCase {
    private struct Interrupted: Error {}
    private final class Harness {
        let fixture: GatewayJournalSetupExchangeTests.Fixture
        let owner: SetupAccountOwner
        init(fresh: Bool = false) throws {
            fixture = try .init()
            if fresh { _ = try fixture.runtime.f.sql("DELETE FROM gateway_journal_preparation_v1") }
            let identity = fixture.runtime.f.identity
            owner = try .init(machine: fixture.runtime.machine, expectedReleaseDigest: fixture.runtime.f.release,
                resume: { _, _ in throw Interrupted() }, accountCodePolicy: fixture.runtime.f.policy,
                lookupAccount: { uid in guard uid == identity.uid else { throw AdministrativeSetupError.wrongAccount }; return identity })
        }
        deinit { try? owner.close() }
        func read() throws -> SetupGatewayProgress { try XCTUnwrap(owner.gatewayProgress(callerUID: getuid())) }
    }
    func testProgressReadsArePassiveAndRevealNoCredentialOrPath() throws {
        let h = try Harness(fresh: true), initial = try h.read()
        XCTAssertNotNil(initial.gatewayMaterialID); XCTAssertNil(initial.journalIntentDigest); XCTAssertFalse(initial.journalInitialized)
        XCTAssertEqual(try h.fixture.runtime.f.sql("SELECT COUNT(*) FROM gateway_journal_preparation_v1"), 0)
        XCTAssertEqual(try h.read(), initial)
        XCTAssertNil(try initial.bytes.range(of: Data(h.fixture.root.path.utf8)))
        XCTAssertNil(try initial.bytes.range(of: h.fixture.runtime.material.transportIdentity))
    }
    func testClosedOwnerRefusesReads() throws {
        let h = try Harness(); try h.owner.close()
        XCTAssertThrowsError(try h.owner.gatewayProgress(callerUID: getuid())) { XCTAssertEqual($0 as? AdministrativeSetupError, .unavailable) }
    }
    func testAnUnregisteredForegroundRuntimeHasNoGatewaySetupProgress() throws {
        let f = try RuntimeActivationFixture(), identity = f.f.identity
        let owner = try SetupAccountOwner(machine: f.machine, expectedReleaseDigest: f.f.release, resume: { _, _ in throw Interrupted() },
            accountCodePolicy: f.f.policy, lookupAccount: { uid in guard uid == identity.uid else { throw AdministrativeSetupError.wrongAccount }; return identity })
        defer { try? owner.close() }
        XCTAssertNil(try owner.gatewayProgress(callerUID: getuid()))
        XCTAssertEqual(try f.f.sql("PRAGMA user_version"), 6)
    }
}
