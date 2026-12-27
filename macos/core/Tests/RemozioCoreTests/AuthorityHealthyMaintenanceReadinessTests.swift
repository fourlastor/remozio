import Foundation
import Synchronization
import XCTest
@testable import RemozioCore

/// The real wake service. The journal boundary is the supplied closure, because these fixtures do not open the
/// protected journal pair. Installed Root identity and launchd startup are not proved here.
final class AuthorityHealthyMaintenanceReadinessTests: XCTestCase, @unchecked Sendable {
    private typealias Readiness = AuthorityHealthyMaintenanceReadiness
    private struct Denied: Error {}

    private func ready(_ service: AuthorityWakeService, _ expected: Readiness,
                       boundary: @escaping @Sendable () throws -> Void = {}) async -> Bool {
        do { try await service.requireHealthyReadiness(expected, boundary: boundary); return true } catch { return false }
    }

    func testReadinessNeedsAStartedOpenServiceForTheMaintenanceAccount() async throws {
        let f = try AuthorityWakeServiceFixture(), service = try f.service()
        let expected = try Readiness(accountID: f.h.registration.accountID)
        let beforeStart = await ready(service, expected); XCTAssertFalse(beforeStart)
        try await service.start()
        let started = await ready(service, expected); XCTAssertTrue(started)
        let other = try Readiness(accountID: Data(repeating: 9, count: 16))
        let wrongAccount = await ready(service, other); XCTAssertFalse(wrongAccount)
        try await service.close()
        let afterClose = await ready(service, expected); XCTAssertFalse(afterClose)
    }
    func testTheJournalBoundaryRunsBetweenBothChecksAndItsFailureRefuses() async throws {
        let f = try AuthorityWakeServiceFixture(), service = try f.service(), calls = Mutex(0)
        let expected = try Readiness(accountID: f.h.registration.accountID)
        try await service.start()
        let accepted = await ready(service, expected, boundary: { calls.withLock { $0 += 1 } }); XCTAssertTrue(accepted)
        XCTAssertEqual(calls.withLock { $0 }, 1)
        let refused = await ready(service, expected, boundary: { throw Denied() }); XCTAssertFalse(refused)
        try await service.close()
    }
    func testTheMaintenanceAccountMustBeSixteenBytes() {
        XCTAssertThrowsError(try Readiness(accountID: Data(repeating: 2, count: 15)))
        XCTAssertThrowsError(try Readiness(accountID: Data(repeating: 2, count: 17)))
    }
}
