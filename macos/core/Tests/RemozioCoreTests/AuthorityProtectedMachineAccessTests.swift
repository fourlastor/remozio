import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

/// Real owned machine stores with a counted, synthetic bundle inspection.
final class AuthorityProtectedMachineAccessTests: XCTestCase {
    private enum Fault: Error { case inspection, plan, runtime, open }
    private enum Event: Equatable { case validate, inspect, open, plan, operation }

    private final class Probe {
        let f: UpdateCandidateStorageFixture
        var events: [Event] = []
        var validateFault: Fault?, inspectFault: Fault?, openFault: Fault?, planFault: Fault?
        var inspections: Int { events.filter { $0 == .inspect }.count }

        /// The production access opens its own writer, so the fixture's writer must be closed first.
        init(_ f: UpdateCandidateStorageFixture) throws { self.f = f; try f.store.close() }

        func run() throws -> UpdateSchedulingCandidateRecord? {
            let access = AuthorityProtectedMachineAccess(validate: {
                self.events.append(.validate); if let fault = self.validateFault { throw fault }
            }, inspect: {
                self.events.append(.inspect); if let fault = self.inspectFault { throw fault }
                return self.f.release
            }, open: {
                self.events.append(.open); if let fault = self.openFault { throw fault }
                return try self.f.f.f.open()
            })
            return try access.withSelectedCandidate(requirePlan: { _ in
                self.events.append(.plan); if let fault = self.planFault { throw fault }
            }) { store, release in
                XCTAssertEqual(try InstallationInventory.digest(release), try InstallationInventory.digest(self.f.release))
                self.events.append(.operation)
                return try store.updateCandidate()
            }
        }
    }

    private func assertNotOffered(_ probe: Probe, line: UInt = #line) {
        XCTAssertThrowsError(try probe.run(), line: line) {
            XCTAssertEqual($0 as? UpdateSchedulingJournalError, .notOffered, line: line)
        }
        XCTAssertEqual(probe.inspections, 0, line: line)
        XCTAssertFalse(probe.events.contains(.operation), line: line)
    }

    func testWithoutASelectedCandidateTheBundleIsNeverInspected() throws {
        assertNotOffered(try Probe(UpdateCandidateStorageFixture(enable: false)))
        assertNotOffered(try Probe(UpdateCandidateStorageFixture()))
        let retired = try UpdateCandidateStorageFixture()
        XCTAssertFalse(try retired.store.retireUpdateCandidate(retired.select(retired.copy())).selected)
        assertNotOffered(try Probe(retired))
    }

    func testASelectedCandidateIsInspectedOnceBeforeTheOperation() throws {
        let f = try UpdateCandidateStorageFixture()
        let selected = try f.select(f.copy())
        let probe = try Probe(f)
        XCTAssertEqual(try probe.run(), selected)
        XCTAssertEqual(probe.events, [
            .validate, .open, .validate, .plan, .validate,
            .validate, .inspect, .open, .validate, .operation, .validate,
        ])
    }

    func testAFailedInspectionNeverReachesTheOperation() throws {
        let f = try UpdateCandidateStorageFixture()
        _ = try f.select(f.copy())
        let probe = try Probe(f); probe.inspectFault = .inspection
        XCTAssertThrowsError(try probe.run()) { XCTAssertEqual($0 as? Fault, .inspection) }
        XCTAssertEqual(probe.inspections, 1)
        XCTAssertFalse(probe.events.contains(.operation))
    }

    func testTheRuntimeIsCheckedBeforeTheStoreOpens() throws {
        let probe = try Probe(UpdateCandidateStorageFixture()); probe.validateFault = .runtime
        XCTAssertThrowsError(try probe.run()) { XCTAssertEqual($0 as? Fault, .runtime) }
        XCTAssertEqual(probe.events, [.validate])
    }

    func testAnUnreadableStoreOrChangedPlanIsNeverReportedAsAMissingCandidate() throws {
        let corrupt = try UpdateCandidateStorageFixture()
        _ = try corrupt.select(corrupt.copy())
        let corruptProbe = try Probe(corrupt)
        try corrupt.sql("UPDATE update_scheduling_candidate_v1 SET record=X'7B7D' WHERE id=1")
        XCTAssertThrowsError(try corruptProbe.run()) { XCTAssertEqual($0 as? PreparationStoreError, .corruptRecord) }

        let foreign = try UpdateCandidateStorageFixture()
        let foreignProbe = try Probe(foreign)
        try foreign.sql("CREATE TABLE unexpected(value INTEGER) STRICT")
        XCTAssertThrowsError(try foreignProbe.run()) { XCTAssertEqual($0 as? PreparationStoreError, .incompatibleStore) }

        let closed = try Probe(UpdateCandidateStorageFixture()); closed.openFault = .open
        XCTAssertThrowsError(try closed.run()) { XCTAssertEqual($0 as? Fault, .open) }
        let changed = try Probe(UpdateCandidateStorageFixture()); changed.planFault = .plan
        XCTAssertThrowsError(try changed.run()) { XCTAssertEqual($0 as? Fault, .plan) }
        for probe in [corruptProbe, foreignProbe, closed, changed] {
            XCTAssertEqual(probe.inspections, 0); XCTAssertFalse(probe.events.contains(.operation))
        }
    }
}
