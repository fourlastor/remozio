import Darwin
import Foundation
import XCTest
@testable import RemozioCore

/// Ordinary-owner stores exercise the actual readers and locks without an installed Root service.
final class UpdateAdmissionReaderContractTests: XCTestCase {
    private enum RejectedRow: CaseIterable {
        case unsupportedVersion, malformedRecord

        func replacementSQL(for record: UpdateAdmissionRegistrationRecord) throws -> String {
            let bytes: Data
            switch self {
            case .unsupportedVersion:
                let original = String(decoding: try record.encoded, as: UTF8.self)
                let changed = original.replacingOccurrences(of: "\"formatVersion\":2", with: "\"formatVersion\":65535")
                XCTAssertNotEqual(changed, original)
                bytes = Data(changed.utf8)
            case .malformedRecord:
                bytes = Data("{".utf8)
            }
            let hex = bytes.map { String(format: "%02x", $0) }.joined()
            return "UPDATE update_admission_registration_v1 SET record=X'\(hex)' WHERE id=1"
        }
    }

    private func replaceRow(_ kind: RejectedRow, of fixture: BoundAdmissionRegistrationFixture,
                            record: UpdateAdmissionRegistrationRecord) throws {
        try fixture.machine.store.close()
        try fixture.machine.sql(kind.replacementSQL(for: record))
        try fixture.machine.reopen()
    }

    private func assertCorrupt<T>(_ operation: @autoclosure () throws -> T,
                                  file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try operation(), file: file, line: line) {
            XCTAssertEqual($0 as? PreparationStoreError, .corruptRecord, file: file, line: line)
        }
    }

    func testAuthorityStartupRejectsAnUnreadableRegistrationBeforeOpeningLocks() throws {
        for kind in RejectedRow.allCases {
            let fixture = try BoundAdmissionRegistrationFixture(), record = try fixture.prepare()
            try replaceRow(kind, of: fixture, record: record)
            XCTAssertThrowsError(try AuthorityUpdateAdmissionStartup.capture(machine: fixture.machine.store,
                macID: record.macID, installationID: record.installationID, accountID: fixture.machine.account,
                activity: fixture.activity(), candidate: fixture.machine.release, readCurrent: {
                    XCTFail("Rejected startup must not refresh admission")
                    throw PreparationStoreError.invalidTransition
                }, openBarrier: { _, _ in
                    XCTFail("Rejected startup must not open an admission lock")
                    throw PreparationStoreError.invalidTransition
                })) { error in
                XCTAssertEqual(error as? PreparationStoreError, .corruptRecord)
                XCTAssertEqual(AuthorityStartupFailure(error: error), .configurationFailure)
            }
        }
    }

    func testUninstallRejectsAnUnreadableRegisteredScopeBeforeLegacySelection() throws {
        for kind in RejectedRow.allCases {
            let fixture = try BoundAdmissionRegistrationFixture(), record = try fixture.prepare()
            let inventory = try XCTUnwrap(fixture.machine.store.inventory())
            try replaceRow(kind, of: fixture, record: record)
            try fixture.machine.store.close()
            XCTAssertThrowsError(try UninstallDrainCoordinator.openLegacyOwned(anchor: fixture.root.path,
                relativeDirectory: "machine", macID: inventory.macID, installationID: inventory.installationID,
                releaseDigest: inventory.releaseDigest, capture: {
                    XCTFail("Rejected registration must not reach a preview")
                    throw PreparationStoreError.invalidTransition
                })) { error in
                XCTAssertEqual(error as? PreparationStoreError, .corruptRecord)
                XCTAssertEqual(UninstallDrainStatus.readFailure(error), .recoveryRequired)
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.machinePath + "/" + UninstallDrainJournal.fenceLockName))
        }
    }

    func testUpdateAdmissionStateRejectsAnUnreadableRegistration() throws {
        for kind in RejectedRow.allCases {
            let fixture = try BoundAdmissionRegistrationFixture(), record = try fixture.prepare()
            XCTAssertEqual(try fixture.machine.store.updateAdmissionState().registration, record)
            try replaceRow(kind, of: fixture, record: record)
            assertCorrupt(try fixture.machine.store.updateAdmissionState())
            try fixture.machine.reopen()
            assertCorrupt(try fixture.machine.store.updateAdmissionState(candidate: fixture.machine.release))
            try fixture.machine.reopen()
            assertCorrupt(try fixture.machine.store.runtimeMaintenanceBootstrapAccount(fixture.machine.f.plan.authorityJob,
                installationID: record.installationID))
        }
    }

    func testStableUpdateAdmissionStateRejectsAnUnreadableRegistration() throws {
        try MachineUpdateReplacementTests.withMaintenanceReaderFixture(releasingRestartAdmission: true) { fixture in
            let valid = try fixture.machine().stableMachineUpdateSnapshot(candidate: fixture.candidate)
            XCTAssertEqual(valid.activation.phase, .completed)
            for kind in RejectedRow.allCases {
                try fixture.mutate(kind.replacementSQL(for: valid.admission))
                let rows = try runtimeMaintenanceFixtureRows(fixture.databasePath)
                assertCorrupt(try fixture.machine().updateAdmissionState(candidate: fixture.candidate))
                XCTAssertEqual(try runtimeMaintenanceFixtureRows(fixture.databasePath), rows)
            }
        }
    }

    func testSchedulingRejectsAnUnreadableRegistrationBeforeIssuingALease() throws {
        for kind in RejectedRow.allCases {
            let fixture = try BoundAdmissionRegistrationFixture(), record = try fixture.prepare()
            let selected = try fixture.machine.select(fixture.machine.copy())
            let prepared = try fixture.machine.binding(selected.preparation)
            try replaceRow(kind, of: fixture, record: record)
            assertCorrupt(try fixture.machine.binding(selected.preparation))
            try fixture.machine.reopen()
            assertCorrupt(try prepared.withCurrentCandidateLeaseInLease(macID: fixture.machine.mac,
                accountID: fixture.machine.account, expected: selected, destination: fixture.machine.destination,
                store: fixture.machine.store, readPolicy: {
                    XCTFail("Rejected scheduling must not read account policy")
                    return fixture.machine.policy
                }, inspect: { _, _, _ in fixture.machine.release }, { _ in
                    XCTFail("Rejected scheduling must not issue a candidate lease")
                }))
        }
    }

    func testLegacySchemaTwoReportsAbsenceWithoutProvisioning() throws {
        let fixture = try AccountPreparationFixture()
        let store = try fixture.open(initialize: true)
        let inventory = try XCTUnwrap(store.inventory())
        XCTAssertNil(try store.updateAdmissionState().registration)
        let directory = try ReleaseDestinationLease(anchor: fixture.root.path, relativeDirectory: "machine", owner: getuid())
        let activity = try ReleaseActivityBarrier(directory: directory, owner: getuid())
        XCTAssertNil(try AuthorityUpdateAdmissionStartup.capture(machine: store, macID: inventory.macID,
            installationID: inventory.installationID, accountID: Data(repeating: 1, count: 16), activity: activity,
            readCurrent: {
                XCTFail("Absent registration must not refresh admission")
                throw PreparationStoreError.invalidTransition
            }, openBarrier: { _, _ in
                XCTFail("Absent registration must not open a file")
                throw PreparationStoreError.invalidTransition
            }))
        try store.close()
        let uninstall = try UninstallDrainCoordinator.openLegacyOwned(anchor: fixture.root.path,
            relativeDirectory: "machine", macID: inventory.macID, installationID: inventory.installationID,
            releaseDigest: inventory.releaseDigest, capture: { throw PreparationStoreError.invalidTransition })
        XCTAssertEqual(try uninstall.statusOwned(), .inactive)
        XCTAssertEqual(try fixture.sql("PRAGMA user_version"), 2)
        XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.root.appendingPathComponent("machine")
            .appendingPathComponent(UpdateAdmissionBarrier.fileName).path))
    }
}
