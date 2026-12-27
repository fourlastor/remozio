import Darwin
import Foundation
import XCTest
@testable import RemozioCore

final class UpdateAdmissionFirstRegistrationTests: XCTestCase {
    private enum Fault: Error { case interrupted }

    private func fixture(schema: Int64 = 7, enrolled: Bool = true) throws -> BoundAdmissionRegistrationFixture {
        let machine = try UpdateCandidateStorageFixture(enable: false, enroll: enrolled && schema >= 7, admission: true)
        let fixture = try BoundAdmissionRegistrationFixture(machine: machine, enable: false)
        if schema == 6, enrolled {
            let current = try XCTUnwrap(machine.store.inventory())
            let next = try machine.f.plan.enrolledInventory(current)
            _ = try machine.store.writeInventory(next, expectedRevision: current.revision)
        }
        if schema > 7 {
            try machine.enable()
            // Construct historical fixtures from the real DDL. Each table removed here is empty.
            let tables: [(Int64, [String])] = [
                (15, ["update_scheduling_candidate_v1"]),
                (14, ["runtime_audit_cutover_v1"]),
                (13, ["runtime_audit_graph_chunks_v1", "runtime_audit_graph_v1"]),
                (12, ["runtime_audit_upgrade_v1"]),
                (11, ["gateway_settings_transition_v1"]),
                (10, ["gateway_runtime_activation_v1"]),
                (9, ["gateway_journal_preparation_v1"]),
                (8, ["gateway_preparation_v1"]),
            ]
            for (version, names) in tables where version > schema {
                for name in names {
                    XCTAssertEqual(try machine.f.f.sql("SELECT COUNT(*) FROM \(name)"), 0)
                    try machine.sql("DROP TABLE \(name)")
                }
            }
            try machine.sql("PRAGMA user_version=\(schema)")
            try machine.reopen()
        }
        XCTAssertEqual(try machine.store.retainedRuntimeCompatibilityInputs().schemaVersion, schema)
        return fixture
    }

    private func provision(_ f: BoundAdmissionRegistrationFixture,
        stage: (UpdateAdmissionFirstRegistration.Stage) throws -> Void = { _ in }) throws -> UpdateAdmissionRegistrationRecord {
        let activity = try f.activity()
        let token = try activity.acquireFirstUpdateAdmissionProvisioning()
        let directory = try f.directory()
        let custody = try ProtectedSetupDirectory(anchor: f.root.path, relativePath: "machine", owner: getuid(), createIfMissing: false)
        defer { custody.close(); directory.close(); token.close() }
        return try UpdateAdmissionFirstRegistration.prepareInLease(directory: directory, custody: custody, owner: getuid(),
            activity: token, store: f.machine.store, installedRelease: f.machine.release, policy: f.machine.policy,
            verifyCurrent: {}, didStage: stage)
    }

    private func intent(_ f: BoundAdmissionRegistrationFixture) throws -> UpdateAdmissionFirstRegistrationIntent? {
        try ProtectedServiceConfiguration.readOptionalPrivate(anchor: f.machinePath,
            relativePath: UpdateAdmissionFirstRegistrationIntent.fileName, owner: getuid()).map(UpdateAdmissionFirstRegistrationIntent.decode)
    }

    private func assertNoCommit(_ f: BoundAdmissionRegistrationFixture, schema: Int64 = 7) throws {
        XCTAssertEqual(try f.machine.store.retainedRuntimeCompatibilityInputs().schemaVersion, schema)
        XCTAssertNil(try f.machine.store.updateAdmissionRegistration())
        XCTAssertEqual(try f.machine.f.f.sql("SELECT COUNT(*) FROM sqlite_master WHERE name='update_admission_registration_v1'"), 0)
        XCTAssertEqual(try f.machine.f.f.sql("SELECT COUNT(*) FROM sqlite_master WHERE name='update_scheduling_candidate_v1'"), 0)
    }

    func testEveryLegacySchemaCommitsTheBoundaryAndPreservesRetainedRows() throws {
        for schema: Int64 in 6...14 {
            let f = try fixture(schema: schema)
            let before = try f.machine.store.retainedRuntimeCompatibilityInputs()
            let copy = try f.machine.copy()
            let result = try provision(f)
            let after = try f.machine.store.retainedRuntimeCompatibilityInputs()
            XCTAssertEqual(after.schemaVersion, 16, "source schema \(schema)")
            XCTAssertEqual(after.inventory, before.inventory)
            XCTAssertEqual(after.runtimes, before.runtimes)
            XCTAssertEqual(after.gateways, before.gateways)
            XCTAssertEqual(try f.machine.store.updateAdmissionRegistration(), result)
            XCTAssertNil(try f.machine.store.updateCandidate())
            XCTAssertEqual(try f.machine.store.records(), [copy])
            XCTAssertEqual(result.accounts.map(\.accountID), [f.machine.account])
            XCTAssertNil(result.designatedOwner)
            XCTAssertNil(try intent(f))
            try f.machine.reopen()
            XCTAssertEqual(try provision(f), result)
        }
    }

    func testNoAccountAndUnregisteredSchemaFifteenOrSixteenRefuseWithoutEffects() throws {
        for schema: Int64 in [6, 15, 16] {
            let f = try fixture(schema: schema == 16 ? 15 : schema, enrolled: schema != 6)
            if schema == 16 {
                try UpdateAdmissionRegistrationStorage.enableInLease(installedRelease: f.machine.release,
                    policy: f.machine.policy, store: f.machine.store)
            }
            XCTAssertThrowsError(try provision(f))
            XCTAssertNil(try intent(f))
            XCTAssertFalse(FileManager.default.fileExists(atPath: try f.path(.machine)))
            XCTAssertEqual(try f.machine.store.retainedRuntimeCompatibilityInputs().schemaVersion, schema)
        }
    }

    func testBeforeIntentFailureLeavesLegacyStoreAndNoPublishedFiles() throws {
        let f = try fixture()
        let legacy = try UninstallLegacyActivity(activity: f.activity(), directory: f.directory(), verifyStore: {
            guard try f.machine.store.updateAdmissionRegistration() == nil else { throw UninstallDrainError.wrongInstallation }
        })
        XCTAssertThrowsError(try provision(f) { stage in
            if case .file(.staged(.account(_))) = stage { throw Fault.interrupted }
        }) { XCTAssertEqual($0 as? Fault, .interrupted) }
        try assertNoCommit(f)
        XCTAssertNil(try intent(f))
        XCTAssertFalse(FileManager.default.fileExists(atPath: try f.path(.machine)))
        XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: f.machinePath).contains { $0.hasPrefix(".remozio-first-admission-") })
        let ordinary = try f.activity().acquireShared()
        ordinary.close()
        let uninstall = try XCTUnwrap(legacy.acquireQuiescence())
        uninstall.close()
        _ = try provision(f)
    }

    func testRetainedIntentAndPartialFilePublicationResumeWithTheSameInodes() throws {
        for failAfterMachine in [false, true] {
            let f = try fixture()
            let second = Data(repeating: 92, count: 16)
            try f.addAccount(second)
            XCTAssertThrowsError(try provision(f) { stage in
                if case .intentRetained = stage, !failAfterMachine { throw Fault.interrupted }
                if case .file(.published(.machine)) = stage, failAfterMachine { throw Fault.interrupted }
            }) { XCTAssertEqual($0 as? Fault, .interrupted) }
            try assertNoCommit(f)
            let pending = try XCTUnwrap(intent(f)).checkedRegistration()
            XCTAssertEqual(FileManager.default.fileExists(atPath: try f.path(.machine)), failAfterMachine)
            XCTAssertThrowsError(try f.activity().acquireShared()) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
            try f.machine.reopen()
            XCTAssertEqual(try provision(f), pending)
            XCTAssertTrue(pending.accounts.contains { $0.accountID == second })
            XCTAssertNil(try intent(f))
        }
    }

    func testBeforeCommitInterruptionRollsBackSchemaAndRowTogether() throws {
        let f = try fixture(schema: 14)
        XCTAssertThrowsError(try provision(f) { stage in
            if case .rowWritten = stage { throw Fault.interrupted }
        }) { XCTAssertEqual($0 as? Fault, .interrupted) }
        try f.machine.reopen()
        try assertNoCommit(f, schema: 14)
        let pending = try XCTUnwrap(intent(f)).checkedRegistration()
        XCTAssertEqual(try provision(f), pending)
    }

    func testAmbiguousCommitRequiresReopenAndKeepsExactCommittedIdentity() throws {
        let f = try fixture()
        try f.machine.reopen(hook: { throw Fault.interrupted })
        XCTAssertThrowsError(try provision(f)) { XCTAssertEqual($0 as? Fault, .interrupted) }
        XCTAssertThrowsError(try f.machine.store.updateAdmissionRegistration()) {
            XCTAssertEqual($0 as? PreparationStoreError, .unavailable)
        }
        let pending = try XCTUnwrap(intent(f)).checkedRegistration()
        try f.machine.reopen()
        XCTAssertEqual(try f.machine.store.retainedRuntimeCompatibilityInputs().schemaVersion, 16)
        XCTAssertEqual(try f.machine.store.updateAdmissionRegistration(), pending)
        XCTAssertEqual(try provision(f), pending)
        XCTAssertNil(try intent(f))
    }

    func testUnownedAndSubstitutedFilesNeverBecomeRegistered() throws {
        let new = try fixture()
        let unexpected = try new.path(.machine)
        XCTAssertTrue(FileManager.default.createFile(atPath: unexpected, contents: Data(), attributes: [.posixPermissions: 0o600]))
        XCTAssertThrowsError(try provision(new)) { XCTAssertEqual($0 as? JournalLeaseError, .identityChanged) }
        XCTAssertThrowsError(try new.machine.store.updateAdmissionRegistration()) {
            XCTAssertEqual($0 as? PreparationStoreError, .unavailable)
        }
        try new.machine.reopen()
        try assertNoCommit(new)
        XCTAssertNil(try intent(new))
        XCTAssertTrue(FileManager.default.fileExists(atPath: unexpected))

        let retry = try fixture()
        XCTAssertThrowsError(try provision(retry) { stage in
            if case .file(.published(.machine)) = stage { throw Fault.interrupted }
        })
        let pending = try XCTUnwrap(intent(retry))
        try retry.replace(retry.path(.machine))
        XCTAssertThrowsError(try provision(retry)) { XCTAssertEqual($0 as? JournalLeaseError, .identityChanged) }
        try retry.machine.reopen()
        try assertNoCommit(retry)
        XCTAssertEqual(try intent(retry), pending)
        XCTAssertFalse(FileManager.default.fileExists(atPath: try retry.path(.account(retry.machine.account))))
    }

    func testChangedInventoryOrCorruptIntentRefusesBeforePublishingLocks() throws {
        let f = try fixture()
        XCTAssertThrowsError(try provision(f) { stage in if case .intentRetained = stage { throw Fault.interrupted } })
        let pending = try XCTUnwrap(intent(f))
        try f.addAccount(Data(repeating: 93, count: 16))
        XCTAssertThrowsError(try provision(f)) { XCTAssertEqual($0 as? PreparationStoreError, .staleRevision) }
        XCTAssertEqual(try intent(f), pending)
        let path = f.machinePath + "/" + UpdateAdmissionFirstRegistrationIntent.fileName
        try Data("{".utf8).write(to: URL(fileURLWithPath: path))
        XCTAssertThrowsError(try provision(f)) { XCTAssertEqual($0 as? PreparationStoreError, .corruptRecord) }
        try assertNoCommit(f)
        XCTAssertFalse(FileManager.default.fileExists(atPath: try f.path(.machine)))
    }

    func testUninstallFenceTakesPriorityBeforeAnyProvisioningEffect() throws {
        let f = try fixture()
        let path = f.machinePath + "/" + UninstallDrainRecord.Phase.admissionClosed.fileName
        XCTAssertTrue(FileManager.default.createFile(atPath: path, contents: Data([1]), attributes: [.posixPermissions: 0o600]))
        XCTAssertThrowsError(try provision(f)) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
        try assertNoCommit(f)
        XCTAssertNil(try intent(f))
        XCTAssertFalse(FileManager.default.fileExists(atPath: try f.path(.machine)))
    }
}
