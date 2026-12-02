import Darwin
import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class UninstallRemovalJournalTests: XCTestCase {
    private enum Fault: Error { case interrupted }

    private func fixture() throws -> (UpdateAdmissionTestFixture, UninstallRemovalJournal, UninstallRemovalPlan) {
        let f = try UpdateAdmissionTestFixture()
        let directory = try ProtectedSetupDirectory(anchor: f.activity.root.path, relativePath: "Machine",
            owner: getuid(), createIfMissing: false)
        let accountID = Data(repeating: 3, count: 16)
        let group = UUID()
        let user = UUID()
        let preview = UninstallPreview(macID: Data(repeating: 1, count: 16), installationID: Data(repeating: 2, count: 16),
            inventoryRevision: Data(repeating: 3, count: 16), releaseDigest: Data(repeating: 4, count: 32),
            bundlePath: MachineBootstrap.bundlePath, bundleIdentity: .init(.init(device: 1, inode: 20)),
            protectedRootPath: "/synthetic/remozio", applicationEntryIdentity: nil,
            accounts: [.init(accountID: accountID, ownerUID: 501, ownerDirectoryID: UUID(), enrolled: true)],
            dedicatedAccounts: [.init(accountID: accountID, role: ServiceAccountRole.transport.rawValue,
                name: ServiceAccountClaim.recordName(accountID: accountID, role: .transport), number: 49997,
                userID: user, groupID: group, userPresent: true, groupPresent: true)], recordedJobs: [])
        let drain = try UninstallDrainRecord(phase: .activityQuiesced, preview: preview, admission: f.identity,
            initiatingOwner: .init(uid: 501, directoryID: UUID()))
        return (f, .init(directory: directory, owner: getuid()), try .init(drain: drain, preview: preview))
    }

    func testUnknownEffectDerivationVersionRequiresRecovery() throws {
        let (_, _, plan) = try fixture()
        let limits = try CBORLimits(maxBytes: UninstallRemovalPlan.maximumBytes, maxDepth: 1, maxItems: 9)
        guard case .map(var fields) = try DeterministicCBOR.decode(plan.bytes, limits: limits) else {
            return XCTFail("Expected a removal plan")
        }
        fields[3] = .unsigned(UninstallRemovalPlan.effectsVersion + 1)
        let incompatible = try DeterministicCBOR.encode(.map(fields), limits: limits)
        XCTAssertThrowsError(try UninstallRemovalPlan.decode(incompatible)) {
            XCTAssertEqual($0 as? UninstallDrainError, .invalidRecord)
            XCTAssertEqual(UninstallDrainStatus.readFailure($0), .recoveryRequired)
        }
    }

    func testJournalPlistRemovalRefusesIdenticalReplacement() throws {
        let root = URL(fileURLWithPath: "/private/tmp/remozio-uninstall-jobs-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        XCTAssertEqual(chmod(root.path, 0o755), 0)
        let jobs = try ProtectedSetupDirectory(anchor: root.path, relativePath: "Jobs", owner: getuid(), visibility: .sharedMetadata)
        defer { jobs.close() }
        let job = try GatewayJournalSetupJobManifest(accountID: AccountPreparationIntent.randomID(),
            intentID: AccountPreparationIntent.randomID(), bundlePath: MachineBootstrap.bundlePath)
        let path = URL(fileURLWithPath: jobs.path).appendingPathComponent(job.label + ".plist")
        try job.bytes.write(to: path)
        var original = stat()
        XCTAssertEqual(lstat(path.path, &original), 0)
        let identity = PreparationFileIdentity(device: UInt32(bitPattern: original.st_dev), inode: original.st_ino)
        try FileManager.default.moveItem(at: path, to: path.appendingPathExtension("original"))
        try job.bytes.write(to: path)
        XCTAssertEqual(chmod(path.path, 0o644), 0)
        XCTAssertThrowsError(try GatewayJournalSetupJobArtifacts.removeJobFile(job: job, jobs: jobs, owner: getuid(),
            expectedIdentity: identity, jobIsAbsent: { true }, verifyCurrent: {})) {
            XCTAssertEqual($0 as? JournalLeaseError, .identityChanged)
        }
        XCTAssertEqual(try Data(contentsOf: path), job.bytes)
    }

    func testPlanRetainsTheOriginalScopeAndEffectOrder() throws {
        let (f, journal, plan) = try fixture()
        try withExtendedLifetime(f) {
            try journal.retain(plan, verify: {})
            XCTAssertEqual(try journal.plan(), plan)
            XCTAssertEqual(Array(plan.effects.dropLast(4)), [
                .retireDomain(plan.preview.dedicatedAccounts[0]), .verifyServiceProcesses,
                .deleteUser(plan.preview.dedicatedAccounts[0]), .deleteGroup(plan.preview.dedicatedAccounts[0]),
            ])
            let wrongScope = try UninstallDrainRecord(phase: .activityQuiesced, preview: plan.preview, admission: f.identity,
                initiatingOwner: .init(uid: 501, directoryID: UUID()))
            let replacement = try UninstallRemovalPlan(drain: wrongScope, preview: plan.preview)
            XCTAssertThrowsError(try journal.retain(replacement, verify: {}))
            XCTAssertEqual(try journal.plan(), plan)
        }
    }

    func testPermissionErrorKeepsTheSamePendingDeletionAcrossReopen() throws {
        let (f, journal, plan) = try fixture()
        try journal.retain(plan, verify: {})
        for index in 0..<2 {
            try journal.retainIntent(for: plan, at: index, verify: {})
            try journal.retainCompletion(for: plan, at: index, verify: {})
        }

        let denied = UninstallRemovalExecution(journal: journal, verify: {}, requirePermission: {},
            inspect: { _ in .exact }, perform: { effect in
                XCTAssertEqual(effect, .deleteUser(plan.preview.dedicatedAccounts[0]))
                throw NSError(domain: "com.apple.OpenDirectory", code: 4001)
            })
        XCTAssertThrowsError(try denied.advance(plan)) {
            XCTAssertEqual($0 as? UninstallRemovalExecution.Failure, .directoryPermissionDenied)
        }

        let reopenedDirectory = try ProtectedSetupDirectory(anchor: f.activity.root.path, relativePath: "Machine",
            owner: getuid(), createIfMissing: false)
        let reopened = UninstallRemovalJournal(directory: reopenedDirectory, owner: getuid())
        let retained = try XCTUnwrap(reopened.plan())
        XCTAssertEqual(try reopened.position(for: retained), .init(next: 2, hasIntent: true))
        var absent = false
        let recovered = UninstallRemovalExecution(journal: reopened, verify: {}, requirePermission: {},
            inspect: { _ in absent ? .absent : .exact }, perform: { effect in
                XCTAssertEqual(effect, .deleteUser(retained.preview.dedicatedAccounts[0]))
                absent = true
            })
        XCTAssertEqual(try recovered.advance(retained), .advanced(2))
        XCTAssertEqual(try reopened.position(for: retained), .init(next: 3, hasIntent: false))
    }

    func testInterruptedEffectWithVerifiedAbsenceDoesNotRepeat() throws {
        let (f, journal, plan) = try fixture()
        try withExtendedLifetime(f) {
            try journal.retain(plan, verify: {})
            var absent = false
            let interrupted = UninstallRemovalExecution(journal: journal, verify: {}, requirePermission: {},
                inspect: { _ in absent ? .absent : .exact }, perform: { _ in
                    absent = true
                    throw Fault.interrupted
                })
            XCTAssertThrowsError(try interrupted.advance(plan))
            XCTAssertEqual(try journal.position(for: plan), .init(next: 0, hasIntent: true))
            let recovered = UninstallRemovalExecution(journal: journal, verify: {}, requirePermission: {},
                inspect: { _ in .absent }, perform: { _ in XCTFail("Repeated an observed effect") })
            XCTAssertEqual(try recovered.advance(plan), .advanced(0))
            XCTAssertEqual(try journal.position(for: plan), .init(next: 1, hasIntent: false))
        }
    }

    func testLostPermissionStopsBeforeTheEffect() throws {
        let (f, journal, plan) = try fixture()
        try withExtendedLifetime(f) {
            try journal.retain(plan, verify: {})
            let denied = UninstallRemovalExecution(journal: journal, verify: {},
                requirePermission: { throw UninstallRemovalPermission.fullDiskAccessDenied },
                inspect: { _ in .exact }, perform: { _ in XCTFail("Started an effect without permission") })
            XCTAssertThrowsError(try denied.advance(plan)) {
                XCTAssertEqual($0 as? UninstallRemovalPermission, .fullDiskAccessDenied)
            }
            XCTAssertEqual(try journal.position(for: plan), .init(next: 0, hasIntent: true))
            XCTAssertThrowsError(try journal.retainCompletion(for: plan, at: 1, verify: {}))
        }
    }

    func testCommittedRemovalReacquiresQuiescenceWithoutRecapturingTheOldPreview() throws {
        let (f, journal, oldPlan) = try fixture()
        let peer = UninstallDrainCoordinator.Caller(peer: .init(processID: 456, userID: 501, auditSessionID: 9),
            incarnation: UUID(), consoleUID: 501, directoryID: UUID())
        var removalStarted = false
        let host = try UninstallDrainCoordinator.openOwned(anchor: f.activity.root.path, relativeDirectory: "Machine",
            expected: f.identity, capture: {
                if removalStarted { throw Fault.interrupted }
                return oldPlan.preview
            })
        let offer = try host.offerOwned(observe: { peer })
        let session = try host.beginOwned(offer.request, offer: offer) {}
        defer { session.close() }
        XCTAssertThrowsError(try session.commitRemovalOwned(observe: { peer }) { XCTFail("Authorized before quiescence") })
        XCTAssertEqual(try session.poll(), .activityQuiesced)
        let plan = try session.commitRemovalOwned(observe: { peer }) {}
        removalStarted = true
        session.close()
        XCTAssertEqual(try journal.plan(), plan)
        let recovered = try XCTUnwrap(host.resume())
        defer { recovered.close() }
        XCTAssertEqual(try recovered.poll(), .activityQuiesced)
        XCTAssertEqual(try recovered.commitRemovalOwned(observe: { peer }) {}, plan)
        XCTAssertThrowsError(try recovered.cancelOwned(observe: { peer }, authorizeRecovery: {}))
        XCTAssertThrowsError(try f.open().acquireAdmission())
    }

    func testPreparationStopsBeforeUnregisterWithoutPublishingIntent() throws {
        let (f, journal, plan) = try fixture()
        try withExtendedLifetime(f) {
            try journal.retain(plan, verify: {})
            let handoff = try XCTUnwrap(plan.effects.firstIndex(of: .unregisterSetup))
            for index in 0..<handoff {
                try journal.retainIntent(for: plan, at: index, verify: {})
                try journal.retainCompletion(for: plan, at: index, verify: {})
            }
            let worker = UninstallRemovalExecution(journal: journal, verify: {}, requirePermission: {},
                inspect: { _ in XCTFail("Inspected after the finalizer boundary"); return .exact },
                perform: { _ in XCTFail("Executed after the finalizer boundary") })
            XCTAssertEqual(try worker.advance(plan), .readyForFinalizer)
            XCTAssertEqual(try journal.position(for: plan), .init(next: handoff, hasIntent: false))
        }
    }

    func testCommittedPlanRefusesCancellationAndBlocksAdmission() throws {
        let (f, journal, plan) = try fixture()
        try withExtendedLifetime(f) {
            try journal.retain(plan, verify: {})
            let drain = UninstallDrainJournal(directory: journal.directory, owner: getuid())
            XCTAssertThrowsError(try drain.cancel(plan.drain.recording(.admissionClosed), verifying: {})) {
                XCTAssertEqual($0 as? UninstallDrainError, .removalCommitted)
            }
            XCTAssertThrowsError(try f.activity.open().acquireShared()) {
                XCTAssertEqual($0 as? ReleaseActivityError, .busy)
            }
        }
    }
}
