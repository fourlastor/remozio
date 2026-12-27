import Darwin
import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class UninstallRemovalJournalTests: XCTestCase {
    private enum Fault: Error, Equatable { case interrupted }

    private func fixture(shortcut: UninstallPreview.FileIdentity? = nil)
        throws -> (UpdateAdmissionTestFixture, UninstallRemovalJournal, UninstallRemovalPlan) {
        let f = try UpdateAdmissionTestFixture()
        let directory = try ProtectedSetupDirectory(anchor: f.activity.root.path, relativePath: "Machine",
            owner: getuid(), createIfMissing: false)
        let accountID = Data(repeating: 3, count: 16)
        let group = UUID()
        let user = UUID()
        let preview = UninstallPreview(macID: Data(repeating: 1, count: 16), installationID: Data(repeating: 2, count: 16),
            inventoryRevision: Data(repeating: 3, count: 16), releaseDigest: Data(repeating: 4, count: 32),
            bundlePath: MachineBootstrap.bundlePath, bundleIdentity: .init(.init(device: 1, inode: 20)),
            protectedRootPath: "/synthetic/remozio", applicationEntryIdentity: shortcut,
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
            XCTAssertEqual(SetupUninstallDiagnostics.effectName(.deleteUser(plan.preview.dedicatedAccounts[0])), "delete_user")
            XCTAssertEqual(SetupUninstallDiagnostics.effectName(.deleteGroup(plan.preview.dedicatedAccounts[0])), "delete_group")
            XCTAssertEqual(SetupUninstallDiagnostics.effectName(.forgetReceipt("private fixture")), "forget_receipt")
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
            inspect: { _, _ in .exact }, perform: { effect, _ in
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
            inspect: { _, _ in absent ? .absent : .exact }, perform: { effect, _ in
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
                inspect: { _, _ in absent ? .absent : .exact }, perform: { _, _ in
                    absent = true
                    throw Fault.interrupted
                })
            XCTAssertThrowsError(try interrupted.advance(plan))
            XCTAssertEqual(try journal.position(for: plan), .init(next: 0, hasIntent: true))
            let recovered = UninstallRemovalExecution(journal: journal, verify: {}, requirePermission: {},
                inspect: { _, _ in .absent }, perform: { _, _ in XCTFail("Repeated an observed effect") })
            XCTAssertEqual(try recovered.advance(plan), .advanced(0))
            XCTAssertEqual(try journal.position(for: plan), .init(next: 1, hasIntent: false))
        }
    }

    func testRetryRemovesRetainedGroupWhenTheUserIsAlreadyAbsent() throws {
        try retryPartialAccount(missing: .user, retained: .group)
    }

    func testRetryRemovesRetainedUserWhenTheGroupIsAlreadyAbsent() throws {
        try retryPartialAccount(missing: .group, retained: .user)
    }

    private func retryPartialAccount(missing: ServiceDirectoryKind, retained: ServiceDirectoryKind) throws {
        let (fixture, journal, plan) = try fixture()
        defer { withExtendedLifetime(fixture) {} }
        try journal.retain(plan, verify: {})
        let account = try XCTUnwrap(plan.preview.dedicatedAccounts.first)
        let userIndex = try XCTUnwrap(plan.effects.firstIndex(of: .deleteUser(account)))
        let groupIndex = try XCTUnwrap(plan.effects.firstIndex(of: .deleteGroup(account)))
        let claim = try ServiceAccountClaim(accountID: account.accountID, role: .transport, number: account.number,
            userID: account.userID, groupID: account.groupID)
        for index in 0..<userIndex {
            try journal.retainIntent(for: plan, at: index, verify: {})
            try journal.retainCompletion(for: plan, at: index, verify: {})
        }
        try journal.retainIntent(for: plan, at: userIndex, verify: {})
        let directory = try ProtectedSetupDirectory(anchor: fixture.activity.root.path, relativePath: "Machine",
            owner: getuid(), createIfMissing: false)
        let reopened = UninstallRemovalJournal(directory: directory, owner: getuid())
        let recovered = try XCTUnwrap(reopened.plan())
        XCTAssertEqual(try reopened.position(for: recovered), .init(next: userIndex, hasIntent: true))

        var records = [retained]
        var deletions: [ServiceDirectoryKind] = []
        func record(_ kind: ServiceDirectoryKind) -> UninstallServiceAccountRecord {
            return .init(wasPresent: kind == .user ? account.userPresent : account.groupPresent, readState: {
                let row = ServiceDirectoryRecord(number: claim.number, id: kind == .user ? claim.userID : claim.groupID,
                    names: [claim.name])
                let entries = records.contains(kind) ? [row] : []
                return try ServiceDirectoryPreflight.evaluate(claim: claim, kind: kind,
                    byName: entries, byNumber: entries, byID: entries)
            }, verifyAbsent: {
                XCTAssertFalse(records.contains(kind))
            }, verifyRetained: {
                XCTAssertEqual(records, [kind])
            }, deleteRetained: {
                XCTAssertEqual(records, [kind])
                deletions.append(kind)
                records.removeAll { $0 == kind }
            })
        }
        func target(_ effect: UninstallRemovalPlan.Effect) throws -> UninstallServiceAccountRecord {
            switch effect {
            case .deleteUser(let target) where target == account: return record(.user)
            case .deleteGroup(let target) where target == account: return record(.group)
            default: throw UninstallDrainError.invalidRecord
            }
        }
        XCTAssertEqual(try record(missing).inspect(), .absent)
        XCTAssertEqual(try record(retained).inspect(), .exact)
        let execution = UninstallRemovalExecution(journal: reopened, verify: {}, requirePermission: {},
            inspect: { effect, _ in try target(effect).inspect() },
            perform: { effect, _ in try target(effect).remove(verifyForDeletion: {}) })
        XCTAssertEqual(try execution.advance(recovered), .advanced(userIndex))
        XCTAssertEqual(try execution.advance(recovered), .advanced(groupIndex))
        XCTAssertEqual(deletions, [retained])
        XCTAssertTrue(records.isEmpty)
        XCTAssertEqual(try reopened.position(for: recovered), .init(next: groupIndex + 1, hasIntent: false))
    }

    func testRecordAbsentFromTheRetainedPlanCannotBeDeleted() throws {
        let record = UninstallServiceAccountRecord(wasPresent: false, readState: { .retained },
            verifyAbsent: { XCTFail("The record is present") }, verifyRetained: { XCTFail("The plan does not authorize this record") },
            deleteRetained: { XCTFail("The plan does not authorize deletion") })
        XCTAssertThrowsError(try record.remove(verifyForDeletion: {})) {
            XCTAssertEqual($0 as? ServiceAccountProvisioningError, .conflictingRecord)
        }
    }

    func testRetryAfterInterruptedUserDeletionWithMissingAuthenticationAuthority() throws {
        let (fixture, journal, plan) = try fixture()
        defer { withExtendedLifetime(fixture) {} }
        try journal.retain(plan, verify: {})
        let account = try XCTUnwrap(plan.preview.dedicatedAccounts.first)
        let userEffect = UninstallRemovalPlan.Effect.deleteUser(account)
        let userIndex = try XCTUnwrap(plan.effects.firstIndex(of: userEffect))
        for index in 0..<userIndex {
            try journal.retainIntent(for: plan, at: index, verify: {})
            try journal.retainCompletion(for: plan, at: index, verify: {})
        }

        var userPresent = true
        var authorities = [";DisabledUser;"]
        func record(resuming: Bool) -> UninstallServiceAccountRecord {
            .init(wasPresent: true, readState: { userPresent ? .retained : .absent }, verifyAbsent: {}, verifyRetained: {
                try NativeServiceAccountDirectory.validateAuthenticationAuthority(resumingRemoval: resuming) { authorities }
            }, deleteRetained: {
                if !resuming {
                    // Model the observed state after interruption. The native delete call is opaque.
                    authorities = []
                    throw Fault.interrupted
                }
                userPresent = false
            })
        }
        func worker(_ journal: UninstallRemovalJournal) -> UninstallRemovalExecution {
            .init(journal: journal, verify: {}, requirePermission: {}, inspect: { effect, resuming in
                XCTAssertEqual(effect, userEffect)
                return try record(resuming: resuming).inspect()
            }, perform: { effect, resuming in
                XCTAssertEqual(effect, userEffect)
                try record(resuming: resuming).remove(verifyForDeletion: {})
            })
        }

        XCTAssertThrowsError(try worker(journal).advance(plan)) { XCTAssertEqual($0 as? Fault, .interrupted) }
        XCTAssertTrue(userPresent)
        XCTAssertTrue(authorities.isEmpty)
        XCTAssertThrowsError(try record(resuming: false).inspect()) {
            XCTAssertEqual($0 as? ServiceAccountProvisioningError, .conflictingRecord)
        }

        let directory = try ProtectedSetupDirectory(anchor: fixture.activity.root.path, relativePath: "Machine",
            owner: getuid(), createIfMissing: false)
        let reopened = UninstallRemovalJournal(directory: directory, owner: getuid())
        let recovered = try XCTUnwrap(reopened.plan())
        XCTAssertEqual(try reopened.position(for: recovered), .init(next: userIndex, hasIntent: true))
        XCTAssertEqual(try worker(reopened).advance(recovered), .advanced(userIndex))
        XCTAssertFalse(userPresent)
        XCTAssertEqual(try reopened.position(for: recovered), .init(next: userIndex + 1, hasIntent: false))
    }

    func testReceiptQueryRecognizesOnlyExactMatchAndEmptyNoMatch() throws {
        let receipt = "dev.sebastiano.remozio.macos.pkg.application"
        let expected = Data((receipt + "\n").utf8)
        func query(_ exit: Int32, _ output: Data = Data(), error: Data = Data())
            throws -> UninstallRemovalExecution.TargetState {
            try UninstallNativeReceipts.classifyQuery(.init(exitCode: exit, output: output, errorOutput: error),
                identifier: receipt)
        }
        XCTAssertEqual(try query(0, expected), .exact)
        XCTAssertEqual(try query(1), .absent)
        XCTAssertThrowsError(try query(0))
        XCTAssertThrowsError(try query(0, expected + expected))
        XCTAssertThrowsError(try query(0, Data("other.receipt\n".utf8)))
        XCTAssertThrowsError(try query(1, expected))
        XCTAssertThrowsError(try query(1, error: Data("query details".utf8))) {
            let fields = SetupUninstallDiagnostics.errorFields($0)
            XCTAssertTrue(fields.contains("exit_code=1 stderr_present=true"))
            XCTAssertFalse(fields.contains("query details"))
        }
        XCTAssertThrowsError(try query(2))
    }

    func testLostPermissionStopsBeforeTheEffect() throws {
        let (f, journal, plan) = try fixture()
        try withExtendedLifetime(f) {
            try journal.retain(plan, verify: {})
            let denied = UninstallRemovalExecution(journal: journal, verify: {},
                requirePermission: { throw UninstallRemovalPermission.fullDiskAccessDenied },
                inspect: { _, _ in .exact }, perform: { _, _ in XCTFail("Started an effect without permission") })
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

        let session = try host.beginOwned(observe: { peer }) {}
        defer { session.close() }
        XCTAssertThrowsError(try session.commitRemovalOwned(observe: { peer }))
        XCTAssertEqual(try session.poll(), .activityQuiesced)
        XCTAssertEqual(try host.statusOwned(), .activityQuiesced)
        let plan = try session.commitRemovalOwned(observe: { peer })
        removalStarted = true
        session.close()
        XCTAssertEqual(try host.statusOwned(), .removalCommitted)
        XCTAssertEqual(try journal.plan(), plan)
        let recovered = try XCTUnwrap(host.resume())
        defer { recovered.close() }
        XCTAssertEqual(try recovered.poll(), .activityQuiesced)
        XCTAssertEqual(try recovered.commitRemovalOwned(observe: { peer }), plan)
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
                inspect: { _, _ in XCTFail("Inspected after the finalizer boundary"); return .exact },
                perform: { _, _ in XCTFail("Executed after the finalizer boundary") })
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

    private func finalizer() throws -> (UpdateAdmissionTestFixture, UninstallRemovalJournal, UninstallRemovalPlan,
                                        UninstallFinalizerJournal, UninstallFinalizerBinding) {
        let (f, initial, plan) = try fixture()
        let directory = try ProtectedSetupDirectory(anchor: f.activity.root.path, relativePath: "Finalizer", owner: getuid())
        let binding = UninstallFinalizerBinding(attempt: UUID(), planDigest: try plan.digest,
            protectedRoot: .init(PreparationFileIdentity(device: 1, inode: f.identity.fileID)), daemonPID: 456)
        try initial.retain(plan, verify: {})
        return (f, initial, plan, .init(directory: directory, owner: getuid()), binding)
    }

    private func finishAccountSteps(_ initial: UninstallRemovalJournal, _ plan: UninstallRemovalPlan) throws {
        let boundary = try XCTUnwrap(plan.effects.firstIndex(of: .unregisterSetup))
        for index in 0..<boundary {
            try initial.retainIntent(for: plan, at: index, verify: {})
            try initial.retainCompletion(for: plan, at: index, verify: {})
        }
    }

    func testFinalizerHandoffRequiresAllAccountStepsAndUsesOneAttempt() throws {
        let (f, initial, plan, journal, binding) = try finalizer()
        try withExtendedLifetime(f) {
            XCTAssertEqual(try UninstallFinalizerBinding.decode(binding.bytes), binding)
            XCTAssertThrowsError(try journal.prepare(plan, binding: binding, source: initial, verify: {}))
            XCTAssertNil(try UninstallRemovalJournal(directory: journal.directory, owner: getuid()).plan())
            try finishAccountSteps(initial, plan)
            try journal.prepare(plan, binding: binding, source: initial, verify: {})
            XCTAssertEqual(try journal.phase(plan, binding: binding), .unregisterIntent)
            XCTAssertThrowsError(try journal.prepare(plan, binding: binding, source: initial, verify: {}))
            let newer = UninstallFinalizerBinding(attempt: UUID(), planDigest: binding.planDigest,
                protectedRoot: binding.protectedRoot, daemonPID: binding.daemonPID)
            XCTAssertThrowsError(try journal.phase(plan, binding: newer))
            XCTAssertEqual(try journal.phase(plan, binding: binding), .unregisterIntent)
        }
    }

    func testRearmRetainsUnexposedAttemptAndRequiresFreshEvidence() throws {
        let (f, initial, plan, parent, binding) = try finalizer()
        try withExtendedLifetime(f) {
            let attempts = UninstallFinalizerAttempts(directory: parent.directory, owner: getuid())
            try finishAccountSteps(initial, plan)
            let old = try attempts.reserve(plan: plan, binding: binding, verify: {}, requireRegistered: {},
                requireChildExited: { _ in XCTFail("There is no prior child") })
            try old.journal.prepare(plan, binding: binding, source: initial, verify: {})
            let child = try childIdentity()
            try old.retainChild(child, verify: {})
            XCTAssertFalse(try attempts.canPrepare(plan: plan, protectedRoot: binding.protectedRoot) { _ in false })
            XCTAssertTrue(try attempts.canPrepare(plan: plan, protectedRoot: binding.protectedRoot) { $0 == child })
            XCTAssertFalse(try old.isRetired(plan: plan))
            let newer = nextBinding(binding)
            XCTAssertThrowsError(try attempts.reserve(plan: plan, binding: newer, verify: { throw Fault.interrupted },
                requireRegistered: {}, requireChildExited: { _ in }))
            XCTAssertThrowsError(try attempts.reserve(plan: plan, binding: newer, verify: {}, requireRegistered: {},
                requireChildExited: { _ in throw JournalLeaseError.busy }))
            XCTAssertThrowsError(try attempts.reserve(plan: plan, binding: newer, verify: {},
                requireRegistered: { throw UninstallFinalizerExecution.Failure.registrationUnverified },
                requireChildExited: { _ in XCTFail("Unverified registration cannot retire the attempt") }))
            XCTAssertFalse(try old.isRetired(plan: plan))

            XCTAssertThrowsError(try attempts.reserve(plan: plan, binding: newer, verify: {},
                requireRegistered: { if try old.isRetired(plan: plan) { throw Fault.interrupted } },
                requireChildExited: { XCTAssertEqual($0, child) }))
            XCTAssertTrue(try old.isRetired(plan: plan))
            XCTAssertThrowsError(try attempts.current(plan: plan, binding: old.binding))
            let rearmed = try attempts.reserve(plan: plan, binding: newer, verify: {}, requireRegistered: {},
                requireChildExited: { _ in XCTFail("The durable retirement already verified exit") })
            XCTAssertTrue(try old.isRetired(plan: plan))
            XCTAssertEqual(try old.journal.phase(plan, binding: binding), .unregisterIntent)
            XCTAssertEqual(rearmed.binding, newer)
            XCTAssertThrowsError(try attempts.current(plan: plan, binding: binding))
            XCTAssertEqual(try attempts.current(plan: plan, binding: newer).binding, newer)
        }
    }

    func testPossibleEndpointDeliveryAlwaysBlocksRearm() throws {
        let (f, initial, plan, parent, binding) = try finalizer()
        try withExtendedLifetime(f) {
            let attempts = UninstallFinalizerAttempts(directory: parent.directory, owner: getuid())
            try finishAccountSteps(initial, plan)
            let old = try attempts.reserve(plan: plan, binding: binding, verify: {}, requireRegistered: {},
                requireChildExited: { _ in XCTFail("There is no prior child") })
            try old.journal.prepare(plan, binding: binding, source: initial, verify: {})
            try old.retainChild(childIdentity(), verify: {})
            try old.journal.advance(to: .mayHaveBeenDelivered, plan: plan, binding: binding, verify: {})
            XCTAssertFalse(try attempts.canPrepare(plan: plan, protectedRoot: binding.protectedRoot) { _ in true })
            XCTAssertThrowsError(try attempts.reserve(plan: plan, binding: nextBinding(binding), verify: {},
                requireRegistered: { XCTFail("A published endpoint cannot be retired") }, requireChildExited: { _ in })) {
                XCTAssertEqual($0 as? UninstallDrainError, .alreadyStarted)
            }
            XCTAssertFalse(try old.isRetired(plan: plan))
            XCTAssertEqual(try old.journal.phase(plan, binding: binding), .mayHaveBeenDelivered)
        }
    }

    func testLegacyUnregisterIntentCannotBeRearmed() throws {
        let (f, initial, plan, parent, binding) = try finalizer()
        try withExtendedLifetime(f) {
            try finishAccountSteps(initial, plan)
            try parent.prepare(plan, binding: binding, source: initial, verify: {})
            let attempts = UninstallFinalizerAttempts(directory: parent.directory, owner: getuid())
            XCTAssertThrowsError(try attempts.reserve(plan: plan, binding: nextBinding(binding), verify: {},
                requireRegistered: {}, requireChildExited: { _ in })) {
                XCTAssertEqual($0 as? UninstallDrainError, .alreadyStarted)
            }
            XCTAssertEqual(try parent.phase(plan, binding: binding), .unregisterIntent)
        }
    }

    func testReservationCanResumeBeforeAnyChildCanStart() throws {
        let (f, _, plan, parent, binding) = try finalizer()
        try withExtendedLifetime(f) {
            let attempts = UninstallFinalizerAttempts(directory: parent.directory, owner: getuid())
            for proposed in [binding, nextBinding(binding)] {
                let active = try attempts.reserve(plan: plan, binding: proposed, verify: {}, requireRegistered: {},
                    requireChildExited: { _ in XCTFail("A reservation has no child") })
                XCTAssertEqual(active.binding, binding)
                XCTAssertNil(try active.journal.phase(plan, binding: binding))
            }
        }
    }

    func testIntentWithoutChildEvidenceCannotBeRearmed() throws {
        let (f, initial, plan, parent, binding) = try finalizer()
        try withExtendedLifetime(f) {
            let attempts = UninstallFinalizerAttempts(directory: parent.directory, owner: getuid())
            try finishAccountSteps(initial, plan)
            let attempt = try attempts.reserve(plan: plan, binding: binding, verify: {}, requireRegistered: {},
                requireChildExited: { _ in XCTFail("There is no prior child") })
            try attempt.journal.prepare(plan, binding: binding, source: initial, verify: {})
            XCTAssertThrowsError(try attempts.reserve(plan: plan, binding: nextBinding(binding), verify: {},
                requireRegistered: {}, requireChildExited: { _ in XCTFail("Missing child evidence cannot identify a process") })) {
                XCTAssertEqual($0 as? UninstallDrainError, .alreadyStarted)
            }
        }
    }

    func testRetiresTheExactShortcutAndResumesAfterRename() throws {
        try withShortcut { retirement, plan, original, saved in
            XCTAssertThrowsError(try retirement.reconcile(plan, verify: {}, didStage: {
                if $0 == .renamed { throw Fault.interrupted }
            }))
            XCTAssertThrowsError(try retirement.verifyRetired(plan, verifying: {}))
            XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: saved.path), MachineBootstrap.bundlePath)
            XCTAssertThrowsError(try FileManager.default.destinationOfSymbolicLink(atPath: original.path))
            try retirement.reconcile(plan, verify: {})
            try retirement.reconcile(plan, verify: {})
            try retirement.verifyRetired(plan, verifying: {})
        }
    }

    func testShortcutRollbackRestoresForeignObjectWithoutAcceptingIt() throws {
        try withShortcut { retirement, plan, original, saved in
            let pinned = original.appendingPathExtension("sealed")
            let replacement = Data("foreign".utf8)
            XCTAssertThrowsError(try retirement.reconcile(plan, verify: {}, didStage: {
                if $0 == .aboutToRename {
                    try FileManager.default.moveItem(at: original, to: pinned)
                    try replacement.write(to: original)
                }
            })) { XCTAssertEqual($0 as? PackageBootstrapError, .shortcutConflict) }
            XCTAssertEqual(try Data(contentsOf: original), replacement)
            XCTAssertFalse(FileManager.default.fileExists(atPath: saved.path))
            XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: pinned.path), MachineBootstrap.bundlePath)
            XCTAssertThrowsError(try retirement.verifyRetired(plan, verifying: {}))
        }
    }

    func testOccupiedShortcutRollbackPreservesBothForeignObjectsAcrossRetry() throws {
        try withShortcut { retirement, plan, original, saved in
            let pinned = original.appendingPathExtension("sealed")
            let moved = Data("moved".utf8), occupied = Data("occupied".utf8)
            XCTAssertThrowsError(try retirement.reconcile(plan, verify: {}, didStage: {
                switch $0 {
                case .aboutToRename:
                    try FileManager.default.moveItem(at: original, to: pinned)
                    try moved.write(to: original)
                case .renamed:
                    try occupied.write(to: original)
                }
            })) { XCTAssertEqual($0 as? PackageBootstrapError, .shortcutConflict) }
            XCTAssertThrowsError(try retirement.reconcile(plan, verify: {}))
            XCTAssertEqual(try Data(contentsOf: original), occupied)
            XCTAssertEqual(try Data(contentsOf: saved), moved)
            XCTAssertThrowsError(try retirement.verifyRetired(plan, verifying: {}))
        }
    }

    func testOriginallyAbsentShortcutStaysAbsentForTheFinalizer() throws {
        try withShortcut(present: false) { retirement, plan, original, saved in
            try retirement.reconcile(plan, verify: {})
            try retirement.verifyRetired(plan, verifying: {})
            XCTAssertFalse(FileManager.default.fileExists(atPath: saved.path))
            try Data("replacement".utf8).write(to: original)
            XCTAssertThrowsError(try retirement.verifyRetired(plan, verifying: {}))
            XCTAssertEqual(try Data(contentsOf: original), Data("replacement".utf8))
        }
    }

    private func nextBinding(_ old: UninstallFinalizerBinding) -> UninstallFinalizerBinding {
        .init(attempt: UUID(), planDigest: old.planDigest, protectedRoot: old.protectedRoot, daemonPID: old.daemonPID)
    }

    private func childIdentity() throws -> RetainedSetupProcessIdentity {
        let data = try JSONSerialization.data(withJSONObject: [
            "bootSessionID": UUID().uuidString, "processID": 500, "processVersion": 3
        ])
        return try JSONDecoder().decode(RetainedSetupProcessIdentity.self, from: data)
    }

    private func withShortcut(present: Bool = true,
                              _ use: (UninstallShortcutRetirement, UninstallRemovalPlan, URL, URL) throws -> Void) throws {
        let parent = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: parent) }
        let original = parent.appendingPathComponent("Remozio.app")
        var shortcut: UninstallPreview.FileIdentity?
        if present {
            guard symlink(MachineBootstrap.bundlePath, original.path) == 0 else { throw JournalLeaseError.system(errno) }
            var value = stat()
            guard lstat(original.path, &value) == 0 else { throw JournalLeaseError.system(errno) }
            shortcut = .init(.init(device: UInt32(bitPattern: value.st_dev), inode: value.st_ino))
        }
        let (nativeFixture, _, plan) = try fixture(shortcut: shortcut)
        try withExtendedLifetime(nativeFixture) {
            let custody = try ProtectedSetupDirectory(anchor: nativeFixture.activity.root.path, relativePath: "Finalizer",
                owner: getuid())
            let retirement = UninstallShortcutRetirement(parent: parent.path, quarantine: custody, owner: getuid())
            let saved = URL(fileURLWithPath: custody.path).appendingPathComponent(UninstallShortcutRetirement.quarantineName)
            try use(retirement, plan, original, saved)
        }
    }

    func testFinalizerRefusesLiveJobsAndRetiresOnlyAfterVerifiedUnregister() throws {
        let (f, initial, plan, journal, binding) = try finalizer()
        try withExtendedLifetime(f) {
            try finishAccountSteps(initial, plan)
            try journal.prepare(plan, binding: binding, source: initial, verify: {})
            let start = ContinuousClock.now
            let extraLabel = "dev.remozio.account.abcdef0123456789abcdef0123456789.gateway"
            let row = "\t\t0\t-\t\(extraLabel)\n"
            func systemSnapshot(count: Int, rows: String) -> BoundedNativeCommand.Result {
                let text = "system = {\n\tservice count = \(count)\n\tservices = {\n" + rows + "\t}\n}\n"
                return .init(exitCode: 0, output: Data(text.utf8), errorOutput: Data())
            }
            var observed = systemSnapshot(count: 1, rows: row)
            var retired = false
            let execution = UninstallFinalizerExecution(journal: journal, plan: plan, binding: binding,
                session: .init(pid: 500, processGroup: 500, session: 500), started: start, now: { start },
                verifyOwnership: {}, verifyJobsAbsent: {
                    try UninstallFinalizerJobAbsence.requireAbsent(sealedLabels: [AdministrativeSetupConfiguration.serviceName],
                        system: { observed }, directoryEntries: { [] })
                },
                inspectRetirement: { retired ? .retired : .exact }, retire: {
                    XCTAssertEqual(try journal.phase(plan, binding: binding), .retirementIntent)
                    retired = true
                })
            XCTAssertThrowsError(try execution.complete(.init(attempt: UUID(), registration: .notRegistered)))
            XCTAssertThrowsError(try execution.complete(.init(attempt: binding.attempt, registration: .unverified)))
            let result = UninstallFinalizerExecution.UnregisterResult(attempt: binding.attempt, registration: .notRegistered)
            XCTAssertThrowsError(try execution.complete(result)) {
                XCTAssertEqual($0 as? UninstallFinalizerExecution.Failure, .wrongAttempt)
            }
            try journal.advance(to: .mayHaveBeenDelivered, plan: plan, binding: binding, verify: {})
            XCTAssertThrowsError(try execution.complete(result)) {
                XCTAssertEqual($0 as? JournalLeaseError, .busy)
            }
            XCTAssertFalse(retired)
            XCTAssertEqual(try journal.phase(plan, binding: binding), .mayHaveBeenDelivered)
            observed = systemSnapshot(count: 1, rows: "")
            XCTAssertThrowsError(try execution.complete(result)) {
                XCTAssertEqual($0 as? RuntimeActivationError, .unavailable)
            }
            XCTAssertFalse(retired)
            XCTAssertEqual(try journal.phase(plan, binding: binding), .mayHaveBeenDelivered)
            observed = systemSnapshot(count: 0, rows: "")
            try execution.complete(result)
            XCTAssertTrue(retired)
            XCTAssertEqual(try journal.phase(plan, binding: binding), .complete)
            XCTAssertThrowsError(try execution.complete(result))
        }
    }

    func testFinalizerLogsTheStepAndTheErrorThatStoppedIt() throws {
        let (f, initial, plan, journal, binding) = try finalizer()
        try withExtendedLifetime(f) {
            try finishAccountSteps(initial, plan)
            try journal.prepare(plan, binding: binding, source: initial, verify: {})
            try journal.advance(to: .mayHaveBeenDelivered, plan: plan, binding: binding, verify: {})
            let start = ContinuousClock.now
            var jobs: () throws -> Void = {}
            var retire: () throws -> Void = {}
            var log: [String] = []
            func finish() throws {
                try UninstallFinalizerEntry.reportingFailure(to: { log.append($0) }) { enter in
                    try UninstallFinalizerExecution(journal: journal, plan: plan, binding: binding,
                        session: .init(pid: 500, processGroup: 500, session: 500), started: start, now: { start },
                        verifyOwnership: {}, verifyJobsAbsent: { enter(.checkJobs); try jobs() },
                        inspectRetirement: { .exact }, retire: { try retire() }, enter: enter)
                        .complete(.init(attempt: binding.attempt, registration: .notRegistered))
                }
            }
            jobs = {
                try UninstallFinalizerJobAbsence.requireAbsent(sealedLabels: [], system: {
                    .init(exitCode: 0, output: Data("unreadable list".utf8), errorOutput: Data())
                }, directoryEntries: { [] })
            }
            XCTAssertThrowsError(try finish()) { XCTAssertEqual($0 as? RuntimeActivationError, .unavailable) }
            XCTAssertEqual(log, ["uninstall_finalizer_failed step=check_jobs error_type=RuntimeActivationError error_case=unavailable"])

            jobs = {}
            retire = { throw UninstallFinalizerExecution.Failure.retirementUnverified }
            XCTAssertThrowsError(try finish())
            XCTAssertEqual(log.last, "uninstall_finalizer_failed step=move_files error_type=Failure error_case=retirement_unverified")
        }
    }

    func testFinalizerLeaseExpiresWithoutRecordingAnUnverifiedEffect() throws {
        let (f, initial, plan, journal, binding) = try finalizer()
        try withExtendedLifetime(f) {
            try finishAccountSteps(initial, plan)
            try journal.prepare(plan, binding: binding, source: initial, verify: {})
            try journal.advance(to: .mayHaveBeenDelivered, plan: plan, binding: binding, verify: {})
            let start = ContinuousClock.now
            var now = start
            let execution = UninstallFinalizerExecution(journal: journal, plan: plan, binding: binding,
                session: .init(pid: 500, processGroup: 500, session: 500), started: start, now: { now },
                verifyOwnership: {}, verifyJobsAbsent: {}, inspectRetirement: { .exact }, retire: {
                    now = start + UninstallFinalizerExecution.maximumLifetime
                })
            let result = UninstallFinalizerExecution.UnregisterResult(attempt: binding.attempt, registration: .notRegistered)
            XCTAssertThrowsError(try execution.complete(result)) {
                XCTAssertEqual($0 as? UninstallFinalizerExecution.Failure, .expired)
            }
            XCTAssertEqual(try journal.phase(plan, binding: binding), .retirementIntent)
            XCTAssertThrowsError(try execution.complete(result))
        }
    }

    func testFinalizerRejectsSetupProcessGroup() throws {
        let inherited = UninstallFinalizerExecution.Session(pid: 500, processGroup: 456, session: 456)
        XCTAssertThrowsError(try inherited.verify(daemon: 456)) {
            XCTAssertEqual($0 as? UninstallFinalizerExecution.Failure, .wrongSession)
        }
        XCTAssertThrowsError(try UninstallFinalizerHandoff.Child.requireDaemonAbsent(getpid())) {
            XCTAssertEqual($0 as? JournalLeaseError, .busy)
        }
    }

    func testFinalizerRetiresAWorkingExecutableWithoutChangingItsBytes() throws {
        let f = try UpdateAdmissionTestFixture()
        try withExtendedLifetime(f) {
            let anchor = f.activity.root.path
            let source = try ProtectedSetupDirectory(anchor: anchor, relativePath: "Source", owner: getuid())
            let destination = try ProtectedSetupDirectory(anchor: anchor, relativePath: "Quarantine", owner: getuid())
            let tree = URL(fileURLWithPath: source.path).appendingPathComponent("Remozio.app")
            try FileManager.default.createDirectory(at: tree, withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o700])
            let executable = tree.appendingPathComponent("observer")
            let inputSource = URL(fileURLWithPath: anchor).appendingPathComponent("observer.c")
            let fixture = """
                #include <unistd.h>
                int main(void) {
                    unsigned char ready = 1, finished = 2, input;
                    if (write(STDOUT_FILENO, &ready, 1) != 1) return 1;
                    if (read(STDIN_FILENO, &input, 1) != 0) return 2;
                    return write(STDOUT_FILENO, &finished, 1) == 1 ? 0 : 3;
                }
                """
            try Data(fixture.utf8).write(to: inputSource)
            let compiler = Process()
            compiler.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
            compiler.arguments = ["clang", "-Wall", "-Wextra", "-Werror",
                                  inputSource.path, "-o", executable.path]
            try compiler.run()
            compiler.waitUntilExit()
            guard compiler.terminationReason == .exit, compiler.terminationStatus == 0 else { throw CocoaError(.executableNotLoadable) }
            let before = try Data(contentsOf: executable)
            var info = stat()
            guard lstat(tree.path, &info) == 0 else { throw JournalLeaseError.system(errno) }
            let identity = UninstallPreview.FileIdentity(.init(device: UInt32(bitPattern: info.st_dev), inode: info.st_ino))
            let retirement = UninstallFinalizerRetirement(source: source, sourceName: "Remozio.app", quarantine: destination,
                quarantineName: "Remozio.retired", identity: identity, owner: getuid())
            let input = Pipe(), output = Pipe()
            let process = Process()
            process.executableURL = executable
            process.standardInput = input
            process.standardOutput = output
            try process.run()
            defer {
                try? input.fileHandleForWriting.close()
                if process.isRunning { process.terminate() }
                process.waitUntilExit()
            }
            func requireByte(_ byte: UInt8) throws {
                var reader = pollfd(fd: output.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
                guard poll(&reader, 1, 2000) == 1, reader.revents & Int16(POLLIN) != 0 else {
                    throw JournalLeaseError.system(ETIMEDOUT)
                }
                guard try output.fileHandleForReading.read(upToCount: 1) == Data([byte]) else {
                    throw JournalLeaseError.invalidated
                }
            }
            try requireByte(1)
            XCTAssertEqual(try retirement.inspect(), .exact)
            var beforeMoveCount = 0
            try retirement.retire(beforeMove: {
                beforeMoveCount += 1
                XCTAssertTrue(FileManager.default.fileExists(atPath: executable.path))
            }, verifying: {
                XCTAssertTrue(FileManager.default.fileExists(atPath: executable.path))
            })
            XCTAssertEqual(beforeMoveCount, 1)
            XCTAssertEqual(try retirement.inspect(), .retired)
            XCTAssertFalse(FileManager.default.fileExists(atPath: tree.path))
            let moved = URL(fileURLWithPath: destination.path).appendingPathComponent("Remozio.retired/observer")
            XCTAssertEqual(try Data(contentsOf: moved), before)
            try input.fileHandleForWriting.close()
            try requireByte(2)
            process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus, 0)
        }
    }
}
