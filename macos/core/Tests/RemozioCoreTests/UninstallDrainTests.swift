import Darwin
import Foundation
import SQLite3
import Synchronization
import XCTest
@testable import RemozioCore

final class UninstallDrainTests: XCTestCase {
    private enum Fault: Error { case denied }
    private let console: uid_t = 501
    private let ownerID = UUID()

    private func preview(revision: UInt8 = 3, inode: UInt64 = 20) -> UninstallPreview {
        .init(macID: Data(repeating: 1, count: 16), installationID: Data(repeating: 2, count: 16),
            inventoryRevision: Data(repeating: revision, count: 16), releaseDigest: Data(repeating: 4, count: 32),
            bundlePath: MachineBootstrap.bundlePath, bundleIdentity: .init(.init(device: 1, inode: inode)),
            protectedRootPath: "/synthetic/remozio", applicationEntryIdentity: nil, accounts: [], dedicatedAccounts: [],
            recordedJobs: [])
    }

    private func caller(session: au_asid_t = 9, incarnation: UUID = UUID(),
                        consoleUID: uid_t? = 501, directoryID: UUID? = nil) -> UninstallDrainCoordinator.Caller {
        .init(peer: .init(processID: 456, userID: console, auditSessionID: session),
            incarnation: incarnation, consoleUID: consoleUID, directoryID: directoryID ?? ownerID)
    }

    private func coordinator(_ f: UpdateAdmissionTestFixture, capture: @escaping () throws -> UninstallPreview) throws
        -> UninstallDrainCoordinator {
        try .openOwned(anchor: f.activity.root.path, relativeDirectory: "Machine", expected: f.identity, capture: capture)
    }

    private func recordPath(_ f: UpdateAdmissionTestFixture, _ phase: UninstallDrainRecord.Phase) -> URL {
        f.activity.directory.appendingPathComponent(phase.fileName)
    }

    private func requireAdmissionOpen(_ f: UpdateAdmissionTestFixture) throws {
        let token = try f.open().acquireAdmission()
        try token.validate()
        token.close()
    }

    func testMissingFullDiskAccessRefusesPreflightWithoutCapturingPreview() throws {
        for failure in [UninstallRemovalPermission.fullDiskAccessDenied, .fullDiskAccessIndeterminate, .fullDiskAccessProbeUnavailable] {
            let f = try UpdateAdmissionTestFixture()
            let host = try UninstallDrainCoordinator.openOwned(anchor: f.activity.root.path, relativeDirectory: "Machine",
                expected: f.identity, requireRemovalPermission: { throw failure }, capture: {
                    XCTFail("Captured an uninstall preview for a removal offer without Full Disk Access")
                    return self.preview()
                })
            XCTAssertThrowsError(try host.statusOwned()) {
                XCTAssertEqual($0 as? UninstallRemovalPermission, failure)
            }
            try requireAdmissionOpen(f)
            XCTAssertFalse(FileManager.default.fileExists(atPath: recordPath(f, .admissionClosed).path))
        }
    }

    func testFullDiskAccessRevocationBeforeBeginLeavesAdmissionOpen() throws {
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        var granted = true
        let host = try UninstallDrainCoordinator.openOwned(anchor: f.activity.root.path, relativeDirectory: "Machine",
            expected: f.identity, requireRemovalPermission: {
                if !granted { throw UninstallRemovalPermission.fullDiskAccessDenied }
            }, capture: { self.preview() })

        granted = false
        XCTAssertThrowsError(try host.beginOwned(observe: { peer }) { XCTFail("Imported authorization after revocation") }) {
            XCTAssertEqual($0 as? UninstallRemovalPermission, .fullDiskAccessDenied)
        }
        try requireAdmissionOpen(f)
        XCTAssertFalse(FileManager.default.fileExists(atPath: recordPath(f, .admissionClosed).path))
    }

    func testFullDiskAccessRevocationDuringAuthorizationLeavesNoRetainedDrain() throws {
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        var granted = true
        let host = try UninstallDrainCoordinator.openOwned(anchor: f.activity.root.path, relativeDirectory: "Machine",
            expected: f.identity, requireRemovalPermission: {
                if !granted { throw UninstallRemovalPermission.fullDiskAccessDenied }
            }, capture: { self.preview() })

        XCTAssertThrowsError(try host.beginOwned(observe: { peer }) { granted = false }) {
            XCTAssertEqual($0 as? UninstallRemovalPermission, .fullDiskAccessDenied)
        }
        try requireAdmissionOpen(f)
        XCTAssertFalse(FileManager.default.fileExists(atPath: recordPath(f, .admissionClosed).path))
    }

    func testFullDiskAccessFailuresHaveDistinctWireResults() throws {
        let denied = SetupUninstallReplyError(UninstallRemovalPermission.fullDiskAccessDenied)
        let indeterminate = SetupUninstallReplyError(UninstallRemovalPermission.fullDiskAccessIndeterminate)
        let unavailable = SetupUninstallReplyError(UninstallRemovalPermission.fullDiskAccessProbeUnavailable)
        XCTAssertEqual(unavailable, .fullDiskAccessProbeUnavailable)
        XCTAssertEqual(try SetupUninstallReplyError.decode(SetupUninstallWire.failure(unavailable)), unavailable)
        XCTAssertEqual(denied, .fullDiskAccessDenied)
        XCTAssertEqual(indeterminate, .fullDiskAccessIndeterminate)
        XCTAssertEqual(try SetupUninstallReplyError.decode(SetupUninstallWire.failure(denied)), denied)
        XCTAssertEqual(try SetupUninstallReplyError.decode(SetupUninstallWire.failure(indeterminate)), indeterminate)
    }

    func testPreviewCommitmentPinsRevisionAndBundleIdentity() throws {
        let confirmed = preview()
        let digest = try UninstallDrainRecord.digest(confirmed)
        XCTAssertEqual(digest, try UninstallDrainRecord.digest(preview()))
        XCTAssertNotEqual(digest, try UninstallDrainRecord.digest(preview(revision: 10)))
        XCTAssertNotEqual(digest, try UninstallDrainRecord.digest(preview(inode: 99)))
    }

    func testBeginRejectsAChangedCallerAfterAuthorization() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }
        let peer = caller()
        let mismatches = [caller(session: 10, incarnation: peer.incarnation), caller(), caller(incarnation: peer.incarnation, consoleUID: nil)]
        for changed in mismatches {
            var current = peer
            XCTAssertThrowsError(try host.beginOwned(observe: { current }) { current = changed }) {
                XCTAssertEqual($0 as? UninstallDrainError, .wrongPeer)
            }
        }
        try requireAdmissionOpen(f)
    }

    func testDeniedAuthorizationLeavesAdmissionOpenAndCannotBeReused() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()
        XCTAssertThrowsError(try host.beginOwned(observe: { peer }) { throw Fault.denied }) {
            XCTAssertEqual($0 as? Fault, .denied)
        }
        try requireAdmissionOpen(f)
        let session = try host.beginOwned(observe: { peer }) {}
        defer { session.close() }
        XCTAssertThrowsError(try host.beginOwned(observe: { peer }) { XCTFail("Asked for duplicate authorization") }) {
            XCTAssertEqual($0 as? UninstallDrainError, .alreadyStarted)
        }
    }

    func testOnlyTheCurrentScopeAfterAuthorizationEntersTheJournal() throws {
        let f = try UpdateAdmissionTestFixture()
        var installed = preview()
        let host = try coordinator(f) { installed }, peer = caller()
        let session = try host.beginOwned(observe: { peer }) { installed = self.preview(inode: 99) }
        defer { session.close() }
        let record = try UninstallDrainRecord.decode(Data(contentsOf: recordPath(f, .admissionClosed)))
        XCTAssertEqual(record.previewDigest, try UninstallDrainRecord.digest(installed))
    }

    func testTimedOutDrainReopensWithoutRemovingActiveWork() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()
        let work = try f.activity.open().acquireShared()
        defer { work.close() }
        let session = try host.beginOwned(observe: { peer }) {}
        XCTAssertEqual(try session.poll(), .waitingForActivity)
        try session.abortBeforeRemoval()
        try work.validate()
        try requireAdmissionOpen(f)
        XCTAssertFalse(FileManager.default.fileExists(atPath: recordPath(f, .admissionClosed).path))
    }

    func testWaitingDrainPollsReuseTheSignedReleaseFromBegin() throws {
        // The capture stands in for previewUninstall: it checks the signature only when the reuse lookup misses.
        let reuse = PackageBootstrap.SignedReleaseReuse(now: { 0 })
        let app = try ReleaseComponent(role: .app, identifier: "dev.remozio.app", generation: 1,
            relativePath: "Contents/MacOS/App", codeDirectoryHash: nil, build: "1", teamID: "ABCDEFGHIJ", formats: [])
        let release = try SignedReleaseEvidence(manifest: .init(release: "0.1.0", build: "1", components: [app], dependencies: []),
            codeDirectoryHashes: [.app: Data(repeating: 7, count: 20)])
        let bundle = PreparationFileIdentity(device: 1, inode: 20)
        var tree = ReleaseCopyCounts()
        tree.entries = 4; tree.files = 3
        var fullChecks = 0
        var publishingQuiescence = false
        var checksBeforeFenceLock: [Bool] = []
        var appendChecks: [Bool] = []
        var stagedAppendChecks: [Bool] = []
        var checksWithSharedEvidence: [Bool] = []
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        let directory = try ProtectedSetupDirectory(anchor: f.activity.root.path, relativePath: "Machine",
            owner: getuid(), createIfMissing: false)
        defer { directory.close() }
        let host = try UninstallDrainCoordinator.openOwned(anchor: f.activity.root.path, relativeDirectory: "Machine",
            expected: f.identity, releaseReuse: reuse, captureWithReuse: { offered in
                let needsFullCheck = offered?.evidence(bundle: bundle, tree: .counts(tree)) == nil
                if needsFullCheck {
                    fullChecks += 1
                    offered?.store(release, bundle: bundle, tree: .counts(tree))
                }
                if offered == nil {
                    checksWithSharedEvidence.append(reuse.evidence(bundle: bundle, tree: .counts(tree)) != nil)
                }
                if publishingQuiescence {
                    // The coordinator takes the exclusive fence lock after verifying the fence and before appending.
                    do {
                        try directory.withDirectory { parent in
                            try UninstallDrainJournal.withFence(parent: parent, owner: getuid(), mode: LOCK_SH,
                                allowAbsent: false) {}
                        }
                        checksBeforeFenceLock.append(needsFullCheck)
                    } catch UpdateAdmissionBarrierError.busy {
                        appendChecks.append(needsFullCheck)
                        let files = try FileManager.default.contentsOfDirectory(atPath: f.activity.directory.path)
                        if files.contains(where: { $0.hasPrefix(".remozio-setup-") }) {
                            stagedAppendChecks.append(needsFullCheck)
                        }
                    }
                }
                return self.preview()
            }, capture: { self.preview() })
        let work = try f.activity.open().acquireShared()
        let session = try host.beginOwned(observe: { peer }) {}
        XCTAssertEqual(fullChecks, 1, "begin checks the signature once")
        for _ in 0..<3 { XCTAssertEqual(try session.poll(), .waitingForActivity) }
        XCTAssertEqual(fullChecks, 1, "waiting drain polls reuse the evidence from begin")
        work.close()
        publishingQuiescence = true
        XCTAssertEqual(try session.poll(), .activityQuiesced)
        XCTAssertEqual(checksBeforeFenceLock, [false, true, false], "the poll and retained fence readback reuse evidence")
        XCTAssertEqual(appendChecks, [false, false, true, false, false], "append checks the signature in full once")
        XCTAssertEqual(stagedAppendChecks, [true], "the full check happens while the record is still staged")
        XCTAssertEqual(checksWithSharedEvidence, [true], "the full check ignores shared evidence that is available")
    }

    func testFirstRemovalCommitUsesLocalProofOnlyForReadChecks() throws {
        enum Check { case seed, read, full }
        for retainFence in [true, false] {
            let f = try UpdateAdmissionTestFixture(), peer = caller()
            var checks: [Check] = []
            var recording = false
            var failPublication = false
            var scopes: [PackageBootstrap.SignedReleaseReuse] = []
            let expected: [Check] = retainFence
                ? [.seed, .read, .read, .read, .read, .full]
                : [.seed, .full, .full, .full, .read, .read, .full]
            let host = try UninstallDrainCoordinator.openOwned(anchor: f.activity.root.path, relativeDirectory: "Machine",
                expected: f.identity, captureWithReuse: { reuse in
                    if recording {
                        if let reuse {
                            XCTAssertTrue(reuse.requiresSnapshot)
                            if scopes.last === reuse { checks.append(.read) }
                            else { checks.append(.seed); scopes.append(reuse) }
                        } else {
                            checks.append(.full)
                            if failPublication, checks.count == expected.count { throw Fault.denied }
                        }
                    }
                    return self.preview()
                }, capture: { self.preview() })
            let session = try host.beginOwned(observe: { peer }) {}
            defer { session.close() }
            XCTAssertEqual(try session.poll(), .activityQuiesced)
            let fence = f.activity.directory.appendingPathComponent(UninstallDrainJournal.fenceLockName)
            let planPath = f.activity.directory.appendingPathComponent(UninstallRemovalJournal.planName)
            if !retainFence { try FileManager.default.removeItem(at: fence) }

            recording = true
            failPublication = retainFence
            if failPublication {
                XCTAssertThrowsError(try session.commitRemovalOwned(observe: { peer })) {
                    XCTAssertEqual($0 as? Fault, .denied)
                }
                XCTAssertEqual(checks, expected)
                XCTAssertFalse(FileManager.default.fileExists(atPath: planPath.path))
                checks.removeAll()
                failPublication = false
            }

            let plan = try session.commitRemovalOwned(observe: { peer })
            XCTAssertEqual(checks, expected)
            XCTAssertEqual(scopes.count, retainFence ? 2 : 1)
            checks.removeAll()
            XCTAssertEqual(try session.commitRemovalOwned(observe: { peer }), plan)
            XCTAssertTrue(checks.isEmpty)
        }
    }

    func testAChangeAfterThePlanPreviewStopsTheRemovalCommitAtTheFullCheck() throws {
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        var recording = false
        var reusing = 0, full = 0
        let host = try UninstallDrainCoordinator.openOwned(anchor: f.activity.root.path, relativeDirectory: "Machine",
            expected: f.identity, captureWithReuse: { reuse in
                guard recording else { return self.preview() }
                if reuse != nil { reusing += 1; return self.preview() }
                full += 1
                return self.preview(inode: 99)
            }, capture: { self.preview() })
        let session = try host.beginOwned(observe: { peer }) {}
        defer { session.close() }
        XCTAssertEqual(try session.poll(), .activityQuiesced)

        recording = true
        XCTAssertThrowsError(try session.commitRemovalOwned(observe: { peer })) {
            XCTAssertEqual($0 as? UninstallDrainError, .stalePreview)
        }
        XCTAssertEqual(reusing, 5)
        XCTAssertEqual(full, 1)
        XCTAssertFalse(FileManager.default.fileExists(
            atPath: f.activity.directory.appendingPathComponent(UninstallRemovalJournal.planName).path))
    }

    func testRetainedDrainClosesAdmissionAfterSessionLossAndRespectsExistingWork() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()
        let work = try f.activity.open().acquireShared()

        var authorizations = 0
        var live: UninstallDrainCoordinator.Session? = try host.beginOwned(observe: { peer }) { authorizations += 1 }
        XCTAssertEqual(try live?.poll(), .waitingForActivity)
        try work.validate()
        live = nil
        XCTAssertThrowsError(try f.open().acquireAdmission()) { XCTAssertEqual($0 as? UpdateAdmissionBarrierError, .busy) }
        XCTAssertThrowsError(try f.open().beginDrain()) { XCTAssertEqual($0 as? UpdateAdmissionBarrierError, .busy) }
        let reopened = try coordinator(f) { self.preview() }
        let resumed = try XCTUnwrap(reopened.resume())
        XCTAssertEqual(try resumed.poll(), .waitingForActivity)
        work.close()
        XCTAssertEqual(try resumed.poll(), .activityQuiesced)
        XCTAssertEqual(try resumed.poll(), .activityQuiesced)
        XCTAssertEqual(authorizations, 1)
        XCTAssertThrowsError(try f.activity.open().acquireShared()) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
        let journal = try UninstallDrainRecord.decode(Data(contentsOf: recordPath(f, .activityQuiesced)))
        XCTAssertEqual(journal.phase, .activityQuiesced)
        XCTAssertEqual(journal.previewDigest, try UninstallDrainRecord.digest(preview()))
    }

    func testDisconnectKeepsTheServiceDrainAndRequiresFreshCancellationAuthorization() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()

        let session = try host.beginOwned(observe: { peer }) {}
        session.detachCaller(peer.incarnation)
        XCTAssertEqual(try session.poll(), .activityQuiesced)
        XCTAssertThrowsError(try f.open().acquireAdmission())
        XCTAssertThrowsError(try session.cancelOwned(observe: { peer })) {
            XCTAssertEqual($0 as? UninstallDrainError, .authorizationRequired)
        }
        let reconnected = caller()
        var authorizations = 0
        try session.cancelOwned(observe: { reconnected }, authorizeRecovery: { authorizations += 1 })
        XCTAssertEqual(authorizations, 1)
        // The service still holds the Session, so ARC alone cannot satisfy this check.
        try requireAdmissionOpen(f)
        try f.activity.open().acquireShared().close()
    }

    func testTransientPreviewReadOffersRetryAndDoesNotReopenAdmission() throws {
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        var unstable = false
        let host = try coordinator(f) {
            if unstable { throw JournalLeaseError.system(EAGAIN) }
            return self.preview()
        }

        let session = try host.beginOwned(observe: { peer }) {}
        unstable = true
        XCTAssertEqual(try host.statusOwned(), .retry)
        XCTAssertThrowsError(try f.open().acquireAdmission())
        unstable = false
        XCTAssertEqual(try host.statusOwned(), .admissionClosed)
        XCTAssertEqual(try session.poll(), .activityQuiesced)
    }

    func testStatusRetriesWhileTheDrainPollHoldsTheOwnerLock() throws {
        let f = try UpdateAdmissionTestFixture()
        let peer = caller()
        let expected = preview()
        let holdNextCapture = Mutex(false)
        let pollEntered = DispatchSemaphore(value: 0)
        let releasePoll = DispatchSemaphore(value: 0)
        let pollFinished = DispatchSemaphore(value: 0)
        let statusFinished = DispatchSemaphore(value: 0)
        let host = try coordinator(f) {
            let hold = holdNextCapture.withLock { flag in
                defer { flag = false }
                return flag
            }
            if hold {
                pollEntered.signal()
                XCTAssertEqual(releasePoll.wait(timeout: .now() + 10), .success)
            }
            return expected
        }
        let shared = try f.activity.open().acquireShared()
        defer { shared.close() }
        do { _ = try host.beginOwned(observe: { peer }) {} }
        let service = try SetupUninstallServiceOwner.openOwned(coordinator: host)
        defer { service.close() }
        XCTAssertTrue(try service.drainOnceOwned())

        holdNextCapture.withLock { $0 = true }
        DispatchQueue.global().async {
            defer { pollFinished.signal() }
            do {
                let waiting = try service.drainOnceOwned()
                XCTAssertTrue(waiting)
            } catch {
                XCTFail("Drain poll failed: \(error)")
            }
        }
        XCTAssertEqual(pollEntered.wait(timeout: .now() + 5), .success)
        DispatchQueue.global().async {
            defer { statusFinished.signal() }
            do {
                let status = try service.statusOwned()
                XCTAssertEqual(status, .retry)
            } catch {
                XCTFail("Status read failed: \(error)")
            }
        }
        XCTAssertEqual(statusFinished.wait(timeout: .now() + 5), .success)
        releasePoll.signal()
        XCTAssertEqual(pollFinished.wait(timeout: .now() + 5), .success)
        shared.close()
        XCTAssertFalse(try service.drainOnceOwned())
        XCTAssertEqual(try service.statusOwned(), .activityQuiesced)
    }

    func testIsolatedIOReportsRecoveryAndTheSameWorkerCanFinish() throws {
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        var readFails = false
        let host = try coordinator(f) {
            if readFails { throw JournalLeaseError.system(EIO) }
            return self.preview()
        }

        do { _ = try host.beginOwned(observe: { peer }) {} }
        let service = try SetupUninstallServiceOwner.openOwned(coordinator: host)
        defer { service.close() }

        readFails = true
        XCTAssertEqual(try host.statusOwned(), .recoveryRequired)
        XCTAssertTrue(try service.drainOnceOwned())
        XCTAssertThrowsError(try f.open().acquireAdmission())
        readFails = false
        XCTAssertEqual(try host.statusOwned(), .admissionClosed)
        XCTAssertFalse(try service.drainOnceOwned())
        XCTAssertEqual(try host.statusOwned(), .activityQuiesced)
    }

    func testPersistentIOParksTheWorkerUntilAHealthyServiceStatusRestartsIt() throws {
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        let state = Mutex((readFails: false, recoveredReads: Int?.none))
        let workerRead = expectation(description: "The service worker reads again after status")
        let host = try coordinator(f) {
            let workerResumed = try state.withLock { state in
                if state.readFails { throw JournalLeaseError.system(EIO) }
                guard let count = state.recoveredReads else { return false }
                state.recoveredReads = count + 1
                return count == 1
            }
            if workerResumed { workerRead.fulfill() }
            return self.preview()
        }

        do { _ = try host.beginOwned(observe: { peer }) {} }
        let service = try SetupUninstallServiceOwner.openOwned(coordinator: host)
        defer { service.close() }

        state.withLock { $0.readFails = true }
        XCTAssertTrue(try service.drainOnceOwned())
        XCTAssertFalse(try service.drainOnceOwned())
        XCTAssertEqual(try service.statusOwned(), .recoveryRequired)
        XCTAssertThrowsError(try f.open().acquireAdmission())
        state.withLock { $0 = (readFails: false, recoveredReads: 0) }
        XCTAssertEqual(try service.statusOwned(), .admissionClosed)
        wait(for: [workerRead], timeout: 5)
        XCTAssertFalse(try service.drainOnceOwned())
        XCTAssertEqual(try service.statusOwned(), .activityQuiesced)
        XCTAssertThrowsError(try f.open().acquireAdmission())
    }

    func testExtendedSQLiteIOErrorUsesBoundedWorkerRetry() throws {
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        var readFails = false
        let host = try coordinator(f) {
            if readFails { throw PreparationStoreError.storage(SQLITE_IOERR | (1 << 8)) }
            return self.preview()
        }

        do { _ = try host.beginOwned(observe: { peer }) {} }
        let service = try SetupUninstallServiceOwner.openOwned(coordinator: host)
        defer { service.close() }

        readFails = true
        XCTAssertEqual(try service.statusOwned(), .recoveryRequired)
        XCTAssertTrue(try service.drainOnceOwned())
        XCTAssertFalse(try service.drainOnceOwned())
        XCTAssertThrowsError(try f.open().acquireAdmission())
    }

    func testInitiatingPeerMustPassFreshAuthorizationWhenRequested() throws {
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        let host = try coordinator(f) { self.preview() }

        let session = try host.beginOwned(observe: { peer }) {}
        XCTAssertThrowsError(try session.cancelOwned(observe: { peer }, requireFreshAuthorization: true)) {
            XCTAssertEqual($0 as? UninstallDrainError, .authorizationRequired)
        }
        XCTAssertThrowsError(try f.open().acquireAdmission())
        try session.cancelOwned(observe: { peer }, requireFreshAuthorization: true, authorizeRecovery: {})
        try requireAdmissionOpen(f)
    }

    func testDeniedCancelBeforeRecoveryTickDoesNotStrandTheDrain() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()

        do { _ = try host.beginOwned(observe: { peer }) {} }

        let service = try SetupUninstallServiceOwner.openOwned(coordinator: host)
        defer { service.close() }
        XCTAssertThrowsError(try service.cancelOwned(observe: { peer }, authorizeRecovery: { throw Fault.denied })) {
            XCTAssertEqual($0 as? Fault, .denied)
        }
        XCTAssertEqual(try host.statusOwned(), .admissionClosed)
        XCTAssertFalse(try service.drainOnceOwned())
        XCTAssertEqual(try host.statusOwned(), .activityQuiesced)
        XCTAssertThrowsError(try f.activity.open().acquireShared()) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
    }

    func testQuiescedRecordRequiresFreshKernelQuiescenceOnRestart() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()

        do {
            let session = try host.beginOwned(observe: { peer }) {}
            XCTAssertEqual(try session.poll(), .activityQuiesced)
        }
        let independent = try f.activity.open().acquireSetupStartupInspection()
        let resumed = try XCTUnwrap(coordinator(f) { self.preview() }.resume())
        XCTAssertEqual(try resumed.poll(), .waitingForActivity)
        independent.close()
        XCTAssertEqual(try resumed.poll(), .activityQuiesced)
    }

    func testRecoveryRefusesAnotherPreviewAndPreservesClosedAdmission() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()

        do {
            let session = try host.beginOwned(observe: { peer }) {}
            XCTAssertEqual(try session.poll(), .activityQuiesced)
        }
        let changed = try coordinator(f) { self.preview(revision: 10) }
        XCTAssertThrowsError(try changed.resume()) {
            XCTAssertEqual($0 as? UninstallDrainError, .stalePreview)
        }
        XCTAssertThrowsError(try f.open().acquireAdmission()) { XCTAssertEqual($0 as? UpdateAdmissionBarrierError, .busy) }
    }

    func testCorruptOrOrphanedJournalKeepsTheGateClosed() throws {
        for phase: UninstallDrainRecord.Phase in [.admissionClosed, .activityQuiesced] {
            let f = try UpdateAdmissionTestFixture()
            let directory = try ProtectedSetupDirectory(anchor: f.activity.root.path, relativePath: "Machine", owner: getuid(),
                createIfMissing: false)
            let bytes = phase == .admissionClosed ? Data([0]) :
                try UninstallDrainRecord(phase: phase, preview: preview(), admission: f.identity, initiatingOwner: caller().owner).bytes
            _ = try AdministrativeSetupPublication.publish(bytes, file: .uninstallDrain(phase), directory: directory,
                owner: getuid(), verify: {})
            let host = try coordinator(f) { self.preview() }
            XCTAssertEqual(try host.statusOwned(), .recoveryRequired)
            XCTAssertThrowsError(try host.resume())
            XCTAssertThrowsError(try host.resumeForCancellation())
            XCTAssertThrowsError(try f.open().acquireAdmission()) { XCTAssertEqual($0 as? UpdateAdmissionBarrierError, .busy) }
        }
    }

    func testCancelAtAdmissionClosedLetsNewWorkIn() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()
        let existing = try f.activity.open().acquireShared()

        let session = try host.beginOwned(observe: { peer }) {}
        XCTAssertEqual(try host.statusOwned(), .admissionClosed)
        try session.cancelOwned(observe: { peer },
            authorizeRecovery: { XCTFail("The original connection does not need another prompt") })
        XCTAssertEqual(try host.statusOwned(), .inactive)
        try requireAdmissionOpen(f)
        try existing.validate()
        existing.close()
        XCTAssertThrowsError(try session.poll())
    }

    func testCancelAtActivityQuiescedReleasesBothLeases() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()

        let session = try host.beginOwned(observe: { peer }) {}
        XCTAssertEqual(try session.poll(), .activityQuiesced)
        XCTAssertEqual(try host.statusOwned(), .activityQuiesced)
        try session.cancelOwned(observe: { peer })
        XCTAssertEqual(try host.statusOwned(), .inactive)
        try requireAdmissionOpen(f)
        let active = try f.activity.open().acquireShared()
        try active.validate()
    }

    func testCancelRejectsDifferentConnectionAndReassignedOwner() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()

        do {
            let session = try host.beginOwned(observe: { peer }) {}
            XCTAssertThrowsError(try session.cancelOwned(observe: { self.caller() })) {
                XCTAssertEqual($0 as? UninstallDrainError, .wrongPeer)
            }
        }
        let resumed = try XCTUnwrap(host.resumeForCancellation())
        XCTAssertThrowsError(try resumed.cancelOwned(observe: { self.caller(directoryID: UUID()) },
            authorizeRecovery: { XCTFail("A reassigned UID must not reach Authorization Services") })) {
            XCTAssertEqual($0 as? UninstallDrainError, .wrongPeer)
        }
        XCTAssertEqual(try host.statusOwned(), .admissionClosed)
    }

    func testCancelInterruptedBetweenRecordsRemainsClosedAndCanRetry() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()

        do {
            let session = try host.beginOwned(observe: { peer }) {}
            XCTAssertEqual(try session.poll(), .activityQuiesced)
            XCTAssertThrowsError(try session.cancelOwned(observe: { peer },
                afterQuiescedRemoval: { throw Fault.denied })) {
                XCTAssertEqual($0 as? Fault, .denied)
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: recordPath(f, .activityQuiesced).path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: recordPath(f, .admissionClosed).path))
        XCTAssertThrowsError(try f.open().acquireAdmission()) { XCTAssertEqual($0 as? UpdateAdmissionBarrierError, .busy) }
        let reopened = try coordinator(f) { self.preview() }
        XCTAssertEqual(try reopened.statusOwned(), .admissionClosed)
        let pending = try XCTUnwrap(reopened.resumeForCancellation()), reconnected = caller()
        XCTAssertThrowsError(try pending.cancelOwned(observe: { reconnected })) {
            XCTAssertEqual($0 as? UninstallDrainError, .authorizationRequired)
        }
        var prompts = 0
        try pending.cancelOwned(observe: { reconnected }, authorizeRecovery: { prompts += 1 })
        XCTAssertEqual(prompts, 1)
        XCTAssertEqual(try reopened.statusOwned(), .inactive)
        try requireAdmissionOpen(f)
    }

    func testCancelOnlyRecoveryAllowsPreviewDriftWithSameInstallation() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()

        do {
            _ = try host.beginOwned(observe: { peer }) {}
        }
        let changed = try coordinator(f) { self.preview(revision: 10) }
        XCTAssertEqual(try changed.statusOwned(), .cancelOnly)
        let recovery = try XCTUnwrap(changed.resumeForCancellation())
        XCTAssertThrowsError(try recovery.poll())
        try recovery.cancelOwned(observe: { peer },
            authorizeRecovery: {})
        try requireAdmissionOpen(f)
    }
}
