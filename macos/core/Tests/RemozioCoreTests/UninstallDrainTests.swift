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

    func testMissingFullDiskAccessRefusesOfferWithoutCapturingPreview() throws {
        for failure in [UninstallRemovalPermission.fullDiskAccessDenied, .fullDiskAccessIndeterminate, .fullDiskAccessProbeUnavailable] {
            let f = try UpdateAdmissionTestFixture(), peer = caller()
            let host = try UninstallDrainCoordinator.openOwned(anchor: f.activity.root.path, relativeDirectory: "Machine",
                expected: f.identity, requireRemovalPermission: { throw failure }, capture: {
                    XCTFail("Captured an uninstall preview for a removal offer without Full Disk Access")
                    return self.preview()
                })
            XCTAssertThrowsError(try host.offerOwned(observe: { peer })) {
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
        let offer = try host.offerOwned(observe: { peer })
        granted = false
        XCTAssertThrowsError(try host.beginOwned(offer.request, offer: offer) { XCTFail("Imported authorization after revocation") }) {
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
        let offer = try host.offerOwned(observe: { peer })
        XCTAssertThrowsError(try host.beginOwned(offer.request, offer: offer) { granted = false }) {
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

    func testOfferReplyShowsTheServerPreviewBoundToTheEchoedRequest() throws {
        let scope = preview()
        let request = UninstallDrainRequest(offerID: UUID(), previewDigest: try UninstallDrainRecord.digest(scope))
        let offer = try SetupUninstallWire.decodeOffer(SetupUninstallWire.offer(request: request, preview: scope))
        XCTAssertEqual(offer.request, request)
        XCTAssertEqual(offer.preview.bundlePath, scope.bundlePath)
        XCTAssertEqual(offer.preview.protectedRootPath, scope.protectedRootPath)
        XCTAssertEqual(offer.preview.receiptIdentifiers, scope.receiptIdentifiers)
        XCTAssertNil(offer.preview.installedShortcutPath)
    }

    func testStalePreviewRefusesBeforeAdministratorImport() throws {
        let f = try UpdateAdmissionTestFixture(), original = preview()
        var installed = original
        let host = try coordinator(f) { installed }, peer = caller()
        let offer = try host.offerOwned(observe: { peer })
        installed = preview(revision: 10)
        XCTAssertThrowsError(try host.beginOwned(offer.request, offer: offer) { XCTFail("Imported stale consent") }) {
            XCTAssertEqual($0 as? UninstallDrainError, .stalePreview)
        }
        try requireAdmissionOpen(f)
        XCTAssertFalse(FileManager.default.fileExists(atPath: recordPath(f, .admissionClosed).path))
    }

    func testOfferRejectsAnotherAuditSessionConnectionAndConsoleUser() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }
        let peer = caller()
        let mismatches = [caller(session: 10, incarnation: peer.incarnation), caller(), caller(incarnation: peer.incarnation, consoleUID: nil)]
        for changed in mismatches {
            var current = peer
            let offer = try host.offerOwned(observe: { current })
            current = changed
            XCTAssertThrowsError(try host.beginOwned(offer.request, offer: offer) { XCTFail("Imported consent from another scope") }) {
                XCTAssertEqual($0 as? UninstallDrainError, .wrongPeer)
            }
        }
        try requireAdmissionOpen(f)
    }

    func testExpiredOrMismatchedOfferCannotStartDrain() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()
        var now = ContinuousClock.now
        let offer = try host.offerOwned(observe: { peer }, now: { now })
        let wrong = UninstallDrainRequest(offerID: offer.request.offerID, previewDigest: Data(repeating: 0, count: 32))
        XCTAssertThrowsError(try host.beginOwned(wrong, offer: offer) { XCTFail("Imported the wrong preview") }) {
            XCTAssertEqual($0 as? UninstallDrainError, .invalidOffer)
        }
        now = now + .seconds(120)
        XCTAssertThrowsError(try host.beginOwned(offer.request, offer: offer) { XCTFail("Imported an expired offer") }) {
            XCTAssertEqual($0 as? UninstallDrainError, .offerExpired)
        }
        try requireAdmissionOpen(f)
    }

    func testDeniedOfferIsConsumedAndLeavesAdmissionOpen() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()
        let offer = try host.offerOwned(observe: { peer })
        XCTAssertThrowsError(try host.beginOwned(offer.request, offer: offer) { throw Fault.denied }) {
            XCTAssertEqual($0 as? Fault, .denied)
        }
        XCTAssertThrowsError(try host.beginOwned(offer.request, offer: offer) { XCTFail("Replayed an offer") }) {
            XCTAssertEqual($0 as? UninstallDrainError, .invalidOffer)
        }
        try requireAdmissionOpen(f)
    }

    func testPreviewChangingDuringAdministratorImportLeavesNoJournal() throws {
        let f = try UpdateAdmissionTestFixture()
        var installed = preview()
        let host = try coordinator(f) { installed }, peer = caller()
        let offer = try host.offerOwned(observe: { peer })
        XCTAssertThrowsError(try host.beginOwned(offer.request, offer: offer) { installed = self.preview(inode: 99) }) {
            XCTAssertEqual($0 as? UninstallDrainError, .stalePreview)
        }
        try requireAdmissionOpen(f)
        XCTAssertFalse(FileManager.default.fileExists(atPath: recordPath(f, .admissionClosed).path))
    }

    func testRetainedDrainClosesAdmissionAfterSessionLossAndRespectsExistingWork() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()
        let work = try f.activity.open().acquireShared()
        let offer = try host.offerOwned(observe: { peer })
        var authorizations = 0
        var live: UninstallDrainCoordinator.Session? = try host.beginOwned(offer.request, offer: offer) { authorizations += 1 }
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
        XCTAssertEqual(journal.previewDigest, offer.request.previewDigest)
    }

    func testDisconnectKeepsTheServiceDrainAndRequiresFreshCancellationAuthorization() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()
        let offer = try host.offerOwned(observe: { peer })
        let session = try host.beginOwned(offer.request, offer: offer) {}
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
        let offer = try host.offerOwned(observe: { peer })
        let session = try host.beginOwned(offer.request, offer: offer) {}
        unstable = true
        XCTAssertEqual(try host.statusOwned(), .retry)
        XCTAssertThrowsError(try f.open().acquireAdmission())
        unstable = false
        XCTAssertEqual(try host.statusOwned(), .admissionClosed)
        XCTAssertEqual(try session.poll(), .activityQuiesced)
    }

    func testIsolatedIOReportsRecoveryAndTheSameWorkerCanFinish() throws {
        let f = try UpdateAdmissionTestFixture(), peer = caller()
        var readFails = false
        let host = try coordinator(f) {
            if readFails { throw JournalLeaseError.system(EIO) }
            return self.preview()
        }
        let offer = try host.offerOwned(observe: { peer })
        do { _ = try host.beginOwned(offer.request, offer: offer) {} }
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
        let offer = try host.offerOwned(observe: { peer })
        do { _ = try host.beginOwned(offer.request, offer: offer) {} }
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
        let offer = try host.offerOwned(observe: { peer })
        do { _ = try host.beginOwned(offer.request, offer: offer) {} }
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
        let offer = try host.offerOwned(observe: { peer })
        let session = try host.beginOwned(offer.request, offer: offer) {}
        XCTAssertThrowsError(try session.cancelOwned(observe: { peer }, requireFreshAuthorization: true)) {
            XCTAssertEqual($0 as? UninstallDrainError, .authorizationRequired)
        }
        XCTAssertThrowsError(try f.open().acquireAdmission())
        try session.cancelOwned(observe: { peer }, requireFreshAuthorization: true, authorizeRecovery: {})
        try requireAdmissionOpen(f)
    }

    func testDeniedCancelBeforeRecoveryTickDoesNotStrandTheDrain() throws {
        let f = try UpdateAdmissionTestFixture(), host = try coordinator(f) { self.preview() }, peer = caller()
        let offer = try host.offerOwned(observe: { peer })
        do { _ = try host.beginOwned(offer.request, offer: offer) {} }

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
        let offer = try host.offerOwned(observe: { peer })
        do {
            let session = try host.beginOwned(offer.request, offer: offer) {}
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
        let offer = try host.offerOwned(observe: { peer })
        do {
            let session = try host.beginOwned(offer.request, offer: offer) {}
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
        let offer = try host.offerOwned(observe: { peer })
        let session = try host.beginOwned(offer.request, offer: offer) {}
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
        let offer = try host.offerOwned(observe: { peer })
        let session = try host.beginOwned(offer.request, offer: offer) {}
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
        let offer = try host.offerOwned(observe: { peer })
        do {
            let session = try host.beginOwned(offer.request, offer: offer) {}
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
        let offer = try host.offerOwned(observe: { peer })
        do {
            let session = try host.beginOwned(offer.request, offer: offer) {}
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
        let offer = try host.offerOwned(observe: { peer })
        do {
            _ = try host.beginOwned(offer.request, offer: offer) {}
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
