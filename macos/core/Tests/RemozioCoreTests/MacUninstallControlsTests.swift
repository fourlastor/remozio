import CryptoKit
import Foundation
import RemozioProtocol
import Security
import Synchronization
import XCTest
@testable import RemozioCore

final class MacUninstallControlsTests: XCTestCase {
    private final class EventLog: Sendable {
        private let storage = Mutex<[String]>([])
        func append(_ event: String) { storage.withLock { $0.append(event) } }
        var entries: [String] { storage.withLock { $0 } }
    }

    private final class Driver: MacSetupRecoveryChannelDriver, Sendable {
        let label: String
        let events: EventLog
        let offer: Data
        let initialStatus: UninstallDrainStatus
        let statusAfterBegin: UninstallDrainStatus?
        let beginReply: Data
        let expectedRequest: UninstallDrainRequest
        let expectsCancelAuthorization: Bool
        let scope: Data
        private let finalizerReplies: Mutex<[SetupClientReply]>
        private let sentBegin = Mutex(false)
        static let form = Data(repeating: 3, count: MemoryLayout<AuthorizationExternalForm>.size)

        init(_ label: String, _ events: EventLog, offer: Data, initialStatus: UninstallDrainStatus,
             beginReply: Data, expectedRequest: UninstallDrainRequest, statusAfterBegin: UninstallDrainStatus? = nil,
             expectsCancelAuthorization: Bool = false, scope: Data = Data(), finalizerReplies: [SetupClientReply] = []) {
            self.label = label; self.events = events; self.offer = offer; self.initialStatus = initialStatus
            self.beginReply = beginReply; self.expectedRequest = expectedRequest
            self.statusAfterBegin = statusAfterBegin
            self.expectsCancelAuthorization = expectsCancelAuthorization
            self.scope = scope
            self.finalizerReplies = Mutex(finalizerReplies)
        }

        func activate(onClose: @escaping @Sendable () -> Void) {}
        func peer() throws -> XPCPeerCredentials { .init(processID: 45, userID: 0, auditSessionID: 55) }
        func close() {}

        func send(_ call: MacSetupRecoveryCall, reply: @escaping @Sendable (SetupClientReply) -> Void) {
            guard case .uninstall(let operation) = call else { reply(.failed); return }
            switch operation {
            case .status:
                events.append(label + ".status")
                let status = sentBegin.withLock { $0 ? statusAfterBegin ?? initialStatus : initialStatus }
                reply(.progress(try? SetupUninstallWire.status(status)))
            case .offer:
                events.append(label + ".offer")
                reply(.progress(offer))
            case .removalScope:
                events.append(label + ".scope")
                reply(.progress(scope))
            case .prepareFinalizer(let digest, let authorization):
                events.append(label + ".prepareFinalizer")
                XCTAssertEqual(digest, expectedRequest.previewDigest)
                XCTAssertEqual(authorization, Self.form)
                reply(finalizerReplies.withLock { $0.isEmpty ? .failed : $0.removeFirst() })
            case .begin(let bytes, let authorization):
                events.append(label + ".begin")
                sentBegin.withLock { $0 = true }
                XCTAssertEqual(try? SetupUninstallWire.begin(bytes), expectedRequest)
                XCTAssertEqual(authorization, Self.form)
                reply(.progress(beginReply))
            case .cancel(let authorization):
                events.append(label + ".cancel")
                XCTAssertEqual(authorization, expectsCancelAuthorization ? Self.form : nil)
                reply(.progress(try? SetupUninstallWire.status(.inactive)))
            }
        }
    }

    @MainActor private func harness(firstStatus: UninstallDrainStatus = .inactive, beginError: SetupUninstallReplyError? = nil,
                                    statusAfterBegin: UninstallDrainStatus? = nil,
                                    expectsCancelAuthorization: Bool = false, hasRemovalScope: Bool = false,
                                    finalizerReplies: [SetupClientReply] = [],
                                    nextStatus: UninstallDrainStatus = .admissionClosed,
                                    now: @escaping @MainActor () -> ContinuousClock.Instant = { .now },
                                    prepareAuthorization: @escaping @MainActor () async throws -> Void = {},
                                    didOpenChannel: @escaping @MainActor (MacSetupRecoveryChannel) -> Void = { _ in },
                                    finish: @escaping @MainActor (UUID, FileHandle) async throws -> Void = { _, _ in
                                        throw AdministrativeSetupChannelError.invalidMessage
                                    }) throws -> (MacUninstallControls, EventLog) {
        let preview = Data("""
            {"bundlePath":"/Test/Remozio.app","protectedRootPath":"/Test","applicationEntryPath":"/Applications/Remozio.app",
             "accounts":[],"dedicatedAccounts":[],"recordedJobs":[],"receiptIdentifiers":[]}
            """.utf8)
        let request = UninstallDrainRequest(offerID: UUID(), previewDigest: Data(SHA256.hash(data: preview)))
        let bytes = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text("setup.uninstall.offer"),
            2: .bytes(ServiceAccountPlan.bytes(request.offerID)), 3: .bytes(request.previewDigest), 4: .bytes(preview)]),
            limits: CBORLimits(maxBytes: 512, maxDepth: 1, maxItems: 11))
        let beginReply = try beginError.map(SetupUninstallWire.failure) ?? SetupUninstallWire.status(.admissionClosed)
        let events = EventLog()
        let scope = try hasRemovalScope ? DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text("setup.uninstall.scope"),
            2: .bytes(request.previewDigest), 3: .bytes(preview)]), limits: CBORLimits(maxBytes: 512, maxDepth: 1, maxItems: 11))
            : SetupUninstallWire.removalScope(nil)
        let first = Driver("first", events, offer: bytes, initialStatus: firstStatus, beginReply: beginReply,
                           expectedRequest: request, statusAfterBegin: statusAfterBegin,
                           expectsCancelAuthorization: expectsCancelAuthorization, scope: scope, finalizerReplies: finalizerReplies)
        let next = Driver("fresh", events, offer: bytes, initialStatus: nextStatus, beginReply: beginReply,
                          expectedRequest: request)
        var openingFirst = true
        let controls = MacUninstallControls(openChannel: {
            defer { openingFirst = false }
            let channel = MacSetupRecoveryChannel(lane: .uninstall, driver: openingFirst ? first : next)
            didOpenChannel(channel)
            return channel
        }, makeAuthorization: {
            .init(prepare: {
                events.append("authorize")
                try await prepareAuthorization()
            },
                  readForm: { events.append("export"); return Driver.form }, close: {})
        }, finishRemoval: finish, now: now)
        return (controls, events)
    }

    @MainActor func testFailedBeginReadsFreshAuthenticatedStatusWithoutResubmitting() async throws {
        let (controls, events) = try harness(beginError: .wrongPeer)
        defer { controls.close() }
        await controls.refresh()
        await controls.readPreview()
        let selection = try XCTUnwrap(controls.selection)
        XCTAssertEqual(selection.preview.bundlePath, "/Test/Remozio.app")
        XCTAssertEqual(events.entries, ["first.status", "first.offer"])

        await controls.begin(selection)
        XCTAssertEqual(controls.failure, .wrongPeer)
        XCTAssertEqual(controls.status, .admissionClosed)
        XCTAssertTrue(controls.canCancel)
        XCTAssertTrue(controls.cancellationNeedsAuthorization)
        XCTAssertNil(controls.selection)
        XCTAssertEqual(events.entries,
                       ["first.status", "first.offer", "authorize", "export", "first.begin", "fresh.status"])
    }

    @MainActor func testOfferThatExpiresDuringAuthorizationKeepsTheExpiryMessageWhenTheChannelCloses() async throws {
        var time = ContinuousClock.now
        var channel: MacSetupRecoveryChannel?
        let (controls, events) = try harness(nextStatus: .inactive, now: { time }, prepareAuthorization: {
            time = time + SetupUninstallWire.offerLifetime
            await channel?.close()
        }, didOpenChannel: { channel = $0 })
        defer { controls.close() }
        await controls.refresh()
        await controls.readPreview()
        let selection = try XCTUnwrap(controls.selection)

        await controls.begin(selection)
        XCTAssertEqual(controls.failure, .offerExpired)
        XCTAssertEqual(controls.status, .inactive)
        XCTAssertNil(controls.selection)
        XCTAssertEqual(events.entries, ["first.status", "first.offer", "authorize", "fresh.status"])

        await controls.readPreview()
        XCTAssertNil(controls.failure)
        XCTAssertNotNil(controls.selection)
        XCTAssertEqual(events.entries.last, "fresh.offer")
    }

    @MainActor func testFirstRefreshAfterFailedBeginReopensAClosedStatusChannel() async throws {
        var channel: MacSetupRecoveryChannel?
        let (controls, events) = try harness(beginError: .wrongPeer, didOpenChannel: { channel = $0 })
        defer { controls.close() }
        await controls.refresh()
        await controls.readPreview()
        let selection = try XCTUnwrap(controls.selection)
        await controls.begin(selection)
        XCTAssertEqual(controls.failure, .wrongPeer)
        let reconciled = try XCTUnwrap(channel)
        await reconciled.close()

        await controls.refresh()
        XCTAssertNil(controls.failure)
        XCTAssertEqual(controls.status, .admissionClosed)
        XCTAssertFalse(channel === reconciled)
        XCTAssertEqual(events.entries, [
            "first.status", "first.offer", "authorize", "export", "first.begin", "fresh.status", "fresh.status",
        ])
    }

    @MainActor func testCancelOnlyPromptsAgainOnTheInitiatingConnection() async throws {
        let (controls, events) = try harness(statusAfterBegin: .cancelOnly, expectsCancelAuthorization: true)
        defer { controls.close() }
        await controls.refresh()
        await controls.readPreview()
        let selection = try XCTUnwrap(controls.selection)
        await controls.begin(selection)
        XCTAssertFalse(controls.cancellationNeedsAuthorization)
        await controls.refresh()
        XCTAssertEqual(controls.status, .cancelOnly)
        XCTAssertTrue(controls.canCancel)
        XCTAssertTrue(controls.cancellationNeedsAuthorization)
        await controls.readPreview()
        await controls.cancel()
        XCTAssertEqual(controls.status, .inactive)
        XCTAssertEqual(events.entries, [
            "first.status", "first.offer", "authorize", "export", "first.begin",
            "first.status", "authorize", "export", "first.cancel",
        ])
    }

    @MainActor func testAssistedRecoveryOffersNoCancelOrAuthorization() async throws {
        let (controls, events) = try harness(firstStatus: .recoveryRequired)
        defer { controls.close() }
        await controls.refresh()
        XCTAssertEqual(controls.status, .recoveryRequired)
        XCTAssertFalse(controls.canCancel)
        XCTAssertFalse(controls.cancellationNeedsAuthorization)
        await controls.cancel()
        await controls.readPreview()
        XCTAssertEqual(events.entries, ["first.status"])
    }

    @MainActor func testConfirmedPreviewEnablesSameConnectionCancelWithoutAnotherPrompt() async throws {
        let (controls, events) = try harness()
        defer { controls.close() }
        await controls.refresh()
        await controls.readPreview()
        let selection = try XCTUnwrap(controls.selection)
        await controls.begin(selection)
        XCTAssertFalse(controls.cancellationNeedsAuthorization)
        await controls.cancel()
        XCTAssertEqual(controls.status, .inactive)
        XCTAssertEqual(events.entries,
                       ["first.status", "first.offer", "authorize", "export", "first.begin", "first.cancel"])
    }

    @MainActor func testReopenedCommittedRemovalHidesCancelAndRequiresExplicitAuthorization() async throws {
        let (controls, events) = try harness(firstStatus: .removalCommitted, hasRemovalScope: true)
        defer { controls.close() }
        await controls.refresh()
        XCTAssertEqual(controls.status, .removalCommitted)
        XCTAssertFalse(controls.canCancel)
        XCTAssertEqual(controls.removalSelection?.preview.bundlePath, "/Test/Remozio.app")
        await controls.cancel()
        await controls.readPreview()
        XCTAssertEqual(events.entries, ["first.status", "first.scope"])
    }

    @MainActor func testCommittedRemovalWithNoEligibleScopeOffersNoMutation() async throws {
        let (controls, events) = try harness(firstStatus: .removalCommitted)
        defer { controls.close() }
        await controls.refresh()
        XCTAssertFalse(controls.canCancel)
        XCTAssertNil(controls.removalSelection)
        XCTAssertEqual(events.entries, ["first.status", "first.scope"])
    }

    @MainActor func testFinalizerProgressUsesOneAuthorizationAndReportsMatchingCompletion() async throws {
        let pair = try UninstallFinalizerChannel.pair()
        let attempt = UUID()
        let (controls, events) = try harness(firstStatus: .activityQuiesced, hasRemovalScope: true,
            finalizerReplies: [
                .uninstallFinalizer(try SetupUninstallWire.finalizerProgress(.pending), nil),
                .uninstallFinalizer(try SetupUninstallWire.finalizerProgress(.ready(attempt)), pair.driver.handle),
            ], finish: { actual, endpoint in
                XCTAssertEqual(actual, attempt)
                XCTAssertEqual(endpoint, pair.driver.handle)
            })
        defer { controls.close() }
        await controls.refresh()
        let selection = try XCTUnwrap(controls.removalSelection)
        await controls.remove(selection)
        XCTAssertEqual(controls.removalResult, .completed)
        XCTAssertFalse(controls.canCancel)
        XCTAssertEqual(events.entries, ["first.status", "first.scope", "authorize", "export",
            "first.prepareFinalizer", "export", "first.prepareFinalizer"])
    }

    @MainActor func testUnconfirmedFinalizerKeepsCancelHidden() async throws {
        let pair = try UninstallFinalizerChannel.pair()
        let (controls, _) = try harness(firstStatus: .activityQuiesced, hasRemovalScope: true,
            finalizerReplies: [.uninstallFinalizer(try SetupUninstallWire.finalizerProgress(.ready(UUID())), pair.driver.handle)])
        defer { controls.close() }
        await controls.refresh()
        let selection = try XCTUnwrap(controls.removalSelection)
        await controls.remove(selection)
        XCTAssertEqual(controls.removalResult, .unconfirmed)
        XCTAssertFalse(controls.canCancel)
    }

    @MainActor func testPendingReplyWithUnexpectedDescriptorClosesItBeforeReconciliation() async throws {
        let pair = try UninstallFinalizerChannel.pair()
        let (controls, events) = try harness(firstStatus: .activityQuiesced, hasRemovalScope: true,
            finalizerReplies: [.uninstallFinalizer(try SetupUninstallWire.finalizerProgress(.pending), pair.driver.handle)])
        defer { controls.close() }
        await controls.refresh()
        let selection = try XCTUnwrap(controls.removalSelection)
        await controls.remove(selection)
        XCTAssertNil(controls.removalResult)
        XCTAssertEqual(controls.status, .admissionClosed)
        XCTAssertThrowsError(try pair.child.receive(until: .now + .seconds(1)))
        XCTAssertEqual(events.entries, ["first.status", "first.scope", "authorize", "export",
            "first.prepareFinalizer", "fresh.status"])
    }
}
