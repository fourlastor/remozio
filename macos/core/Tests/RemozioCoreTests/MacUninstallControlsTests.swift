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
        private let sentBegin = Mutex(false)
        static let form = Data(repeating: 3, count: MemoryLayout<AuthorizationExternalForm>.size)

        init(_ label: String, _ events: EventLog, offer: Data, initialStatus: UninstallDrainStatus,
             beginReply: Data, expectedRequest: UninstallDrainRequest, statusAfterBegin: UninstallDrainStatus? = nil,
             expectsCancelAuthorization: Bool = false) {
            self.label = label; self.events = events; self.offer = offer; self.initialStatus = initialStatus
            self.beginReply = beginReply; self.expectedRequest = expectedRequest
            self.statusAfterBegin = statusAfterBegin
            self.expectsCancelAuthorization = expectsCancelAuthorization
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
                                    expectsCancelAuthorization: Bool = false) throws -> (MacUninstallControls, EventLog) {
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
        let first = Driver("first", events, offer: bytes, initialStatus: firstStatus, beginReply: beginReply,
                           expectedRequest: request, statusAfterBegin: statusAfterBegin,
                           expectsCancelAuthorization: expectsCancelAuthorization)
        let next = Driver("fresh", events, offer: bytes, initialStatus: .admissionClosed, beginReply: beginReply,
                          expectedRequest: request)
        var openingFirst = true
        let controls = MacUninstallControls(openChannel: {
            defer { openingFirst = false }
            return MacSetupRecoveryChannel(lane: .uninstall, driver: openingFirst ? first : next)
        }, makeAuthorization: {
            .init(prepare: { events.append("authorize") },
                  readForm: { events.append("export"); return Driver.form }, close: {})
        })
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
}
