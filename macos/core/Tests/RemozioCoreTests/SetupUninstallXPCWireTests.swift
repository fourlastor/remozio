import Darwin
import Foundation
import RemozioProtocol
import Security
import Synchronization
import XCTest
@testable import RemozioCore

final class SetupUninstallXPCWireTests: XCTestCase {
    private final class Lane: SetupUninstallLane {
        private(set) var operations: [String] = []
        var beginError: (any Error)?
        var onOffer: (() -> Void)?
        var finalizer: UninstallFinalizerHandoff.Armed?
        var onFinalizer: (() -> Void)?
        func removalScope() throws -> Data {
            operations.append("scope")
            return try SetupUninstallWire.removalScope(nil)
        }
        func prepareFinalizer(_ previewDigest: Data, authorization: Data) throws -> UninstallFinalizerHandoff.Armed? {
            operations.append("finalizer")
            defer { finalizer = nil }
            onFinalizer?()
            return finalizer
        }
        func makeOffer() throws -> Data {
            operations.append("offer")
            onOffer?()
            return Data([1])
        }
        func begin(_ request: Data, authorization: Data) throws -> Data {
            operations.append("begin")
            if let beginError { throw beginError }
            return Data([2])
        }
        func status() throws -> Data { operations.append("status"); return Data([3]) }
        func cancel(authorization: Data?) throws -> Data { operations.append("cancel"); return Data([4]) }
        func close() { operations.append("close") }
    }

    private final class Harness {
        let endpoint = Lane()
        var verified = true
        var admitLane = true
        var normalOpens = 0
        var modes = [SetupConnectionSlots.Mode]()
        lazy var facade = AdministrativeSetupConnectionFacade(verify: { [unowned self] in
            guard self.verified else { throw XPCPeerPolicyError.wrongPeer }
            return XPCPeerCredentials(processID: 45, userID: 501, auditSessionID: 55)
        }, select: { [unowned self] in self.modes.append($0); return self.admitLane },
        openNormal: { [unowned self] _ in self.normalOpens += 1; throw AdministrativeSetupError.unavailable },
        status: { _ in .unavailable }, uninstall: endpoint, invalidate: {})
    }

    func testBeginWireRejectsCallerSuppliedScopeAndIncorrectDigestLength() throws {
        let request = UninstallDrainRequest(offerID: UUID(), previewDigest: Data(repeating: 3, count: 32))
        let encoded = try SetupUninstallWire.begin(request)
        XCTAssertEqual(try SetupUninstallWire.begin(encoded), request)
        var malformed = encoded
        malformed.append(0)
        XCTAssertThrowsError(try SetupUninstallWire.begin(malformed))
        XCTAssertThrowsError(try SetupUninstallWire.begin(.init(offerID: request.offerID, previewDigest: Data([3]))))
        let callerPath = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text("setup.uninstall.begin"),
            2: .bytes(ServiceAccountPlan.bytes(request.offerID)), 3: .bytes(request.previewDigest), 4: .text("/caller/path")]),
            limits: CBORLimits(maxBytes: 256, maxDepth: 1, maxItems: 11))
        XCTAssertThrowsError(try SetupUninstallWire.begin(callerPath))
    }

    func testFinalizerCannotSelectTheUninstallLaneOrReturnDescriptorAfterPeerChanges() throws {
        let h = Harness(), pair = try UninstallFinalizerChannel.pair()
        let attempt = UUID()
        h.endpoint.finalizer = .init(attempt: attempt, pid: 500, channel: pair.driver, publishDelivery: {
            XCTFail("The changed peer cannot publish or receive the handoff")
        })
        h.facade.uninstallPrepareFinalizer(Data(), authorization: Data()) { data, endpoint in
            XCTAssertEqual(try? SetupUninstallReplyError.decode(data), .unavailable)
            XCTAssertNil(endpoint)
        }
        XCTAssertTrue(h.endpoint.operations.isEmpty)
        h.facade.uninstallStatus { XCTAssertEqual($0, Data([3])) }
        h.endpoint.onFinalizer = { [unowned h] in h.verified = false }
        h.facade.uninstallPrepareFinalizer(Data(), authorization: Data()) { data, endpoint in
            XCTAssertEqual(try? SetupUninstallReplyError.decode(data), .wrongPeer)
            XCTAssertNil(endpoint)
        }
        XCTAssertEqual(h.endpoint.operations, ["status", "finalizer", "close"])
        assertEndpointClosed(pair.child)
    }

    func testFailedPublicationClosesEndpointAndReturnsNoDescriptor() throws {
        let pair = try UninstallFinalizerChannel.pair()
        let armed = UninstallFinalizerHandoff.Armed(attempt: UUID(), pid: 500, channel: pair.driver,
            publishDelivery: { throw JournalLeaseError.identityChanged })
        XCTAssertThrowsError(try armed.takeReplyEndpoint())
        assertEndpointClosed(pair.child)
    }

    func testShortcutConflictHasAnExplicitUninstallReply() throws {
        let failure = SetupUninstallReplyError(PackageBootstrapError.shortcutConflict)
        XCTAssertEqual(try SetupUninstallReplyError.decode(SetupUninstallWire.failure(failure)), .shortcutConflict)
    }

    private func assertEndpointClosed(_ channel: UninstallFinalizerChannel) {
        var events = pollfd(fd: channel.handle.fileDescriptor, events: Int16(POLLIN), revents: 0)
        let ready = poll(&events, 1, 2000)
        XCTAssertEqual(ready, 1)
        guard ready == 1 else { return }
        var byte: UInt8 = 0
        XCTAssertEqual(Darwin.read(channel.handle.fileDescriptor, &byte, 1), 0)
    }

    private final class FinalizerHost: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
        let lane = Lane()

        func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
            let endpoint = AdministrativeSetupConnectionFacade(verify: { [weak connection] in
                guard let connection, NSXPCConnection.current() === connection,
                      connection.effectiveUserIdentifier == getuid(), connection.processIdentifier == getpid() else {
                    throw XPCPeerPolicyError.wrongPeer
                }
                return .init(processID: connection.processIdentifier, userID: connection.effectiveUserIdentifier,
                    auditSessionID: connection.auditSessionIdentifier)
            }, select: { $0 == .uninstallOnly }, openNormal: { _ in throw AdministrativeSetupError.unavailable },
                status: { _ in .unavailable }, uninstall: lane, invalidate: {})
            connection.exportedInterface = NSXPCInterface(with: AdministrativeSetupServiceXPCProtocol.self)
            connection.exportedObject = endpoint
            connection.activate()
            return true
        }
    }

    func testAnonymousXPCClosesDaemonDescriptorWhileClientKeepsItsEndpoint() throws {
        let pair = try UninstallFinalizerChannel.pair(), attempt = UUID()
        let original = pair.driver.handle.fileDescriptor
        let host = FinalizerHost()
        let published = Mutex(false)
        host.lane.finalizer = .init(attempt: attempt, pid: 500, channel: pair.driver, publishDelivery: {
            XCTAssertNotEqual(fcntl(original, F_GETFD), -1)
            published.withLock { $0 = true }
        })
        let listener = NSXPCListener.anonymous()
        listener.delegate = host; listener.activate()
        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: SetupUninstallXPCProtocol.self)
        connection.activate()
        defer { connection.invalidate(); listener.invalidate(); withExtendedLifetime(host) {} }
        let client = try XCTUnwrap(connection.remoteObjectProxyWithErrorHandler { _ in XCTFail("Finalizer XPC failed") }
            as? any SetupUninstallXPCProtocol)
        let selected = expectation(description: "Select uninstall lane")
        client.uninstallStatus { result in XCTAssertEqual(result, Data([3])); selected.fulfill() }
        wait(for: [selected], timeout: 5)
        let handedOff = expectation(description: "Receive duplicated descriptor")
        let handle = Mutex<FileHandle?>(nil)
        client.uninstallPrepareFinalizer(Data(repeating: 1, count: 32), authorization: Data()) { progress, endpoint in
            XCTAssertEqual(try? SetupUninstallWire.decodeFinalizerProgress(progress), .ready(attempt))
            XCTAssertTrue(published.withLock { $0 })
            handle.withLock { $0 = endpoint }
            handedOff.fulfill()
        }
        wait(for: [handedOff], timeout: 5)
        let recipient = try XCTUnwrap(handle.withLock { $0 })
        XCTAssertEqual(fcntl(original, F_GETFD), -1)
        try recipient.close()
        var events = pollfd(fd: pair.child.handle.fileDescriptor, events: Int16(POLLIN), revents: 0)
        XCTAssertEqual(poll(&events, 1, 2000), 1)
        var byte: UInt8 = 0
        XCTAssertEqual(Darwin.read(pair.child.handle.fileDescriptor, &byte, 1), 0)
    }

    func testStatusAndOfferCanSelectUninstallLaneWithoutNormalSetupAdmission() {
        let h = Harness(), facade = h.facade
        facade.uninstallStatus { XCTAssertEqual($0, Data([3])) }
        facade.uninstallRemovalScope { XCTAssertNil(try? SetupUninstallWire.decodeRemovalScope($0)) }
        facade.uninstallOffer { XCTAssertEqual($0, Data([1])) }
        facade.uninstallBegin(Data(), authorization: Data()) { XCTAssertEqual($0, Data([2])) }
        facade.uninstallCancel(nil) { XCTAssertEqual($0, Data([4])) }
        facade.hello { XCTAssertEqual($0, 0) }
        XCTAssertEqual(h.endpoint.operations, ["status", "scope", "offer", "begin", "cancel"])
        XCTAssertEqual(h.modes, [.uninstallOnly])
        XCTAssertEqual(h.normalOpens, 0)
        facade.close()
        XCTAssertEqual(h.endpoint.operations.last, "close")
    }

    func testBeginAndCancelCannotSelectTheUninstallLane() {
        let h = Harness(), facade = h.facade
        facade.uninstallBegin(Data(), authorization: Data()) {
            XCTAssertEqual(try? SetupUninstallReplyError.decode($0), .unavailable)
        }
        facade.uninstallCancel(nil) { XCTAssertEqual(try? SetupUninstallReplyError.decode($0), .unavailable) }
        facade.uninstallRemovalScope { XCTAssertEqual(try? SetupUninstallReplyError.decode($0), .unavailable) }
        XCTAssertTrue(h.endpoint.operations.isEmpty)
        XCTAssertTrue(h.modes.isEmpty)
        XCTAssertEqual(facade.state, .undecided)
    }

    func testUnverifiedAndRefusedConnectionsCannotReadStatusOrCreateAnOffer() {
        let blocked = Harness()
        blocked.verified = false
        blocked.facade.uninstallStatus { XCTAssertEqual(try? SetupUninstallReplyError.decode($0), .wrongPeer) }
        XCTAssertEqual(blocked.endpoint.operations, ["close"])
        XCTAssertTrue(blocked.modes.isEmpty)
        let full = Harness()
        full.admitLane = false
        full.facade.uninstallOffer { XCTAssertEqual(try? SetupUninstallReplyError.decode($0), .unavailable) }
        XCTAssertTrue(full.endpoint.operations.isEmpty)
    }

    func testBeginReturnsDistinctTypedFailures() {
        let h = Harness()
        h.facade.uninstallStatus { XCTAssertEqual($0, Data([3])) }
        let failures: [(any Error, SetupUninstallReplyError)] = [
            (UninstallDrainError.offerExpired, .offerExpired),
            (UninstallDrainError.stalePreview, .previewChanged),
            (UninstallDrainError.wrongPeer, .wrongPeer),
            (SetupAdministratorAuthorizationError.denied(errAuthorizationDenied), .authorizationDenied),
            (UninstallDrainError.authorizationRequired, .authorizationDenied),
            (UninstallDrainError.invalidOffer, .invalidOffer),
            (CBORError.trailingBytes, .invalidRequest),
            (UninstallDrainError.alreadyStarted, .alreadyStarted),
            (UninstallRemovalPermission.fullDiskAccessDenied, .fullDiskAccessDenied),
            (UninstallRemovalPermission.fullDiskAccessIndeterminate, .fullDiskAccessIndeterminate),
            (UninstallRemovalPermission.fullDiskAccessProbeUnavailable, .fullDiskAccessProbeUnavailable),
        ]
        for (error, expected) in failures {
            h.endpoint.beginError = error
            h.facade.uninstallBegin(Data(), authorization: Data()) {
                XCTAssertEqual(try? SetupUninstallReplyError.decode($0), expected)
            }
        }
    }

    func testPeerChangeSuppressesTheReplyPayloadAndClosesTheConnection() {
        let h = Harness()
        h.endpoint.onOffer = { [unowned h] in h.verified = false }
        h.facade.uninstallOffer { XCTAssertEqual(try? SetupUninstallReplyError.decode($0), .wrongPeer) }
        XCTAssertEqual(h.endpoint.operations, ["offer", "close"])
        XCTAssertEqual(h.facade.state, .closed)
    }

    func testMalformedAuthorizationReplyIsInvalidRequest() {
        let h = Harness()
        h.facade.uninstallStatus { XCTAssertEqual($0, Data([3])) }
        h.endpoint.beginError = SetupAdministratorAuthorizationError.invalidExternalForm
        h.facade.uninstallBegin(Data(), authorization: Data()) {
            XCTAssertEqual(try? SetupUninstallReplyError.decode($0), .invalidRequest)
        }
    }

    func testCancelOnlyReplyUsesDedicatedStatusCode() throws {
        try checkStatusReply(.cancelOnly, code: 5)
    }

    func testAssistedRecoveryReplyKeepsItsStatusCode() throws {
        try checkStatusReply(.recoveryRequired, code: 3)
    }

    func testCommittedStatusAndRefusalHaveDedicatedCodes() throws {
        try checkStatusReply(.removalCommitted, code: 6)
        let removal = SetupUninstallReplyError(UninstallDrainError.removalCommitted)
        let recovery = SetupUninstallReplyError(PackageBootstrapError.uninstallRecoveryRequired)
        XCTAssertEqual(try SetupUninstallReplyError.decode(SetupUninstallWire.failure(removal)), .removalCommitted)
        XCTAssertEqual(try SetupUninstallReplyError.decode(SetupUninstallWire.failure(recovery)), .uninstallRecoveryRequired)
    }

    func testRemovalScopeRejectsAnUnboundPreview() throws {
        let bytes = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text("setup.uninstall.scope"),
            2: .bytes(Data(repeating: 0, count: 32)), 3: .bytes(Data("{}".utf8))]),
            limits: CBORLimits(maxBytes: 512, maxDepth: 1, maxItems: 11))
        XCTAssertThrowsError(try SetupUninstallWire.decodeRemovalScope(bytes))
        XCTAssertNil(try SetupUninstallWire.decodeRemovalScope(SetupUninstallWire.removalScope(nil)))
    }

    private func checkStatusReply(_ status: UninstallDrainStatus, code: UInt64) throws {
        let bytes = try SetupUninstallWire.status(status)
        let value = try DeterministicCBOR.decode(bytes, limits: CBORLimits(maxBytes: 256, maxDepth: 1, maxItems: 9))
        XCTAssertEqual(value, .map([0: .unsigned(1), 1: .text("setup.uninstall.status"), 2: .unsigned(code)]))
        XCTAssertEqual(try SetupUninstallWire.decodeStatus(bytes), status)
    }

    func testFailureDecoderRequiresTheExactKnownVersionTagAndCode() throws {
        XCTAssertThrowsError(try SetupUninstallReplyError.decode(SetupUninstallWire.status(.inactive)))
        for (version, code) in [(2 as UInt64, 0 as UInt64), (1, 255)] {
            let bytes = try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.error"),
                2: .unsigned(code)]), limits: CBORLimits(maxBytes: 256, maxDepth: 1, maxItems: 9))
            XCTAssertThrowsError(try SetupUninstallReplyError.decode(bytes))
        }
    }

    func testUninstallDiagnosticsUseOnlyFixedErrorFields() {
        struct DiagnosticFixtureError: LocalizedError {
            let errorDescription: String? = "private fixture data"
        }
        XCTAssertEqual(SetupUninstallDiagnostics.errorFields(DiagnosticFixtureError()), "error_type=DiagnosticFixtureError")
        XCTAssertEqual(SetupUninstallDiagnostics.errorFields(UninstallDrainError.wrongInstallation),
            "error_type=UninstallDrainError error_case=wrong_installation")
        XCTAssertEqual(SetupUninstallDiagnostics.errorFields(AdministrativeSetupChannelError.timedOut),
            "error_type=AdministrativeSetupChannelError error_case=timed_out")
        XCTAssertEqual(SetupUninstallDiagnostics.errorFields(UninstallRemovalPermission.fullDiskAccessDenied),
            "error_type=UninstallRemovalPermission")
    }

    func testLegacyActivityCannotSeeReopenWhileCancellationStillOwnsTheFence() throws {
        let fixture = try UpdateAdmissionTestFixture()
        let directory = try ProtectedSetupDirectory(anchor: fixture.activity.root.path, relativePath: "Machine",
            owner: getuid(), createIfMissing: false)
        let journal = UninstallDrainJournal(directory: directory, owner: getuid())
        let legacy = try fixture.activity.open()
        try journal.withExclusiveFence(verifying: {}) {
            XCTAssertNil(try journal.read())
            XCTAssertThrowsError(try legacy.acquireShared()) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
        }
        try legacy.acquireShared().close()
    }

    func testLegacyActivityGateClosesEvenWhenThisOwnerAlreadyHasSharedWork() throws {
        let fixture = try UpdateAdmissionTestFixture()
        let barrier = try fixture.activity.open()
        let original = try barrier.acquireShared()
        let protected = try ProtectedSetupDirectory(anchor: fixture.activity.root.path, relativePath: "Machine",
            owner: getuid(), createIfMissing: false)
        _ = try AdministrativeSetupPublication.publish(Data([0]), file: .uninstallDrain(.admissionClosed),
            directory: protected, owner: getuid(), verify: {})
        XCTAssertThrowsError(try barrier.acquireShared()) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
        let other = try fixture.activity.open()
        XCTAssertThrowsError(try other.acquireShared()) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
        let borrowed = try original.retainShared()
        original.close()
        try borrowed.validate()
        XCTAssertThrowsError(try original.retainShared())
        borrowed.close()
        XCTAssertThrowsError(try other.acquireExclusive()) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
        let inspect = try other.acquireSetupStartupInspection()
        try inspect.validate()
        inspect.close()
    }
}
