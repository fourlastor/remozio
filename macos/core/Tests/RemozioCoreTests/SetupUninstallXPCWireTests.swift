import Darwin
import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class SetupUninstallXPCWireTests: XCTestCase {
    private final class Lane: SetupUninstallLane {
        private(set) var operations: [String] = []
        func makeOffer() throws -> Data { operations.append("offer"); return Data([1]) }
        func begin(_ request: Data, authorization: Data) throws -> Data { operations.append("begin"); return Data([2]) }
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

    func testStatusAndOfferCanSelectUninstallLaneWithoutNormalSetupAdmission() {
        let h = Harness(), facade = h.facade
        facade.uninstallStatus { XCTAssertEqual($0, Data([3])) }
        facade.uninstallOffer { XCTAssertEqual($0, Data([1])) }
        facade.uninstallBegin(Data(), authorization: Data()) { XCTAssertEqual($0, Data([2])) }
        facade.uninstallCancel(nil) { XCTAssertEqual($0, Data([4])) }
        facade.hello { XCTAssertEqual($0, 0) }
        XCTAssertEqual(h.endpoint.operations, ["status", "offer", "begin", "cancel"])
        XCTAssertEqual(h.modes, [.uninstallOnly])
        XCTAssertEqual(h.normalOpens, 0)
        facade.close()
        XCTAssertEqual(h.endpoint.operations.last, "close")
    }

    func testBeginAndCancelCannotSelectTheUninstallLane() {
        let h = Harness(), facade = h.facade
        facade.uninstallBegin(Data(), authorization: Data()) { XCTAssertNil($0) }
        facade.uninstallCancel(nil) { XCTAssertNil($0) }
        XCTAssertTrue(h.endpoint.operations.isEmpty)
        XCTAssertTrue(h.modes.isEmpty)
        XCTAssertEqual(facade.state, .undecided)
    }

    func testUnverifiedAndRefusedConnectionsCannotReadStatusOrCreateAnOffer() {
        let blocked = Harness()
        blocked.verified = false
        blocked.facade.uninstallStatus { XCTAssertNil($0) }
        XCTAssertEqual(blocked.endpoint.operations, ["close"])
        XCTAssertTrue(blocked.modes.isEmpty)
        let full = Harness()
        full.admitLane = false
        full.facade.uninstallOffer { XCTAssertNil($0) }
        XCTAssertTrue(full.endpoint.operations.isEmpty)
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
