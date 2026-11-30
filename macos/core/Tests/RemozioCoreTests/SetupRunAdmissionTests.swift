import Darwin
import Foundation
import Synchronization
import XCTest
@testable import RemozioCore

final class SetupRunAdmissionTests: XCTestCase {
    private enum Fault: Error { case changed }

    private final class Fixture: Sendable {
        private final class State: Sendable {
            let clock = Mutex(ContinuousClock.now)
            let events = Mutex<[SetupRunAdmission.Event]>([])
            let releases = Mutex(0)
        }
        private let state: State
        var events: [SetupRunAdmission.Event] { state.events.withLock { $0 } }
        var releases: Int { state.releases.withLock { $0 } }
        let run: SetupRunAdmission
        let admittedEvent: SetupRunAdmission.Event
        let binding: SetupRunAdmission.Binding

        init(retained: Bool = false) throws {
            admittedEvent = .admitted(deadlineSeconds: retained ? 2100 : 600)
            let peer = XPCPeerCredentials(processID: getpid(), userID: 502, auditSessionID: 3)
            let owner = LocalAccountIdentity(uid: peer.userID, primaryGroupID: 20, directoryID: UUID())
            let request = try AccountEnrollmentRequest(allowedTargetUIDs: [], independentPolicyDisclosureAccepted: true)
            let target = retained ? LocalAccountIdentity(uid: 503, primaryGroupID: 20, directoryID: UUID()) : owner
            binding = .init(peer: peer, incarnation: UUID(), installationID: Data(repeating: 1, count: 16),
                releaseDigest: Data(repeating: 2, count: 32), inventoryRevision: Data(repeating: 3, count: 16),
                enrollmentRevision: nil, owner: owner, target: target, commandTargets: [], request: request,
                fileCustodyAccepted: true)
            let state = State()
            self.state = state
            run = .init(now: { state.clock.withLock { $0 } }, report: { event in state.events.withLock { $0.append(event) } })
        }

        func admit() throws { try run.admit(binding) { [state] in state.releases.withLock { $0 += 1 } } }

        func advance(by duration: Duration) { state.clock.withLock { $0 += duration } }

        func assertRevoked(_ reason: SetupRunAdmission.Revocation, file: StaticString = #filePath, line: UInt = #line) {
            XCTAssertEqual(events, [admittedEvent, .revoked(reason)], file: file, line: line)
            XCTAssertEqual(state.releases.withLock { $0 }, 1, file: file, line: line)
            XCTAssertThrowsError(try run.requireCurrent(binding, peer: binding.peer), file: file, line: line)
        }
    }

    func testCancellationRevokesOnlyItsOwnConnection() throws {
        let f = try Fixture()
        try f.admit()
        f.run.revoke(incarnation: UUID(), reason: .cancelled)
        try f.run.requireCurrent(f.binding, peer: f.binding.peer)
        f.run.revoke(incarnation: f.binding.incarnation, reason: .cancelled)
        f.run.revoke(incarnation: f.binding.incarnation, reason: .disconnected)
        f.assertRevoked(.cancelled)
    }

    func testConnectionInvalidationRevokesTheRun() throws {
        let f = try Fixture()
        try f.admit()
        f.run.revoke(incarnation: f.binding.incarnation, reason: .disconnected)
        f.assertRevoked(.disconnected)
    }

    func testChangedAuditSessionRevokesAtTheBoundary() throws {
        let f = try Fixture()
        try f.admit()
        let peer = XPCPeerCredentials(processID: f.binding.peer.processID, userID: f.binding.peer.userID, auditSessionID: 4)
        XCTAssertThrowsError(try f.run.requireCurrent(f.binding, peer: peer))
        f.assertRevoked(.auditSessionChanged)
    }

    func testChangedCallerRevokesAtTheBoundary() throws {
        let f = try Fixture()
        try f.admit()
        let peer = XPCPeerCredentials(processID: f.binding.peer.processID + 1, userID: f.binding.peer.userID, auditSessionID: 3)
        XCTAssertThrowsError(try f.run.requireCurrent(f.binding, peer: peer))
        f.assertRevoked(.callerChanged)
    }

    func testAbsoluteDeadlineRevokesEvenIfTheClockJumpsPastIdle() throws {
        let f = try Fixture()
        try f.admit()
        f.advance(by: .seconds(600))
        f.run.checkExpiry(incarnation: f.binding.incarnation)
        f.assertRevoked(.expired)
    }

    func testLongStepDisarmsIdleAndSettlementStartsANewIdleWindow() throws {
        let f = try Fixture()
        try f.admit()
        try f.run.attachWorker(f.binding)
        try f.run.beginStep(f.binding, peer: f.binding.peer)
        f.advance(by: .seconds(90))
        f.run.checkExpiry(incarnation: f.binding.incarnation)
        try f.run.requireCurrent(f.binding, peer: f.binding.peer)
        try f.run.endStep(f.binding, peer: f.binding.peer)
        f.advance(by: .seconds(59))
        try f.run.requireCurrent(f.binding, peer: f.binding.peer)
        f.advance(by: .seconds(1))
        f.run.checkExpiry(incarnation: f.binding.incarnation)
        XCTAssertEqual(f.events, [f.admittedEvent, .revoked(.inactive)])
        XCTAssertEqual(f.releases, 0)
        XCTAssertFalse(f.run.finishWorker(f.binding))
        f.assertRevoked(.inactive)
    }

    func testAbsoluteDeadlineDuringAWorkerKeepsTheSlotUntilSettlement() throws {
        let f = try Fixture()
        try f.admit()
        try f.run.attachWorker(f.binding)
        try f.run.beginStep(f.binding, peer: f.binding.peer)
        f.advance(by: .milliseconds(599_999))
        try f.run.requireCurrent(f.binding, peer: f.binding.peer)
        f.advance(by: .milliseconds(1))
        f.run.checkExpiry(incarnation: f.binding.incarnation)
        XCTAssertThrowsError(try f.run.requireCurrent(f.binding, peer: f.binding.peer))
        XCTAssertThrowsError(try f.admit())
        XCTAssertEqual(f.releases, 0)
        XCTAssertFalse(f.run.finishWorker(f.binding))
        f.assertRevoked(.expired)
        try f.admit()
        f.run.revoke(incarnation: f.binding.incarnation, reason: .cancelled)
    }

    func testRetainedRunKeepsTheLongerDeadline() throws {
        let f = try Fixture(retained: true)
        try f.admit()
        try f.run.attachWorker(f.binding)
        try f.run.beginStep(f.binding, peer: f.binding.peer)
        f.advance(by: .seconds(600))
        try f.run.requireCurrent(f.binding, peer: f.binding.peer)
        f.advance(by: .seconds(1500))
        f.run.checkExpiry(incarnation: f.binding.incarnation)
        XCTAssertEqual(f.releases, 0)
        XCTAssertFalse(f.run.finishWorker(f.binding))
        f.assertRevoked(.expired)
    }

    func testCancellationWhileAWorkerRunsDoesNotReleaseTheInstallSlot() throws {
        let f = try Fixture()
        try f.admit()
        try f.run.attachWorker(f.binding)
        try f.run.beginStep(f.binding, peer: f.binding.peer)
        f.run.revoke(incarnation: f.binding.incarnation, reason: .cancelled)
        XCTAssertThrowsError(try f.run.endStep(f.binding, peer: f.binding.peer))
        XCTAssertThrowsError(try f.admit())
        XCTAssertEqual(f.releases, 0)
        XCTAssertFalse(f.run.finishWorker(f.binding))
        f.assertRevoked(.cancelled)
    }

    func testRetainedLoanReturnsWithoutReleasingAndCannotBeBorrowedAgain() throws {
        let f = try Fixture(retained: true)
        try f.admit()
        try f.run.attachWorker(f.binding)
        try f.run.beginStep(f.binding, peer: f.binding.peer)
        let loan = try f.run.withRetainedLoan(f.binding, peer: f.binding.peer) { loan in
            try loan.verify(peer: f.binding.peer, incarnation: f.binding.incarnation)
            XCTAssertThrowsError(try loan.verify(peer: f.binding.peer, incarnation: UUID()))
            XCTAssertThrowsError(try f.run.withRetainedLoan(f.binding, peer: f.binding.peer) { _ in XCTFail("Second loan") })
            XCTAssertThrowsError(try f.run.endStep(f.binding, peer: f.binding.peer))
            XCTAssertFalse(f.run.finishWorker(f.binding))
            XCTAssertEqual(f.releases, 0)
            return loan
        }
        XCTAssertThrowsError(try loan.verify(peer: f.binding.peer, incarnation: f.binding.incarnation))
        XCTAssertThrowsError(try f.run.withRetainedLoan(f.binding, peer: f.binding.peer) { _ in XCTFail("Reused loan") })
        XCTAssertEqual(f.releases, 0)
        try f.run.endStep(f.binding, peer: f.binding.peer)
        XCTAssertTrue(f.run.finishWorker(f.binding))
        XCTAssertFalse(f.run.finishWorker(f.binding))
        XCTAssertEqual(f.releases, 1)
    }

    func testRetainedLoanRevocationKeepsReleaseWithTheWorker() throws {
        let f = try Fixture(retained: true)
        try f.admit()
        try f.run.attachWorker(f.binding)
        try f.run.beginStep(f.binding, peer: f.binding.peer)
        XCTAssertThrowsError(try f.run.withRetainedLoan(f.binding, peer: f.binding.peer) { loan in
            f.run.revoke(incarnation: f.binding.incarnation, reason: .cancelled)
            XCTAssertThrowsError(try loan.verify(peer: f.binding.peer, incarnation: f.binding.incarnation))
            XCTAssertThrowsError(try f.admit())
            XCTAssertFalse(f.run.finishWorker(f.binding))
            XCTAssertEqual(f.releases, 0)
        })
        XCTAssertEqual(f.releases, 0)
        XCTAssertFalse(f.run.finishWorker(f.binding))
        f.assertRevoked(.cancelled)
    }

    func testInactivityRevokesAtSixtySeconds() throws {
        let f = try Fixture()
        try f.admit()
        f.advance(by: .seconds(59))
        try f.run.requireCurrent(f.binding, peer: f.binding.peer)
        f.advance(by: .seconds(1))
        f.run.checkExpiry(incarnation: f.binding.incarnation)
        f.assertRevoked(.inactive)
    }

    func testServiceRetirementAndRestartLoseTheScope() throws {
        let f = try Fixture()
        try f.admit()
        f.run.close()
        f.assertRevoked(.retired)
        XCTAssertThrowsError(try f.admit())
        let restarted = SetupRunAdmission()
        XCTAssertThrowsError(try restarted.requireCurrent(f.binding, peer: f.binding.peer))
    }

    func testLogoutClearsTheConsoleOwnerAndRevokes() throws {
        let f = try Fixture()
        try f.admit()
        f.run.checkEnvironment(f.binding, consoleUID: nil, verifyPolicy: {}, verifyInstallation: {})
        f.assertRevoked(.consoleChanged)
    }

    func testFastUserSwitchRevokesWhenAnotherOwnerTakesTheConsole() throws {
        let f = try Fixture()
        try f.admit()
        f.run.checkEnvironment(f.binding, consoleUID: 503, verifyPolicy: {}, verifyInstallation: {})
        f.run.checkEnvironment(f.binding, consoleUID: f.binding.owner.uid, verifyPolicy: {}, verifyInstallation: {})
        f.assertRevoked(.consoleChanged)
    }

    func testConsoleChangeNotificationCannotReadmitAnOldRun() throws {
        let f = try Fixture()
        try f.admit()
        f.run.revoke(incarnation: f.binding.incarnation, reason: .consoleChanged)
        f.run.checkEnvironment(f.binding, consoleUID: f.binding.owner.uid, verifyPolicy: {}, verifyInstallation: {})
        f.assertRevoked(.consoleChanged)
    }

    func testLockWithUnchangedConsoleAndPolicyKeepsTheRun() throws {
        let f = try Fixture()
        try f.admit()
        f.run.checkEnvironment(f.binding, consoleUID: f.binding.owner.uid, verifyPolicy: {}, verifyInstallation: {})
        try f.run.requireCurrent(f.binding, peer: f.binding.peer)
        XCTAssertEqual(f.events, [f.admittedEvent])
    }

    func testChangedAdministratorPolicyRevokes() throws {
        let f = try Fixture()
        try f.admit()
        f.run.checkEnvironment(f.binding, consoleUID: f.binding.owner.uid,
            verifyPolicy: { throw Fault.changed }, verifyInstallation: { XCTFail("Checked installation after revocation") })
        f.assertRevoked(.policyChanged)
    }

    func testChangedReleaseRevokes() throws {
        let f = try Fixture()
        try f.admit()
        f.run.checkEnvironment(f.binding, consoleUID: f.binding.owner.uid,
            verifyPolicy: {}, verifyInstallation: { throw Fault.changed })
        f.assertRevoked(.installationChanged)
    }

    func testConcurrentAdmissionsHoldOneSlot() throws {
        let f = try Fixture()
        let successes = Mutex(0)
        DispatchQueue.concurrentPerform(iterations: 2) { _ in
            if (try? f.admit()) != nil { successes.withLock { $0 += 1 } }
        }
        XCTAssertEqual(successes.withLock { $0 }, 1)
        XCTAssertEqual(f.events, [f.admittedEvent])
        f.run.revoke(incarnation: f.binding.incarnation, reason: .cancelled)
        f.assertRevoked(.cancelled)
    }

    func testAdmissionWireRequiresExplicitCustodyConsent() throws {
        let enrollment = try AccountEnrollmentRequest(allowedTargetUIDs: [0], independentPolicyDisclosureAccepted: true)
        let request = try SetupRunWire.Request(targetUID: 502, enrollment: enrollment, fileCustodyAccepted: true)
        XCTAssertEqual(try SetupRunWire.Request.decode(request.bytes), request)
        XCTAssertThrowsError(try SetupRunWire.Request(targetUID: 502, enrollment: enrollment, fileCustodyAccepted: false))
        XCTAssertThrowsError(try SetupRunWire.Request(targetUID: 0, enrollment: enrollment, fileCustodyAccepted: true))
    }
}
