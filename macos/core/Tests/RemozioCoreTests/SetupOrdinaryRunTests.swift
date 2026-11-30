import Foundation
import XCTest
@testable import RemozioCore

final class SetupOrdinaryRunTests: XCTestCase {
    private typealias Phase = SetupPhaseStatus.Phase

    func testRetainedSetupReturnsTypedResultWithoutReadingOrWritingThePlan() throws {
        let outcome = try SetupOrdinaryRun.execute(ordinary: false, next: { () -> Phase? in
            XCTFail("Read the ordinary plan")
            return .prepareAccount
        }, phase: { $0 }, perform: { _ in
            XCTFail("Started a writer for retained Setup")
            return true
        })
        XCTAssertEqual(outcome, .retainedUnsupported)
        XCTAssertEqual(try SetupRunWire.Outcome.decode(outcome.bytes), .retainedUnsupported)
    }

    func testOrdinarySetupUsesReconciledOrderAndSkipsCompletedPhases() throws {
        var pending: [Phase] = [.prepareServiceAccounts, .prepareRuntimeFiles, .startServices]
        var performed = [Phase]()
        let outcome = try SetupOrdinaryRun.execute(ordinary: true, next: { pending.first }, phase: { $0 }) { step in
            performed.append(step)
            XCTAssertEqual(pending.removeFirst(), step)
            return true
        }
        XCTAssertEqual(outcome, .completed)
        XCTAssertEqual(performed, [.prepareServiceAccounts, .prepareRuntimeFiles, .startServices])
    }

    func testIncompleteOrdinaryPhaseDoesNotAdvanceOrReplay() throws {
        var performed = [Phase]()
        let outcome = try SetupOrdinaryRun.execute(ordinary: true, next: { Phase.prepareRuntimeFiles }, phase: { $0 }) { step in
            performed.append(step)
            return false
        }
        XCTAssertEqual(outcome, .incomplete)
        XCTAssertEqual(performed, [.prepareRuntimeFiles])
    }

    func testReconciledProgressMustAdvanceBeforeAnotherWriterRuns() throws {
        var performed = [Phase]()
        XCTAssertThrowsError(try SetupOrdinaryRun.execute(ordinary: true,
            next: { Phase.prepareServiceAccounts }, phase: { $0 }) { step in
                performed.append(step)
                return true
            }) { XCTAssertEqual($0 as? AdministrativeSetupError, .staleProgress) }
        XCTAssertEqual(performed, [.prepareServiceAccounts])
    }
}
