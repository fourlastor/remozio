import Foundation
import XCTest
@testable import RemozioCore

final class UninstallNativeUserDomainsTests: XCTestCase {
    func testSnapshotNamesOnlyMatchTheExactUserDomain() throws {
        let header = "system = {\n}\ngui/501 = {\n}\n"
        XCTAssertFalse(try contains(header + "user/499960 = {\n}\n"))
        XCTAssertTrue(try contains(header + "user/49996 = {\n}\n"))
        XCTAssertTrue(try contains(header + "\t\tuser/49996\n"))
        XCTAssertFalse(try contains(header))
        XCTAssertFalse(try contains("system = {\n}\nuser/501 = {\n}\n"))
    }

    func testMissingOrMismatchedConsoleDomainCannotAuthorizeAbsence() throws {
        XCTAssertThrowsError(try contains("unrecognized\n"))
        XCTAssertThrowsError(try contains("system = {\n}\n"))
        XCTAssertThrowsError(try contains("system = {\n}\ngui/500 = {\n}\n"))
        XCTAssertThrowsError(try contains("system = {\n}\n\t\tgui/501\n"))
    }

    func testTruncatedSnapshotCannotAuthorizeAbsence() throws {
        let truncated = "system = {\n}\ngui/501 = {\n}\nuser/499"
        XCTAssertThrowsError(try contains(truncated))
    }

    func testFailedSnapshotCannotAuthorizeAbsenceAndResourceLimitsAskForRetry() throws {
        let denied = BoundedNativeCommand.Result(exitCode: 1, output: Data(), errorOutput: Data("denied\n".utf8))
        XCTAssertThrowsError(try UninstallNativeUserDomains.containsDomain(denied, uid: 49996, consoleUID: 501))
        XCTAssertEqual(UninstallDrainStatus.readFailure(BoundedNativeCommand.Failure.outputLimit), .retry)
        XCTAssertEqual(UninstallDrainStatus.readFailure(BoundedNativeCommand.Failure.timedOut), .retry)
    }

    private func contains(_ output: String) throws -> Bool {
        let result = BoundedNativeCommand.Result(exitCode: 0, output: Data(output.utf8), errorOutput: Data())
        return try UninstallNativeUserDomains.containsDomain(result, uid: 49996, consoleUID: 501)
    }
}
