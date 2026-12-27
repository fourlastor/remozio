import Darwin
import Foundation
import OpenDirectory
import XCTest
@testable import RemozioCore

final class ServiceAccountDirectoryTests: XCTestCase {
    private func claim() throws -> ServiceAccountClaim {
        try .init(accountID: Data(repeating: 1, count: 16), role: .transport, number: 20000, userID: UUID(), groupID: UUID())
    }
    private func record(_ claim: ServiceAccountClaim, kind: ServiceDirectoryKind = .user) -> ServiceDirectoryRecord {
        .init(number: claim.number, id: kind == .user ? claim.userID : claim.groupID, names: [claim.name])
    }
    func testAllIndexesMustBeAbsentBeforeReportingLocalAbsence() throws {
        let claim = try claim()
        XCTAssertEqual(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: .user, byName: [], byNumber: [], byID: []), .absent)
        let row = record(claim)
        for values in [[[row], [], []], [[], [row], []], [[], [], [row]]] {
            XCTAssertThrowsError(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: .user,
                byName: values[0], byNumber: values[1], byID: values[2]))
        }
    }
    func testEveryIndexMustMatchTheRetainedUUIDNumberAndName() throws {
        let claim = try claim()
        for kind in [ServiceDirectoryKind.user, .group] {
            let row = record(claim, kind: kind)
            XCTAssertEqual(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: kind, byName: [row], byNumber: [row], byID: [row]), .retained)
        }
    }

    func testUninstallReportsDirectoryIndexDisagreementWithoutRecordValues() throws {
        let claim = try claim()
        let exact = record(claim)
        let foreign = ServiceDirectoryRecord(number: claim.number, id: UUID(), names: ["private-fixture-name"])
        XCTAssertThrowsError(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: .user,
            byName: [], byNumber: [foreign], byID: [exact], forUninstall: true)) {
            XCTAssertEqual(SetupUninstallDiagnostics.errorFields($0),
                "error_type=UninstallDirectoryConflict error_case=directory_indexes name=absent number=conflict guid=exact")
            XCTAssertEqual(SetupUninstallReplyError($0), .unavailable)
        }
        XCTAssertEqual(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: .user,
            byName: [], byNumber: [], byID: [], forUninstall: true), .absent)
        XCTAssertEqual(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: .user,
            byName: [exact], byNumber: [exact], byID: [exact], forUninstall: true), .retained)
    }

    func testUninstallDirectoryDiagnosticsUseFixedCheckCodes() {
        let checks: [(UninstallDirectoryConflict.Check, String)] = [
            (.directoryName, "directory_name"), (.directoryNumber, "directory_number"), (.directoryGUID, "directory_guid"),
            (.posixName, "posix_name"), (.posixNumber, "posix_number"), (.authenticationAuthority, "authentication_authority")
        ]
        for (check, expectedCode) in checks {
            XCTAssertThrowsError(try check.read { throw ServiceAccountProvisioningError.conflictingRecord }) {
                XCTAssertEqual(SetupUninstallDiagnostics.errorFields($0),
                    "error_type=UninstallDirectoryConflict error_case=" + expectedCode)
                XCTAssertEqual(SetupUninstallReplyError($0), .unavailable)
            }
        }
        XCTAssertThrowsError(try UninstallDirectoryConflict.Check.directoryName.read { throw ServiceAccountProvisioningError.unavailable }) {
            XCTAssertEqual($0 as? ServiceAccountProvisioningError, .unavailable)
        }
    }

    func testFreshPOSIXProbeChecksNameAndNumberForEachRecordKind() throws {
        let claim = try claim()
        let expected: [ServiceAccountPOSIXDirectory.Index] = [.name(claim.name), .number(claim.number)]
        for (category, kind) in [("user", ServiceDirectoryKind.user), ("group", .group)] {
            let arguments = [category, claim.name, String(claim.number)]
            var observed: [ServiceAccountPOSIXDirectory.Index] = []
            let absent = UninstallPOSIXAbsenceProbe.exitCode(for: arguments) { actual, index in
                XCTAssertEqual(actual, kind)
                observed.append(index)
                return false
            }
            XCTAssertEqual(observed, expected)
            XCTAssertNoThrow(try UninstallPOSIXAbsenceProbe.requireAbsence(.init(exitCode: absent, output: Data(), errorOutput: Data())))

            for (present, check) in zip(expected, [UninstallDirectoryConflict.Check.posixName, .posixNumber]) {
                let result = UninstallPOSIXAbsenceProbe.exitCode(for: arguments) { _, index in index == present }
                XCTAssertThrowsError(try UninstallPOSIXAbsenceProbe.requireAbsence(.init(exitCode: result, output: Data(), errorOutput: Data()))) {
                    XCTAssertEqual(SetupUninstallDiagnostics.errorFields($0),
                        "error_type=UninstallDirectoryConflict error_case=" + check.rawValue)
                }
            }
        }
    }

    func testFreshPOSIXProbeCannotReportAbsenceOnFailure() throws {
        let claim = try claim()
        let usage = UninstallPOSIXAbsenceProbe.exitCode(for: ["user", "ordinary-user", String(claim.number)]) { _, _ in
            XCTFail("Invalid arguments reached the directory")
            return false
        }
        let failure = UninstallPOSIXAbsenceProbe.exitCode(for: ["group", claim.name, String(claim.number)]) { _, _ in
            throw ServiceAccountProvisioningError.unavailable
        }
        let invalidResults: [BoundedNativeCommand.Result] = [
            .init(exitCode: usage, output: Data(), errorOutput: Data()),
            .init(exitCode: failure, output: Data(), errorOutput: Data()),
            .init(exitCode: 0, output: Data([1]), errorOutput: Data()),
            .init(exitCode: 0, output: Data(), errorOutput: Data([1]))
        ]
        for result in invalidResults {
            XCTAssertThrowsError(try UninstallPOSIXAbsenceProbe.requireAbsence(result)) {
                XCTAssertEqual($0 as? ServiceAccountProvisioningError, .unavailable)
            }
        }
    }
    func testNamesAloneCannotAdoptARecordAndAliasesCannotBroadenTheClaim() throws {
        let claim = try claim(), exact = record(claim)
        let records = [ServiceDirectoryRecord(number: claim.number, id: UUID(), names: [claim.name]),
            .init(number: claim.number + 1, id: claim.userID, names: [claim.name]),
            .init(number: claim.number, id: claim.userID, names: ["foreign"]),
            .init(number: claim.number, id: claim.userID, names: [claim.name, "alias"])]
        for row in records {
            XCTAssertThrowsError(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: .user, byName: [row], byNumber: [row], byID: [row]))
            XCTAssertThrowsError(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: .user, byName: [exact], byNumber: [row], byID: [exact]))
        }
    }
    func testDuplicateRecordsOrDifferentRecordKindsAreConflicts() throws {
        let claim = try claim(), row = record(claim)
        XCTAssertThrowsError(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: .user, byName: [row, row], byNumber: [row], byID: [row]))
        XCTAssertThrowsError(try ServiceDirectoryPreflight.evaluate(claim: claim, kind: .group, byName: [row], byNumber: [row], byID: [row]))
    }
    func testMalformedMetadataCannotBeTreatedAsAnAbsentRecord() throws {
        let id = UUID().uuidString
        for numbers in [[], ["1", "1"], ["+1"], ["01"], ["-1"], [String(UInt32.max)], ["18446744073709551616"]] {
            XCTAssertThrowsError(try ServiceDirectoryRecord.decode(numbers: numbers, ids: [id], names: ["valid"]))
        }
        for ids in [[], [id, id], ["invalid"]] {
            XCTAssertThrowsError(try ServiceDirectoryRecord.decode(numbers: ["1"], ids: ids, names: ["valid"]))
        }
        for names in [[], [""], ["same", "same"], ["bad\0name"]] {
            XCTAssertThrowsError(try ServiceDirectoryRecord.decode(numbers: ["1"], ids: [id], names: names))
        }
        XCTAssertEqual(try ServiceDirectoryRecord.decode(numbers: ["1"], ids: [id], names: ["valid"]).description, "ServiceDirectoryRecord(redacted)")
    }

    func testMissingAuthenticationAuthorityIsAcceptedOnlyOnRemovalResume() throws {
        let missing = NSError(domain: kODErrorDomainFramework as String,
            code: Int(kODErrorRecordAttributeNotFound.rawValue))
        let absentReads: [() throws -> [Any]] = [{ throw missing }, { [] }]
        for read in absentReads {
            XCTAssertNoThrow(try NativeServiceAccountDirectory.validateAuthenticationAuthority(resumingRemoval: true, read: read))
            XCTAssertThrowsError(try NativeServiceAccountDirectory.validateAuthenticationAuthority(resumingRemoval: false, read: read)) {
                XCTAssertEqual($0 as? ServiceAccountProvisioningError, .conflictingRecord)
            }
        }
    }

    func testRemovalStillRejectsActiveMalformedOrUnreadableAuthenticationAuthority() throws {
        let invalid: [[Any]] = [[";ShadowHash;"], [";DisabledUser;", ";ShadowHash;"], [""], [Data([1])]]
        for resuming in [false, true] {
            XCTAssertNoThrow(try NativeServiceAccountDirectory.validateAuthenticationAuthority(resumingRemoval: resuming) { [";DisabledUser;"] })
            for value in invalid {
                XCTAssertThrowsError(try NativeServiceAccountDirectory.validateAuthenticationAuthority(resumingRemoval: resuming) { value }) {
                    XCTAssertEqual($0 as? ServiceAccountProvisioningError, .conflictingRecord)
                }
            }
            for error in [NSError(domain: NSCocoaErrorDomain, code: Int(kODErrorRecordAttributeNotFound.rawValue)),
                          NSError(domain: kODErrorDomainFramework as String, code: Int(kODErrorRecordPermissionError.rawValue))] {
                XCTAssertThrowsError(try NativeServiceAccountDirectory.validateAuthenticationAuthority(resumingRemoval: resuming) { throw error }) {
                    XCTAssertEqual($0 as? ServiceAccountProvisioningError, .unavailable)
                }
            }
        }
    }

    func testNativeReadOnlyIndexesAgreeForTheCurrentCallerAndPrimaryGroup() throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Ordinary account metadata") }
        let reader = try ServiceAccountDirectoryReader()
        for (kind, number) in [(ServiceDirectoryKind.user, getuid()), (.group, getgid())] {
            let records = try reader.lookup(kind: kind, index: .number(number))
            XCTAssertEqual(records.count, 1)
            let row = try XCTUnwrap(records.first), name = try XCTUnwrap(row.names.first)
            XCTAssertEqual(row.number, number)
            XCTAssertEqual(try reader.lookup(kind: kind, index: .name(name)), records)
            XCTAssertEqual(try reader.lookup(kind: kind, index: .id(row.id)), records)
        }
        XCTAssertTrue(try reader.lookup(kind: .user, index: .id(UUID())).isEmpty)
    }
    func testNativeMutationDriverRequiresBothRootIdentitiesBeforeOpeningTheNode() throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Ordinary account guard") }
        for account in [Data(), Data(repeating: 1, count: 16)] {
            XCTAssertThrowsError(try NativeServiceAccountDirectory(accountID: account, ownerUID: getuid())) {
                XCTAssertEqual($0 as? JournalLeaseError, .rootRequired)
            }
        }
    }
    func testNativeExistingCallerCannotBeAdoptedUsingItsUIDAndUUID() throws {
        guard getuid() > 0, getuid() == geteuid(), getuid() != 80 else { throw XCTSkip("Ordinary account metadata") }
        let reader = try ServiceAccountDirectoryReader(), rows = try reader.lookup(kind: .user, index: .number(getuid()))
        let row = try XCTUnwrap(rows.first)
        let claim = try ServiceAccountClaim(accountID: Data(repeating: 2, count: 16), role: .transport,
            number: getuid(), userID: row.id, groupID: UUID())
        XCTAssertThrowsError(try reader.state(claim: claim, kind: .user)) {
            XCTAssertEqual($0 as? ServiceAccountProvisioningError, .conflictingRecord)
        }
    }
}
