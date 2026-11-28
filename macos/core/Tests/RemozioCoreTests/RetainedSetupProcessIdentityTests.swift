import Darwin
import Foundation
import RemozioMach
import XCTest
@testable import RemozioCore

final class RetainedSetupProcessIdentityTests: XCTestCase {
    private let boot = UUID(uuidString: "764D5D87-4027-4108-B1D7-5945D41AE074")!
    private let laterBoot = UUID(uuidString: "6B1836DC-88FD-4E2B-A0C9-B250A7025CC9")!
    private let zeroBoot = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!

    private func token(pid: UInt32 = 142, version: UInt32 = UInt32.max) -> audit_token_t {
        audit_token_t(val: (0, 0, 0, 0, 0, pid, 0, version))
    }

    private func identity() throws -> RetainedSetupProcessIdentity {
        try XCTUnwrap(.init(auditedPeer: token(), bootSessionID: boot))
    }

    private func observation(boot currentBoot: UUID?, lookup: RetainedSetupProcessIdentity.PIDLookup) throws
        -> RetainedSetupProcessIdentity.ExitObservation {
        let saved = try identity()
        return saved.observeExit(until: .now.advanced(by: .seconds(1)), readBootSessionID: { currentBoot },
            lookup: { pid in
                XCTAssertEqual(pid, saved.processID)
                return lookup
            }, now: { .now })
    }

    func testIdentityRequiresAnAuditedPIDAndValidBootSession() throws {
        let saved = try identity()
        XCTAssertEqual(saved.processID, 142)
        XCTAssertEqual(saved.processVersion, UInt32.max)
        XCTAssertEqual(saved.bootSessionID, boot)
        XCTAssertNil(RetainedSetupProcessIdentity(auditedPeer: token(pid: 0), bootSessionID: boot))
        XCTAssertNil(RetainedSetupProcessIdentity(auditedPeer: token(pid: 1), bootSessionID: boot))
        XCTAssertNil(RetainedSetupProcessIdentity(auditedPeer: token(), bootSessionID: nil))
        XCTAssertNil(RetainedSetupProcessIdentity(auditedPeer: token(), bootSessionID: zeroBoot))
    }

    func testBootSessionDecodesOnlyACompleteNonzeroUUID() {
        let decode = RetainedSetupProcessIdentity.decodeBootSessionID
        let bytes = Array(boot.uuidString.utf8)
        XCTAssertEqual(decode(bytes + [0]), boot)
        XCTAssertNil(decode(bytes))
        XCTAssertNil(decode(bytes + [0, 0]))
        XCTAssertNil(decode(bytes + [65]))
        XCTAssertNil(decode(Array(repeating: 90, count: 36) + [0]))
        XCTAssertNil(decode(Array(zeroBoot.uuidString.utf8) + [0]))
    }

    func testDifferentValidBootProvesExitWithoutLookingUpPID() throws {
        let saved = try identity()
        let actual = saved.observeExit(until: .now.advanced(by: .seconds(1)),
            readBootSessionID: { laterBoot }, lookup: { _ in
                XCTFail("A prior boot does not need a PID lookup")
                return .init(result: KERN_FAILURE, token: token(), missing: false)
            }, now: { .now })
        XCTAssertEqual(actual, .previousBoot)
    }

    func testUnavailableBootCannotUsePIDLookupAsEvidence() throws {
        let saved = try identity()
        for unavailable in [nil, zeroBoot] {
            let actual = saved.observeExit(until: .now.advanced(by: .seconds(1)),
                readBootSessionID: { unavailable }, lookup: { _ in
                    XCTFail("The lookup requires a valid boot ID")
                    return .init(result: KERN_FAILURE, token: token(), missing: true)
                }, now: { .now })
            XCTAssertEqual(actual, .unconfirmed)
        }
    }

    func testSameBootWithDefinitiveMissingPIDProvesExit() throws {
        XCTAssertEqual(try observation(boot: boot, lookup: .init(result: KERN_FAILURE, token: token(), missing: true)),
            .missingPID)
    }

    func testSameBootRequiresDifferentPIDVersionForTheExactPID() throws {
        XCTAssertEqual(try observation(boot: boot,
            lookup: .init(result: KERN_SUCCESS, token: token(version: 0), missing: false)), .replacedPID)
        XCTAssertEqual(try observation(boot: boot,
            lookup: .init(result: KERN_SUCCESS, token: token(), missing: false)), .unconfirmed)
        XCTAssertEqual(try observation(boot: boot,
            lookup: .init(result: KERN_SUCCESS, token: token(pid: 143, version: 0), missing: false)), .unconfirmed)
    }

    func testPermissionAndOtherLookupFailuresDoNotProveExit() throws {
        for failure in [KERN_PROTECTION_FAILURE, KERN_FAILURE, KERN_OPERATION_TIMED_OUT] {
            XCTAssertEqual(try observation(boot: boot,
                lookup: .init(result: failure, token: token(version: 0), missing: false)), .unconfirmed)
        }
    }

    func testDeadlineBlocksEvidenceBeforeAndAfterKernelReads() throws {
        let saved = try identity()
        let start = ContinuousClock.now
        let deadline = start.advanced(by: .seconds(1))
        for expirationCheck in 1...3 {
            var checks = 0
            let actual = saved.observeExit(until: deadline, readBootSessionID: {
                XCTAssertGreaterThan(expirationCheck, 1)
                return expirationCheck == 2 ? laterBoot : boot
            }, lookup: { _ in
                XCTAssertEqual(expirationCheck, 3)
                return .init(result: KERN_FAILURE, token: token(), missing: true)
            }, now: {
                checks += 1
                return checks == expirationCheck ? deadline : start
            })
            XCTAssertEqual(actual, .unconfirmed)
            XCTAssertEqual(checks, expirationCheck)
        }
    }

    func testNativeLookupKeepsTheCurrentProcessUnconfirmed() throws {
        let sample = RetainedSetupProcessIdentity.PIDLookup.read(getpid())
        XCTAssertEqual(sample.result, KERN_SUCCESS)
        let saved = try XCTUnwrap(RetainedSetupProcessIdentity(auditedPeer: sample.token))
        XCTAssertEqual(saved.processID, getpid())
        XCTAssertEqual(saved.observeExit(until: .now.advanced(by: .seconds(5))), .unconfirmed)
    }
}
