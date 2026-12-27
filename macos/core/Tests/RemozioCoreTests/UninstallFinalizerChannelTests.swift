import Darwin
import Foundation
import XCTest
@testable import RemozioCore

final class UninstallFinalizerChannelTests: XCTestCase {
    func testBidirectionalHandoffKeepsTheExactAttempt() throws {
        let pair = try UninstallFinalizerChannel.pair()
        let deadline = ContinuousClock.now + .seconds(2)
        let binding = UninstallFinalizerBinding(attempt: UUID(), planDigest: Data(repeating: 3, count: 32),
            protectedRoot: .init(.init(device: 4, inode: 50)), daemonPID: 456)
        let initial = UninstallFinalizerChannel.Message.prepare(installation: Data(repeating: 7, count: 16), binding: binding)
        try pair.driver.send(initial, until: deadline)
        XCTAssertEqual(try pair.child.receive(until: deadline), initial)
        let ready = UninstallFinalizerChannel.Message.ready(attempt: binding.attempt, pid: 500)
        try pair.child.send(ready, until: deadline)
        XCTAssertEqual(try pair.driver.receive(until: deadline), ready)
        try pair.driver.send(.serviceManagementCleared(attempt: binding.attempt), until: deadline)
        XCTAssertEqual(try pair.child.receive(until: deadline), .serviceManagementCleared(attempt: binding.attempt))
    }

    func testLostDriverCannotSupplyUnregisterEvidence() throws {
        let pair = try UninstallFinalizerChannel.pair()
        try pair.driver.handle.close()
        XCTAssertThrowsError(try pair.child.receive(until: .now + .seconds(2)))
        XCTAssertThrowsError(try pair.child.send(.ready(attempt: UUID(), pid: 500), until: .now + .seconds(2)))
    }

    func testExpiredDeadlineDoesNotSendAFrame() throws {
        let pair = try UninstallFinalizerChannel.pair()
        XCTAssertThrowsError(try pair.driver.send(.serviceManagementCleared(attempt: UUID()), until: .now)) {
            XCTAssertEqual($0 as? UninstallFinalizerExecution.Failure, .expired)
        }
    }

    func testDecoderRejectsUnknownKindUnexpectedFieldsAndNoncanonicalCBOR() {
        let id = Data(repeating: 1, count: 16)
        let fields: [Data] = [
            Data([0xa2, 0x00, 0x05, 0x01, 0x50]) + id,
            Data([0xa3, 0x00, 0x03, 0x01, 0x50]) + id + Data([0x02, 0x00]),
            Data([0xa1, 0x00, 0x03]),
            Data([0xa2, 0x00, 0x18, 0x03, 0x01, 0x50]) + id,
            Data([0xa2, 0x00, 0x04, 0x01, 0x50]) + id,
            Data([0xa3, 0x00, 0x04, 0x01, 0x50]) + id + Data([0x02, 0x00]),
        ]
        for (index, frame) in fields.enumerated() {
            XCTAssertThrowsError(try UninstallFinalizerChannel.Message.decode(frame), "Accepted invalid frame \(index)")
        }
    }

    func testReaderRejectsEmptyAndOversizedFramesBeforeReadingPayload() throws {
        for header in [Data([0, 0]), Data([1, 1])] {
            let pair = try UninstallFinalizerChannel.pair()
            try pair.driver.handle.write(contentsOf: header)
            XCTAssertThrowsError(try pair.child.receive(until: .now + .seconds(2))) {
                XCTAssertEqual($0 as? UninstallDrainError, .invalidRecord)
            }
        }
    }

    @MainActor func testCompletionMustNameTheAuthenticatedAttempt() async throws {
        for expectedReset in [true, false] {
            let pair = try UninstallFinalizerChannel.pair()
            let attempt = UUID(), deadline = ContinuousClock.now + .seconds(2)
            try pair.child.send(.completed(attempt: attempt, fullDiskAccessReset: expectedReset), until: deadline)
            let reset = try await pair.driver.waitForCompletion(attempt: attempt, until: deadline)
            XCTAssertEqual(reset, expectedReset)
            XCTAssertEqual(try pair.child.receive(until: deadline), .serviceManagementCleared(attempt: attempt))
        }
    }

    @MainActor func testWrongAttemptAndClosedChannelCannotConfirmRemoval() async throws {
        for sendsWrongAttempt in [true, false] {
            let pair = try UninstallFinalizerChannel.pair()
            let deadline = ContinuousClock.now + .seconds(2)
            if sendsWrongAttempt {
                try pair.child.send(.completed(attempt: UUID(), fullDiskAccessReset: false), until: deadline)
            } else {
                try pair.child.handle.close()
            }
            do {
                _ = try await pair.driver.waitForCompletion(attempt: UUID(), until: deadline)
                XCTFail("Accepted completion without the matching frame")
            } catch {
                if sendsWrongAttempt { XCTAssertEqual(error as? UninstallFinalizerExecution.Failure, .wrongAttempt) }
            }
        }
    }
}
