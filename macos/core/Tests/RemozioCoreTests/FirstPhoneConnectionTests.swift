import Foundation
import XCTest
@testable import RemozioCore

final class FirstPhoneConnectionTests: XCTestCase {
    private let phone = DeliveryRecipient(phoneID: Data(repeating: 1, count: 16), enrollmentEpoch: Data(repeating: 2, count: 16))

    private func snapshot(connected: Set<DeliveryRecipient>) -> PairedPhoneSnapshot {
        .init(macID: Data(count: 16), accountID: Data(count: 16), revision: UUID(), phones: [phone], rePairablePhones: [],
            revocationAvailability: .available, gatewayRevocationHealth: .clear, gatewayInconclusiveSinceUnixMillis: nil,
            connectedPhones: connected)
    }

    @MainActor func testTheWaitEndsWhenThisEnrollmentConnects() async throws {
        let earlier = DeliveryRecipient(phoneID: phone.phoneID, enrollmentEpoch: Data(repeating: 3, count: 16))
        var reads = 0, late = 0
        try await FirstPhoneConnection.wait(for: phone, interval: .milliseconds(1), onLate: { late += 1 }) {
            reads += 1
            switch reads {
            case 1: throw AuthorityPairingChannelError.closed
            case 2: return snapshot(connected: [])
            case 3: return snapshot(connected: [earlier])
            default: return snapshot(connected: [phone])
            }
        }
        XCTAssertEqual(reads, 4)
        XCTAssertEqual(late, 0)
    }

    @MainActor func testALatePhoneIsReportedOnceAndCanStillConnect() async throws {
        var reads = 0, late = 0
        try await FirstPhoneConnection.wait(for: phone, lateAfter: .zero, interval: .milliseconds(1), onLate: { late += 1 }) {
            reads += 1
            return snapshot(connected: reads < 4 ? [] : [phone])
        }
        XCTAssertEqual(late, 1)
        XCTAssertEqual(reads, 4)
    }

    @MainActor func testClosingTheSheetEndsTheWait() async {
        let wait = Task { @MainActor in
            try await FirstPhoneConnection.wait(for: phone, interval: .seconds(60), onLate: {}) { snapshot(connected: []) }
        }
        wait.cancel()
        do { try await wait.value; XCTFail("The wait ended without a connection") }
        catch { XCTAssertTrue(error is CancellationError) }
    }
}
