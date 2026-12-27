import Foundation
import RemozioProtocol
import Synchronization
import XCTest
@testable import RemozioCore

/// A Root wake service over a real request journal. It runs the push relay loop only when a relay is given.
final class AuthorityWakeServiceFixture: @unchecked Sendable {
    let h: AuthorityPhonePushRegistrationTests.Harness
    let journal: AuthorityJournal
    let request: IssuedRequestPayload
    let starts = Mutex(0), closes = Mutex(0)
    init(macID: Data = Data(repeating: 1, count: 16), accountID: Data = Data(repeating: 2, count: 16)) throws {
        h = try .init(configureGateway: false, gatewayLedgerEnabled: false, macID: macID, accountID: accountID)
        journal = AuthorityJournal(requests: h.owner)
        let draft = ApprovalRequestDraft(contract: try .init(requestKind: .command, wireVersion: 1, schemaVersion: 1),
            requiredFeatures: [], capture: Data([0xa0]),
            actions: [.init(choice: .execute, scope: .currentRequest), .init(choice: .decline, scope: .currentRequest)],
            firstObservedAt: .init(epoch: h.clock, milliseconds: 100), deadlineMilliseconds: 5000,
            createdUnixMilliseconds: 1000, expiresUnixMilliseconds: 5900)
        let h = h
        request = try journal.withRequests { try $0.admitFixture(draft, now: .init(epoch: h.clock, milliseconds: 110), receiptTimeMs: nil) }
    }
    deinit { try? journal.close() }
    func state() throws -> ApprovalRequestState {
        try journal.withRequests { try $0.state(requestID: self.request.requestID) }
    }
    func service(updateScheduling: AuthorityUpdateSchedulingStartup? = nil) throws -> AuthorityWakeService {
        try .init(accountID: h.registration.accountID, interval: 100, startRequests: { [self] in starts.withLock { $0 += 1 } },
            closeRequests: { [self] in closes.withLock { $0 += 1 }; try journal.close() }, updateScheduling: updateScheduling)
    }
}
