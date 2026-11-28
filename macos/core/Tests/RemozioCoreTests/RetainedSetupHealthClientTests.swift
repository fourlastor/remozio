import CryptoKit
import Darwin
import Foundation
import RemozioProtocol
import XCTest
import os
@testable import RemozioCore

final class RetainedSetupHealthClientTests: XCTestCase {
    private typealias Client = MachineUpdateRetainedSetupHealthClient
    private typealias Evidence = MachineUpdateRetainedSetupHealthEvidence
    private typealias Peer = MachineUpdateRetainedSetupHealthPeer
    private typealias Pin = MachineUpdateRetainedSetupHealthPin

    private final class Connection: MachineUpdateRetainedSetupHealthConnection, @unchecked Sendable {
        let first: Peer
        let next: Peer
        let respond: (Data) throws -> Data
        let lock = NSLock()
        private var authentications = 0
        private var exchanges = 0
        private var closes = 0
        var requests: Int { lock.withLock { exchanges } }
        var retirements: Int { lock.withLock { closes } }

        init(_ peer: Peer, next: Peer? = nil, respond: @escaping (Data) throws -> Data) {
            first = peer
            self.next = next ?? peer
            self.respond = respond
        }

        func authenticate(_ pin: Pin) async throws -> Peer {
            lock.withLock { authentications += 1; return authentications == 1 ? first : next }
        }
        func exchange(_ request: Data, until deadline: ContinuousClock.Instant) async throws -> Data {
            lock.withLock { exchanges += 1 }
            return try respond(request)
        }
        func close() { lock.withLock { closes += 1 } }
    }

    private final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var instant = ContinuousClock.now
        func now() -> ContinuousClock.Instant { lock.withLock { instant } }
        func expire() { lock.withLock { instant = instant.advanced(by: .seconds(5)) } }
    }

    private struct Fixture {
        let transcript: RetainedSetupHealthTranscriptTests.Fixture
        let pin: Pin
        let peer: Peer

        init() throws {
            transcript = try .init()
            let scope = try transcript.scope(.authority, version: 1)
            let requirement = try Evidence.Requirement.decode(transcript.encode(scope))
            let job = try InstalledAccountJobManifest(accountID: requirement.binding.accountID,
                role: .authority, executionUID: 0, userName: "root", bundlePath: "/Applications/Remozio.app")
            pin = try .init(requirement: requirement, job: job)
            let token = audit_token_t(val: (0, 0, 0, 0, 0, 80, 0, 9))
            let process = try XCTUnwrap(RetainedSetupProcessIdentity(auditedPeer: token, bootSessionID: UUID()))
            peer = .init(connectionID: UUID(), process: process, declaration: job.declaration,
                executablePath: job.executablePath, code: requirement.code)
        }

        func sign(_ request: Data, key: P256.Signing.PrivateKey? = nil) throws -> Data {
            let signature = try (key ?? transcript.rootKey)
                .signature(for: Data("Remozio/RetainedSetupHealthReply/v1\0".utf8) + request).rawRepresentation
            return try transcript.encode([0: .unsigned(1), 1: .text("retained-setup-health-reply"),
                2: .bytes(request), 3: .bytes(signature)])
        }

        func client(_ connection: Connection, clock: Clock = .init()) -> Client {
            .init(pin: pin, connection: connection, requireReadScope: {}, now: { clock.now() })
        }
    }

    private func refusal(_ client: Client) async -> (any Error)? {
        do { try await client.check(); XCTFail("Accepted an invalid health exchange"); return nil }
        catch { return error }
    }

    func testActivationAcceptsOnlyOneExchange() async throws {
        let f = try Fixture()
        let connection = Connection(f.peer) { try f.sign($0) }
        let client = f.client(connection)
        try await client.check()
        let refused = await refusal(client)
        XCTAssertEqual(refused as? MachineUpdateRoleChallengeError, .unavailable)
        XCTAssertEqual(connection.requests, 1)
        XCTAssertEqual(connection.retirements, 1)
    }

    func testWrongPeerFailsBeforeChallenge() async throws {
        let f = try Fixture()
        let wrong = Peer(connectionID: f.peer.connectionID, process: f.peer.process,
            declaration: f.peer.declaration, executablePath: "/other", code: f.peer.code)
        let connection = Connection(wrong) { try f.sign($0) }
        let refused = await refusal(f.client(connection))
        guard case .wrongPeer? = refused as? XPCPeerPolicyError else { return XCTFail("Expected peer refusal") }
        XCTAssertEqual(connection.requests, 0)
        XCTAssertEqual(connection.retirements, 1)
    }

    func testDifferentConnectionFailsAfterExchange() async throws {
        let f = try Fixture()
        let next = Peer(connectionID: UUID(), process: f.peer.process, declaration: f.peer.declaration,
            executablePath: f.peer.executablePath, code: f.peer.code)
        let connection = Connection(f.peer, next: next) { try f.sign($0) }
        let refused = await refusal(f.client(connection))
        guard case .wrongPeer? = refused as? XPCPeerPolicyError else { return XCTFail("Expected peer refusal") }
        XCTAssertEqual(connection.requests, 1)
        XCTAssertEqual(connection.retirements, 1)
    }

    func testWrongKeyConsumesTheSession() async throws {
        let f = try Fixture()
        let connection = Connection(f.peer) { try f.sign($0, key: f.transcript.transportKey) }
        let client = f.client(connection)
        let signature = await refusal(client)
        let retry = await refusal(client)
        XCTAssertEqual(signature as? MachineUpdateRoleChallengeError, .invalidSignature)
        XCTAssertEqual(retry as? MachineUpdateRoleChallengeError, .unavailable)
        XCTAssertEqual(connection.requests, 1)
    }

    func testReplyForCompletionStageCannotSatisfyActivation() async throws {
        let f = try Fixture()
        let scope = try f.transcript.scope(.authority, version: 2)
        let otherStage = try f.transcript.encode([0: .unsigned(1), 1: .text("retained-setup-health-challenge"),
            2: .bytes(Data(repeating: 8, count: 32)), 3: .bytes(try f.transcript.encode(scope))])
        let response = try f.sign(otherStage)
        let refused = await refusal(f.client(Connection(f.peer) { _ in response }))
        XCTAssertEqual(refused as? MachineUpdateRoleChallengeError, .invalidMessage)
    }

    func testReplayAcrossSessionsFailsWithAValidSignature() async throws {
        let f = try Fixture()
        let response = OSAllocatedUnfairLock<Data?>(initialState: nil)
        let first = Connection(f.peer) { request in
            let reply = try f.sign(request)
            response.withLock { $0 = reply }
            return reply
        }
        try await f.client(first).check()
        let replay = try XCTUnwrap(response.withLock { $0 })
        let refused = await refusal(f.client(Connection(f.peer) { _ in replay }))
        XCTAssertEqual(refused as? MachineUpdateRoleChallengeError, .invalidMessage)
    }

    func testExpiredReplyFailsEvenWithAValidSignature() async throws {
        let f = try Fixture()
        let clock = Clock()
        let connection = Connection(f.peer) {
            clock.expire()
            return try f.sign($0)
        }
        let refused = await refusal(f.client(connection, clock: clock))
        XCTAssertEqual(refused as? MachineUpdateConsumerHealthChannelError, .timedOut)
        XCTAssertEqual(connection.retirements, 1)
    }

    func testLossOfReadScopeCannotAcceptAValidReply() async throws {
        let f = try Fixture()
        let current = OSAllocatedUnfairLock(initialState: true)
        let connection = Connection(f.peer) {
            current.withLock { $0 = false }
            return try f.sign($0)
        }
        let client = Client(pin: f.pin, connection: connection, requireReadScope: {
            guard current.withLock({ $0 }) else { throw MachineUpdateRoleChallengeError.changedScope }
        })
        let refused = await refusal(client)
        XCTAssertEqual(refused as? MachineUpdateRoleChallengeError, .changedScope)
        XCTAssertEqual(connection.requests, 1)
        XCTAssertEqual(connection.retirements, 1)
    }

    func testLaterStagesRefuseBeforeOpeningAConnection() throws {
        for stage: MachineUpdateRetainedSetupHealthStage in [.completion, .recovery, .promotionReadiness] {
            XCTAssertThrowsError(try stage.requireActivation()) {
                XCTAssertEqual($0 as? MachineUpdateRoleChallengeError, .changedScope)
            }
        }
        XCTAssertNoThrow(try MachineUpdateRetainedSetupHealthStage.activation.requireActivation())
    }
}
