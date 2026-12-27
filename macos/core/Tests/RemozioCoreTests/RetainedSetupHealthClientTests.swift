import CryptoKit
import Darwin
import Foundation
import RemozioProtocol
import Synchronization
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

        func authenticate(_ pin: Pin, until deadline: ContinuousClock.Instant) async throws -> Peer {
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
        let key: P256.Signing.PrivateKey

        init(role: AuthorityCodeRole = .authority, completion: Bool = false) throws {
            transcript = try .init()
            let scope = try transcript.scope(role, version: completion ? 2 : 1)
            key = role == .authority ? transcript.rootKey : transcript.transportKey
            let requirement = try Evidence.Requirement.decode(transcript.encode(scope))
            let job = try InstalledAccountJobManifest(accountID: requirement.binding.accountID,
                role: role, executionUID: requirement.executionUID,
                userName: role == .authority ? "root" : ServiceAccountClaim.recordName(accountID: requirement.binding.accountID, role: .transport),
                bundlePath: "/Applications/Remozio.app")
            #if DEBUG
            pin = completion ? try .completionOwned(requirement: requirement, job: job) : try .init(requirement: requirement, job: job)
            #else
            pin = try .init(requirement: requirement, job: job)
            #endif
            let token = audit_token_t(val: (0, 0, 0, 0, 0, 80, 0, 9))
            let process = try XCTUnwrap(RetainedSetupProcessIdentity(auditedPeer: token, bootSessionID: UUID()))
            peer = .init(connectionID: UUID(), process: process, declaration: job.declaration,
                executablePath: job.executablePath, code: requirement.code)
        }

        func sign(_ request: Data, key: P256.Signing.PrivateKey? = nil) throws -> Data {
            let signature = try (key ?? self.key)
                .signature(for: Data("Remozio/RetainedSetupHealthReply/v1\0".utf8) + request).rawRepresentation
            return try transcript.encode([0: .unsigned(1), 1: .text("retained-setup-health-reply"),
                2: .bytes(request), 3: .bytes(signature)])
        }

        func client(_ connection: Connection, clock: Clock = .init()) -> Client {
            .init(pin: pin, connection: connection, requireReadScope: {}, now: { clock.now() })
        }
    }

    #if DEBUG
    func testCompletionHealthReturnsTheScopedObservedPeerAndRetiresTheConnection() async throws {
        let f = try Fixture(completion: true)
        let connection = Connection(f.peer) { request in
            try Evidence.answerCompletionOwned(request, expected: f.pin.requirement) {
                try f.key.signature(for: $0).rawRepresentation
            }
        }
        let client = f.client(connection)
        let observation = try await client.checkCompletionOwned()
        XCTAssertEqual(observation.peer, f.peer)
        XCTAssertEqual(observation.requirement, f.pin.requirement)
        do {
            _ = try await client.checkCompletionOwned()
            XCTFail("The completion client accepted a second exchange")
        } catch { XCTAssertEqual(error as? MachineUpdateRoleChallengeError, .unavailable) }
        XCTAssertEqual(connection.requests, 1)
        XCTAssertEqual(connection.retirements, 1)
    }

    func testCompletionHealthRefusesAChangedJobConnectionOrIncarnation() async throws {
        let f = try Fixture(completion: true)
        let differentProcess = try XCTUnwrap(RetainedSetupProcessIdentity(
            auditedPeer: audit_token_t(val: (0, 0, 0, 0, 0, 80, 0, 10)), bootSessionID: f.peer.process.bootSessionID))
        let peers: [Peer] = [
            .init(connectionID: UUID(), process: f.peer.process, declaration: f.peer.declaration,
                executablePath: f.peer.executablePath, code: f.peer.code),
            .init(connectionID: f.peer.connectionID, process: differentProcess, declaration: f.peer.declaration,
                executablePath: f.peer.executablePath, code: f.peer.code),
            .init(connectionID: f.peer.connectionID, process: f.peer.process, declaration: f.peer.declaration,
                executablePath: "/Applications/Other.app", code: f.peer.code),
        ]
        for peer in peers {
            let connection = Connection(f.peer, next: peer) { request in
                try Evidence.answerCompletionOwned(request, expected: f.pin.requirement) {
                    try f.key.signature(for: $0).rawRepresentation
                }
            }
            do {
                _ = try await f.client(connection).checkCompletionOwned()
                XCTFail("The completion client accepted a changed peer")
            } catch { XCTAssertEqual(error as? XPCPeerPolicyError, .wrongPeer) }
            XCTAssertEqual(connection.retirements, 1)
        }
    }

    func testCompletionHealthRefusesAValidReplyAfterTheDeadline() async throws {
        let f = try Fixture(completion: true), clock = Clock()
        let connection = Connection(f.peer) { request in
            clock.expire()
            return try Evidence.answerCompletionOwned(request, expected: f.pin.requirement) {
                try f.key.signature(for: $0).rawRepresentation
            }
        }
        do {
            _ = try await f.client(connection, clock: clock).checkCompletionOwned()
            XCTFail("The completion client accepted a late reply")
        } catch { XCTAssertEqual(error as? MachineUpdateConsumerHealthChannelError, .timedOut) }
        XCTAssertEqual(connection.retirements, 1)
    }
    #endif

    private final class EndpointWire: MachineUpdateConsumerHealthDriver, @unchecked Sendable {
        private let endpoint: RetainedSetupHealthXPCEndpoint
        private let stall: Int?
        private let onStall: () -> Void
        private let lock = NSLock()
        private var hellos = 0
        private var checks = 0
        private var closed = false
        var requests: Int { lock.withLock { checks } }
        var isClosed: Bool { lock.withLock { closed } }

        init(endpoint: RetainedSetupHealthXPCEndpoint, stall: Int? = nil, onStall: @escaping () -> Void = {}) {
            self.endpoint = endpoint
            self.stall = stall
            self.onStall = onStall
        }
        func start(closed: @escaping @Sendable () -> Void) {}
        func invoke(_ call: MachineUpdateConsumerHealthCall,
            reply: @escaping @Sendable (MachineUpdateConsumerHealthReply) -> Void) {
            switch call {
            case .hello:
                let index = lock.withLock { hellos += 1; return hellos }
                guard index != stall else { onStall(); return }
                endpoint.healthHello { version, bytes in reply(.greeting(version, bytes)) }
            case .check(let bytes):
                lock.withLock { checks += 1 }
                endpoint.checkUpdateHealth(bytes) { reply(.response($0)) }
            }
        }
        func requirePeer() throws {
            guard !isClosed else { throw XPCPeerPolicyError.wrongPeer }
        }
        func close() {
            lock.withLock { closed = true }
            endpoint.close()
        }
    }

    private func wire(_ fixture: Fixture, stall: Int? = nil, onStall: @escaping () -> Void = {},
        verifyCaller: @escaping () throws -> Void = {},
        signed: @escaping () -> Void = {}) -> EndpointWire {
        let endpoint = RetainedSetupHealthXPCEndpoint(pin: fixture.pin, verifyInvocation: verifyCaller, validateScope: {},
            answer: { request in
                signed()
                return try Evidence.answerActivation(request, expected: fixture.pin.requirement, sign: {
                    try fixture.key.signature(for: $0).rawRepresentation
                })
            })
        return EndpointWire(endpoint: endpoint, stall: stall, onStall: onStall)
    }

    #if DEBUG
    func testOwnedCompletionDriverCannotBeginNativeWrite() async throws {
        let f = try Fixture(completion: true)
        let endpoint = RetainedSetupHealthXPCEndpoint(pin: f.pin, verifyInvocation: {},
            validateScope: {}, answer: { _ in XCTFail("Owned driver tried to sign"); return Data() })
        let wire = EndpointWire(endpoint: endpoint)
        let peer = f.peer
        let connection = NativeRetainedSetupHealthConnection(pin: f.pin, wire: wire, inspect: { _ in peer })
        do {
            _ = try await connection.beginCompletionWrite(until: .now.advanced(by: .seconds(3)))
            XCTFail("Owned fixture acquired native write authority")
        } catch {
            XCTAssertEqual(error as? JournalLeaseError, .invalidated)
        }
        XCTAssertEqual(wire.requests, 0)
    }

    func testRetainedCompletionRequestChecksTheExactTranscriptDigest() throws {
        let challenge = Data(repeating: 3, count: 32), marker = Data(repeating: 4, count: 32)
        let request = Data("Remozio/RetainedSetupCompletionApply/v1\0".utf8) + challenge + marker
        XCTAssertEqual(try RetainedSetupCompletionWriteRequest.recordDigest(request, challengeDigest: challenge), marker)
        XCTAssertThrowsError(try RetainedSetupCompletionWriteRequest.recordDigest(request, challengeDigest: marker))
        XCTAssertThrowsError(try RetainedSetupCompletionWriteRequest.recordDigest(request + Data([0]), challengeDigest: challenge))
    }

    func testRetainedCompletionEndpointAcceptsOnlyOneWriteAfterTheFinalGreeting() throws {
        let f = try Fixture(completion: true)
        let calls = Mutex(0)
        let endpoint = RetainedSetupHealthXPCEndpoint(pin: f.pin, verifyInvocation: {}, validateScope: {},
            verifyAnswer: Evidence.verifyCompletionReply, completionWrite: { digest, verify in
                try verify()
                XCTAssertEqual(digest, Data(repeating: 4, count: 32))
                calls.withLock { $0 += 1 }
            }, answer: { request in
                try Evidence.answerCompletion(request, expected: f.pin.requirement,
                    sign: { try f.key.signature(for: $0).rawRepresentation })
            })
        endpoint.healthHello { XCTAssertEqual($0, 1); XCTAssertNotNil($1) }
        let challenge = try Evidence.completionChallenge(nonce: Data(repeating: 3, count: 32), expected: f.pin.requirement)
        endpoint.checkUpdateHealth(challenge) { XCTAssertNotNil($0) }
        endpoint.healthHello { XCTAssertEqual($0, 1); XCTAssertNotNil($1) }
        let request = Data("Remozio/RetainedSetupCompletionApply/v1\0".utf8)
            + MachineUpdateActivationRecord.digest(challenge) + Data(repeating: 4, count: 32)
        let acknowledgement = MachineUpdateActivationRecord.digest(request)
        endpoint.checkUpdateHealth(request) { XCTAssertEqual($0, acknowledgement) }
        endpoint.checkUpdateHealth(request) { XCTAssertNil($0) }
        XCTAssertEqual(calls.withLock { $0 }, 1)
    }

    func testOwnedCompletionDriverCannotLendANativeProof() async throws {
        let f = try Fixture(completion: true)
        let endpoint = RetainedSetupHealthXPCEndpoint(pin: f.pin, verifyInvocation: {}, validateScope: {},
            verifyAnswer: Evidence.verifyCompletionReply,
            answer: { try Evidence.answerCompletion($0, expected: f.pin.requirement, sign: {
                try f.key.signature(for: $0).rawRepresentation
            }) })
        let wire = EndpointWire(endpoint: endpoint)
        let peer = f.peer
        let driver = NativeRetainedSetupHealthConnection(pin: f.pin, wire: wire, inspect: { _ in peer })
        do {
            try await driver.withCompletionProof { _ in XCTFail("An owned driver supplied a native proof") }
            XCTFail("An owned driver entered the native path")
        } catch { XCTAssertEqual(error as? JournalLeaseError, .invalidated) }
        XCTAssertEqual(wire.requests, 0)
        _ = try await Client(pin: f.pin, connection: driver, requireReadScope: {}).checkCompletionOwned()
        XCTAssertEqual(wire.requests, 1)
        XCTAssertTrue(wire.isClosed)
    }

    func testActivationEndpointRefusesACompletionTranscriptBeforeSigning() async throws {
        let f = try Fixture(completion: true)
        let endpoint = RetainedSetupHealthXPCEndpoint(pin: f.pin, verifyInvocation: {}, validateScope: {},
            answer: { request in
                try Evidence.answerActivation(request, expected: f.pin.requirement) { _ in
                    XCTFail("Activation signed a completion transcript")
                    return Data()
                }
            })
        let wire = EndpointWire(endpoint: endpoint)
        let peer = f.peer
        let driver = NativeRetainedSetupHealthConnection(pin: f.pin, wire: wire, inspect: { _ in peer })
        do {
            _ = try await Client(pin: f.pin, connection: driver, requireReadScope: {}).checkCompletionOwned()
            XCTFail("Activation answered a completion challenge")
        } catch { XCTAssertEqual(error as? MachineUpdateConsumerHealthChannelError, .invalidReply) }
        XCTAssertEqual(wire.requests, 1)
        XCTAssertTrue(wire.isClosed)
    }
    #endif

    func testNativeDriverCompletesAuthorityEndpointExchange() async throws {
        let f = try Fixture()
        let wire = wire(f)
        let peer = f.peer
        let driver = NativeRetainedSetupHealthConnection(pin: f.pin, wire: wire, inspect: { _ in peer })
        try await Client(pin: f.pin, connection: driver, requireReadScope: {}).check()
        XCTAssertEqual(wire.requests, 1)
        XCTAssertTrue(wire.isClosed)
    }

    func testNativeDriverCompletesTransportEndpointExchange() async throws {
        let f = try Fixture(role: .transport)
        let wire = wire(f)
        let peer = f.peer
        let driver = NativeRetainedSetupHealthConnection(pin: f.pin, wire: wire, inspect: { _ in peer })
        try await Client(pin: f.pin, connection: driver, requireReadScope: {}).check()
        XCTAssertEqual(wire.requests, 1)
        XCTAssertTrue(wire.isClosed)
    }

    func testNativeDriverBoundsFirstAuthentication() async throws {
        try await requireStalledAuthenticationFails(index: 1, requests: 0)
    }

    func testNativeDriverBoundsSecondAuthentication() async throws {
        try await requireStalledAuthenticationFails(index: 2, requests: 1)
    }

    private func requireStalledAuthenticationFails(index: Int, requests: Int) async throws {
        let f = try Fixture()
        let wire = wire(f, stall: index)
        let peer = f.peer
        let driver = NativeRetainedSetupHealthConnection(pin: f.pin, wire: wire, inspect: { _ in peer })
        let clock = ContinuousClock()
        let start = clock.now
        let clientTime = start.advanced(by: .seconds(-4))
        let client = Client(pin: f.pin, connection: driver, requireReadScope: {}, now: { clientTime })
        let result = await refusal(client)
        XCTAssertEqual(result as? MachineUpdateConsumerHealthChannelError, .timedOut)
        XCTAssertEqual(wire.requests, requests)
        XCTAssertTrue(wire.isClosed)
        XCTAssertLessThan(start.duration(to: clock.now), .seconds(3))
    }

    func testOwnedEndpointRefusesDifferentInventoryBeforeSigner() async throws {
        let f = try Fixture()
        var scope = try f.transcript.scope(.authority, version: 1)
        scope[4] = .bytes(Data(repeating: 42, count: 32))
        try await requireEndpointRefusal(f, scope: scope)
    }

    func testOwnedEndpointRefusesDifferentBindingBeforeSigner() async throws {
        let f = try Fixture()
        var scope = try f.transcript.scope(.authority, version: 1)
        guard case .bytes(let original) = scope[2] else { return XCTFail("Missing binding fixture") }
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: original) as? [String: Any])
        fields["sourceAccountDigest"] = Data(repeating: 42, count: 32).base64EncodedString()
        scope[2] = .bytes(try JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes]))
        try await requireEndpointRefusal(f, scope: scope)
    }

    func testOwnedEndpointRefusesCompletionBeforeSigner() async throws {
        let f = try Fixture()
        try await requireEndpointRefusal(f, scope: f.transcript.scope(.authority, version: 2))
    }

    private func requireEndpointRefusal(_ f: Fixture, scope: [UInt64: CBORValue]) async throws {
        let signed = OSAllocatedUnfairLock(initialState: false)
        let wire = wire(f, signed: { signed.withLock { $0 = true } })
        let peer = f.peer
        let driver = NativeRetainedSetupHealthConnection(pin: f.pin, wire: wire, inspect: { _ in peer })
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        _ = try await driver.authenticate(f.pin, until: deadline)
        let request = try f.transcript.encode([0: .unsigned(1), 1: .text("retained-setup-health-challenge"),
            2: .bytes(Data(repeating: 8, count: 32)), 3: .bytes(try f.transcript.encode(scope))])
        do {
            _ = try await driver.exchange(request, until: deadline)
            XCTFail("Wrong scope was accepted")
        } catch {
            XCTAssertEqual(error as? MachineUpdateConsumerHealthChannelError, .invalidReply)
        }
        XCTAssertFalse(signed.withLock { $0 })
        XCTAssertTrue(wire.isClosed)
    }

    func testOwnedEndpointRejectsUnauthenticatedCaller() async throws {
        let f = try Fixture()
        let wire = wire(f, verifyCaller: { throw XPCPeerPolicyError.wrongPeer })
        let peer = f.peer
        let driver = NativeRetainedSetupHealthConnection(pin: f.pin, wire: wire, inspect: { _ in peer })
        let failed = await refusal(Client(pin: f.pin, connection: driver, requireReadScope: {}))
        XCTAssertEqual(failed as? MachineUpdateConsumerHealthChannelError, .invalidReply)
        XCTAssertEqual(wire.requests, 0)
        XCTAssertTrue(wire.isClosed)
    }

    func testNativeDriverCancelsPendingAuthentication() async throws {
        let f = try Fixture()
        let (signals, stalled) = AsyncStream<Void>.makeStream()
        let wire = wire(f, stall: 1, onStall: { stalled.yield(()); stalled.finish() })
        let peer = f.peer
        let driver = NativeRetainedSetupHealthConnection(pin: f.pin, wire: wire, inspect: { _ in peer })
        let client = Client(pin: f.pin, connection: driver, requireReadScope: {})
        let task = Task { try await client.check() }
        for await _ in signals { break }
        task.cancel()
        do {
            try await task.value
            XCTFail("Cancelled authentication completed")
        } catch {
            XCTAssertTrue(error is CancellationError)
        }
        XCTAssertEqual(wire.requests, 0)
        XCTAssertTrue(wire.isClosed)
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
