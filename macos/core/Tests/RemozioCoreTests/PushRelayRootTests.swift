import CryptoKit
import Darwin
import Foundation
import RemozioProtocol
import Synchronization
import XCTest
@testable import RemozioCore

final class PushRelayRootTests: XCTestCase, @unchecked Sendable {
    private enum Failure: Error { case fixture }
    private struct Signer: PushRelaySigning {
        let key = P256.Signing.PrivateKey()
        var publicKey: Data { key.publicKey.x963Representation }
        func sign(_ input: Data) throws -> Data { try key.signature(for: input).rawRepresentation }
    }
    private final class Clock: Sendable {
        let epoch = UUID()
        let value = Mutex<UInt64>(1000)
        func now() -> AuthorityMoment { .init(epoch: epoch, milliseconds: value.withLock { $0 }) }
        func wall() -> UInt64 { 1_700_000_000_000 + value.withLock { $0 } }
        func advance(_ amount: UInt64) { value.withLock { $0 += amount } }
    }
    private final class Fixture {
        let root: URL
        init() throws {
            guard let canonical = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw Failure.fixture }
            defer { free(canonical) }
            root = URL(fileURLWithPath: String(cString: canonical)).appendingPathComponent(UUID().uuidString)
            let directory = root.appendingPathComponent("store").path
            try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            for name in ["writer.lock", "journal.sqlite"] {
                let fd = Darwin.open(directory + "/" + name, O_CREAT | O_EXCL | O_WRONLY, 0o600)
                guard fd >= 0 else { throw Failure.fixture }; Darwin.close(fd)
            }
        }
        deinit { try? FileManager.default.removeItem(at: root) }
    }

    private let fixture = try! Fixture()
    private let clock = Clock()
    private let signer = Signer()
    private let endpoint = try! PushRelayEndpoint("https://relay.example.com")
    private func id(_ n: UInt8, _ count: Int = 16) -> Data { Data(repeating: n, count: count) }
    private var limits: CBORLimits { get throws { try .init(maxBytes: 4096, maxDepth: 12, maxItems: 256) } }

    private var contract: RequestContract { get throws { try .init(requestKind: .command, wireVersion: 1, schemaVersion: 1) } }
    private func database(initialize: Bool) throws -> JournalDatabase {
        let limits = try limits
        return try JournalDatabase(lease: ProtectedJournalLease(anchor: fixture.root.path, relativeDirectory: "store", owner: getuid()),
            macID: id(1), accountID: id(2), recordLimits: limits, descriptorLimits: limits, decisionLimits: limits,
            maximumConsumptions: 30, busyMilliseconds: 100, initialize: initialize,
            routingPolicy: RoutingJournalPolicy(clockEpoch: clock.epoch, challengeLifetimeMillis: 30_000, maximumOperations: 8,
                payloadLimits: limits, signingLimits: limits))
    }
    private func journal(enrolled: Bool = false) throws -> AuthorityJournal {
        let limits = try limits
        let contract = try RequestContract(requestKind: .command, wireVersion: 1, schemaVersion: 1)
        let capabilities = try ContractCapabilities(contracts: [contract: [1]])
        let descriptor = try AuditEpochDescriptor.decode(DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .bytes(id(1)),
            2: .bytes(id(2)), 3: .bytes(id(3)), 4: .unsigned(3), 5: .unsigned(1), 6: .null, 7: .null, 8: .null]), limits: limits),
            limits: limits)
        let db = try database(initialize: true)
        let revision = try db.write { try $0.configureApprovalAuthority(capabilities: capabilities, allowedContracts: [contract]) }
        let writer = try db.write { try $0.createEpoch(descriptor) }
        if enrolled {
            let key = P256.Signing.PrivateKey()
            let enrollment = try StoredApprovalEnrollment(epoch: id(9), notificationTag: id(33, 32),
                identityPublicKey: P256.Signing.PrivateKey().publicKey.x963Representation,
                approval: ApprovalEnrollment(phoneID: id(5), active: true, capabilities: capabilities, keys: [
                    EnrolledApprovalKey(id: id(6), keyClass: .biometric, publicKey: key.publicKey.x963Representation),
                    EnrolledApprovalKey(id: id(7), keyClass: .decision, publicKey: P256.Signing.PrivateKey().publicKey.x963Representation),
                ]))
            _ = try db.write { try $0.addApprovalEnrollment(enrollment, expectedTrustRevision: revision,
                eventID: id(30), receiptTimeMs: nil, writer: writer, expectedAuditHead: 0) }
        }
        let requests = try ApprovalRequestCoordinator(database: db, writer: writer, clockEpoch: clock.epoch,
            maximumRequests: 8, maximumRetainedBytes: 32768, requestLimits: limits, captureLimits: limits,
            decisionLimits: limits, signingLimits: limits, auditLimits: limits)
        return AuthorityJournal(requests: requests)
    }
    /// Decides the routing of a test relay and records the mode of every evaluation.
    private final class Router: Sendable {
        struct State { var destination = RequestDestination.phones, modes: [RoutingMode] = [], failing = false }
        let state = Mutex(State())
        func route(_ mode: RoutingMode) throws -> PresenceRouting {
            try state.withLock {
                $0.modes.append(mode)
                if $0.failing { throw Failure.fixture }
                return PresenceRouting(destination: $0.destination, reason: .manualAway, detectionLimited: false)
            }
        }
        func takeModes() -> [RoutingMode] { state.withLock { state in defer { state.modes = [] }; return state.modes } }
    }
    private func reads(_ journal: AuthorityJournal, _ body: () throws -> Void) throws -> UInt64 {
        let before = try journal.withRequests { $0.verifiedReads }
        try body()
        return try journal.withRequests { $0.verifiedReads } - before
    }
    private func openRequest(_ journal: AuthorityJournal, lifetime: UInt64 = 30_000) throws -> Data {
        let moment = clock.now()
        let draft = try ApprovalRequestDraft(contract: contract, requiredFeatures: [1], capture: Data([0xa0]),
            actions: [.init(choice: .execute, scope: .currentRequest), .init(choice: .decline, scope: .currentRequest)],
            firstObservedAt: moment, deadlineMilliseconds: moment.milliseconds + lifetime,
            createdUnixMilliseconds: 1000, expiresUnixMilliseconds: 1100)
        return try journal.withRequests { try $0.admitFixture(draft, now: moment, receiptTimeMs: nil).requestID }
    }
    private func relay(_ journal: AuthorityJournal, router: Router = Router(), onClock: @escaping @Sendable () -> Void = {}) -> PushRelayRoot {
        let identity = try! PushRelayBindingIdentity(ownerID: id(20), macID: id(1), accountID: id(2), relaySenderID: id(23),
            lifecycleEpoch: id(22))
        return PushRelayRoot(journal: journal, signer: signer, registration: PushRelayRegistration(identity: identity),
            clock: { [clock] in onClock(); return clock.now() }, wall: { [clock] in clock.wall() },
            routing: { _, mode, _ in try router.route(mode) })
    }
    private func candidate(phone: UInt8, enrollment: UInt8 = 9) throws -> Data {
        let binding = try GatewayTokenBinding(ownerID: id(20), macID: id(1), accountID: id(2), relaySenderID: id(23),
            lifecycleEpoch: id(22), phoneID: id(phone), enrollmentEpoch: id(enrollment), candidateID: id(phone &+ 100),
            tokenDigest: id(31, 32), challenge: id(32, 32), enrollmentTag: id(33, 32))
        return try GatewayTokenCandidate(binding: binding, revision: 1, operationID: id(34), issuedAtUnixMillis: 1,
            expiresAtUnixMillis: 2).encode(limits: CBORLimits(maxBytes: 4096, maxDepth: 8, maxItems: 128))
    }
    private func offer(_ journal: AuthorityJournal, phone: UInt8, enrollment: UInt8 = 9, token: String = "token-a") throws {
        let candidate = try candidate(phone: phone, enrollment: enrollment)
        try journal.withRequests { owner in
            try owner.updatePushRelay { try $0.offer(phoneID: id(phone), enrollmentEpoch: id(enrollment), token: token, candidate: candidate) }
        }
    }
    private func phones(_ journal: AuthorityJournal) throws -> [PushRelayPhone] { try journal.withRequests { try $0.pushRelaySnapshot().phones } }
    private func reply(_ item: PushRelayWorkItem, _ status: Int, _ json: String, retryAfter: String? = nil) throws -> PushRelayWorkResult {
        try PushRelayWorkResult(workID: item.workID, status: status, retryAfter: retryAfter, body: Data(json.utf8))
    }
    private func requestID(_ item: PushRelayWorkItem) throws -> String {
        try XCTUnwrap((JSONSerialization.jsonObject(with: item.request.body) as? [String: Any])?["id"] as? String)
    }
    private func ready(_ journal: AuthorityJournal, _ relay: PushRelayRoot) throws {
        try relay.setEndpoint(endpoint)
        try relay.reconcile()
        let batch = try relay.work()
        XCTAssertEqual(batch.items.map(\.request.operation), [.info])
        try relay.result(reply(batch.items[0], 200, #"{"result":"ok","project_id":"p","package":"dev.example.app"}"#))
    }

    func testMissingSettingsConfigurationMeansSetupHasNotRun() {
        XCTAssertEqual(PushRelaySettingsClient.configurationLoadFailure(JournalLeaseError.system(ENOENT)) as? PushRelaySettingsClientError,
            .notSetUp)
        for error: any Error in [JournalLeaseError.system(EACCES), JournalLeaseError.identityChanged, JournalLeaseError.system(EIO),
                                 AuthorityPresenceError.invalidConfiguration] {
            XCTAssertNil(PushRelaySettingsClient.configurationLoadFailure(error) as? PushRelaySettingsClientError)
        }
        XCTAssertEqual([PushRelayControlRequest.read, .set("https://secret.example.com"), .clear, .check].map(\.diagnosticName),
            ["read", "set", "clear", "check"])
    }

    func testSettingsDiagnosticsDistinguishConfigurationConnectionAndReplyFailures() {
        XCTAssertEqual(PushRelaySettingsDiagnostic.configurationFailure(JournalLeaseError.system(ENOENT)), .configurationMissing)
        XCTAssertEqual(PushRelaySettingsDiagnostic.configurationFailure(JournalLeaseError.system(EACCES)), .configurationAccessDenied)
        XCTAssertEqual(PushRelaySettingsDiagnostic.configurationFailure(JournalLeaseError.identityChanged), .configurationUntrusted)
        XCTAssertEqual(PushRelaySettingsDiagnostic.configurationFailure(JournalLeaseError.system(EIO)), .configurationReadFailed)
        XCTAssertEqual(PushRelaySettingsDiagnostic.configurationFailure(AuthorityPresenceError.invalidConfiguration), .configurationInvalid)
        XCTAssertEqual(PushRelaySettingsDiagnostic.transportFailure(CocoaError(.xpcConnectionInterrupted)), .connectionInterrupted)
        XCTAssertEqual(PushRelaySettingsDiagnostic.transportFailure(CocoaError(.xpcConnectionInvalid)), .connectionInvalidated)
        XCTAssertEqual(PushRelaySettingsDiagnostic.transportFailure(CocoaError(.xpcConnectionReplyInvalid)), .replyInvalid)
        let unrelated = NSError(domain: "untrusted diagnostic", code: CocoaError.xpcConnectionInvalid.rawValue)
        XCTAssertEqual(PushRelaySettingsDiagnostic.transportFailure(unrelated), .connectionFailed)
    }

    func testSettingsEndpointReportsTheStageOfEachFailedRequest() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start()
        defer { relay.close(); try? journal.close() }

        let verified = Mutex(false)
        let diagnostics = Mutex<[PushRelaySettingsDiagnostic]>([])
        let replies = Mutex<[Data?]>([])
        let endpoint = PushRelayControlEndpoint(relay: relay, verify: {
            guard verified.withLock({ $0 }) else { throw XPCPeerPolicyError.wrongPeer }
        }, reportFailure: { failure in diagnostics.withLock { $0.append(failure) } })
        let recordReply: @Sendable (Data?) -> Void = { reply in replies.withLock { $0.append(reply) } }
        let read = try PushRelayControlRequest.read.encode()

        endpoint.pushRelayControl(read, reply: recordReply)
        verified.withLock { $0 = true }
        endpoint.pushRelayControl(Data(), reply: recordReply)
        endpoint.pushRelayControl(read) { reply in
            recordReply(reply)
            endpoint.pushRelayControl(read, reply: recordReply)
        }
        try journal.close()
        endpoint.pushRelayControl(read, reply: recordReply)

        let results = replies.withLock { $0 }
        XCTAssertEqual(results.count, 5)
        let successes = results.compactMap { $0 }
        XCTAssertEqual(successes.count, 1)
        let successful = try XCTUnwrap(successes.first)
        XCTAssertEqual(try PushRelayControlReply.decode(successful).status, .notConfigured)
        XCTAssertEqual(diagnostics.withLock { $0 },
            [.authorityCallerRejected, .authorityRequestInvalid, .authorityBusy, .authorityControlFailed])
    }

    func testRelayIsCheckedBeforeAnyPhoneRegisters() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try offer(journal, phone: 5)
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [], "Nothing is sent without a relay URL")
        XCTAssertEqual(try relay.control(.read).status, .notConfigured)

        try relay.setEndpoint(endpoint)
        try relay.reconcile()
        let first = try relay.work()
        XCTAssertEqual(first.items.map(\.request.operation), [.info], "A new relay answers info before any phone registers")
        XCTAssertEqual(try relay.control(.read).status, .checking)
        try relay.result(reply(first.items[0], 200, #"{"result":"ok","project_id":"p","package":"dev.example.app"}"#))
        XCTAssertEqual(relay.status, .ready(projectID: "p", packageName: "dev.example.app"))
        let settings = try XCTUnwrap(relay.settings())
        XCTAssertEqual(settings.projectID, "p"); XCTAssertEqual(settings.packageName, "dev.example.app")

        try relay.reconcile()
        XCTAssertEqual(try relay.work().items.map(\.request.operation), [.register])
    }

    func testEveryRequestIsSignedOverTheRelayHostAndPath() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try relay.setEndpoint(endpoint)
        try relay.reconcile()
        let item = try XCTUnwrap(relay.work().items.first)
        XCTAssertEqual(item.request.publicKey, signer.publicKey)
        let signed = Data("remozio-push-relay-v1\nrelay.example.com\n/v1/info\n".utf8) + item.request.body
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: item.request.signature)
        XCTAssertTrue(signer.key.publicKey.isValidSignature(signature, for: signed))
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: item.request.body) as? [String: Any])
        XCTAssertEqual(body["ts"] as? Int, Int(clock.wall() / 1000))
    }

    func testRegistrationMovesForwardOnlyOnTheRelaysAnswers() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        try offer(journal, phone: 5)
        try relay.reconcile()
        let register = try XCTUnwrap(relay.work().items.first)
        XCTAssertEqual(register.request.operation, .register)
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: register.request.body) as? [String: Any])
        XCTAssertEqual(body["token"] as? String, "token-a")
        XCTAssertEqual(body["phone"] as? String, PushRelayBase64URL.encode(PushRelayJournal.handle(phoneID: id(5), enrollmentEpoch: id(9))))
        XCTAssertEqual(try relay.work().items, [], "A leased request is not handed out twice")

        try relay.result(reply(register, 200, #"{"result":"ok"}"#))
        XCTAssertEqual(try phones(journal).map(\.state), [.challenge])
        try relay.reconcile()
        let challenge = try XCTUnwrap(relay.work().items.first)
        XCTAssertEqual(challenge.request.operation, .challenge)
        try relay.result(reply(challenge, 200, #"{"result":"sent"}"#))
        XCTAssertEqual(try phones(journal).map(\.state), [.awaitingProof])
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [], "The phone must return the proof; the relay has nothing to do")
    }

    func testUnknownPhoneRegistersAgainAndWrongProjectForgetsTheToken() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        try offer(journal, phone: 5)
        try relay.reconcile()
        try relay.result(reply(XCTUnwrap(relay.work().items.first), 200, #"{"result":"ok"}"#))
        try relay.reconcile()
        try relay.result(reply(XCTUnwrap(relay.work().items.first), 200, #"{"result":"unknown_phone"}"#))
        XCTAssertEqual(try phones(journal).map(\.state), [.register])
        try relay.reconcile()
        try relay.result(reply(XCTUnwrap(relay.work().items.first), 200, #"{"result":"ok"}"#))
        try relay.reconcile()
        let challenge = try XCTUnwrap(relay.work().items.first)
        XCTAssertEqual(challenge.request.operation, .challenge)
        try relay.result(reply(challenge, 200, #"{"result":"wrong_project"}"#))
        XCTAssertEqual(try phones(journal), [], "The phone must offer a token from the relay's Firebase project")
    }

    func testFailuresBackOffAndReportTheRelayState() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try relay.setEndpoint(endpoint)
        try relay.reconcile()
        let info = try XCTUnwrap(relay.work().items.first)
        try relay.result(PushRelayWorkResult(workID: info.workID, status: 0, retryAfter: nil, body: Data()))
        XCTAssertEqual(relay.status, .unreachable)
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [], "A failed request waits before it is sent again")
        clock.advance(PushRelayRoot.failureBackoffMilliseconds)
        let again = try XCTUnwrap(relay.work().items.first)
        XCTAssertEqual(try requestID(again), try requestID(info), "Every attempt keeps the id, so the relay's dedupe catches a repeat")
        XCTAssertNotEqual(again.request.body, info.request.body, "Every attempt has a fresh time")
        try relay.result(reply(again, 503, "", retryAfter: "5"))
        clock.advance(4_000)
        XCTAssertEqual(try relay.work().items, [])
        clock.advance(1_000)
        let third = try XCTUnwrap(relay.work().items.first, "Retry-After sets the wait")
        try relay.result(reply(third, 504, ""))
        XCTAssertNotEqual(try relay.control(.read).status, .requestRefused, "A gateway timeout is retried, not refused")
        XCTAssertEqual(try relay.work().items, [])
        clock.advance(PushRelayRoot.failureBackoffMilliseconds)
        let fourth = try XCTUnwrap(relay.work().items.first, "A 504 backs off and is sent again")
        try relay.result(reply(fourth, 522, "<html>", retryAfter: "2"))
        XCTAssertNotEqual(try relay.control(.read).status, .requestRefused, "A Cloudflare 52x is retried, not refused")
        clock.advance(2_000)
        let fifth = try XCTUnwrap(relay.work().items.first, "A 522 backs off and is sent again")

        try relay.result(reply(fifth, 403, #"{"error":"mac_not_allowed"}"#))
        XCTAssertEqual(try relay.control(.read).status, .macNotAllowed)
        clock.advance(3_600_000)
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [], "A refusal waits for the owner")
        XCTAssertEqual(try relay.control(.check).status, .checking)
        let checked = try XCTUnwrap(relay.work().items.first, "Check sends it again")
        try relay.result(reply(checked, 400, #"{"error":"bad_request"}"#))
        XCTAssertEqual(try relay.control(.read).status, .requestRefused)
        clock.advance(3_600_000)
        XCTAssertEqual(try relay.work().items, [])
    }

    func testRemovalAndReplacementAskTheRelayToForgetTheOldHandle() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        try offer(journal, phone: 5)
        try offer(journal, phone: 5, enrollment: 10, token: "token-b")
        let snapshot = try journal.withRequests { try $0.pushRelaySnapshot() }
        XCTAssertEqual(snapshot.revocations, [PushRelayJournal.handle(phoneID: id(5), enrollmentEpoch: id(9))])
        XCTAssertEqual(snapshot.phones.map(\.enrollmentEpoch), [id(10)])
        try journal.withRequests { try $0.updatePushRelay { try $0.remove(phoneID: id(5)) } }
        XCTAssertEqual(try phones(journal), [])
        try relay.reconcile()
        let batch = try relay.work()
        XCTAssertEqual(batch.items.map(\.request.operation), [.revoke, .revoke])
        for item in batch.items { try relay.result(reply(item, 200, #"{"result":"ok"}"#)) }
        XCTAssertEqual(try journal.withRequests { try $0.pushRelaySnapshot().revocations }, [])
    }

    func testANewRelayRegistersEveryPhoneAgain() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        try offer(journal, phone: 5)
        try relay.reconcile()
        try relay.result(reply(XCTUnwrap(relay.work().items.first), 200, #"{"result":"ok"}"#))
        XCTAssertEqual(try relay.control(.set("https://other.example.com")).endpoint, "https://other.example.com")
        let snapshot = try journal.withRequests { try $0.pushRelaySnapshot() }
        XCTAssertEqual(snapshot.phones.map(\.state), [.register])
        XCTAssertNil(snapshot.settings?.projectID, "The new relay must answer info first")
        XCTAssertEqual(try relay.control(.set("http://other.example.com")).status, .invalidURL)
        XCTAssertEqual(try relay.control(.read).endpoint, "https://other.example.com", "A refused URL changes nothing")
        XCTAssertEqual(try relay.control(.clear).status, .notConfigured)
    }

    func testAnOpenRequestWakesTheActivePhoneOnce() throws {
        let journal = try journal(enrolled: true), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        try offer(journal, phone: 5)
        let stored = try candidate(phone: 5)
        try journal.withRequests { owner in
            try owner.updatePushRelay { _ = try $0.advance(phoneID: id(5), candidate: stored, from: .register, to: .active) }
        }
        _ = try openRequest(journal)
        try relay.reconcile()
        let wake = try XCTUnwrap(relay.work().items.first)
        XCTAssertEqual(wake.request.operation, .wake)
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: wake.request.body) as? [String: Any])
        XCTAssertEqual(body["phone"] as? String, PushRelayBase64URL.encode(PushRelayJournal.handle(phoneID: id(5), enrollmentEpoch: id(9))))
        XCTAssertEqual(body["enrollment"] as? String, PushRelayBase64URL.encode(id(33, 32)))
        XCTAssertEqual(body["ttl"] as? Int, 30)
        try relay.result(reply(wake, 200, #"{"result":"sent"}"#))
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [], "One request wakes the phone once")
    }

    /// A relay with one active phone.
    private func activeRelay(router: Router = Router()) throws -> (AuthorityJournal, PushRelayRoot) {
        let journal = try journal(enrolled: true), relay = relay(journal, router: router)
        try relay.start(); try ready(journal, relay)
        try offer(journal, phone: 5)
        let stored = try candidate(phone: 5)
        try journal.withRequests { owner in
            try owner.updatePushRelay { _ = try $0.advance(phoneID: id(5), candidate: stored, from: .register, to: .active) }
        }
        return (journal, relay)
    }
    private func cancel(_ journal: AuthorityJournal, _ request: Data, _ reason: PendingRequestRetirement = .cancelled) throws {
        _ = try journal.withRequests { [clock] in
            try $0.retirePending(requestID: request, reason: reason, now: clock.now(), receiptTimeMs: nil)
        }
    }
    private func wakes(_ relay: PushRelayRoot) throws -> [PushRelayWorkItem] {
        try relay.reconcile()
        let items = try relay.work().items
        XCTAssertTrue(items.allSatisfy { $0.request.operation == .wake })
        return items
    }
    private let sent = #"{"result":"sent"}"#

    func testACancelledRequestWakesItsPhoneOnceMoreForTheTimeThatIsLeft() throws {
        let (journal, relay) = try activeRelay(); defer { relay.close() }
        let request = try openRequest(journal)
        let first = try XCTUnwrap(wakes(relay).first)
        try relay.result(reply(first, 200, sent))
        clock.advance(10_000)
        try cancel(journal, request)
        let second = try wakes(relay)
        XCTAssertEqual(second.count, 1)
        func body(_ item: PushRelayWorkItem) throws -> [String: Any] {
            try XCTUnwrap(JSONSerialization.jsonObject(with: item.request.body) as? [String: Any])
        }
        let (old, new) = (try body(first), try body(second[0]))
        XCTAssertEqual(new["phone"] as? String, old["phone"] as? String)
        XCTAssertNotEqual(new["wake"] as? String, old["wake"] as? String, "The phone drops a wake that it already saw")
        XCTAssertEqual(new["ttl"] as? Int, 20)
        XCTAssertEqual(new.keys.sorted(), old.keys.sorted(), "The wake does not say why it was sent")
        try relay.result(reply(second[0], 200, sent))
        XCTAssertTrue(try wakes(relay).isEmpty)
    }

    func testACancelledRequestSendsNothingWhenItsWakeNeverLeftTheMac() throws {
        let (journal, relay) = try activeRelay(); defer { relay.close() }
        let request = try openRequest(journal)
        try relay.reconcile()
        try cancel(journal, request)
        XCTAssertTrue(try wakes(relay).isEmpty)
        let failed = try openRequest(journal)
        try relay.result(PushRelayWorkResult(workID: XCTUnwrap(wakes(relay).first).workID, status: 0, retryAfter: nil, body: Data()))
        try cancel(journal, failed)
        XCTAssertEqual(try wakes(relay).count, 1, "Without an answer, the relay may still have sent the wake")
    }

    func testAnEndedRequestIsNotForgottenWithTheWakeThatWouldHaveCoveredIt() throws {
        let (journal, relay) = try activeRelay(); defer { relay.close() }
        let shown = try openRequest(journal)
        try relay.result(reply(XCTUnwrap(wakes(relay).first), 200, sent))
        let next = try openRequest(journal)
        try relay.reconcile()
        try cancel(journal, shown)
        try relay.reconcile()
        try cancel(journal, next)
        let recall = try wakes(relay)
        XCTAssertEqual(recall.count, 1)
        try relay.result(reply(recall[0], 200, sent))
        XCTAssertTrue(try wakes(relay).isEmpty)
    }

    func testARepeatedWakeDoesNotCoverAnEndAfterItsFirstAttempt() throws {
        let (journal, relay) = try activeRelay(); defer { relay.close() }
        let shown = try openRequest(journal)
        try relay.result(reply(XCTUnwrap(wakes(relay).first), 200, sent))
        _ = try openRequest(journal)
        let next = try XCTUnwrap(wakes(relay).first)
        try relay.result(PushRelayWorkResult(workID: next.workID, status: 0, retryAfter: nil, body: Data()))
        try cancel(journal, shown)
        let recall = try wakes(relay)
        XCTAssertEqual(recall.count, 1)
        XCTAssertNotEqual(recall[0].workID, next.workID, "The relay can answer the repeat without a new push")
    }

    func testAWakeThatLeftBeforeTheEndDoesNotCoverIt() throws {
        let (journal, relay) = try activeRelay(); defer { relay.close() }
        let shown = try openRequest(journal)
        try relay.result(reply(XCTUnwrap(wakes(relay).first), 200, sent))
        _ = try openRequest(journal)
        let next = try XCTUnwrap(wakes(relay).first)
        try cancel(journal, shown)
        let recall = try wakes(relay)
        XCTAssertEqual(recall.count, 1)
        try relay.result(reply(next, 200, sent))
        try relay.result(reply(recall[0], 200, sent))
        XCTAssertTrue(try wakes(relay).isEmpty)
    }

    func testACancellationWhileTheWakeIsOnItsWayStillReachesThePhone() throws {
        let (journal, relay) = try activeRelay(); defer { relay.close() }
        let request = try openRequest(journal)
        let first = try XCTUnwrap(wakes(relay).first)
        try cancel(journal, request)
        XCTAssertEqual(try wakes(relay).count, 1)
        try relay.result(reply(first, 200, sent))
        XCTAssertTrue(try wakes(relay).isEmpty, "The late answer changes nothing")
    }

    func testOneWakeCoversEveryEndedRequestAndANewOne() throws {
        let (journal, relay) = try activeRelay(); defer { relay.close() }
        let requests = [try openRequest(journal), try openRequest(journal)]
        for item in try wakes(relay) { try relay.result(reply(item, 200, sent)) }
        for request in requests { try cancel(journal, request) }
        let recall = try wakes(relay)
        XCTAssertEqual(recall.count, 1)
        try relay.result(reply(recall[0], 200, sent))

        let old = try openRequest(journal)
        try relay.result(reply(XCTUnwrap(wakes(relay).first), 200, sent))
        try cancel(journal, old)
        _ = try openRequest(journal)
        XCTAssertEqual(try wakes(relay).count, 1, "The wake for the new request already makes the phone fetch the open requests")
    }

    func testAnExpiredRequestNeedsNoSecondWake() throws {
        let (journal, relay) = try activeRelay(); defer { relay.close() }
        _ = try openRequest(journal)
        try relay.result(reply(XCTUnwrap(wakes(relay).first), 200, sent))
        clock.advance(30_001)
        XCTAssertTrue(try wakes(relay).isEmpty)
    }

    func testARequestCancelledAfterTheOwnerReturnedToTheMacStillLeavesThePhone() throws {
        let router = Router(), (journal, relay) = try activeRelay(router: router); defer { relay.close() }
        let request = try openRequest(journal)
        try relay.result(reply(XCTUnwrap(wakes(relay).first), 200, sent))
        router.state.withLock { $0.destination = .localMac }
        XCTAssertTrue(try wakes(relay).isEmpty)
        try cancel(journal, request)
        XCTAssertEqual(try wakes(relay).count, 1)
    }

    /// The terminal of a request that stays on the Mac says to select "My phones". That must bring the waiting request to the phone.
    func testARequestThatStayedOnTheMacReachesThePhoneAfterMyPhonesIsSelected() throws {
        let router = Router(), (journal, relay) = try activeRelay(router: router); defer { relay.close() }
        router.state.withLock { $0.destination = .localMac }
        _ = try openRequest(journal)
        XCTAssertTrue(try wakes(relay).isEmpty)
        router.state.withLock { $0.destination = .phones }
        XCTAssertEqual(try wakes(relay).count, 1)
    }

    /// Returns the push lifetime of the first attempt and of an attempt after `delay` milliseconds without a result.
    private func wakeLifetimes(request lifetime: UInt64, delay: UInt64) throws -> [Int?] {
        let journal = try journal(enrolled: true), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        try offer(journal, phone: 5)
        let stored = try candidate(phone: 5)
        try journal.withRequests { owner in
            try owner.updatePushRelay { _ = try $0.advance(phoneID: id(5), candidate: stored, from: .register, to: .active) }
        }
        _ = try openRequest(journal, lifetime: lifetime)
        try relay.reconcile()
        func next() throws -> Int? {
            let body = try XCTUnwrap(relay.work().items.first).request.body
            return try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])["ttl"] as? Int
        }
        let first = try next()
        clock.advance(delay)
        return [first, try next()]
    }

    func testAPushLivesAsLongAsItsRequestUpToFiveMinutes() throws {
        let approval = AuthorityCommandStartupConfiguration.defaultApprovalLifetimeMilliseconds
        XCTAssertEqual(try wakeLifetimes(request: approval, delay: 100_000), [300, 200], "A later attempt must not outlive the request")
    }

    func testALongerRequestStaysWithinTheRelayLimit() throws {
        XCTAssertEqual(try wakeLifetimes(request: 400_000, delay: 200_000), [300, 200])
    }

    func testAnIdleTurnReadsTheJournalOnceAndRoutesOnceWithAndWithoutARelay() throws {
        let journal = try journal(enrolled: true), router = Router(), relay = relay(journal, router: router)
        try relay.start(); defer { relay.close() }
        XCTAssertEqual(try reads(journal) { try relay.reconcile() }, 1)
        XCTAssertEqual(router.takeModes(), [.automatic])
        try ready(journal, relay)
        _ = router.takeModes()
        XCTAssertEqual(try reads(journal) { try relay.reconcile() }, 1)
        XCTAssertEqual(router.takeModes(), [.automatic])

        _ = try journal.withRequests { [clock] in
            try $0.setLocalRoutingMode(.away, expectedRevision: 0, now: clock.now(), receiptTimeMs: nil)
        }
        try relay.reconcile()
        XCTAssertEqual(router.takeModes(), [.away], "The next turn uses the changed mode")
    }

    func testWorkReadsTheSettingsOnlyWhenARequestIsDue() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        XCTAssertEqual(try reads(journal) { XCTAssertEqual(try relay.work().items, []) }, 0)
        try relay.setEndpoint(endpoint)
        try relay.reconcile()
        XCTAssertEqual(try reads(journal) { XCTAssertEqual(try relay.work().items.count, 1) }, 1)
        XCTAssertEqual(try reads(journal) { XCTAssertEqual(try relay.work().items, []) }, 0, "A leased request is not due")
        clock.advance(PushRelayRoot.leaseMilliseconds)
        XCTAssertEqual(try reads(journal) { XCTAssertEqual(try relay.work().items.count, 1) }, 1)
    }

    func testAFailedSettingsReadLeavesDueRequestsWithoutALease() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try relay.setEndpoint(endpoint)
        try relay.reconcile()
        // The journal refuses a read from inside a request operation, and stays usable.
        try journal.withRequests { _ in
            XCTAssertThrowsError(try relay.work()) { XCTAssertEqual($0 as? JournalDatabaseError, .transactionActive) }
        }
        XCTAssertEqual(try relay.work().items.map(\.request.operation), [.info])
    }

    func testAnExpiredWakeIsDroppedWithoutASettingsRead() throws {
        let journal = try journal(enrolled: true), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        try offer(journal, phone: 5)
        let stored = try candidate(phone: 5)
        try journal.withRequests { owner in
            try owner.updatePushRelay { _ = try $0.advance(phoneID: id(5), candidate: stored, from: .register, to: .active) }
        }
        _ = try openRequest(journal)
        try relay.reconcile()
        clock.advance(30_000)
        XCTAssertEqual(try reads(journal) { XCTAssertEqual(try relay.work().items, []) }, 0)
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [], "The turn after an expiry finds a consistent queue")
    }

    func testAFailedRoutingReadLeavesTheQueueForTheNextTurn() throws {
        let journal = try journal(), router = Router(), relay = relay(journal, router: router)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        try offer(journal, phone: 5)
        router.state.withLock { $0.failing = true }
        XCTAssertThrowsError(try relay.reconcile())
        XCTAssertEqual(try relay.work().items, [], "A turn without a routing decision queues nothing")
        router.state.withLock { $0.failing = false }
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items.map(\.request.operation), [.register])
    }

    func testATurnReadsTheClockInsideTheRequestOperation() throws {
        let journal = try journal(), refused = Mutex<[Bool]>([])
        // A clock read outside the operation can be older than the time another request operation already used.
        let relay = relay(journal, onClock: {
            let inside = (try? journal.withRequests { _ in () }) == nil
            refused.withLock { $0.append(inside) }
        })
        try relay.start(); defer { relay.close() }
        try relay.reconcile()
        XCTAssertEqual(refused.withLock { $0 }, [true])
    }

    func testATurnWithoutARelayStillHandlesWithdrawals() throws {
        let journal = try journal(enrolled: true), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        let request = try openRequest(journal)
        try relay.reconcile()
        func withdrawals() throws -> Int {
            try journal.withRequests { [clock] in
                try $0.reconcileWakePublications(routing: PresenceRouting(destination: .phones, reason: .manualAway, detectionLimited: false),
                    now: clock.now(), receiptTimeMs: nil).withdrawals.count
            }
        }
        _ = try journal.withRequests { [clock] in
            try $0.retirePending(requestID: request, reason: .cancelled, now: clock.now(), receiptTimeMs: nil)
        }
        XCTAssertEqual(try withdrawals(), 1)
        try relay.reconcile()
        XCTAssertEqual(try withdrawals(), 0)
        XCTAssertEqual(relay.status, .notConfigured)
    }

    func testATurnNeedsItsPublicationSessionAndAnOpenJournal() throws {
        let journal = try journal(), router = Router(), relay = relay(journal, router: router)
        XCTAssertThrowsError(try relay.reconcile(), "The publication session has not started")
        try relay.start()
        try relay.reconcile()
        XCTAssertEqual(router.takeModes().count, 1)
        try journal.close()
        XCTAssertThrowsError(try relay.reconcile())
        XCTAssertEqual(router.takeModes(), [])
        relay.close()
        XCTAssertThrowsError(try relay.reconcile()) { XCTAssertEqual($0 as? AuthorityWakeError, .closed) }
    }

    func testRelayRegistrationsSurviveAJournalReopenWithoutChangingTrust() throws {
        let journal = try journal(enrolled: true), relay = relay(journal)
        try relay.start()
        try ready(journal, relay)
        try offer(journal, phone: 5)
        try relay.reconcile()
        let register = try XCTUnwrap(relay.work().items.first)
        try relay.result(reply(register, 200, #"{"result":"ok"}"#))
        try offer(journal, phone: 6, token: "token-b")
        let stored = try candidate(phone: 6)
        try journal.withRequests { owner in
            try owner.updatePushRelay { _ = try $0.advance(phoneID: id(6), candidate: stored, from: .register, to: .active) }
        }
        let before = try phones(journal)
        XCTAssertEqual(before.map(\.state), [.challenge, .active], "One pending challenge and one committed registration")
        let settings = try journal.withRequests { try $0.pushRelaySnapshot().settings }
        let trust = try journal.read { try $0.approvalTrustSnapshot().revision }
        relay.close(); try journal.close()

        let reopened = try database(initialize: false)
        defer { try? reopened.close() }
        XCTAssertEqual(try reopened.read { try $0.withPushRelay { try $0?.phones() } } ?? [], before)
        XCTAssertEqual(try reopened.read { try $0.withPushRelay { try $0?.settings() } }, settings)
        XCTAssertEqual(try reopened.read { try $0.approvalTrustSnapshot().revision }, trust,
            "Reopening the journal must not change the approval trust revision")
    }

    func testAMacHasAtMostSixteenPhones() throws {
        let journal = try journal()
        for phone in 1...16 { try offer(journal, phone: UInt8(phone)) }
        XCTAssertThrowsError(try offer(journal, phone: 17)) { XCTAssertEqual($0 as? PushRelayJournalError, .phoneLimit) }
        try offer(journal, phone: 16, token: "token-new")
    }

    func testWorkAndResultsRoundTripOnTheRootTransportConnection() throws {
        let request = try PushRelaySignedRequest(endpoint: endpoint, operation: .wake, body: Data("{}".utf8),
            publicKey: signer.publicKey, signature: Data(count: 64))
        let batch = PushRelayWorkBatch(items: [PushRelayWorkItem(workID: UUID(), request: request)])
        XCTAssertEqual(try PushRelayWorkBatch.decode(batch.encode()), batch)
        let result = try PushRelayWorkResult(workID: UUID(), status: 429, retryAfter: "30", body: Data("x".utf8))
        XCTAssertEqual(try PushRelayWorkResult.decode(result.encode()), result)
        XCTAssertThrowsError(try PushRelayWorkResult(workID: UUID(), status: 700, retryAfter: nil, body: Data()))
        XCTAssertThrowsError(try PushRelayWorkResult(workID: UUID(), status: 200, retryAfter: "soon", body: Data()))
        XCTAssertThrowsError(try PushRelayWorkResult(workID: UUID(), status: 200, retryAfter: nil, body: Data(count: 4097)))
        XCTAssertThrowsError(try PushRelayWorkBatch.decode(Data([0xa0])))
    }

    func testPhonesMayConnectOnlyThroughARelayThatAllowsIt() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        func answer(_ state: String) throws {
            relay.check(); try relay.reconcile()
            let info = try XCTUnwrap(relay.work().items.first)
            try relay.result(reply(info, 200, #"{"result":"ok","project_id":"p","package":"dev.example.app"\#(state)}"#))
        }
        try relay.setEndpoint(endpoint)
        XCTAssertNil(try relay.phoneRelayUpgrade(connection: nil), "The relay did not answer yet")
        for state in ["", #","relay":"needs_access""#] {
            try answer(state)
            XCTAssertNil(try relay.work().phoneRelay)
            XCTAssertNil(try relay.phoneRelayUpgrade(connection: nil))
        }

        try answer(#","relay":"ready""#)
        XCTAssertEqual(try PushRelayWorkBatch.decode(relay.work().encode()).phoneRelay, endpoint)
        let control = try XCTUnwrap(relay.phoneRelayUpgrade(connection: nil)).urlRequest
        let phone = try XCTUnwrap(relay.phoneRelayUpgrade(connection: id(7))).urlRequest
        XCTAssertEqual(try signedFields(control, path: "/v1/relay/mac").keys.sorted(), ["id", "ts"])
        let fields = try signedFields(phone, path: "/v1/relay/mac-connection")
        XCTAssertEqual(fields["connection"] as? String, PushRelayBase64URL.encode(id(7)))
        XCTAssertEqual(fields["ts"] as? Int, Int(clock.wall() / 1000))
        XCTAssertThrowsError(try relay.phoneRelayUpgrade(connection: id(7, 15)))

        relay.check(); try relay.reconcile()
        let late = try XCTUnwrap(relay.work().items.first)
        try relay.setEndpoint(PushRelayEndpoint("https://other.example.com"))
        XCTAssertNil(try relay.phoneRelayUpgrade(connection: nil), "A new address must answer first")
        try relay.result(reply(late, 200, #"{"result":"ok","project_id":"p","package":"dev.example.app","relay":"ready"}"#))
        XCTAssertNil(try relay.phoneRelayUpgrade(connection: nil), "An answer of the old address changes nothing")
    }
    func testARestartedMacAsksUntilTheRelayAnswers() throws {
        let journal = try journal(), first = relay(journal)
        try first.start(); try ready(journal, first); first.close()

        let relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try relay.reconcile()
        let offline = try XCTUnwrap(relay.work().items.first)
        try relay.reconcile()
        try relay.result(reply(offline, 0, ""))
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [])
        clock.advance(PushRelayRoot.failureBackoffMilliseconds)
        let info = try XCTUnwrap(relay.work().items.first, "The Mac started before its network")
        XCTAssertEqual(info.request.operation, .info)

        try relay.reconcile()
        try relay.result(reply(info, 200, #"{"result":"ok","project_id":"p","package":"dev.example.app","relay":"ready"}"#))
        XCTAssertEqual(try relay.work().phoneRelay, endpoint, "The answer came after the next turn")
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [], "One answer is enough")
    }
    private func save(_ relay: PushRelayRoot, secret: String = "secret-one", endpoint: String = "https://relay.example.com") throws -> PushRelayControlReply {
        try relay.control(PushRelayControlRequest.decode(PushRelayControlRequest.setAccess(
            PushRelayAccessToken(clientID: "id.access", clientSecret: secret), endpoint: endpoint).encode()))
    }
    private func secret(_ request: URLRequest?) -> String? {
        guard request?.value(forHTTPHeaderField: "CF-Access-Client-Id") == "id.access" else { return nil }
        return request?.value(forHTTPHeaderField: "CF-Access-Client-Secret")
    }
    private func info(_ relay: PushRelayRoot, line: UInt = #line) throws -> PushRelayWorkItem {
        try relay.reconcile()
        let items = try PushRelayWorkBatch.decode(relay.work().encode()).items
        XCTAssertEqual(items.map(\.request.operation), [.info], line: line)
        return try XCTUnwrap(items.first, line: line)
    }
    private let accessPage = "<!DOCTYPE html><title>Forbidden</title>"
    private func infoBody(_ state: String) -> String { #"{"result":"ok","project_id":"p","package":"dev.example.app","relay":"\#(state)"}"# }

    func testTheAccessTokenGoesWithEveryRequestAndOnlyToItsOwnRelay() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        XCTAssertThrowsError(try save(relay), "A token needs a relay")
        try relay.setEndpoint(endpoint)
        XCTAssertEqual(try save(relay).hasAccessToken, true)
        let first = try info(relay)
        XCTAssertEqual(secret(first.request.urlRequest(timeoutSeconds: 1)), "secret-one")
        XCTAssertNil(first.request.body.range(of: Data("secret-one".utf8)), "The signed body stays as the protocol defines it")
        try relay.result(reply(first, 200, infoBody("ready")))
        for connection in [nil, id(7)] {
            let upgrade = try XCTUnwrap(relay.phoneRelayUpgrade(connection: connection))
            XCTAssertEqual(try secret(PhoneRelayUpgrade.decode(upgrade.encode()).urlRequest), "secret-one")
        }
        try relay.setEndpoint(endpoint)
        XCTAssertEqual(try relay.control(.read).hasAccessToken, true, "Saving the same address keeps the token")

        try relay.setEndpoint(PushRelayEndpoint("https://other.example.com"))
        XCTAssertEqual(try relay.control(.read).hasAccessToken, false)
        XCTAssertNil(try secret(info(relay).request.urlRequest(timeoutSeconds: 1)))
        try relay.setEndpoint(endpoint)
        XCTAssertNil(try secret(info(relay).request.urlRequest(timeoutSeconds: 1)), "The old address does not get it back")
    }

    func testATokenForAnotherAddressThanTheOneOnScreenIsNotSaved() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try relay.setEndpoint(PushRelayEndpoint("https://other.example.com"))
        let answer = try save(relay)
        XCTAssertEqual(answer.endpoint, "https://other.example.com", "The screen shows the current address")
        XCTAssertFalse(answer.hasAccessToken)
        XCTAssertNil(try secret(info(relay).request.urlRequest(timeoutSeconds: 1)))
    }

    func testAnAccessRefusalIsRepeatedUntilTheRelayAnswers() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try relay.setEndpoint(endpoint)
        _ = try save(relay)
        try relay.result(reply(info(relay), 403, accessPage))
        XCTAssertEqual(try relay.control(.read).status, .accessRefused, "It is not the relay that refuses this Mac")
        for seconds in stride(from: 10, through: 120, by: 10) {
            clock.advance(9_000); try relay.reconcile()
            XCTAssertEqual(try relay.work().items, [])
            clock.advance(1_000)
            try relay.result(reply(info(relay), 200, infoBody("needs_access")))
            XCTAssertEqual(try relay.control(.read).allowsPhones, false, "\(seconds)")
        }
        clock.advance(599_000); try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [], "After two minutes it asks rarely")
        clock.advance(1_000)
        try relay.result(reply(info(relay), 200, infoBody("ready")))
        let ready = try PushRelayControlReply.decode(relay.control(.read).encode())
        XCTAssertEqual(ready.status, .ready); XCTAssertTrue(ready.allowsPhones); XCTAssertTrue(ready.hasAccessToken)
        clock.advance(3_600_000); try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [])
    }

    func testARemovalThatAccessRefusedGoesOutAfterANewToken() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        _ = try save(relay)
        try relay.result(reply(info(relay), 200, infoBody("ready")))
        try offer(journal, phone: 5)
        try journal.withRequests { try $0.updatePushRelay { try $0.remove(phoneID: id(5)) } }
        try relay.reconcile()
        let revoke = try XCTUnwrap(relay.work().items.first)
        XCTAssertEqual(revoke.request.operation, .revoke)
        try relay.result(reply(revoke, 403, accessPage))
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [])
        XCTAssertEqual(relay.status, .accessRefused)

        _ = try save(relay, secret: "secret-two")
        try relay.reconcile()
        let again = try relay.work().items
        XCTAssertEqual(Set(again.map(\.request.operation)), [.info, .revoke])
        XCTAssertEqual(again.map { secret($0.request.urlRequest(timeoutSeconds: 1)) }, ["secret-two", "secret-two"])
    }

    func testARemovalThatAccessRefusedGoesOutWhenAccessWorksAgain() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try ready(journal, relay)
        _ = try save(relay)
        try relay.result(reply(info(relay), 200, infoBody("ready")))
        try offer(journal, phone: 5)
        try journal.withRequests { try $0.updatePushRelay { try $0.remove(phoneID: id(5)) } }
        try relay.reconcile()
        try relay.result(reply(XCTUnwrap(relay.work().items.first), 403, accessPage))
        clock.advance(PushRelayRoot.accessRetryMilliseconds)
        try relay.result(reply(info(relay), 200, infoBody("ready")))
        XCTAssertEqual(try relay.work().items.map(\.request.operation), [.revoke])
    }

    func testAControlConnectionThatDoesNotStayOpenAsksTheRelayAgain() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start(); defer { relay.close() }
        try relay.setEndpoint(endpoint)
        _ = try save(relay)
        try relay.result(reply(info(relay), 200, infoBody("ready")))
        _ = try relay.phoneRelayUpgrade(connection: nil)
        _ = try relay.phoneRelayUpgrade(connection: id(7))
        try relay.reconcile()
        XCTAssertEqual(try relay.work().items, [], "The first control connection says nothing yet")
        _ = try relay.phoneRelayUpgrade(connection: nil)
        try relay.result(reply(info(relay), 403, accessPage))
        XCTAssertEqual(try relay.control(.read).status, .accessRefused, "Without a push, only this shows that phones cannot connect")
    }

    func testAMacThatUsesPushAlreadyCanSaveATokenAndRemoveItCompletely() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start()
        try ready(journal, relay); try offer(journal, phone: 5)
        relay.close(); try journal.close()
        let old = try database(initialize: false)
        XCTAssertNil(try old.read { try $0.withPushRelay { try $0?.settings() } }?.access, "A journal with today's three tables opens")
        func save(_ secret: String?) throws {
            try old.write { try $0.updatePushRelay { try $0.setAccess(secret.map { try .init(clientID: "id.access", clientSecret: $0) }) } }
        }
        try save("KNOWN-SECRET-1"); try old.close()
        let file = fixture.root.appendingPathComponent("store/journal.sqlite")
        XCTAssertNotNil(try Data(contentsOf: file).range(of: Data("KNOWN-SECRET-1".utf8)))
        let reopened = try database(initialize: false)
        defer { try? reopened.close() }
        XCTAssertEqual(try reopened.read { try $0.withPushRelay { try $0?.settings() } }?.access,
            try PushRelayAccessToken(clientID: "id.access", clientSecret: "KNOWN-SECRET-1"))
        for (secret, gone) in [("KNOWN-SECRET-2" as String?, "KNOWN-SECRET-1"), (nil, "KNOWN-SECRET-2")] {
            try reopened.write { try $0.updatePushRelay { try $0.setAccess(secret.map { try .init(clientID: "id.access", clientSecret: $0) }) } }
            XCTAssertNil(try Data(contentsOf: file).range(of: Data(gone.utf8)), "The old value does not stay in the file")
        }
        XCTAssertEqual(try reopened.read { try $0.withPushRelay { try $0?.phones() } }?.count, 1)
    }

    // MARK: Relay access of phones

    private func allow(_ journal: AuthorityJournal, phone: UInt8, enrollment: UInt8 = 9, hash: UInt8) throws -> PhoneRelayRoute.State {
        try journal.withRequests { try $0.updatePushRelay {
            try $0.allow(phoneID: id(phone), enrollmentEpoch: id(enrollment), secretHash: id(hash, 32))
        } }
    }
    private func relayPhones(_ journal: AuthorityJournal) throws -> [RelayPhone] {
        try journal.withRequests { try $0.pushRelaySnapshot().relayPhones }
    }
    private func revocations(_ journal: AuthorityJournal) throws -> [Data] { try journal.withRequests { try $0.pushRelaySnapshot().revocations } }
    /// A relay that lets phones connect, with an Access token.
    private func phoneRelay(_ journal: AuthorityJournal) throws -> PushRelayRoot {
        let relay = relay(journal)
        try relay.start()
        try relay.setEndpoint(endpoint)
        _ = try save(relay)
        try relay.result(reply(info(relay), 200, infoBody("ready")))
        return relay
    }
    private func nextWork(_ relay: PushRelayRoot) throws -> [PushRelayWorkItem] {
        try relay.reconcile()
        return try PushRelayWorkBatch.decode(relay.work().encode()).items
    }
    private func body(_ item: PushRelayWorkItem) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: item.request.body) as? [String: Any])
    }

    func testAPhoneSecretIsReadyOnlyAfterTheRelayAcceptedIt() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        XCTAssertEqual(try allow(journal, phone: 5, hash: 40), .waiting)
        let item = try XCTUnwrap(nextWork(relay).first)
        XCTAssertEqual(item.request.operation.path, "/v1/relay-allow")
        XCTAssertEqual(try body(item)["phone"] as? String, PushRelayBase64URL.encode(PushRelayJournal.handle(phoneID: id(5), enrollmentEpoch: id(9))))
        XCTAssertEqual(try body(item)["secret_hash"] as? String, PushRelayBase64URL.encode(id(40, 32)))
        try relay.result(reply(item, 200, #"{"result":"ok"}"#))
        XCTAssertEqual(try allow(journal, phone: 5, hash: 40), .ready, "The same secret again keeps its state")
        clock.advance(120_000)
        XCTAssertEqual(try nextWork(relay), [], "One answer is enough")
    }

    func testALateAnswerSaysNothingAboutANewerSecret() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        _ = try allow(journal, phone: 5, hash: 40)
        let old = try XCTUnwrap(nextWork(relay).first)
        XCTAssertEqual(try allow(journal, phone: 5, hash: 41), .waiting)
        try relay.result(reply(old, 200, #"{"result":"ok"}"#))
        XCTAssertEqual(try relayPhones(journal).map(\.state), [.waiting])
        XCTAssertEqual(try nextWork(relay), [], "A phone that changes its secret all the time does not flood the relay")
        XCTAssertEqual(try allow(journal, phone: 5, hash: 42), .waiting)
        clock.advance(PushRelayRoot.allowIntervalMilliseconds)
        let items = try nextWork(relay)
        XCTAssertEqual(try items.map { try body($0)["secret_hash"] as? String }, [PushRelayBase64URL.encode(id(42, 32))], "Only the newest secret goes out")
        try relay.result(reply(items[0], 200, #"{"result":"ok"}"#))
        XCTAssertEqual(try relayPhones(journal).map(\.state), [.ready])
    }

    func testAFullRelayIsAskedAgainLater() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        _ = try allow(journal, phone: 5, hash: 40)
        try relay.result(reply(XCTUnwrap(nextWork(relay).first), 409, #"{"result":"phone_limit"}"#))
        XCTAssertEqual(try allow(journal, phone: 5, hash: 40), .full)
        XCTAssertEqual(try nextWork(relay), [])
        clock.advance(PushRelayRoot.failureBackoffMilliseconds)
        try relay.result(reply(XCTUnwrap(nextWork(relay).first), 200, #"{"result":"ok"}"#))
        XCTAssertEqual(try allow(journal, phone: 5, hash: 40), .ready)
    }

    func testOnlyAnAttemptWithoutAnAnswerRepeatsItsRequestID() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        try offer(journal, phone: 5); _ = try allow(journal, phone: 5, hash: 40)
        func ids() throws -> [String: String] {
            clock.advance(PushRelayRoot.failureBackoffMilliseconds)
            return try Dictionary(uniqueKeysWithValues: nextWork(relay).map { ($0.request.operation.path, try requestID($0)) })
        }
        func answer(_ status: Int, _ json: String) throws {
            clock.advance(PushRelayRoot.failureBackoffMilliseconds)
            for item in try nextWork(relay) { try relay.result(reply(item, status, json)) }
        }
        let first = try ids()
        XCTAssertEqual(first.count, 2)
        try answer(503, "{}")
        XCTAssertEqual(try ids(), first, "The relay may have done it already")
        try answer(409, #"{"result":"phone_limit"}"#)
        let next = try ids()
        XCTAssertEqual(next.count, 2)
        for (path, id) in next { XCTAssertNotEqual(id, first[path], "The relay would repeat its old answer: \(path)") }
    }

    func testThisMacKeepsSecretsOfSixteenPhones() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        for phone in UInt8(100)..<116 { XCTAssertEqual(try allow(journal, phone: phone, hash: 40), .waiting) }
        XCTAssertEqual(try allow(journal, phone: 116, hash: 40), .full)
        XCTAssertEqual(try relayPhones(journal).count, 16)
        XCTAssertEqual(try allow(journal, phone: 100, hash: 41), .waiting, "A known phone can still change its secret")
    }

    func testARelayWithoutAccessGetsNoPhoneSecretAndPushStillWorks() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        _ = try allow(journal, phone: 5, hash: 40)
        try relay.result(reply(XCTUnwrap(nextWork(relay).first), 403, #"{"error":"access_required"}"#))
        XCTAssertEqual(try relay.control(.read).allowsPhones, false)
        XCTAssertEqual(try relay.control(.read).status, .ready, "The relay still accepts this Mac")
        XCTAssertEqual(try relayPhones(journal).map(\.state), [.waiting])
        XCTAssertEqual(try nextWork(relay), [])
        clock.advance(PushRelayRoot.accessRetryMilliseconds)
        try relay.result(reply(info(relay), 200, infoBody("ready")))
        clock.advance(PushRelayRoot.allowIntervalMilliseconds)
        XCTAssertEqual(try nextWork(relay).map(\.request.operation), [.relayAllow])
    }

    func testUnpairingRevokesAPhoneThatUsesPushOrTheRelayOrBoth() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        try offer(journal, phone: 5); try offer(journal, phone: 6)
        _ = try allow(journal, phone: 6, hash: 40); _ = try allow(journal, phone: 7, hash: 41)
        for phone in UInt8(5)...7 { try journal.withRequests { try $0.updatePushRelay { try $0.remove(phoneID: id(phone)) } } }
        XCTAssertEqual(try phones(journal), []); XCTAssertEqual(try relayPhones(journal), [])
        XCTAssertEqual(Set(try revocations(journal)), Set((UInt8(5)...7).map { PushRelayJournal.handle(phoneID: id($0), enrollmentEpoch: id(9)) }))
        XCTAssertEqual(try nextWork(relay).map(\.request.operation), [.revoke, .revoke, .revoke])
    }

    func testANewPairingFromEitherSideRevokesTheWholeOldOne() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        for phone in UInt8(5)...6 { try offer(journal, phone: phone); _ = try allow(journal, phone: phone, hash: 40) }
        _ = try allow(journal, phone: 5, enrollment: 10, hash: 41)
        try offer(journal, phone: 6, enrollment: 10)
        XCTAssertEqual(try phones(journal).map(\.phoneID), [id(6)]); XCTAssertEqual(try relayPhones(journal).map(\.phoneID), [id(5)])
        XCTAssertEqual(Set(try revocations(journal)), Set((UInt8(5)...6).map { PushRelayJournal.handle(phoneID: id($0), enrollmentEpoch: id(9)) }))
    }

    func testADeadPushTokenDoesNotEndRelayAccess() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        try offer(journal, phone: 5); _ = try allow(journal, phone: 5, hash: 40)
        let register = try XCTUnwrap(nextWork(relay).first { $0.request.operation == .register })
        try relay.result(reply(register, 200, #"{"result":"ok"}"#))
        let challenge = try XCTUnwrap(nextWork(relay).first { $0.request.operation == .challenge })
        try relay.result(reply(challenge, 200, #"{"result":"unregistered"}"#))
        XCTAssertEqual(try phones(journal), []); XCTAssertEqual(try revocations(journal), [])
        XCTAssertEqual(try relayPhones(journal).map(\.phoneID), [id(5)])
    }

    func testANewRelayAddressForgetsEveryPhoneSecret() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        try offer(journal, phone: 5); _ = try allow(journal, phone: 5, hash: 40)
        try relay.setEndpoint(PushRelayEndpoint("https://other.example.com"))
        XCTAssertEqual(try relayPhones(journal), []); XCTAssertEqual(try phones(journal).count, 1)
    }

    func testAnAddressThatComesBackForgetsEveryPhoneItKnewBeforePhonesRegisterAgain() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        try offer(journal, phone: 4); try offer(journal, phone: 5)
        _ = try allow(journal, phone: 6, hash: 40); _ = try allow(journal, phone: 7, hash: 41)
        func remove(_ phone: UInt8) throws { try journal.withRequests { try $0.updatePushRelay { try $0.remove(phoneID: id(phone)) } } }
        func handle(_ phone: UInt8) -> Data { PushRelayJournal.handle(phoneID: id(phone), enrollmentEpoch: id(9)) }
        try remove(7)
        try relay.setEndpoint(nil)
        try remove(5); try remove(6)
        try relay.setEndpoint(PushRelayEndpoint("https://other.example.com"))
        XCTAssertEqual(try revocations(journal), [], "Another relay never hears of these phones")
        try relay.setEndpoint(endpoint)
        XCTAssertEqual(Set(try revocations(journal)), Set((UInt8(4)...7).map(handle)))
        _ = try save(relay)
        try relay.result(reply(info(relay), 200, infoBody("ready")))
        let items = try nextWork(relay)
        XCTAssertEqual(items.map(\.request.operation), [.revoke, .revoke, .revoke, .revoke])
        for item in items { try relay.result(reply(item, 200, #"{"result":"ok"}"#)) }
        XCTAssertEqual(try nextWork(relay).map(\.request.operation), [.register], "Only after its old registration is gone")
        try relay.setEndpoint(nil); try relay.setEndpoint(endpoint)
        XCTAssertEqual(try revocations(journal), [handle(4)], "What the relay forgot needs no second removal")
    }

    func testAPhoneThatAsksAgainIsNotRemovedByItsOldRevocation() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        _ = try allow(journal, phone: 5, hash: 40)
        try relay.setEndpoint(nil); try relay.setEndpoint(endpoint)
        XCTAssertEqual(try revocations(journal).count, 1)
        XCTAssertEqual(try allow(journal, phone: 5, hash: 40), .waiting)
        XCTAssertEqual(try revocations(journal), [], "A late removal would delete the new secret")
    }

    func testPhonesLeftAtOldAddressesNeverBlockUnpairing() throws {
        let journal = try journal(), relay = try phoneRelay(journal); defer { relay.close() }
        for round in 0..<20 {
            for phone in UInt8(100)..<116 { _ = try allow(journal, phone: phone, enrollment: UInt8(round), hash: 40) }
            try relay.setEndpoint(nil); try relay.setEndpoint(endpoint)
        }
        _ = try allow(journal, phone: 5, hash: 40)
        XCTAssertNoThrow(try journal.withRequests { try $0.updatePushRelay { try $0.remove(phoneID: id(5)) } })
        XCTAssertTrue(try revocations(journal).contains(PushRelayJournal.handle(phoneID: id(115), enrollmentEpoch: id(19))), "The newest stay")
    }

    func testAJournalWithoutPhoneSecretsOpensAndCreatesThemWithTheFirstOne() throws {
        let journal = try journal(), relay = relay(journal)
        try relay.start()
        try ready(journal, relay)
        relay.close(); try journal.close()
        for expected in [PhoneRelayRoute.State.waiting, .ready] {
            let reopened = try database(initialize: false)
            XCTAssertEqual(try reopened.write { try $0.updatePushRelay {
                let state = try $0.allow(phoneID: id(5), enrollmentEpoch: id(9), secretHash: id(40, 32))
                try $0.recordRelayAnswer(phoneID: id(5), secretHash: id(40, 32), state: .ready)
                return state
            } }, expected)
            try reopened.close()
        }
    }

    private func binding(_ journal: AuthorityJournal, enrollment: UInt8 = 9) throws -> AuthorityPeerBinding {
        try journal.withRequests { owner in
            let trust = try owner.pushRelayTurn().trust, phone = try XCTUnwrap(trust.enrollments.first)
            return try AuthorityPeerBinding(scope: ChannelScope(macID: id(1), accountID: id(2), phoneID: id(5), enrollmentEpoch: id(enrollment)),
                transportPublicKey: P256.Signing.PublicKey(x963Representation: phone.identityPublicKey).derRepresentation, revision: trust.approval.revision)
        }
    }

    func testAPairedPhoneGetsTheWayToItsMacAndNobodyElseDoes() throws {
        let journal = try journal(enrolled: true), relay = relay(journal), binding = try binding(journal)
        try relay.start(); defer { relay.close() }
        func ask(_ frame: PhoneRelayFrame, _ binding: AuthorityPeerBinding,
                 validate: @escaping @Sendable (JournalTransaction) throws -> Void = { _ in }) throws -> PhoneRelayFrame {
            try journal.withRequests { try relay.phoneRelay(frame, owner: $0, binding: binding, validateTransport: validate) }
        }
        let request = PhoneRelayFrame.allow(correlationID: id(60), secretHash: id(40, 32))
        XCTAssertEqual(try ask(request, binding), .off(correlationID: id(60)))
        try relay.setEndpoint(endpoint); _ = try save(relay)
        try relay.result(reply(info(relay), 200, infoBody("ready")))
        func route(_ state: PhoneRelayRoute.State) throws -> PhoneRelayFrame {
            .route(correlationID: id(60), route: try .init(address: "https://relay.example.com",
                mac: Data(SHA256.hash(data: signer.publicKey)), phone: PushRelayJournal.handle(phoneID: id(5), enrollmentEpoch: id(9)),
                headers: [.init(name: "CF-Access-Client-Id", value: "id.access"), .init(name: "CF-Access-Client-Secret", value: "secret-one")],
                state: state))
        }
        XCTAssertEqual(try ask(request, binding), try route(.waiting))
        try relay.result(reply(XCTUnwrap(nextWork(relay).first), 200, #"{"result":"ok"}"#))
        XCTAssertEqual(try ask(request, binding), try route(.ready))

        let other = PhoneRelayFrame.allow(correlationID: id(60), secretHash: id(41, 32))
        XCTAssertThrowsError(try ask(other, self.binding(journal, enrollment: 10)), "An old pairing")
        XCTAssertThrowsError(try ask(other, binding) { _ in throw Failure.fixture }, "A revoked Transport")
        XCTAssertThrowsError(try ask(.off(correlationID: id(60)), binding), "Not a request")
        XCTAssertEqual(try relayPhones(journal).map(\.secretHash), [id(40, 32)])
    }

    func testTheAccessTokenNeverAppearsInText() throws {
        let token = try PushRelayAccessToken(clientID: " KNOWN-ID ", clientSecret: "KNOWN-SECRET\n")
        let request = try PushRelaySignedRequest(endpoint: endpoint, operation: .wake, body: Data("{}".utf8),
            publicKey: signer.publicKey, signature: Data(count: 64), access: token)
        let upgrade = try PhoneRelayUpgrade.signed(endpoint: endpoint, access: token, connection: nil, timestamp: 1, id: id(1),
            publicKey: signer.publicKey, sign: signer.sign)
        let settings = PushRelaySettings(endpoint: endpoint, projectID: nil, packageName: nil, access: token)
        let answer = try PhoneRelayFrame.route(correlationID: id(1), route: .init(address: endpoint.origin, mac: id(1, 32), phone: id(2, 32),
            headers: token.headers(), state: .ready))
        let values: [Any] = [token, PushRelayControlRequest.setAccess(token, endpoint: endpoint.origin),
            PushRelayWorkBatch(items: [.init(workID: UUID(), request: request)]), upgrade, settings, answer]
        for value in values {
            var text = "\(value) \(String(reflecting: value))"
            dump(value, to: &text)
            XCTAssertFalse(text.contains("KNOWN"), "\(type(of: value))")
        }
        for bad in ["", "two words", "a\r\nHost: x", "é", String(repeating: "a", count: 257)] {
            XCTAssertThrowsError(try PushRelayAccessToken(clientID: "id", clientSecret: bad))
            XCTAssertThrowsError(try PushRelayAccessToken(clientID: bad, clientSecret: "secret"))
        }
    }

    /// Checks the signature over the path and returns the signed fields.
    private func signedFields(_ request: URLRequest, path: String) throws -> [String: Any] {
        XCTAssertEqual(request.url?.absoluteString, "wss://relay.example.com" + path)
        func header(_ name: String) throws -> Data {
            try XCTUnwrap(request.value(forHTTPHeaderField: name).flatMap(PushRelayBase64URL.decode))
        }
        let body = try header("Remozio-Request")
        XCTAssertEqual(try header("Remozio-Key"), signer.publicKey)
        XCTAssertTrue(signer.key.publicKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: header("Remozio-Signature")),
            for: Data("remozio-push-relay-v1\nrelay.example.com\n\(path)\n".utf8) + body))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
    }

    func testControlCallsRoundTrip() throws {
        for request in [PushRelayControlRequest.read, .set("https://relay.example.com"), .clear, .check, .removeAccess] {
            XCTAssertEqual(try PushRelayControlRequest.decode(request.encode()), request)
        }
        let reply = PushRelayControlReply(status: .ready, endpoint: "https://relay.example.com", projectID: "p",
            packageName: "dev.example.app", allowance: try PushRelayMacAllowance(publicKey: signer.publicKey))
        XCTAssertEqual(try PushRelayControlReply.decode(reply.encode()), reply)
        XCTAssertThrowsError(try PushRelayControlRequest.decode(DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .unsigned(9)]),
            limits: CBORLimits(maxBytes: 64, maxDepth: 1, maxItems: 4))))
    }
}
