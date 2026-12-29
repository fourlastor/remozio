import CryptoKit
import Foundation
import RemozioProtocol
import Synchronization
import XCTest
@testable import RemozioCore

/// The client in Transport and the endpoint in Root, joined without XPC.
final class AuthorityPhoneRelayIPCTests: XCTestCase, @unchecked Sendable {
    private struct Bridge: AuthorityXPCDriver, @unchecked Sendable {
        let endpoint: AuthorityXPCEndpoint
        func start(invalidated: @escaping @Sendable () -> Void) {}
        func hello(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) { endpoint.hello { reply(.hello($0)) } }
        func snapshot(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) { reply(.failed) }
        func validate(_ binding: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            endpoint.validatePeer(binding) { reply(.validation($0)) }
        }
        func relayVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) { endpoint.phoneRelayVersion { reply(.relayVersion($0)) } }
        func relay(_ binding: Data, frame: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            endpoint.phoneRelay(binding, frame: frame) { reply($0.map(AuthorityXPCReply.relay) ?? .failed) }
        }
        func close() { endpoint.close() }
    }
    private func id(_ n: UInt8, _ count: Int = 16) -> Data { Data(repeating: n, count: count) }
    private func binding(account: UInt8 = 2) throws -> AuthorityPeerBinding {
        try .init(scope: ChannelScope(macID: id(1), accountID: id(account), phoneID: id(5), enrollmentEpoch: id(9)),
            transportPublicKey: P256.Signing.PrivateKey().publicKey.derRepresentation, revision: UUID())
    }
    private func route(phone: UInt8 = 5) throws -> PhoneRelayFrame {
        .route(correlationID: id(60), route: try .init(address: "https://relay.example.com", mac: id(3, 32),
            phone: PushRelayJournal.handle(phoneID: id(phone), enrollmentEpoch: id(9)), headers: [], state: .waiting))
    }
    private func endpoint(_ binding: AuthorityPeerBinding,
                          handler: (@Sendable (AuthorityPeerBinding, PhoneRelayFrame) throws -> PhoneRelayFrame)?) throws -> AuthorityXPCEndpoint {
        let trust = DirectApprovalTrust(macID: id(1), accountID: id(2), revision: binding.revision, peers: [])
        return try AuthorityXPCEndpoint(macID: id(1), accountID: id(2), budget: AuthorityXPCWorkBudget(), verify: {}, invalidate: {},
            snapshot: { trust }, validate: { _ in true }, phoneRelay: handler)
    }
    private var request: PhoneRelayFrame { .allow(correlationID: id(60), secretHash: id(40, 32)) }

    func testRootAnswersTheAuthenticatedPhone() async throws {
        let binding = try binding(), answer = try route(), request = request
        let channel = AuthorityXPCChannel(driver: Bridge(endpoint: try endpoint(binding) { peer, frame in
            XCTAssertEqual(peer.scope, binding.scope); XCTAssertEqual(frame, request)
            return answer
        }))
        try await channel.start()
        for _ in 0..<2 {
            let reply = try await channel.phoneRelay(binding: binding, frame: request)
            XCTAssertEqual(reply, answer)
        }
        await channel.close()
    }

    func testARootWithoutARelayGetsNoHashAndKeepsTheConnection() async throws {
        let binding = try binding(), channel = AuthorityXPCChannel(driver: Bridge(endpoint: try endpoint(binding, handler: nil)))
        try await channel.start()
        do { _ = try await channel.phoneRelay(binding: binding, frame: request); XCTFail("Expected an unsupported request") }
        catch AuthorityXPCError.unsupportedPhoneRelay { }
        let usable = try await channel.validatePeer(binding); XCTAssertTrue(usable)
        await channel.close()
    }

    func testAnAnswerForAnotherPhoneOrQuestionIsRefused() async throws {
        let wrong = [try route(phone: 6), .off(correlationID: id(61)), request]
        for answer in wrong {
            let binding = try binding(), channel = AuthorityXPCChannel(driver: Bridge(endpoint: try endpoint(binding) { _, _ in answer }))
            try await channel.start()
            do { _ = try await channel.phoneRelay(binding: binding, frame: request); XCTFail("Accepted \(answer)") } catch { }
            await channel.close()
        }
    }

    func testRootRefusesOtherAccountsWrongMessagesAndUnaskedRequests() throws {
        let own = try AuthorityTrustCodec.encodeBinding(binding()), other = try AuthorityTrustCodec.encodeBinding(binding(account: 8))
        let good = try request.encode()
        for (asked, peer, bytes) in [(false, own, good), (true, other, good), (true, own, try PhoneRelayFrame.off(correlationID: id(60)).encode()),
                                     (true, own, Data(count: PhoneRelayFrame.maximumBytes + 1))] {
            let calls = Mutex(0), endpoint = try endpoint(binding()) { _, frame in calls.withLock { $0 += 1 }; return .off(correlationID: frame.correlationID) }
            endpoint.hello { XCTAssertEqual($0, 1) }
            if asked { endpoint.phoneRelayVersion { XCTAssertEqual($0, 1) } }
            endpoint.phoneRelay(peer, frame: bytes) { XCTAssertNil($0) }
            XCTAssertEqual(calls.withLock { $0 }, 0)
        }
    }
}
