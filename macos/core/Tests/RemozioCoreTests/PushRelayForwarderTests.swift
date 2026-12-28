import Foundation
import Synchronization
import XCTest
@testable import RemozioCore

final class PushRelayForwarderTests: XCTestCase {
    private final class Root: PushRelayForwarderDriver, Sendable {
        struct State {
            var version: UInt64 = 2
            /// A slow Root, which fails when two calls overlap, as the real one does.
            var delay: Duration?
            var active = false
            var upgrades: [Data] = []
            var batches: [Data] = []
            var results: [PushRelayWorkResult] = []
            var closed = false
        }
        let state = Mutex(State())
        func start(closed: @escaping @Sendable () -> Void) {}
        func invoke(_ call: PushRelayForwarderCall, reply: @escaping @Sendable (PushRelayForwarderResponse) -> Void) {
            guard let delay = state.withLock({ $0.delay }) else { answer(call, reply: reply); return }
            guard state.withLock({ let free = !$0.active; $0.active = true; return free }) else { reply(.failed); return }
            Task {
                try? await Task.sleep(for: delay)
                state.withLock { $0.active = false }
                answer(call, reply: reply)
            }
        }
        private func answer(_ call: PushRelayForwarderCall, reply: @escaping @Sendable (PushRelayForwarderResponse) -> Void) {
            switch call {
            case .hello: reply(.version(1))
            case .version: reply(.version(state.withLock { $0.version }))
            case .work: reply(.work(state.withLock { $0.batches.isEmpty ? try? PushRelayWorkBatch(items: []).encode() : $0.batches.removeFirst() }))
            case .phoneRelayUpgrade(let connection):
                state.withLock { $0.upgrades.append(connection) }; reply(.upgrade(Data()))
            case .result(let bytes):
                do {
                    let result = try PushRelayWorkResult.decode(bytes)
                    state.withLock { $0.results.append(result) }
                    reply(.accepted(true))
                } catch { reply(.failed) }
            }
        }
        func close() { state.withLock { $0.closed = true } }
    }
    private final class Sent: Sendable { let requests = Mutex<[URLRequest]>([]) }

    private func item(_ operation: PushRelayOperation) throws -> PushRelayWorkItem {
        PushRelayWorkItem(workID: UUID(), request: try PushRelaySignedRequest(endpoint: PushRelayEndpoint("https://relay.example.com"),
            operation: operation, body: Data(#"{"ts":1}"#.utf8), publicKey: Data([4]) + Data(repeating: 1, count: 64),
            signature: Data(repeating: 2, count: 64)))
    }

    func testForwarderSendsSignedRequestsUnchangedAndReturnsTheReplies() async throws {
        let root = Root(), sent = Sent()
        let info = try item(.info), wake = try item(.wake)
        try root.state.withLock { $0.batches = [try PushRelayWorkBatch(items: [info, wake]).encode()] }
        let forwarder = PushRelayForwarder(driver: root, send: { request in
            sent.requests.withLock { $0.append(request) }
            if request.url?.path == "/v1/wake" { throw URLError(.notConnectedToInternet) }
            return HTTPSReply(status: 503, retryAfter: "7", body: Data(#"{"error":"busy"}"#.utf8))
        })
        try await forwarder.start()
        let count = try await forwarder.poll()
        XCTAssertEqual(count, 2)
        let requests = sent.requests.withLock { $0 }
        XCTAssertEqual(requests.map { $0.url?.absoluteString }, ["https://relay.example.com/v1/info", "https://relay.example.com/v1/wake"])
        XCTAssertEqual(requests.first?.httpBody, info.request.body)
        XCTAssertEqual(requests.first?.value(forHTTPHeaderField: "Remozio-Signature"), PushRelayBase64URL.encode(info.request.signature))
        let results = root.state.withLock { $0.results }
        XCTAssertEqual(results.map(\.workID), [info.workID, wake.workID])
        XCTAssertEqual(results.first?.status, 503); XCTAssertEqual(results.first?.retryAfter, "7")
        XCTAssertEqual(results.last?.status, 0, "A network failure is reported as no HTTP reply")
        let none = try await forwarder.poll()
        XCTAssertEqual(none, 0)
        await forwarder.close()
    }

    func testThePhoneRelayAndThePushesShareOneRootConnection() async throws {
        let root = Root(), port = PhoneRelayPort()
        port.value = 1
        root.state.withLock { $0.delay = .milliseconds(20) }
        let batch = try PushRelayWorkBatch(items: [], phoneRelay: PushRelayEndpoint("https://relay.example.com")).encode()
        root.state.withLock { $0.batches = Array(repeating: batch, count: 2000) }
        let forwarder = PushRelayForwarder(driver: root, send: { _ in throw URLError(.badURL) }, phoneRelayPort: port)
        try await forwarder.start()
        // The connector looks for the relay every 5 seconds. Polls go on without a pause until it asked.
        for _ in 0..<1000 where root.state.withLock({ $0.upgrades.isEmpty }) { _ = try await forwarder.poll() }
        XCTAssertEqual(root.state.withLock { $0.upgrades }, [Data()], "It asks for the control connection, between two polls")
        _ = try await forwarder.poll()
        await forwarder.close()
    }

    func testForwarderStopsWhenRootDoesNotOfferTheRelay() async throws {
        let root = Root()
        root.state.withLock { $0.version = 0 }
        let forwarder = PushRelayForwarder(driver: root, send: { _ in XCTFail("nothing is sent"); throw URLError(.badURL) })
        do { try await forwarder.start(); XCTFail("start must fail") }
        catch { XCTAssertEqual(error as? PushRelayForwarderError, .unsupportedVersion) }
        XCTAssertTrue(root.state.withLock { $0.closed })
    }
}
