import CryptoKit
import Foundation
import Network
import Synchronization
import XCTest
@testable import RemozioCore

final class PhoneRelayConnectorTests: XCTestCase, @unchecked Sendable {
    /// A relay on loopback that follows RELAY-PROTOCOL.md and ends connections that break its rules.
    private final class Relay: Sendable {
        struct Refused: Error {}
        struct State {
            var controls: [NWConnection] = []
            var phones: [Data: Phone] = [:]
            var answersPings = true
            var problems: [String] = []
        }
        let state = Mutex(State())
        let key: P256.Signing.PublicKey
        private let listener: NWListener
        private let queue = DispatchQueue(label: "test.relay")

        init(key: P256.Signing.PublicKey) throws {
            self.key = key
            let options = NWProtocolWebSocket.Options(.version13)
            options.maximumMessageSize = 1 << 20
            let parameters = NWParameters.tcp
            parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
            parameters.defaultProtocolStack.applicationProtocols.insert(options, at: 0)
            // The handler runs before the connection is accepted. It learns the subprotocol and the signed request.
            let requests = Requests()
            options.setClientRequestHandler(queue) { subprotocols, headers in
                func header(_ name: String) -> Data? {
                    headers.first { $0.name.lowercased() == name }.flatMap { PushRelayBase64URL.decode($0.value) }
                }
                let path = subprotocols == [PhoneRelayProtocol.controlSubprotocol] ? "/v1/relay/mac" : "/v1/relay/mac-connection"
                guard let body = header("remozio-request"), let signature = header("remozio-signature"),
                      header("remozio-key") == key.x963Representation,
                      let value = try? P256.Signing.ECDSASignature(rawRepresentation: signature),
                      key.isValidSignature(value, for: Data("remozio-push-relay-v1\nrelay.example.com\n\(path)\n".utf8) + body),
                      let fields = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else {
                    return .init(status: .reject, subprotocol: nil)
                }
                requests.values.withLock { $0.append((fields["connection"] as? String).flatMap(PushRelayBase64URL.decode)) }
                return .init(status: .accept, subprotocol: subprotocols[0])
            }
            listener = try NWListener(using: parameters)
            listener.newConnectionHandler = { [weak self] connection in
                connection.stateUpdateHandler = { [weak self] state in
                    guard case .ready = state, let self else { return }
                    if let name = requests.values.withLock({ $0.removeFirst() }) {
                        self.state.withLock { $0.phones[name] }?.joined(connection)
                    } else { self.control(connection) }
                }
                connection.start(queue: self?.queue ?? .main)
            }
        }
        private final class Requests: Sendable { let values = Mutex<[Data?]>([]) }
        func start() async throws -> UInt16 {
            listener.start(queue: queue)
            try await until { self.listener.port?.rawValue ?? 0 != 0 }
            return listener.port!.rawValue
        }
        func stop() { listener.cancel() }
        private func control(_ connection: NWConnection) {
            state.withLock { $0.controls.append(connection) }
            func next() {
                connection.receiveMessage { [weak self] data, context, _, error in
                    guard let self, error == nil, let data else { return }
                    if data == Data("ping".utf8) {
                        if self.state.withLock({ $0.answersPings }) { Self.send(.text("pong"), on: connection) }
                    } else if context?.isClose != true { self.state.withLock { $0.problems.append("control message") } }
                    next()
                }
            }
            next()
        }
        /// A phone asks for its Mac. The newest control connection gets the message.
        func phoneArrives() throws -> Phone {
            let name = Data((0..<16).map { _ in UInt8.random(in: 0...255) }), phone = Phone()
            let control = state.withLock { $0.phones[name] = phone; return $0.controls.last }
            let text = "{\"type\":\"open\",\"connection\":\"\(PushRelayBase64URL.encode(name))\",\"phone\":\"\(PushRelayBase64URL.encode(Data(count: 32)))\"}"
            Self.send(.text(text), on: try XCTUnwrap(control))
            return phone
        }
        static func send(_ message: PhoneRelayMessage, on connection: NWConnection) {
            let (data, opcode): (Data, NWProtocolWebSocket.Opcode) = switch message {
            case .text(let text): (Data(text.utf8), .text)
            case .data(let data): (data, .binary)
            }
            connection.send(content: data, contentContext: .init(identifier: "message", metadata: [NWProtocolWebSocket.Metadata(opcode: opcode)]),
                completion: .idempotent)
        }
    }

    /// The far side of one relayed connection: the phone, with the relay's limits for the Mac.
    private final class Phone: Sendable {
        struct State {
            var connection: NWConnection?
            var received = Data()
            var unconfirmed = 0
            var peak = 0
            var sent = 0
            var confirmed = 0
            var largest = 0
            var confirms = true
            var closed = false
        }
        let state = Mutex(State())
        func joined(_ connection: NWConnection) {
            state.withLock { $0.connection = connection }
            next(connection)
        }
        private func next(_ connection: NWConnection) {
            connection.receiveMessage { [self] data, context, _, error in
                if error != nil || context?.isClose == true { state.withLock { $0.closed = true }; return }
                let data = data ?? Data()
                if context?.opcode == .text {
                    let bytes = PhoneRelayProtocol.confirmedBytes(String(decoding: data, as: UTF8.self)) ?? .max / 2
                    state.withLock { $0.confirmed += bytes }
                } else {
                    let confirm = state.withLock { state -> Bool in
                        state.received += data; state.unconfirmed += data.count
                        state.peak = max(state.peak, state.unconfirmed); state.largest = max(state.largest, data.count)
                        guard state.confirms, state.unconfirmed >= 200_000 else { return false }
                        return true
                    }
                    if confirm { confirmAll() }
                }
                next(connection)
            }
        }
        func confirmAll() {
            let (bytes, connection) = state.withLock { state in
                defer { state.unconfirmed = 0; state.confirms = true }
                return (state.unconfirmed, state.connection)
            }
            if bytes > 0, let connection { Relay.send(.text(PhoneRelayProtocol.confirmation(of: bytes)), on: connection) }
        }
        /// Sends as the protocol allows: never more than 1 MiB that the Mac did not confirm.
        func send(_ data: Data) async throws {
            var rest = data[...]
            while !rest.isEmpty {
                let chunk = Data(rest.prefix(32_768)); rest = rest.dropFirst(chunk.count)
                try await until { self.state.withLock { $0.sent + chunk.count - $0.confirmed <= 1_048_576 } }
                let connection = try XCTUnwrap(state.withLock { $0.sent += chunk.count; return $0.connection })
                Relay.send(.data(chunk), on: connection)
            }
        }
        func close() {
            let context = NWProtocolWebSocket.Metadata(opcode: .close); context.closeCode = .protocolCode(.normalClosure)
            state.withLock { $0.connection }?.send(content: nil, contentContext: .init(identifier: "close", metadata: [context]), completion: .idempotent)
        }
    }

    /// Stands for the approval listener. It returns every byte, and counts its open connections.
    private final class Echo: Sendable {
        let open = Mutex<[NWConnection]>([])
        private let listener: NWListener
        private let queue = DispatchQueue(label: "test.echo")
        init() throws {
            let parameters = NWParameters.tcp
            parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
            listener = try NWListener(using: parameters)
            listener.newConnectionHandler = { [weak self] connection in
                guard let self else { return }
                open.withLock { $0.append(connection) }
                connection.start(queue: queue); echo(connection)
            }
        }
        private func echo(_ connection: NWConnection) {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [self] data, _, ended, error in
                if let data { connection.send(content: data, completion: .contentProcessed { [self] _ in if !ended { echo(connection) } }) }
                if ended || error != nil { connection.cancel(); open.withLock { $0.removeAll { $0 === connection } } }
            }
        }
        func start() async throws -> UInt16 {
            listener.start(queue: queue)
            try await until { self.listener.port?.rawValue ?? 0 != 0 }
            return listener.port!.rawValue
        }
        func stop() { listener.cancel() }
    }

    private final class Mac: Sendable {
        struct State {
            var address: PushRelayEndpoint?
            var paths: [String] = []
            var refusals: [PhoneRelaySocketError] = []
        }
        let state: Mutex<State>
        let port = PhoneRelayPort()
        let key = P256.Signing.PrivateKey()
        init() throws { state = Mutex(State(address: try PushRelayEndpoint("https://relay.example.com"))) }
        func connector(relay port: UInt16, timing: PhoneRelayConnector.Timing) -> PhoneRelayConnector {
            PhoneRelayConnector(address: { self.state.withLock { $0.address } }, sign: { connection in
                guard let endpoint = self.state.withLock({ $0.address }) else { return nil }
                let upgrade = try PhoneRelayUpgrade.signed(endpoint: endpoint, connection: connection, timestamp: 1_700_000_000,
                    id: PushRelayRegistration.random(16), publicKey: self.key.publicKey.x963Representation) {
                        try self.key.signature(for: $0).rawRepresentation
                    }
                return try .decode(upgrade.encode())
            }, port: self.port, timing: timing, open: { request, subprotocol in
                let refusal = self.state.withLock { state in
                    state.paths.append(request.url!.absoluteString)
                    return state.refusals.isEmpty ? nil : state.refusals.removeFirst()
                }
                if let refusal { throw refusal }
                var local = request; local.url = URL(string: "ws://127.0.0.1:\(port)\(request.url!.path)")
                return try await PhoneRelayWebSocket.open(local, subprotocol: subprotocol)
            })
        }
    }

    private static let fast = PhoneRelayConnector.Timing(ping: .seconds(30), pong: .seconds(10), check: .milliseconds(20),
        firstRetry: .milliseconds(20), lastRetry: .milliseconds(200), stable: .seconds(60), idle: .seconds(60))

    private func withRelay(_ timing: PhoneRelayConnector.Timing = fast, refusals: [PhoneRelaySocketError] = [],
                           _ body: (Mac, Relay, Echo) async throws -> Void) async throws {
        let mac = try Mac(), relay = try Relay(key: mac.key.publicKey), echo = try Echo()
        mac.state.withLock { $0.refusals = refusals }
        let relayPort = try await relay.start()
        mac.port.value = try await echo.start()
        let connector = mac.connector(relay: relayPort, timing: timing)
        let running = Task { try? await connector.run() }
        defer { running.cancel(); relay.stop(); echo.stop() }
        try await until { !relay.state.withLock { $0.controls.isEmpty } }
        try await body(mac, relay, echo)
        XCTAssertEqual(relay.state.withLock { $0.problems }, [])
    }

    func testAPhoneAndTheListenerExchangeMoreThanTheRelayKeepsUnconfirmed() async throws {
        try await withRelay { mac, relay, _ in
            let phone = try relay.phoneArrives()
            try await until { phone.state.withLock { $0.connection != nil } }
            let sent = Data((0..<3_000_000).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ $0 >> 9) })
            try await phone.send(sent)
            try await until { phone.state.withLock { $0.received.count >= sent.count } }
            phone.state.withLock {
                XCTAssertTrue($0.received == sent, "The bytes arrive unchanged and in order")
                XCTAssertLessThanOrEqual($0.largest, 32_768)
                XCTAssertLessThanOrEqual($0.confirmed, $0.sent)
            }
            XCTAssertEqual(mac.state.withLock { $0.paths },
                ["wss://relay.example.com/v1/relay/mac", "wss://relay.example.com/v1/relay/mac-connection"])
        }
    }

    func testTheMacStopsAtOneMebibyteThatThePhoneDidNotConfirm() async throws {
        try await withRelay { _, relay, _ in
            let phone = try relay.phoneArrives()
            try await until { phone.state.withLock { $0.connection != nil } }
            phone.state.withLock { $0.confirms = false }
            let sent = Data(repeating: 7, count: 1_500_000)
            let sending = Task { try await phone.send(sent) }
            try await until { phone.state.withLock { $0.unconfirmed > 1_048_576 - 32_768 } }
            try await Task.sleep(for: .milliseconds(300))
            XCTAssertLessThanOrEqual(phone.state.withLock { $0.peak }, 1_048_576)
            phone.confirmAll()
            try await until { phone.state.withLock { $0.received.count == sent.count } }
            try await sending.value
        }
    }

    func testWhenOneSideClosesTheOtherCloses() async throws {
        try await withRelay { _, relay, echo in
            let leaving = try relay.phoneArrives()
            try await until { echo.open.withLock { $0.count == 1 } }
            leaving.close()
            try await until { echo.open.withLock { $0.isEmpty } }

            let staying = try relay.phoneArrives()
            try await until { echo.open.withLock { $0.count == 1 } }
            echo.open.withLock { $0.first }?.cancel()
            try await until { staying.state.withLock { $0.closed } }
        }
    }

    func testAConnectionWithoutDataEnds() async throws {
        var timing = Self.fast; timing.idle = .milliseconds(300)
        try await withRelay(timing) { _, relay, _ in
            let phone = try relay.phoneArrives()
            // Empty messages carry no data, so they do not keep the connection.
            try await until {
                if let connection = phone.state.withLock({ $0.connection }) { Relay.send(.data(Data()), on: connection) }
                return phone.state.withLock { $0.closed }
            }
        }
    }

    func testARelayThatDoesNotAnswerIsConnectedAgain() async throws {
        var timing = Self.fast; timing.ping = .milliseconds(50); timing.pong = .milliseconds(500)
        try await withRelay(timing) { _, relay, _ in
            try await Task.sleep(for: .milliseconds(1500))
            XCTAssertEqual(relay.state.withLock { $0.controls.count }, 1, "A relay that answers keeps its connection")
            relay.state.withLock { $0.answersPings = false }
            try await until { relay.state.withLock { $0.controls.count == 2 } }
        }
    }

    func testRemovingTheRelayEndsEveryConnection() async throws {
        try await withRelay { mac, relay, echo in
            let phone = try relay.phoneArrives()
            try await until { echo.open.withLock { $0.count == 1 } }
            mac.state.withLock { $0.address = nil }
            try await until { phone.state.withLock { $0.closed } }
            let attempts = mac.state.withLock { $0.paths.count }
            try await Task.sleep(for: .milliseconds(300))
            XCTAssertEqual(mac.state.withLock { $0.paths.count }, attempts, "Without a relay, the Mac opens nothing")
        }
    }

    func testWithoutAListenerTheMacIsNotReachable() async throws {
        try await withRelay { mac, relay, echo in
            let phone = try relay.phoneArrives()
            try await until { echo.open.withLock { $0.count == 1 } }
            mac.port.value = nil
            try await until { phone.state.withLock { $0.closed } }
        }
    }

    func testARefusalWaitsAsLongAsTheRelayAsks() async throws {
        let started = ContinuousClock.now
        try await withRelay(refusals: [.refused(status: 429, retryAfterSeconds: 1)]) { mac, _, _ in
            XCTAssertGreaterThanOrEqual(ContinuousClock.now - started, .seconds(1))
            XCTAssertEqual(mac.state.withLock { $0.paths.count }, 2)
        }
    }

    func testARefusedUpgradeReportsTheStatusAndTheWait() async throws {
        let listener = try NWListener(using: .tcp, on: .any), queue = DispatchQueue(label: "test.refusal")
        listener.newConnectionHandler = { connection in
            connection.start(queue: queue)
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { _, _, _, _ in
                connection.send(content: Data("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 77\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8),
                    completion: .contentProcessed { _ in connection.cancel() })
            }
        }
        listener.start(queue: queue); defer { listener.cancel() }
        try await until { listener.port?.rawValue ?? 0 != 0 }
        let request = URLRequest(url: URL(string: "ws://127.0.0.1:\(listener.port!.rawValue)/v1/relay/mac")!)
        do { _ = try await PhoneRelayWebSocket.open(request, subprotocol: "x"); XCTFail("The host refused") }
        catch { XCTAssertEqual(error as? PhoneRelaySocketError, .refused(status: 429, retryAfterSeconds: 77)) }
    }
}

private struct TimedOut: Error {}
private func until(_ condition: @Sendable () -> Bool) async throws {
    let end = ContinuousClock.now + .seconds(60)
    while !condition() {
        guard ContinuousClock.now < end else { throw TimedOut() }
        try await Task.sleep(for: .milliseconds(5))
    }
}

private extension NWConnection.ContentContext {
    var opcode: NWProtocolWebSocket.Opcode? {
        (protocolMetadata(definition: NWProtocolWebSocket.definition) as? NWProtocolWebSocket.Metadata)?.opcode
    }
    var isClose: Bool { opcode == .close }
}
