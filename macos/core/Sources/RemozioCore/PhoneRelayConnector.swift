import Foundation
import Network
import Synchronization

/// The loopback port of the listener that accepts relayed phones. The approval service sets it, the connector reads it.
/// Without a port, the Mac is not reachable through the relay.
public final class PhoneRelayPort: Sendable {
    private let port = Mutex<UInt16?>(nil)
    public init() {}
    var value: UInt16? {
        get { port.withLock { $0 } }
        set { port.withLock { $0 = newValue } }
    }
}

/// Keeps the Mac's control connection to the relay, and joins each phone that the relay announces to the local listener.
/// It copies encrypted bytes only. The phone's TLS connection ends at the listener, which checks the pinned key.
actor PhoneRelayConnector {
    struct Timing: Sendable {
        var ping = Duration.seconds(30)
        var pong = Duration.seconds(10)
        /// How soon a changed or removed relay address closes the connections, and how often to look while it is off.
        var check = Duration.seconds(5)
        var firstRetry = Duration.seconds(1)
        var lastRetry = Duration.seconds(300)
        /// A control connection that lived this long starts again with the first retry.
        var stable = Duration.seconds(60)
        var idle = Duration.seconds(600)
    }
    /// The relay address while phones may use it, or nil.
    typealias Address = @Sendable () async -> PushRelayEndpoint?
    /// Asks Root for a signature: for the control connection, or for one phone connection. Nil while the relay is off.
    typealias Sign = @Sendable (Data?) async throws -> PhoneRelayUpgrade?
    typealias Open = @Sendable (URLRequest, String) async throws -> any PhoneRelaySocket

    private enum Ended: Error { case silent, changed, unexpectedMessage }
    private let address: Address
    private let sign: Sign
    private let port: PhoneRelayPort
    private let open: Open
    private let timing: Timing
    private var connections: [Data: Task<Void, Never>] = [:]
    private var heard = ContinuousClock.now

    init(address: @escaping Address, sign: @escaping Sign, port: PhoneRelayPort, timing: Timing = .init(),
         open: @escaping Open = { try await PhoneRelayWebSocket.open($0, subprotocol: $1) }) {
        self.address = address; self.sign = sign; self.port = port; self.timing = timing; self.open = open
    }

    /// Runs until the caller cancels it or Root's connection fails. A failure of the relay only delays the next attempt.
    func run() async throws {
        defer { closeConnections() }
        var delay = timing.firstRetry
        while true {
            try Task.checkCancellation()
            guard port.value != nil, await address() != nil, let upgrade = try await sign(nil) else {
                closeConnections()
                try await Task.sleep(for: timing.check)
                continue
            }
            let started = ContinuousClock.now
            var wait = Duration.zero
            do { try await hold(upgrade) }
            catch PhoneRelaySocketError.refused(_, let seconds?) { wait = .seconds(min(seconds, 3600)) }
            catch {}
            if ContinuousClock.now - started >= timing.stable { delay = timing.firstRetry }
            try await pause(max(wait, delay), endpoint: upgrade.endpoint)
            delay = min(delay * 2, timing.lastRetry)
        }
    }

    /// A new address does not wait for the retry of the old one.
    private func pause(_ duration: Duration, endpoint: PushRelayEndpoint) async throws {
        let end = ContinuousClock.now + duration
        while ContinuousClock.now < end {
            guard port.value != nil, await address() == endpoint else { closeConnections(); return }
            try await Task.sleep(for: min(timing.check, end - ContinuousClock.now))
        }
    }

    /// Phone connections stay open when only the control connection ends.
    private func hold(_ upgrade: PhoneRelayUpgrade) async throws {
        let socket = try await open(upgrade.urlRequest, upgrade.subprotocol)
        defer { socket.close() }
        heard = .now
        let endpoint = upgrade.endpoint, timing = timing
        try await withThrowingTaskGroup(of: Void.self) { group in
            defer { group.cancelAll() }
            group.addTask {
                while true {
                    guard case .text(let text) = try await socket.receive() else { throw Ended.unexpectedMessage }
                    try await self.received(text, endpoint: endpoint)
                }
            }
            group.addTask {
                while true {
                    try await Task.sleep(for: timing.ping)
                    let sent = ContinuousClock.now
                    try await socket.send(.text("ping"))
                    try await Task.sleep(for: timing.pong)
                    guard await self.heard >= sent else { throw Ended.silent }
                }
            }
            group.addTask {
                while true {
                    try await Task.sleep(for: timing.check)
                    try await self.requireCurrent(endpoint)
                }
            }
            _ = try await group.next()
        }
    }

    private func requireCurrent(_ endpoint: PushRelayEndpoint) async throws {
        guard port.value != nil, await address() == endpoint else { closeConnections(); throw Ended.changed }
    }

    private func received(_ text: String, endpoint: PushRelayEndpoint) throws {
        heard = .now
        if text == "pong" { return }
        guard let connection = PhoneRelayProtocol.openedConnection(text) else { throw Ended.unexpectedMessage }
        guard connections[connection] == nil, connections.count < PhoneRelayProtocol.maximumConnections else { return }
        connections[connection] = Task {
            await self.serve(connection, endpoint: endpoint)
            connections[connection] = nil
        }
    }

    private func serve(_ connection: Data, endpoint: PushRelayEndpoint) async {
        guard let port = port.value.flatMap(NWEndpoint.Port.init(rawValue:)),
              let upgrade = try? await sign(connection), upgrade.endpoint == endpoint, !Task.isCancelled,
              let relay = try? await open(upgrade.urlRequest, upgrade.subprotocol) else { return }
        let local = NetworkByteChannel(connection: NWConnection(host: .ipv4(.loopback), port: port, using: .tcp), admission: { _ in true })
        do { try await local.start(timeoutMilliseconds: 5000) } catch { relay.close(); return }
        await PhoneRelayCopy(relay: relay, local: local, idle: timing.idle).run()
    }

    private func closeConnections() { for task in connections.values { task.cancel() } }
}

/// Copies one phone connection between the relay and the local listener, with the confirmations of the relay protocol.
actor PhoneRelayCopy {
    private let relay: any PhoneRelaySocket
    private let local: NetworkByteChannel
    private let idle: Duration
    private var unconfirmed = 0
    private var ended = false
    private var room: CheckedContinuation<Void, Never>?
    private var lastData = ContinuousClock.now

    init(relay: any PhoneRelaySocket, local: NetworkByteChannel, idle: Duration) {
        self.relay = relay; self.local = local; self.idle = idle
    }

    /// Returns when one side closed, a side broke the protocol, no data came for the idle time, or the caller was cancelled.
    func run() async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { try? await self.copyFromRelay() }
            group.addTask { try? await self.copyFromLocal() }
            group.addTask { try? await self.waitUntilIdle() }
            await group.next()
            end(); group.cancelAll()
        }
    }

    private func end() { ended = true; relay.close(); local.abort(); room?.resume(); room = nil }

    private func copyFromRelay() async throws {
        var read = 0
        while true {
            switch try await relay.receive() {
            case .data(let data):
                guard data.count <= PhoneRelayProtocol.maximumMessageBytes else { return }
                lastData = .now
                if data.isEmpty { continue }
                try await local.send(data)
                read += data.count
                // The next message could pass the limit. Each confirmation costs the phone's budget, so do not send more.
                if read > PhoneRelayProtocol.confirmationBytes - PhoneRelayProtocol.maximumMessageBytes {
                    try await relay.send(.text(PhoneRelayProtocol.confirmation(of: read)))
                    read = 0
                }
            case .text(let text):
                guard let bytes = PhoneRelayProtocol.confirmedBytes(text), bytes <= unconfirmed else { return }
                unconfirmed -= bytes
                room?.resume(); room = nil
            }
        }
    }

    private func copyFromLocal() async throws {
        while let data = try await local.receive() {
            while !ended, unconfirmed + data.count > PhoneRelayProtocol.maximumUnconfirmedBytes {
                await withCheckedContinuation { room = $0 }
            }
            guard !ended else { return }
            unconfirmed += data.count; lastData = .now
            try await relay.send(.data(data))
        }
    }

    private func waitUntilIdle() async throws {
        while true {
            let left = idle - (ContinuousClock.now - lastData)
            guard left > .zero else { return }
            try await Task.sleep(for: left)
        }
    }
}
