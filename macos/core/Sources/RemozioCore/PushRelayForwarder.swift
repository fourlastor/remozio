import Darwin
import Foundation

public enum PushRelayForwarderError: Error, Equatable {
    case invalidConfiguration, closed, timedOut, unsupportedVersion, invalidMessage
}

enum PushRelayForwarderCall: Sendable { case hello, version, work, result(Data), phoneRelayUpgrade(Data) }
enum PushRelayForwarderResponse: Sendable { case version(UInt64), work(Data?), accepted(Bool), upgrade(Data?), failed }

protocol PushRelayForwarderDriver: Sendable {
    func start(closed: @escaping @Sendable () -> Void)
    func invoke(_ call: PushRelayForwarderCall, reply: @escaping @Sendable (PushRelayForwarderResponse) -> Void)
    func close()
}

private final class NativePushRelayForwarderDriver: PushRelayForwarderDriver, @unchecked Sendable {
    private let connection: NSXPCConnection
    private let policy: XPCPeerPolicy
    init(serviceName: String, policy: XPCPeerPolicy) {
        self.policy = policy
        connection = NSXPCConnection(machServiceName: serviceName, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: TransportAuthorityXPCProtocol.self)
        policy.configure(connection)
    }
    func start(closed: @escaping @Sendable () -> Void) {
        connection.interruptionHandler = closed; connection.invalidationHandler = closed; connection.activate()
    }
    func invoke(_ call: PushRelayForwarderCall, reply: @escaping @Sendable (PushRelayForwarderResponse) -> Void) {
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in reply(.failed) }) as? any TransportAuthorityXPCProtocol else {
            reply(.failed); return
        }
        switch call {
        case .hello: proxy.hello { [self] in checked(.version($0), reply) }
        case .version: proxy.pushRelayVersion { [self] in checked(.version($0), reply) }
        case .work: proxy.pushRelayWork { [self] in checked(.work($0), reply) }
        case .result(let data): proxy.pushRelayResult(data) { [self] in checked(.accepted($0), reply) }
        case .phoneRelayUpgrade(let connection): proxy.phoneRelayUpgrade(connection) { [self] in checked(.upgrade($0), reply) }
        }
    }
    private func checked(_ response: PushRelayForwarderResponse, _ reply: @Sendable (PushRelayForwarderResponse) -> Void) {
        do { _ = try policy.verifyCredentials(connection); reply(response) } catch { reply(.failed) }
    }
    func close() { connection.invalidate() }
    deinit { connection.invalidate() }
}

/// Transport's half of the push relay. It fetches requests that Root signed, sends each one to the owner's relay,
/// and returns the HTTP status, `Retry-After` and body to Root. It holds no key and cannot change a signed byte.
/// It owns its own Root connection, so a failure here never closes the approval channel.
/// With a listener port, it also keeps the Mac reachable for phones through the same relay, on the same Root connection.
public actor PushRelayForwarder {
    static let requestTimeoutSeconds: TimeInterval = 20
    /// Version 2 adds the connections of phones. Root and Transport come from one signed release.
    static let version: UInt64 = 2
    private let driver: any PushRelayForwarderDriver
    private let send: @Sendable (URLRequest) async throws -> HTTPSReply
    private let timeout: UInt64
    private let verifyAccount: @Sendable () throws -> Void
    private var started = false
    private var closed = false
    private var pending: (id: UUID, continuation: CheckedContinuation<PushRelayForwarderResponse, any Error>)?
    private var timer: Task<Void, Never>?
    // Root serves one call at a time on a connection.
    private var calling = false
    private var waiting: [CheckedContinuation<Void, Never>] = []
    private let phoneRelayPort: PhoneRelayPort?
    private var phoneRelay: PushRelayEndpoint?
    private var connector: Task<Void, Never>?

    public init(serviceName: String, transportUID: uid_t, authorityPolicy: XPCPeerPolicy, timeoutMilliseconds: UInt64 = 5000,
                phoneRelayPort: PhoneRelayPort? = nil) throws {
        guard transportUID > 0, transportUID < UInt32.max, authorityPolicy.expectedUserID == 0,
              MacServiceNamespace.validServiceName(serviceName), (1...60_000).contains(timeoutMilliseconds) else {
            throw PushRelayForwarderError.invalidConfiguration
        }
        let http = try HTTPSTransport(timeoutSeconds: Self.requestTimeoutSeconds)
        self.init(driver: NativePushRelayForwarderDriver(serviceName: serviceName, policy: authorityPolicy),
            timeoutMilliseconds: timeoutMilliseconds, send: { try await http.send($0) }, verifyAccount: {
                guard getuid() == transportUID, geteuid() == transportUID else { throw ApprovalTransportStartupError.wrongAccount }
            }, phoneRelayPort: phoneRelayPort)
    }

    init(driver: any PushRelayForwarderDriver, timeoutMilliseconds: UInt64 = 5000,
         send: @escaping @Sendable (URLRequest) async throws -> HTTPSReply, verifyAccount: @escaping @Sendable () throws -> Void = {},
         phoneRelayPort: PhoneRelayPort? = nil) {
        self.phoneRelayPort = phoneRelayPort; self.driver = driver; timeout = timeoutMilliseconds; self.send = send; self.verifyAccount = verifyAccount
    }
    deinit { timer?.cancel(); connector?.cancel(); driver.close() }

    public func start() async throws {
        try verifyAccount()
        guard !started, !closed else { throw PushRelayForwarderError.closed }
        started = true
        driver.start { [weak self] in Task { await self?.close() } }
        do {
            guard case .version(1) = try await call(.hello) else { throw PushRelayForwarderError.unsupportedVersion }
            guard case .version(Self.version) = try await call(.version) else { throw PushRelayForwarderError.unsupportedVersion }
        } catch { close(); throw error }
        startConnector()
    }

    /// One batch. Returns the number of requests sent.
    @discardableResult
    public func poll() async throws -> Int {
        guard started, !closed else { throw PushRelayForwarderError.closed }
        do {
            guard case .work(let bytes?) = try await call(.work) else { throw PushRelayForwarderError.invalidMessage }
            let batch: PushRelayWorkBatch
            do { batch = try PushRelayWorkBatch.decode(bytes) } catch { throw PushRelayForwarderError.invalidMessage }
            phoneRelay = batch.phoneRelay
            for item in batch.items {
                let result: PushRelayWorkResult
                do {
                    let reply = try await send(item.request.urlRequest(timeoutSeconds: Self.requestTimeoutSeconds))
                    let body = reply.body.count <= PushRelayWorkResult.maximumBodyBytes ? reply.body : Data()
                    let retry = reply.retryAfter.flatMap { value in
                        value.utf8.count <= 32 && !value.isEmpty && value.utf8.allSatisfy({ (0x30...0x39).contains($0) }) ? value : nil
                    }
                    result = try PushRelayWorkResult(workID: item.workID, status: reply.status, retryAfter: retry, body: body)
                } catch is CancellationError { throw CancellationError() }
                catch { result = try PushRelayWorkResult(workID: item.workID, status: 0, retryAfter: nil, body: Data()) }
                guard case .accepted(true) = try await call(.result(result.encode())) else { throw PushRelayForwarderError.invalidMessage }
            }
            return batch.items.count
        } catch { close(); throw error }
    }

    /// Polls quickly while Root has work, and every `intervalMilliseconds` while it has none.
    public func run(intervalMilliseconds: UInt64) async throws {
        guard (100...60_000).contains(intervalMilliseconds) else { throw PushRelayForwarderError.invalidConfiguration }
        do {
            try await start()
            while true {
                try Task.checkCancellation()
                let sent = try await poll()
                try await Task.sleep(for: .milliseconds(sent > 0 ? 50 : intervalMilliseconds))
            }
        } catch { close(); throw error }
    }

    public func close() {
        guard !closed else { return }
        closed = true; timer?.cancel(); timer = nil; phoneRelay = nil; connector?.cancel(); driver.close()
        let previous = pending; pending = nil; previous?.continuation.resume(throwing: PushRelayForwarderError.closed)
    }

    private func startConnector() {
        guard !closed, let phoneRelayPort else { return }
        let connector = PhoneRelayConnector(address: { [weak self] in await self?.phoneRelay },
            sign: { [weak self] connection in
                guard let self else { throw PushRelayForwarderError.closed }
                // An ended phone connection must not end the Root connection, as a cancelled call does.
                return try await Task { try await self.upgrade(connection) }.value
            }, port: phoneRelayPort)
        self.connector = Task { try? await connector.run() }
    }
    private func upgrade(_ connection: Data?) async throws -> PhoneRelayUpgrade? {
        do {
            guard case .upgrade(let bytes?) = try await call(.phoneRelayUpgrade(connection ?? Data())) else { throw PushRelayForwarderError.invalidMessage }
            if bytes.isEmpty { return nil }
            guard let upgrade = try? PhoneRelayUpgrade.decode(bytes), upgrade.kind == (connection == nil ? .control : .connection) else {
                throw PushRelayForwarderError.invalidMessage
            }
            return upgrade
        } catch { close(); throw error }
    }

    /// Calls wait for each other, in order.
    private func call(_ call: PushRelayForwarderCall) async throws -> PushRelayForwarderResponse {
        if calling { await withCheckedContinuation { waiting.append($0) } } else { calling = true }
        defer { if waiting.isEmpty { calling = false } else { waiting.removeFirst().resume() } }
        return try await perform(call)
    }
    private func perform(_ call: PushRelayForwarderCall) async throws -> PushRelayForwarderResponse {
        try verifyAccount(); try Task.checkCancellation()
        guard !closed else { throw PushRelayForwarderError.closed }
        guard pending == nil else { throw PushRelayForwarderError.closed }
        let id = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                pending = (id, continuation)
                timer = Task { [weak self, timeout] in
                    do { try await Task.sleep(for: .milliseconds(timeout)) } catch { return }
                    await self?.expire(id)
                }
                driver.invoke(call) { [weak self] response in Task { await self?.complete(id, response) } }
            }
        } onCancel: { [weak self] in Task { await self?.close() } }
    }
    private func complete(_ id: UUID, _ response: PushRelayForwarderResponse) {
        guard let pending, pending.id == id, !closed else { return }
        self.pending = nil; timer?.cancel(); timer = nil
        if case .failed = response { pending.continuation.resume(throwing: PushRelayForwarderError.closed); close() }
        else { pending.continuation.resume(returning: response) }
    }
    private func expire(_ id: UUID) {
        guard let pending, pending.id == id else { return }
        self.pending = nil; pending.continuation.resume(throwing: PushRelayForwarderError.timedOut); close()
    }
}
