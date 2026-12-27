import Foundation
import Security

enum RetainedSetupTransportStartupClient {
    typealias Reply = (UInt64, Data?)
    typealias Read = (RetainedSetupTransportStartupScope, Data, ContinuousClock.Instant) async throws -> Reply

    static func select(host: GatewaySettingsConsumerHostConfiguration,
        requireCurrent: () throws -> Void,
        read: Read? = nil,
        now: () -> ContinuousClock.Instant = { .now }) async throws -> RetainedSetupTransportStartupProjection {
        guard let scope = try RetainedSetupTransportStartupScope.select(host) else { return .ordinary }
        try Task.checkCancellation()
        let deadline = now().advanced(by: .seconds(5))
        try requireCurrent()
        var challenge = Data(count: 32)
        let status = challenge.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw MachineUpdateRoleChallengeError.randomFailure }
        let query = read ?? { try await nativeRead(scope: $0, challenge: $1, deadline: $2) }
        let (raw, digest) = try await query(scope, challenge, deadline)
        try Task.checkCancellation()
        try requireCurrent()
        guard now() < deadline else { throw MachineUpdateConsumerHealthChannelError.timedOut }
        return try .decodeReply(mode: raw, data: digest, scope: scope, challenge: challenge)
    }

    /// A pending process polls only the signed read-only view. It cannot turn a later reply into an owner.
    static func waitForPromotion(read: () async throws -> RetainedSetupTransportStartupProjection,
        pause: () async throws -> Void = { try await Task.sleep(for: .seconds(1)) }) async throws {
        while true {
            try Task.checkCancellation()
            do {
                switch try await read() {
                case .ordinary: return
                case .promotionPending: break
                case .activationHealth: throw GatewayPreparationError.changedScope
                }
            } catch let error as MachineUpdateConsumerHealthChannelError
                    where error == .closed || error == .timedOut || error == .invalidReply {
                // Authority may be retiring its pending process. The next request rechecks the new startup scope.
            }
            try await pause()
        }
    }

    private static func nativeRead(scope: RetainedSetupTransportStartupScope, challenge: Data,
        deadline: ContinuousClock.Instant) async throws -> Reply {
        let code = scope.authorityCode
        let policy = try XPCPeerPolicy(teamID: code.teamID, componentIdentifier: code.identifier,
            approvedCodeDirectoryHashes: [code.codeDirectoryHash], expectedUserID: 0)
        let name = try MachineUpdateRetainedSetupHealthService.transportStartupView(accountID: scope.binding.accountID)
        let connection = NSXPCConnection(machServiceName: name, options: .privileged)
        policy.configure(connection)
        connection.remoteObjectInterface = NSXPCInterface(with: RetainedSetupTransportStartupXPCProtocol.self)
        return try await Request(connection).perform(challenge: challenge, until: deadline, policy: policy)
    }

    private final class Request: @unchecked Sendable {
        private let connection: NSXPCConnection
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Reply, any Error>?
        private var outcome: Result<Reply, any Error>?

        init(_ connection: NSXPCConnection) { self.connection = connection }

        func perform(challenge: Data, until deadline: ContinuousClock.Instant,
            policy: XPCPeerPolicy) async throws -> Reply {
            connection.interruptionHandler = { [weak self] in self?.fail(MachineUpdateConsumerHealthChannelError.closed) }
            connection.invalidationHandler = { [weak self] in self?.fail(MachineUpdateConsumerHealthChannelError.closed) }
            let timer = Task { [weak self] in
                do { try await ContinuousClock().sleep(until: deadline) } catch { return }
                self?.fail(MachineUpdateConsumerHealthChannelError.timedOut)
            }
            defer { timer.cancel(); connection.invalidate() }
            do {
                let reply = try await withTaskCancellationHandler {
                    try Task.checkCancellation()
                    guard ContinuousClock.now < deadline else { throw MachineUpdateConsumerHealthChannelError.timedOut }
                    return try await withCheckedThrowingContinuation { continuation in
                        let ready = lock.withLock {
                            if let outcome { continuation.resume(with: outcome); return false }
                            self.continuation = continuation
                            return true
                        }
                        guard ready else { return }
                        connection.activate()
                        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ [weak self] _ in
                            self?.fail(MachineUpdateConsumerHealthChannelError.closed)
                        }) as? any RetainedSetupTransportStartupXPCProtocol else {
                            fail(MachineUpdateConsumerHealthChannelError.closed)
                            return
                        }
                        proxy.readTransportStartupMode(challenge) { [weak self] mode, digest in
                            guard let self else { return }
                            self.finish(Result {
                                guard ContinuousClock.now < deadline else { throw MachineUpdateConsumerHealthChannelError.timedOut }
                                _ = try policy.verifyCredentials(self.connection)
                                return (mode, digest)
                            })
                        }
                    }
                } onCancel: { [weak self] in self?.fail(CancellationError()) }
                try Task.checkCancellation()
                return reply
            } catch {
                try Task.checkCancellation()
                throw error
            }
        }

        private func fail(_ error: any Error) { finish(.failure(error)) }

        private func finish(_ result: Result<Reply, any Error>) {
            let resumed: CheckedContinuation<Reply, any Error>? = lock.withLock {
                guard outcome == nil else { return nil }
                outcome = result
                let pending = continuation
                continuation = nil
                return pending
            }
            resumed?.resume(with: result)
        }
    }
}
