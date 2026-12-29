import Foundation

/// One fresh Root connection that forwards signed push relay requests. Factory failures release their resources before throwing.
struct PushRelayForwardingAttempt: Sendable {
    let id = UUID()
    let start: @Sendable () async throws -> Void
    let poll: @Sendable () async throws -> Void
    let close: @Sendable () async -> Void
    let intervalMilliseconds: UInt64?
    init(start: @escaping @Sendable () async throws -> Void, poll: @escaping @Sendable () async throws -> Void,
         close: @escaping @Sendable () async -> Void, intervalMilliseconds: UInt64? = nil) {
        self.start = start; self.poll = poll; self.close = close; self.intervalMilliseconds = intervalMilliseconds
    }

    /// Opens its own Root connection with the Transport identity. It grants no approval authority.
    static func native(transport: ApprovalTransportConfiguration, intervalMilliseconds: UInt64,
                       phoneRelayPort: PhoneRelayPort? = nil) throws -> Self {
        let forwarder = try PushRelayForwarder(serviceName: transport.authorityServiceName,
            transportUID: transport.serviceUID, authorityPolicy: transport.authorityPolicy, phoneRelayPort: phoneRelayPort)
        return .init(start: { try await forwarder.start() }, poll: { try await forwarder.poll() },
            close: { await forwarder.close() }, intervalMilliseconds: intervalMilliseconds)
    }

    /// A Root without the relay stops forwarding for good. Lost connections and malformed replies retry with a fresh connection.
    static func isRetryable(_ error: any Error) -> Bool {
        switch error {
        case PushRelayForwarderError.closed, PushRelayForwarderError.timedOut, PushRelayForwarderError.invalidMessage,
             PushRelayForwardingRuntimeError.closed: true
        default: false
        }
    }
}

/// Diagnostic state of push relay forwarding. It carries no request content.
public enum PushRelayForwardingStatus: Sendable, Equatable {
    case idle, starting, ready, waiting(retryMilliseconds: UInt64), failed, closed
}

public enum PushRelayForwardingRuntimeError: Error, Equatable { case invalidConfiguration, closed, busy }
