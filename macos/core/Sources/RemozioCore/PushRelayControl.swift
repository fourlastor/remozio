import Darwin
import Foundation
import OSLog
import RemozioProtocol

enum PushRelaySettingsDiagnostic: String {
    case configurationMissing = "configuration_missing"
    case configurationAccessDenied = "configuration_access_denied"
    case configurationUntrusted = "configuration_untrusted"
    case configurationReadFailed = "configuration_read_failed"
    case configurationInvalid = "configuration_invalid"
    case requestInvalid = "request_invalid"
    case connectionFailed = "connection_failed"
    case connectionInterrupted = "connection_interrupted"
    case connectionInvalidated = "connection_invalidated"
    case connectionTimedOut = "connection_timed_out"
    case replyPeerRejected = "reply_peer_rejected"
    case replyMissing = "reply_missing"
    case replyInvalid = "reply_invalid"
    case authorityKeyUnavailable = "authority_key_unavailable"
    case authorityEndpointUnavailable = "authority_endpoint_unavailable"
    case authorityCallerRejected = "authority_caller_rejected"
    case authorityBusy = "authority_busy"
    case authorityRequestInvalid = "authority_request_invalid"
    case authorityControlFailed = "authority_control_failed"

    private static let logger = Logger(subsystem: "dev.sebastiano.remozio", category: "push-relay-settings")

    func record() {
        Self.logger.error("push_relay_settings_failed reason=\(rawValue, privacy: .public)")
    }

    /// Root's time for one settings call, from arrival to reply. The app gives up after its configured timeout.
    static func recordRootDuration(milliseconds: UInt64, request: String) {
        logger.notice("push_relay_settings_root request=\(request, privacy: .public) elapsed_ms=\(milliseconds, privacy: .public)")
    }

    static func recordUnconfiguredEndpoint() {
        logger.notice("push_relay_settings_startup reason=authority_endpoint_not_configured")
    }

    static func configurationFailure(_ error: any Error) -> Self {
        switch error {
        case JournalLeaseError.system(ENOENT): .configurationMissing
        case JournalLeaseError.system(EACCES), JournalLeaseError.system(EPERM): .configurationAccessDenied
        case JournalLeaseError.unsafeMetadata, JournalLeaseError.identityChanged: .configurationUntrusted
        case JournalLeaseError.system: .configurationReadFailed
        default: .configurationInvalid
        }
    }

    static func transportFailure(_ error: any Error) -> Self {
        let failure = error as NSError
        guard failure.domain == NSCocoaErrorDomain else { return .connectionFailed }
        switch CocoaError.Code(rawValue: failure.code) {
        case .xpcConnectionInterrupted: return .connectionInterrupted
        case .xpcConnectionInvalid: return .connectionInvalidated
        case .xpcConnectionReplyInvalid: return .replyInvalid
        default: return .connectionFailed
        }
    }
}

/// The owner's push relay settings call from the app to Root.
/// The XPC peer policy proves that the caller is the owner's signed app. No administrator prompt is needed:
/// the relay URL and the relay's answers grant no approval authority.
public enum PushRelayControlRequest: Sendable, Equatable {
    case read
    case set(String)
    case clear
    case check
    /// The address is the one on the owner's screen. The token must not reach another relay.
    case setAccess(PushRelayAccessToken, endpoint: String)
    case removeAccess

    public func encode() throws -> Data {
        var fields: [UInt64: CBORValue] = [0: .unsigned(1)]
        switch self {
        case .read: fields[1] = .unsigned(0)
        case .set(let text): fields[1] = .unsigned(1); fields[2] = .text(text)
        case .clear: fields[1] = .unsigned(2)
        case .check: fields[1] = .unsigned(3)
        case .setAccess(let token, let endpoint):
            fields[1] = .unsigned(4); fields[2] = .text(token.clientID); fields[3] = .text(token.clientSecret); fields[4] = .text(endpoint)
        case .removeAccess: fields[1] = .unsigned(5)
        }
        return try DeterministicCBOR.encode(.map(fields), limits: PushRelayControlReply.limits)
    }

    /// The operation's name for logs. It never includes the URL or the Access token.
    var diagnosticName: String {
        switch self {
        case .read: "read"
        case .set: "set"
        case .clear: "clear"
        case .check: "check"
        case .setAccess: "set_access"
        case .removeAccess: "remove_access"
        }
    }

    public static func decode(_ bytes: Data) throws -> PushRelayControlRequest {
        guard case .map(let f) = try DeterministicCBOR.decode(bytes, limits: PushRelayControlReply.limits), f[0] == .unsigned(1),
              case .unsigned(let operation) = f[1] else { throw PushRelayError.invalidReply }
        switch (operation, f[2]) {
        case (0, nil) where f.count == 2: return .read
        case (1, .text(let text)?) where f.count == 3 && text.utf8.count <= 300: return .set(text)
        case (2, nil) where f.count == 2: return .clear
        case (3, nil) where f.count == 2: return .check
        case (4, _?) where f.count == 5:
            guard let token = try PushRelayAccessToken.decode(f[2], f[3]), case .text(let endpoint) = f[4] else { throw PushRelayError.invalidReply }
            return .setAccess(token, endpoint: endpoint)
        case (5, nil) where f.count == 2: return .removeAccess
        default: throw PushRelayError.invalidReply
        }
    }
}

/// What Root reports to the app. `invalidURL` answers a `set` with a URL that Root refused; nothing changed.
public struct PushRelayControlReply: Sendable, Equatable {
    public enum Status: UInt64, Sendable {
        case notConfigured = 0, checking, ready, macNotAllowed, relayMisconfigured, clockRejected, unreachable, invalidURL, requestRefused, accessRefused
    }
    public let status: Status
    public let endpoint: String?
    public let projectID: String?
    public let packageName: String?
    /// An Access token is saved. Root never returns its values.
    public let hasAccessToken: Bool
    /// The relay's last answer said that Access protects it and that phones may connect through it.
    public let allowsPhones: Bool
    /// The Worker secret that allows this Mac. The value is this Mac's public relay key.
    public let allowance: PushRelayMacAllowance

    static var limits: CBORLimits { get throws { try CBORLimits(maxBytes: 4096, maxDepth: 1, maxItems: 32) } }

    public init(status: Status, endpoint: String?, projectID: String?, packageName: String?, hasAccessToken: Bool = false,
                allowsPhones: Bool = false, allowance: PushRelayMacAllowance) {
        self.status = status; self.endpoint = endpoint; self.projectID = projectID; self.packageName = packageName
        self.hasAccessToken = hasAccessToken; self.allowsPhones = allowsPhones; self.allowance = allowance
    }

    public func encode() throws -> Data {
        var fields: [UInt64: CBORValue] = [0: .unsigned(1), 1: .unsigned(status.rawValue), 5: .bytes(allowance.publicKey),
            6: .boolean(hasAccessToken), 7: .boolean(allowsPhones)]
        if let endpoint { fields[2] = .text(endpoint) }
        if let projectID { fields[3] = .text(projectID) }
        if let packageName { fields[4] = .text(packageName) }
        return try DeterministicCBOR.encode(.map(fields), limits: Self.limits)
    }

    public static func decode(_ bytes: Data) throws -> PushRelayControlReply {
        guard case .map(let f) = try DeterministicCBOR.decode(bytes, limits: limits), f[0] == .unsigned(1),
              Set(f.keys).isSubset(of: [0, 1, 2, 3, 4, 5, 6, 7]),
              case .unsigned(let raw) = f[1], let status = Status(rawValue: raw), case .bytes(let key) = f[5],
              case .boolean(let hasAccessToken) = f[6], case .boolean(let allowsPhones) = f[7] else {
            throw PushRelayError.invalidReply
        }
        func text(_ key: UInt64) throws -> String? {
            guard let value = f[key] else { return nil }
            guard case .text(let string) = value else { throw PushRelayError.invalidReply }
            return string
        }
        return PushRelayControlReply(status: status, endpoint: try text(2), projectID: try text(3), packageName: try text(4),
            hasAccessToken: hasAccessToken, allowsPhones: allowsPhones,
            allowance: try PushRelayMacAllowance(publicKey: key))
    }
}

extension PushRelayRoot {
    /// Handles one owner call. Only `set` with an invalid URL is answered without a change.
    func control(_ request: PushRelayControlRequest) throws -> PushRelayControlReply {
        var refused = false
        switch request {
        case .read: break
        case .set(let text):
            if let endpoint = try? PushRelayEndpoint(text) { try setEndpoint(endpoint) } else { refused = true }
        case .clear: try setEndpoint(nil)
        case .check: check()
        case .setAccess(let token, let endpoint): try setAccess(token, shown: endpoint)
        case .removeAccess: try setAccess(nil)
        }
        let settings = try settings()
        let status: PushRelayControlReply.Status = if refused { .invalidURL } else {
            switch (settings, self.status) {
            case (nil, _): .notConfigured
            case (_, .notConfigured), (_, .checking): .checking
            case (_, .ready): .ready
            case (_, .macNotAllowed): .macNotAllowed
            case (_, .relayMisconfigured): .relayMisconfigured
            case (_, .clockRejected): .clockRejected
            case (_, .unreachable): .unreachable
            case (_, .requestRefused): .requestRefused
            case (_, .accessRefused): .accessRefused
            }
        }
        return PushRelayControlReply(status: status, endpoint: settings?.endpoint.origin, projectID: settings?.projectID,
            packageName: settings?.packageName, hasAccessToken: settings?.access != nil, allowsPhones: allowsPhones, allowance: try PushRelayMacAllowance(publicKey: publicKey))
    }
}

/// The relay settings selector on the owner's app connection to Root.
@objc public protocol AuthorityPushRelayXPCProtocol {
    func pushRelayControl(_ payload: Data, reply: @escaping @Sendable (Data?) -> Void)
}

/// Root's side of the relay settings call. One call runs at a time on each connection.
final class PushRelayControlEndpoint: @unchecked Sendable {
    private let relay: PushRelayRoot
    private let verify: () throws -> Void
    private let reportFailure: @Sendable (PushRelaySettingsDiagnostic) -> Void
    private let lock = NSLock()
    private var busy = false

    init(relay: PushRelayRoot, verify: @escaping () throws -> Void,
         reportFailure: @escaping @Sendable (PushRelaySettingsDiagnostic) -> Void = { $0.record() }) {
        self.relay = relay
        self.verify = verify
        self.reportFailure = reportFailure
    }

    func pushRelayControl(_ payload: Data, reply: @escaping @Sendable (Data?) -> Void) {
        var diagnostic = PushRelaySettingsDiagnostic.authorityCallerRejected
        let started = DispatchTime.now().uptimeNanoseconds
        var requestName = "unknown"
        defer {
            PushRelaySettingsDiagnostic.recordRootDuration(
                milliseconds: (DispatchTime.now().uptimeNanoseconds - started) / 1_000_000, request: requestName)
        }
        do {
            try verify()
            diagnostic = .authorityBusy
            try lock.withLock { guard !busy else { throw AuthorityPresenceIPCError.unavailable }; busy = true }
            defer { lock.withLock { busy = false } }
            diagnostic = .authorityRequestInvalid
            let request = try PushRelayControlRequest.decode(payload)
            requestName = request.diagnosticName
            diagnostic = .authorityControlFailed
            reply(try relay.control(request).encode())
        } catch {
            reportFailure(diagnostic)
            reply(nil)
        }
    }
}

/// `notSetUp` means this Mac has no presence configuration yet. Command approval setup writes it.
public enum PushRelaySettingsClientError: Error, Equatable { case unavailable, timedOut, notSetUp }

/// The app's client for the relay settings call. It opens a short connection for each call.
public struct PushRelaySettingsClient: Sendable {
    private let configuration: AuthorityPresenceClientConfiguration

    public init(configuration: AuthorityPresenceClientConfiguration) { self.configuration = configuration }

    public static func forCurrentAccount() throws -> PushRelaySettingsClient {
        let file = AdministrativeSetupPublication.File.presenceClient(ownerUID: getuid()).name
        do {
            return try PushRelaySettingsClient(configuration: .load(path: RuntimePreparationPaths.sharedDirectory + "/" + file))
        } catch { throw configurationLoadFailure(error) }
    }

    /// Records why the configuration could not be loaded. A missing file means setup has not run, which the app shows as a step to take.
    static func configurationLoadFailure(_ error: any Error) -> any Error {
        let diagnostic = PushRelaySettingsDiagnostic.configurationFailure(error)
        diagnostic.record()
        return diagnostic == .configurationMissing ? PushRelaySettingsClientError.notSetUp : error
    }

    public func call(_ request: PushRelayControlRequest) async throws -> PushRelayControlReply {
        let payload: Data
        do { payload = try request.encode() }
        catch {
            PushRelaySettingsDiagnostic.requestInvalid.record()
            throw error
        }
        let policy = configuration.rootPolicy
        let box = ConnectionBox(NSXPCConnection(machServiceName: configuration.serviceName, options: .privileged))
        let connection = box.connection
        connection.remoteObjectInterface = NSXPCInterface(with: AuthorityAppXPCProtocol.self)
        policy.configure(connection)
        connection.activate()
        defer { connection.invalidate() }
        let timeout = configuration.timeoutMilliseconds
        let bytes: Data = try await withCheckedThrowingContinuation { continuation in
            let once = OnceContinuation(continuation)
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(Int(timeout))) {
                once.resume(throwing: PushRelaySettingsClientError.timedOut, diagnostic: .connectionTimedOut)
            }
            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ error in
                once.resume(throwing: PushRelaySettingsClientError.unavailable, diagnostic: .transportFailure(error))
            }) as? any AuthorityAppXPCProtocol else {
                once.resume(throwing: PushRelaySettingsClientError.unavailable, diagnostic: .connectionFailed)
                return
            }
            proxy.pushRelayControl(payload) { reply in
                do { _ = try policy.verifyCredentials(box.connection) }
                catch { once.resume(throwing: error, diagnostic: .replyPeerRejected); return }
                guard let reply else {
                    once.resume(throwing: PushRelaySettingsClientError.unavailable, diagnostic: .replyMissing)
                    return
                }
                once.resume(returning: reply)
            }
        }
        do { return try PushRelayControlReply.decode(bytes) }
        catch {
            PushRelaySettingsDiagnostic.replyInvalid.record()
            throw error
        }
    }
}

private final class ConnectionBox: @unchecked Sendable {
    let connection: NSXPCConnection
    init(_ connection: NSXPCConnection) { self.connection = connection }
}

private final class OnceContinuation: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data, any Error>?
    init(_ continuation: CheckedContinuation<Data, any Error>) { self.continuation = continuation }
    func resume(returning value: Data) { take()?.resume(returning: value) }
    func resume(throwing error: any Error, diagnostic: PushRelaySettingsDiagnostic) {
        guard let continuation = take() else { return }
        diagnostic.record()
        continuation.resume(throwing: error)
    }
    private func take() -> CheckedContinuation<Data, any Error>? { lock.withLock { defer { continuation = nil }; return continuation } }
}
