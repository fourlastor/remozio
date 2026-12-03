import CryptoKit
import Foundation
import OSLog
import RemozioProtocol

/// The local app selects this lane through a peer-checked Setup connection.
@objc public protocol SetupUninstallXPCProtocol {
    func uninstallOffer(reply: @escaping @Sendable (Data) -> Void)
    func uninstallBegin(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    func uninstallStatus(reply: @escaping @Sendable (Data) -> Void)
    func uninstallRemovalScope(reply: @escaping @Sendable (Data) -> Void)
    func uninstallCancel(_ authorization: Data?, reply: @escaping @Sendable (Data) -> Void)
    func uninstallPrepareFinalizer(_ previewDigest: Data, authorization: Data,
                                   reply: @escaping @Sendable (Data, FileHandle?) -> Void)
}

public enum SetupUninstallReplyError: UInt64, Error {
    case offerExpired = 0
    case previewChanged = 1
    case wrongPeer = 2
    case authorizationDenied = 3
    case invalidOffer = 4
    case invalidRequest = 5
    case alreadyStarted = 6
    case unavailable = 7
    case fullDiskAccessDenied = 8
    case fullDiskAccessIndeterminate = 9
    case fullDiskAccessProbeUnavailable = 10
    case shortcutConflict = 11
    case removalCommitted = 12
    case uninstallRecoveryRequired = 13

    /// Decode the bounded failure payload from an authenticated Setup reply.
    public static func decode(_ bytes: Data) throws -> Self {
        try SetupUninstallWire.decodeFailure(bytes)
    }

    init(_ error: any Error) {
        switch error {
        case UninstallDrainError.offerExpired: self = .offerExpired
        case UninstallDrainError.stalePreview: self = .previewChanged
        case UninstallDrainError.wrongPeer, XPCPeerPolicyError.wrongPeer, XPCPeerPolicyError.wrongConnection:
            self = .wrongPeer
        case SetupAdministratorAuthorizationError.invalidExternalForm:
            self = .invalidRequest
        case UninstallDrainError.authorizationRequired, is SetupAdministratorAuthorizationError:
            self = .authorizationDenied
        case UninstallDrainError.invalidOffer: self = .invalidOffer
        case AdministrativeSetupChannelError.invalidMessage, is CBORError: self = .invalidRequest
        case UninstallDrainError.alreadyStarted: self = .alreadyStarted
        case UninstallDrainError.removalCommitted: self = .removalCommitted
        case UninstallRemovalPermission.fullDiskAccessDenied: self = .fullDiskAccessDenied
        case UninstallRemovalPermission.fullDiskAccessIndeterminate: self = .fullDiskAccessIndeterminate
        case UninstallRemovalPermission.fullDiskAccessProbeUnavailable: self = .fullDiskAccessProbeUnavailable
        case PackageBootstrapError.shortcutConflict: self = .shortcutConflict
        case PackageBootstrapError.uninstallRecoveryRequired: self = .uninstallRecoveryRequired
        default: self = .unavailable
        }
    }
}

struct SetupUninstallDiagnostics {
    enum Operation: String {
        case offer, status
        case prepareFinalizer = "prepare_finalizer"
    }

    enum Stage: String {
        case connection, console, preview, response, client
        case routePeer = "route_peer"
        case routeOwner = "route_owner"
        case routeLane = "route_lane"
        case routeDispatch = "route_dispatch"
        case routeReply = "route_reply"
        case verifyHost = "verify_host"
        case openCoordinator = "open_coordinator"
        case readDrain = "read_drain"
        case operatorIdentity = "operator_identity"
        case fullDiskAccess = "full_disk_access"
        case operatorRecheck = "operator_recheck"
        case fallbackHost = "fallback_host"
        case fallbackOperator = "fallback_operator"
        case fallbackFence = "fallback_fence"
        case finalizerQuiescence = "finalizer_quiescence"
        case commitRemoval = "commit_removal"
        case effectPlan = "effect_plan"
        case effectIntent = "effect_intent"
        case effectInspect = "effect_inspect"
        case effectPerform = "effect_perform"
        case effectVerify = "effect_verify"
        case effectCompletion = "effect_completion"
        case finalizerArm = "finalizer_arm"
        case finalizerEndpoint = "finalizer_endpoint"
        case clientAuthorization = "client_authorization"
        case clientRequest = "client_request"
        case clientReply = "client_reply"
        case clientHandoff = "client_handoff"
    }

    private static let logger = Logger(subsystem: "dev.sebastiano.remozio", category: "uninstall-lane")
    private let operation: Operation
    private let started = DispatchTime.now()
    private var stageStarted = DispatchTime.now()
    private var stage: Stage

    init(_ operation: Operation, stage: Stage) {
        self.operation = operation
        self.stage = stage
    }

    mutating func begin(_ next: Stage) {
        finishedStage()
        stage = next
        stageStarted = .now()
    }

    func finishedStage() {
        let duration = elapsed(since: stageStarted)
        Self.logger.notice("uninstall_lane_phase operation=\(operation.rawValue, privacy: .public) stage=\(stage.rawValue, privacy: .public) elapsed_ms=\(duration, privacy: .public)")
    }

    func failed(_ error: any Error, reply: SetupUninstallReplyError?, fallback: Bool = false) {
        let event = fallback ? "uninstall_lane_fallback" : "uninstall_lane_failed"
        let fields = Self.errorFields(error)
        let code = reply.map { String($0.rawValue) } ?? "none"
        let duration = elapsed(since: stageStarted)
        let total = elapsed(since: started)
        Self.logger.error("\(event, privacy: .public) operation=\(operation.rawValue, privacy: .public) stage=\(stage.rawValue, privacy: .public) \(fields, privacy: .public) reply=\(code, privacy: .public) elapsed_ms=\(duration, privacy: .public) total_ms=\(total, privacy: .public)")
    }

    func refused(_ reply: SetupUninstallReplyError) {
        let total = elapsed(since: started)
        Self.logger.error("uninstall_lane_refused operation=\(operation.rawValue, privacy: .public) stage=\(stage.rawValue, privacy: .public) reply=\(reply.rawValue, privacy: .public) total_ms=\(total, privacy: .public)")
    }

    static func errorFields(_ error: any Error) -> String {
        let type = String(describing: Swift.type(of: error))
        let safeType = !type.isEmpty && type.utf8.count <= 80 && type.utf8.allSatisfy {
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 95
        }
        let fields = "error_type=\(safeType ? type : "unknown")"
        if case UninstallDrainError.wrongInstallation = error { return fields + " error_case=wrong_installation" }
        if case AdministrativeSetupChannelError.timedOut = error { return fields + " error_case=timed_out" }
        if case AdministrativeSetupChannelError.closed = error { return fields + " error_case=closed" }
        if case AdministrativeSetupChannelError.invalidMessage = error { return fields + " error_case=invalid_message" }
        if case .invalidResult(let code, let hasError)? = error as? UninstallNativeReceipts.QueryFailure {
            return fields + " exit_code=\(code) stderr_present=\(hasError)"
        }
        return fields
    }

    private func elapsed(since time: DispatchTime) -> UInt64 {
        (DispatchTime.now().uptimeNanoseconds - time.uptimeNanoseconds) / 1_000_000
    }
}

enum SetupUninstallWire {
    struct Offer: Equatable, Sendable {
        let request: UninstallDrainRequest
        let preview: MacUninstallPreview
    }
    struct RemovalScope: Equatable, Sendable {
        let previewDigest: Data
        let preview: MacUninstallPreview
    }
    enum FinalizerProgress: Equatable { case pending, ready(UUID) }

    static let version: UInt64 = 1
    static let offerLifetime: Duration = .seconds(120)
    static let maximumPreviewBytes = 256 * 1024
    private static let small = try! CBORLimits(maxBytes: 256, maxDepth: 1, maxItems: 9)
    private static let offerLimits = try! CBORLimits(maxBytes: maximumPreviewBytes + 256, maxDepth: 1, maxItems: 11)

    static func finalizerProgress(_ progress: FinalizerProgress) throws -> Data {
        let attempt: CBORValue
        switch progress {
        case .pending: attempt = .null
        case .ready(let id): attempt = .bytes(ServiceAccountPlan.bytes(id))
        }
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.finalizer"),
            2: attempt]), limits: small)
    }

    static func decodeFinalizerProgress(_ data: Data) throws -> FinalizerProgress {
        guard case .map(let fields) = try DeterministicCBOR.decode(data, limits: small),
              Set(fields.keys) == [0, 1, 2], fields[0] == .unsigned(version),
              fields[1] == .text("setup.uninstall.finalizer") else { throw AdministrativeSetupChannelError.invalidMessage }
        switch fields[2] {
        case .some(.null): return .pending
        case .bytes(let bytes) where bytes.count == 16:
            return .ready(bytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) })
        default: throw AdministrativeSetupChannelError.invalidMessage
        }
    }

    static func failure(_ error: SetupUninstallReplyError) -> Data {
        // The fixed tag and raw code always fit the bounded encoder.
        try! DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.error"),
            2: .unsigned(error.rawValue)]), limits: small)
    }

    static func decodeFailure(_ bytes: Data) throws -> SetupUninstallReplyError {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: small),
              Set(fields.keys) == [0, 1, 2], fields[0] == .unsigned(version),
              fields[1] == .text("setup.uninstall.error"), case .unsigned(let code) = fields[2],
              let error = SetupUninstallReplyError(rawValue: code) else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        return error
    }

    static func begin(_ bytes: Data) throws -> UninstallDrainRequest {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: small),
              Set(fields.keys) == [0, 1, 2, 3], fields[0] == .unsigned(version), fields[1] == .text("setup.uninstall.begin"),
              case .bytes(let offer) = fields[2], offer.count == 16,
              case .bytes(let digest) = fields[3], digest.count == 32 else { throw AdministrativeSetupChannelError.invalidMessage }
        let id = offer.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
        let request = UninstallDrainRequest(offerID: id, previewDigest: digest)
        guard try begin(request) == bytes else { throw AdministrativeSetupChannelError.invalidMessage }
        return request
    }

    static func begin(_ request: UninstallDrainRequest) throws -> Data {
        guard request.previewDigest.count == 32 else { throw AdministrativeSetupChannelError.invalidMessage }
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.begin"),
            2: .bytes(ServiceAccountPlan.bytes(request.offerID)), 3: .bytes(request.previewDigest)]), limits: small)
    }

    static func offer(request: UninstallDrainRequest, preview: UninstallPreview) throws -> Data {
        let bytes = try UninstallDrainRecord.previewBytes(preview)
        guard bytes.count <= maximumPreviewBytes, try UninstallDrainRecord.digest(preview) == request.previewDigest else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.offer"),
            2: .bytes(ServiceAccountPlan.bytes(request.offerID)), 3: .bytes(request.previewDigest),
            4: .bytes(bytes)]), limits: offerLimits)
    }

    static func decodeOffer(_ bytes: Data) throws -> Offer {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: offerLimits),
              Set(fields.keys) == [0, 1, 2, 3, 4], fields[0] == .unsigned(version),
              fields[1] == .text("setup.uninstall.offer"),
              case .bytes(let offerID) = fields[2], offerID.count == 16,
              case .bytes(let digest) = fields[3], digest.count == 32,
              case .bytes(let preview) = fields[4], preview.count <= maximumPreviewBytes,
              Data(SHA256.hash(data: preview)) == digest else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        let id = offerID.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
        return Offer(request: .init(offerID: id, previewDigest: digest),
                     preview: try JSONDecoder().decode(MacUninstallPreview.self, from: preview))
    }

    static func status(_ status: UninstallDrainStatus) throws -> Data {
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.status"),
            2: .unsigned(status.rawValue)]), limits: small)
    }

    static func decodeStatus(_ bytes: Data) throws -> UninstallDrainStatus {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: small),
              Set(fields.keys) == [0, 1, 2], fields[0] == .unsigned(version),
              fields[1] == .text("setup.uninstall.status"), case .unsigned(let raw) = fields[2],
              let status = UninstallDrainStatus(rawValue: raw) else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        return status
    }

    static func removalScope(_ preview: UninstallPreview?) throws -> Data {
        let fields: [UInt64: CBORValue]
        if let preview {
            let bytes = try UninstallDrainRecord.previewBytes(preview)
            guard bytes.count <= maximumPreviewBytes else { throw AdministrativeSetupChannelError.invalidMessage }
            fields = [0: .unsigned(version), 1: .text("setup.uninstall.scope"),
                      2: .bytes(Data(SHA256.hash(data: bytes))), 3: .bytes(bytes)]
        } else {
            fields = [0: .unsigned(version), 1: .text("setup.uninstall.scope")]
        }
        return try DeterministicCBOR.encode(.map(fields), limits: offerLimits)
    }

    static func decodeRemovalScope(_ bytes: Data) throws -> RemovalScope? {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: offerLimits),
              fields[0] == .unsigned(version), fields[1] == .text("setup.uninstall.scope") else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        if Set(fields.keys) == [0, 1] { return nil }
        guard Set(fields.keys) == [0, 1, 2, 3], case .bytes(let digest) = fields[2],
              case .bytes(let preview) = fields[3], preview.count <= maximumPreviewBytes,
              Data(SHA256.hash(data: preview)) == digest else { throw AdministrativeSetupChannelError.invalidMessage }
        return try RemovalScope(previewDigest: digest, preview: JSONDecoder().decode(MacUninstallPreview.self, from: preview))
    }
}

/// Display fields from the authenticated offer. The request keeps the digest of the original bytes.
public struct MacUninstallPreview: Decodable, Equatable, Sendable {
    struct FileIdentity: Decodable, Equatable, Sendable {
        let device: UInt32
        let inode: UInt64
    }

    public struct Account: Decodable, Equatable, Sendable {
        public let ownerUID: UInt32
        public let enrolled: Bool
    }

    public struct DedicatedAccount: Decodable, Equatable, Sendable {
        public let name: String
        public let number: UInt32
        public let userPresent: Bool
        public let groupPresent: Bool
    }

    public struct Job: Decodable, Equatable, Sendable {
        public let label: String
        public let plistPath: String?
    }

    public let bundlePath: String
    public let protectedRootPath: String
    private let applicationEntryPath: String
    private let applicationEntryIdentity: FileIdentity?
    public var installedShortcutPath: String? { applicationEntryIdentity == nil ? nil : applicationEntryPath }
    public let accounts: [Account]
    public let dedicatedAccounts: [DedicatedAccount]
    public let recordedJobs: [Job]
    public let receiptIdentifiers: [String]
}
