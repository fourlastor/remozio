import Foundation
import RemozioProtocol

@objc public protocol RetainedActivationSetupXPCProtocol {
    func retainedActivationHello(reply: @escaping @Sendable (UInt64) -> Void)
    func retainedActivationProgress(reply: @escaping @Sendable (Data?) -> Void)
    func performRetainedActivation(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
}

/// The wire carries only opaque scope, the current phase, and the result of a single request.
public enum SetupRetainedActivationContract {
    public static let version = AdministrativeSetupInterface.retainedActivationVersion
    static let maximumBytes = 1024

    public enum Action: UInt64, Sendable {
        case start = 1, resume
        /// A fresh offer follows an ordinary observation on this connection.
        /// After reconnecting, observe with start before requesting repair.
        case repairOrdinary = 3
    }
    public enum Phase: UInt64, Sendable {
        case plan = 1, enrollment, registration, completion, completionRecovery, promotion, ordinary, promotionPublishing, promotionPrepared
    }
    public enum State: UInt64, Sendable {
        case waiting = 1, inProgress, completed, ineligible, recoveryRequired, ambiguousTarget
        case ordinaryProcessMissing, ordinaryNotResponding

        var offersRepair: Bool { self == .ordinaryProcessMissing || self == .ordinaryNotResponding }

        fileprivate var requiresOrdinary: Bool { self == .completed || offersRepair }
    }
    public enum Refusal: UInt64, Sendable { case stale = 1, incomplete, unavailable }

    public struct Progress: Equatable, Sendable, CustomStringConvertible {
        public static let formatName = "setup.retained-activation-progress"
        public let requestID: Data
        public let token: Data
        public let phase: Phase
        public let state: State
        public var description: String { "SetupRetainedActivationContract.Progress(redacted)" }

        init(requestID: Data, token: Data, phase: Phase, state: State) throws {
            guard requestID.count == 16, token.count == 32,
                  !state.requiresOrdinary || phase == .ordinary else { throw invalid }
            self.requestID = requestID
            self.token = token
            self.phase = phase
            self.state = state
        }

        public var bytes: Data { get throws {
            try encode(Self.formatName, [2: .bytes(requestID), 3: .bytes(token),
                4: .unsigned(phase.rawValue), 5: .unsigned(state.rawValue)])
        } }

        public static func decode(_ bytes: Data) throws -> Self {
            let fields = try decodeFields(bytes, format: formatName, count: 6)
            guard case .bytes(let id) = fields[2], case .bytes(let token) = fields[3],
                  case .unsigned(let phaseValue) = fields[4], let phase = Phase(rawValue: phaseValue),
                  case .unsigned(let stateValue) = fields[5], let state = State(rawValue: stateValue) else { throw invalid }
            return try .init(requestID: id, token: token, phase: phase, state: state)
        }
    }

    public struct Request: Equatable, Sendable, CustomStringConvertible {
        public static let formatName = "setup.retained-activation-request"
        public let action: Action
        public let expected: Progress
        public var description: String { "SetupRetainedActivationContract.Request(redacted)" }

        public init(action: Action, expected: Progress) throws {
            switch action {
            case .start, .resume:
                guard expected.state == .waiting || expected.state == .recoveryRequired else { throw invalid }
            case .repairOrdinary:
                guard expected.phase == .ordinary, expected.state.offersRepair else { throw invalid }
            }
            self.action = action
            self.expected = expected
        }

        public var bytes: Data { get throws {
            try encode(Self.formatName, [2: .unsigned(action.rawValue), 3: .bytes(expected.bytes)])
        } }

        public static func decode(_ bytes: Data) throws -> Self {
            let fields = try decodeFields(bytes, format: formatName, count: 4)
            guard case .unsigned(let raw) = fields[2], let action = Action(rawValue: raw),
                  case .bytes(let expected) = fields[3] else { throw invalid }
            return try .init(action: action, expected: Progress.decode(expected))
        }
    }

    public struct Result: Equatable, Sendable, CustomStringConvertible {
        public static let formatName = "setup.retained-activation-result"
        public let progress: Progress
        public let refusal: Refusal?
        public let cancelled: Bool
        public let expired: Bool
        public var description: String { "SetupRetainedActivationContract.Result(redacted)" }

        init(progress: Progress, refusal: Refusal? = nil, cancelled: Bool = false, expired: Bool = false) throws {
            guard refusal == nil || progress.state != .completed else { throw invalid }
            self.progress = progress
            self.refusal = refusal
            self.cancelled = cancelled
            self.expired = expired
        }

        public func requireReply(to request: Request) throws {
            guard progress.requestID == request.expected.requestID, progress.token == request.expected.token else { throw invalid }
        }

        public var bytes: Data { get throws {
            try encode(Self.formatName, [2: .bytes(progress.bytes),
                3: refusal.map { .unsigned($0.rawValue) } ?? .null, 4: .boolean(cancelled), 5: .boolean(expired)])
        } }

        public static func decode(_ bytes: Data) throws -> Self {
            let fields = try decodeFields(bytes, format: formatName, count: 6)
            guard case .bytes(let progress) = fields[2], case .boolean(let cancelled) = fields[4],
                  case .boolean(let expired) = fields[5] else { throw invalid }
            let refusal: Refusal?
            switch fields[3] {
            case .some(.null): refusal = nil
            case .unsigned(let raw):
                guard let value = Refusal(rawValue: raw) else { throw invalid }
                refusal = value
            default: throw invalid
            }
            return try .init(progress: Progress.decode(progress), refusal: refusal, cancelled: cancelled, expired: expired)
        }
    }

    private static func formats() throws -> [RetainedReleaseFormat] {
        try [AuthorityCodeRole.app, .setupController].flatMap { role in
            try [(AdministrativeSetupInterface.formatName, version), (Progress.formatName, 1),
                 (Request.formatName, 1), (Result.formatName, 1)].map { name, revision in
                try RetainedReleaseFormat(role: role, name: name, readVersions: [revision], writeVersions: [revision])
            }
        }
    }

    static func requireFormats(_ release: SignedReleaseEvidence) throws {
        for required in try formats() {
            guard let component = release.manifest.components.first(where: { $0.role == required.role }),
                  let format = component.formats.first(where: { $0.name == required.name }),
                  required.readVersions.isSubset(of: format.readers), required.writeVersions.isSubset(of: format.writers) else {
                throw invalid
            }
        }
    }

    static func validate(_ release: SignedReleaseEvidence, policy: AuthorityCodePolicy) throws {
        try ReleaseCompatibilityPreflight.validate(release, policy: policy, requirements: .init(formats: formats(), requests: []))
    }

    private static let invalid = AdministrativeSetupChannelError.invalidMessage
    private static let limits = try! CBORLimits(maxBytes: maximumBytes, maxDepth: 1, maxItems: 13)

    private static func encode(_ format: String, _ values: [UInt64: CBORValue]) throws -> Data {
        var fields = values
        fields[0] = .unsigned(1)
        fields[1] = .text(format)
        return try DeterministicCBOR.encode(.map(fields), limits: limits)
    }

    private static func decodeFields(_ bytes: Data, format: String, count: UInt64) throws -> [UInt64: CBORValue] {
        guard let decoded = try? DeterministicCBOR.decode(bytes, limits: limits),
              case .map(let fields) = decoded, Set(fields.keys) == Set(0..<count),
              fields[0] == .unsigned(1), fields[1] == .text(format),
              try DeterministicCBOR.encode(decoded, limits: limits) == bytes else { throw invalid }
        return fields
    }
}
