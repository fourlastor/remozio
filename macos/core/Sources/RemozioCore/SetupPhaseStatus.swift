import Darwin
import Foundation
import RemozioProtocol

/// Reports the current or most recent authorized Setup phase. It grants no authority to begin work.
enum SetupPhaseStatus {
    enum Phase: UInt64, Equatable, Sendable {
        case prepareAccount = 1, prepareServiceAccounts, prepareRuntimeFiles, startServices
    }
    enum State: UInt64, Equatable, Sendable {
        case running = 1, completed, failed
        /// The attempt returned successfully but the phase still has work.
        case incomplete
    }

    struct Observation: Equatable, Sendable {
        let phase: Phase
        let state: State
        let elapsedMilliseconds: UInt64
    }

    /// The status reader never acquires the Setup owner's lock or a storage lease.
    final class Reader: @unchecked Sendable {
        private struct Sample {
            let id: UUID
            let userID: uid_t
            let auditSessionID: au_asid_t
            let owner: LocalAccountIdentity
            let phase: Phase
            let started: UInt64
            var end: (State, UInt64)?
        }

        private let lock = NSLock()
        private let now: @Sendable () -> UInt64
        private var sample: Sample?
        private var closed = false

        init(now: @escaping @Sendable () -> UInt64 = { DispatchTime.now().uptimeNanoseconds }) { self.now = now }

        func observe<Value>(_ phase: Phase, peer: XPCPeerCredentials, owner: LocalAccountIdentity,
            outcome: (Value) -> State, _ body: () throws -> Value) rethrows -> Value {
            let id = UUID()
            let started = lock.withLock {
                guard !closed, peer.userID == owner.uid, sample == nil || sample?.end != nil else { return false }
                sample = Sample(id: id, userID: peer.userID, auditSessionID: peer.auditSessionID,
                    owner: owner, phase: phase, started: now())
                return true
            }
            var state = State.failed
            defer {
                if started {
                    lock.withLock {
                        if sample?.id == id { sample?.end = (state, now()) }
                    }
                }
            }
            let value = try body()
            state = outcome(value)
            return value
        }

        func read(peer: XPCPeerCredentials, owner: LocalAccountIdentity) -> Observation? {
            lock.withLock {
                // The signed app can reconnect from a new process in the same login session.
                guard let sample, sample.userID == peer.userID, sample.auditSessionID == peer.auditSessionID,
                      sample.owner == owner else { return nil }
                let elapsed = max(sample.started, sample.end?.1 ?? now()) - sample.started
                return .init(phase: sample.phase, state: sample.end?.0 ?? .running, elapsedMilliseconds: elapsed / 1_000_000)
            }
        }

        func close() { lock.withLock { closed = true; sample = nil } }
    }
}

/// Uses the existing status-only selector and separate signed format declaration.
enum SetupPhaseStatusWire {
    static let formatName = "setup.phase-status"
    static let version: UInt64 = 1
    private static let requestName = formatName + ".request"
    private static let replyName = formatName + ".reply"
    private static let invalid = AdministrativeSetupChannelError.invalidMessage
    private static let limits = try! CBORLimits(maxBytes: 1024, maxDepth: 2, maxItems: 16)

    static func supports(_ release: SignedReleaseEvidence) -> Bool {
        [AuthorityCodeRole.app, .setupController].allSatisfy { role in
            release.manifest.components.first { $0.role == role }?.formats.contains {
                $0.name == formatName && $0.readers.contains(version) && $0.writers.contains(version)
            } == true
        }
    }

    struct Request {
        let requestID: Data
        init(requestID: Data) throws {
            guard requestID.count == 16 else { throw invalid }
            self.requestID = requestID
        }
        var bytes: Data { get throws {
            try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text(requestName), 2: .bytes(requestID)]), limits: limits)
        } }
        static func decode(_ bytes: Data) throws -> Self {
            guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
                  Set(fields.keys) == [0, 1, 2], fields[0] == .unsigned(version),
                  fields[1] == .text(requestName), case .bytes(let id) = fields[2] else { throw invalid }
            let request = try Self(requestID: id)
            guard try request.bytes == bytes else { throw invalid }
            return request
        }
    }

    static func reply(_ request: Request, _ observation: SetupPhaseStatus.Observation?) throws -> Data {
        let value: CBORValue = observation.map {
            .array([.unsigned($0.phase.rawValue), .unsigned($0.state.rawValue), .unsigned($0.elapsedMilliseconds)])
        } ?? .null
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text(replyName),
            2: .bytes(request.requestID), 3: value]), limits: limits)
    }

    static func decodeReply(_ bytes: Data, matching request: Request) throws -> SetupPhaseStatus.Observation? {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
              Set(fields.keys) == [0, 1, 2, 3], fields[0] == .unsigned(version),
              fields[1] == .text(replyName), fields[2] == .bytes(request.requestID),
              try DeterministicCBOR.encode(.map(fields), limits: limits) == bytes else { throw invalid }
        if fields[3] == .null { return nil }
        guard case .array(let values) = fields[3], values.count == 3,
              case .unsigned(let phaseCode) = values[0], let phase = SetupPhaseStatus.Phase(rawValue: phaseCode),
              case .unsigned(let stateCode) = values[1], let state = SetupPhaseStatus.State(rawValue: stateCode),
              case .unsigned(let elapsed) = values[2] else { throw invalid }
        return .init(phase: phase, state: state, elapsedMilliseconds: elapsed)
    }
}
