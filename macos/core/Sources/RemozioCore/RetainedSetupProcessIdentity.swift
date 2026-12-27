import Darwin
import Foundation
import RemozioMach

/// Process fields for a retained Setup marker. Live proofs use an authenticated kernel audit token.
struct RetainedSetupProcessIdentity: Codable, Equatable, Sendable {
    let bootSessionID: UUID
    let processID: pid_t
    let processVersion: UInt32

    enum ExitObservation: Equatable {
        case previousBoot
        case missingPID
        case replacedPID
        case unconfirmed
    }

    struct PIDLookup {
        let result: kern_return_t
        let token: audit_token_t
        let missing: Bool

        static func read(_ processID: pid_t) -> Self {
            var token = audit_token_t(), missing = false
            let result = remozio_pid_audit_token(processID, &token, &missing)
            return Self(result: result, token: token, missing: missing)
        }
    }

    private static let zeroBootSessionID = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    init?(auditedPeer: audit_token_t) {
        self.init(auditedPeer: auditedPeer, bootSessionID: Self.readBootSessionID())
    }

    /// Call only after a private handshake with the exact child spawned by this process.
    static func observeSpawnedChild(_ pid: pid_t) throws -> Self {
        let sample = PIDLookup.read(pid)
        guard sample.result == KERN_SUCCESS, let identity = Self(auditedPeer: sample.token),
              identity.processID == pid else { throw JournalLeaseError.identityChanged }
        return identity
    }

    init?(auditedPeer: audit_token_t, bootSessionID: UUID?) {
        guard let bootSessionID else { return nil }
        self.init(bootSessionID: bootSessionID, processID: audit_token_to_pid(auditedPeer),
            processVersion: UInt32(bitPattern: audit_token_to_pidversion(auditedPeer)))
    }

    private init?(bootSessionID: UUID, processID: pid_t, processVersion: UInt32) {
        guard processID > 1, bootSessionID != Self.zeroBootSessionID else { return nil }
        self.bootSessionID = bootSessionID
        self.processID = processID
        self.processVersion = processVersion
    }

    private enum CodingKeys: String, CodingKey { case bootSessionID, processID, processVersion }

    /// Decoding reconstructs historical fields only. It does not authenticate a process or prove exit.
    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        guard let identity = try Self(bootSessionID: fields.decode(UUID.self, forKey: .bootSessionID),
            processID: fields.decode(pid_t.self, forKey: .processID),
            processVersion: fields.decode(UInt32.self, forKey: .processVersion)) else {
            throw PreparationStoreError.corruptRecord
        }
        self = identity
    }

    func observeExit(until deadline: ContinuousClock.Instant) -> ExitObservation {
        observeExit(until: deadline, readBootSessionID: Self.readBootSessionID, lookup: PIDLookup.read,
            now: { .now })
    }

    // Recovery must also verify the current peer and the unchanged pair before it can re-arm.
    func observeExit(until deadline: ContinuousClock.Instant, readBootSessionID: () -> UUID?,
        lookup: (pid_t) -> PIDLookup, now: () -> ContinuousClock.Instant) -> ExitObservation {
        guard now() < deadline, let currentBoot = readBootSessionID(),
              currentBoot != Self.zeroBootSessionID, now() < deadline else { return .unconfirmed }
        if currentBoot != bootSessionID { return .previousBoot }

        let sample = lookup(processID)
        guard now() < deadline else { return .unconfirmed }
        if sample.result != KERN_SUCCESS {
            // The native lookup sets missing only after a separate proc_pidinfo returns ESRCH.
            return sample.missing ? .missingPID : .unconfirmed
        }
        guard audit_token_to_pid(sample.token) == processID else { return .unconfirmed }
        let version = UInt32(bitPattern: audit_token_to_pidversion(sample.token))
        return version == processVersion ? .unconfirmed : .replacedPID
    }

    private static func readBootSessionID() -> UUID? {
        var bytes = [UInt8](repeating: 0, count: 37)
        var length = bytes.count
        let result = bytes.withUnsafeMutableBytes {
            sysctlbyname("kern.bootsessionuuid", $0.baseAddress, &length, nil, 0)
        }
        guard result == 0, length == bytes.count else { return nil }
        return decodeBootSessionID(bytes)
    }

    static func decodeBootSessionID(_ bytes: [UInt8]) -> UUID? {
        guard bytes.count == 37, bytes.last == 0,
              let text = String(bytes: bytes.dropLast(), encoding: .utf8),
              let uuid = UUID(uuidString: text), uuid != zeroBootSessionID else { return nil }
        return uuid
    }
}
