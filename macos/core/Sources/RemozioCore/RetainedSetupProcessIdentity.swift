import Darwin
import Foundation
import RemozioMach

/// Process fields for a retained Setup marker. The caller supplies the kernel audit token from the authenticated peer.
struct RetainedSetupProcessIdentity: Equatable, Sendable {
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

    init?(auditedPeer: audit_token_t, bootSessionID: UUID?) {
        let processID = audit_token_to_pid(auditedPeer)
        guard processID > 1, let bootSessionID, bootSessionID != Self.zeroBootSessionID else { return nil }
        self.bootSessionID = bootSessionID
        self.processID = processID
        processVersion = UInt32(bitPattern: audit_token_to_pidversion(auditedPeer))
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
