import Darwin
import Foundation
import RemozioProtocol

/// Durable handoff evidence held outside the protected tree. The handoff conveys scope, never credentials.
struct UninstallFinalizerBinding: Equatable, Sendable {
    let attempt: UUID
    let planDigest: Data
    let protectedRoot: UninstallPreview.FileIdentity
    let daemonPID: pid_t

    private static let limits = try! CBORLimits(maxBytes: 128, maxDepth: 1, maxItems: 13)

    var bytes: Data { get throws {
        guard planDigest.count == 32, protectedRoot.inode > 0, daemonPID > 1 else { throw UninstallDrainError.invalidRecord }
        var uuid = attempt.uuid
        return try DeterministicCBOR.encode(.map([0: .unsigned(1),
            1: .bytes(withUnsafeBytes(of: &uuid) { Data($0) }), 2: .bytes(planDigest),
            3: .unsigned(UInt64(protectedRoot.device)), 4: .unsigned(protectedRoot.inode),
            5: .unsigned(UInt64(daemonPID))]), limits: Self.limits)
    } }

    static func decode(_ bytes: Data) throws -> Self {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
              Set(fields.keys) == Set(UInt64(0)...5), fields[0] == .unsigned(1),
              case .bytes(let uuid) = fields[1], uuid.count == 16,
              case .bytes(let digest) = fields[2], case .unsigned(let rawDevice) = fields[3],
              let device = UInt32(exactly: rawDevice), case .unsigned(let inode) = fields[4],
              case .unsigned(let pid) = fields[5], let daemon = pid_t(exactly: pid) else {
            throw UninstallDrainError.invalidRecord
        }
        let value = Self(attempt: UUID(uuid: uuid.withUnsafeBytes { $0.loadUnaligned(as: uuid_t.self) }),
            planDigest: digest, protectedRoot: .init(.init(device: device, inode: inode)), daemonPID: daemon)
        guard try value.bytes == bytes else { throw UninstallDrainError.invalidRecord }
        return value
    }
}

/// The caller owns an exclusive finalizer lease for every write, including the initial handoff.
struct UninstallFinalizerJournal {
    enum Phase: String, CaseIterable {
        case unregisterIntent, mayHaveBeenDelivered, unregisterVerified, retirementIntent, complete

        var fileName: String {
            switch self {
            case .unregisterIntent: "unregister-intent.cbor"
            case .mayHaveBeenDelivered: "handoff-publication.cbor"
            case .unregisterVerified: "unregister-verified.cbor"
            case .retirementIntent: "retirement-intent.cbor"
            case .complete: "retirement-complete.cbor"
            }
        }
    }

    let directory: ProtectedSetupDirectory
    let owner: uid_t

    private var plans: UninstallRemovalJournal { .init(directory: directory, owner: owner) }

    func prepare(_ plan: UninstallRemovalPlan, binding: UninstallFinalizerBinding,
                 source: UninstallRemovalJournal, verify: () throws -> Void) throws {
        let root = URL(fileURLWithPath: plan.preview.protectedRootPath).standardizedFileURL.path
        let journal = URL(fileURLWithPath: directory.path).standardizedFileURL.path
        guard plan.preview.protectedRootPath.hasPrefix("/"), root != "/", journal != root, !journal.hasPrefix(root + "/"),
              directory.path != source.directory.path, owner == source.owner,
              try binding.planDigest == plan.digest,
              let index = plan.effects.firstIndex(of: .unregisterSetup),
              Array(plan.effects.suffix(from: index)) == [.unregisterSetup, .removeProtectedFiles] else {
            throw UninstallDrainError.invalidRecord
        }
        func verifyPreparation() throws {
            try verify()
            guard try source.position(for: plan) == .init(next: index, hasIntent: false) else {
                throw UninstallDrainError.invalidRecord
            }
        }
        try verifyPreparation()
        try plans.retain(plan, verify: verifyPreparation)
        // Never treat an earlier attempt's journal as readiness for this attempt.
        guard try phase(plan, binding: binding) == nil else { throw UninstallDrainError.alreadyStarted }
        try retain(.unregisterIntent, binding: binding, verify: verifyPreparation)
    }

    func phase(_ plan: UninstallRemovalPlan, binding: UninstallFinalizerBinding) throws -> Phase? {
        try directory.validate()
        let retainedPlan = try plans.plan()
        guard retainedPlan == nil || retainedPlan == plan, try plan.digest == binding.planDigest else {
            throw UninstallDrainError.invalidRecord
        }
        let bytes = try binding.bytes
        var found: Phase?
        var missed = false
        for candidate in Phase.allCases {
            let retained = try ProtectedServiceConfiguration.readOptionalPrivate(anchor: directory.path,
                relativePath: candidate.fileName, owner: owner)
            if let retained {
                guard !missed, retained == bytes else { throw UninstallDrainError.invalidRecord }
                found = candidate
            } else {
                missed = true
            }
        }
        guard found == nil || retainedPlan != nil else { throw UninstallDrainError.invalidRecord }
        try directory.validate()
        return found
    }

    func advance(to next: Phase, plan: UninstallRemovalPlan, binding: UninstallFinalizerBinding,
                 verify: () throws -> Void) throws {
        guard let index = Phase.allCases.firstIndex(of: next), index > 0 else { throw UninstallDrainError.invalidRecord }
        func verifyPrevious() throws {
            try verify()
            guard try phase(plan, binding: binding) == Phase.allCases[index - 1] else { throw UninstallDrainError.invalidRecord }
        }
        try verifyPrevious()
        // Publication can also reverify after the link. At that point this exact next phase is already visible.
        try retain(next, binding: binding, verify: {
            try verify()
            let actual = try phase(plan, binding: binding)
            guard actual == Phase.allCases[index - 1] || actual == next else { throw UninstallDrainError.invalidRecord }
        })
    }

    private func retain(_ phase: Phase, binding: UninstallFinalizerBinding, verify: () throws -> Void) throws {
        _ = try AdministrativeSetupPublication.publish(binding.bytes, file: .uninstallFinalizer(phase),
            directory: directory, owner: owner, verify: verify)
    }
}
