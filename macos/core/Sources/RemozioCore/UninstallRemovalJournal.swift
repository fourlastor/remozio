import Foundation
import RemozioProtocol

/// The caller owns live uninstall exclusion. The journal binds every intent and completion to the sealed plan.
struct UninstallRemovalJournal {
    static let planName = "uninstall-removal-plan.cbor"

    private struct StepRecord: Equatable {
        enum Phase: UInt64 { case intent = 0, completed = 1 }
        private static let limits = try! CBORLimits(maxBytes: 128, maxDepth: 1, maxItems: 9)
        let planDigest: Data
        let index: Int
        let phase: Phase

        var bytes: Data { get throws {
            try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .bytes(planDigest),
                2: .unsigned(UInt64(index)), 3: .unsigned(phase.rawValue)]), limits: Self.limits)
        } }
    }

    struct Position: Equatable {
        let next: Int
        let hasIntent: Bool
    }

    let directory: ProtectedSetupDirectory
    let owner: uid_t

    func plan() throws -> UninstallRemovalPlan? {
        try directory.validate()
        let bytes = try ProtectedServiceConfiguration.readOptionalUninstallPlan(anchor: directory.path, owner: owner)
        try directory.validate()
        return try bytes.map(UninstallRemovalPlan.decode)
    }

    func retain(_ plan: UninstallRemovalPlan, verify: () throws -> Void) throws {
        try retain(plan, verify: verify, verifyPreflight: verify)
    }

    func retain(_ plan: UninstallRemovalPlan, verify: () throws -> Void, verifyPreflight: () throws -> Void) throws {
        _ = try AdministrativeSetupPublication.publish(plan.bytes, file: .uninstallRemovalPlan,
            directory: directory, owner: owner, verifyAt: { point in
                if case .preflight = point { try verifyPreflight() } else { try verify() }
            })
        guard try self.plan() == plan else { throw UninstallDrainError.invalidRecord }
    }

    func position(for plan: UninstallRemovalPlan) throws -> Position {
        guard try self.plan() == plan else { throw UninstallDrainError.invalidRecord }
        let digest = try plan.digest
        var position = Position(next: 0, hasIntent: false)
        for index in plan.effects.indices {
            let intent = try checkedRecord(.init(planDigest: digest, index: index, phase: .intent))
            let completion = try checkedRecord(.init(planDigest: digest, index: index, phase: .completed))
            guard !completion || intent,
                  (!intent && !completion) || (position.next == index && !position.hasIntent) else {
                throw UninstallDrainError.invalidRecord
            }
            if completion {
                position = Position(next: index + 1, hasIntent: false)
            } else if intent {
                position = Position(next: index, hasIntent: true)
            }
        }
        return position
    }

    func retainIntent(for plan: UninstallRemovalPlan, at index: Int, verify: () throws -> Void) throws {
        try retain(.intent, for: plan, at: index, verify: verify)
    }

    func retainCompletion(for plan: UninstallRemovalPlan, at index: Int, verify: () throws -> Void) throws {
        try retain(.completed, for: plan, at: index, verify: verify)
    }

    private func retain(_ phase: StepRecord.Phase, for plan: UninstallRemovalPlan, at index: Int,
                        verify: () throws -> Void) throws {
        guard plan.effects.indices.contains(index), try self.plan() == plan else { throw UninstallDrainError.invalidRecord }
        let digest = try plan.digest
        if index > 0 {
            guard try checkedRecord(.init(planDigest: digest, index: index - 1, phase: .completed)) else {
                throw UninstallDrainError.invalidRecord
            }
        }
        if phase == .completed {
            guard try checkedRecord(.init(planDigest: digest, index: index, phase: .intent)) else {
                throw UninstallDrainError.invalidRecord
            }
        }
        let record = StepRecord(planDigest: digest, index: index, phase: phase)
        _ = try AdministrativeSetupPublication.publish(record.bytes,
            file: .uninstallRemovalStep(index: index, completed: phase == .completed),
            directory: directory, owner: owner, verify: verify)
        guard try checkedRecord(record) else { throw UninstallDrainError.invalidRecord }
    }

    private func checkedRecord(_ record: StepRecord) throws -> Bool {
        let name = Self.stepName(index: record.index, completed: record.phase == .completed)
        try directory.validate()
        let bytes = try ProtectedServiceConfiguration.readOptionalPrivate(anchor: directory.path, relativePath: name, owner: owner)
        try directory.validate()
        guard let bytes else { return false }
        guard try bytes == record.bytes else { throw UninstallDrainError.invalidRecord }
        return true
    }

    static func stepName(index: Int, completed: Bool) -> String {
        "uninstall-removal-\(index)-" + (completed ? "done.cbor" : "intent.cbor")
    }
}
