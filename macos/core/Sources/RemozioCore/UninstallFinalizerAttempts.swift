import Darwin
import Foundation

/// Resolves the append-only attempt chain while the installation's exclusive custody is held.
struct UninstallFinalizerAttempts {
    enum Record: String {
        case first = "first-finalizer-attempt-v2"
        case successor = "next-finalizer-attempt-v2"
        case child = "finalizer-child-v2"
        case retired = "retired-finalizer-attempt-v2"
    }

    struct Attempt {
        let binding: UninstallFinalizerBinding
        let journal: UninstallFinalizerJournal

        func retainChild(_ identity: RetainedSetupProcessIdentity, verify: () throws -> Void) throws {
            guard identity.processID > 1, identity.processID != binding.daemonPID else {
                throw UninstallFinalizerExecution.Failure.wrongSession
            }
            let encoder = JSONEncoder()
            encoder.outputFormatting = .sortedKeys
            try UninstallFinalizerAttempts.publish(encoder.encode(identity), .child, in: journal.directory,
                owner: journal.owner, verify: verify)
        }

        func childIdentity() throws -> RetainedSetupProcessIdentity? {
            try record(.child).map { try JSONDecoder().decode(RetainedSetupProcessIdentity.self, from: $0) }
        }

        func isRetired(plan: UninstallRemovalPlan) throws -> Bool {
            guard let marker = try record(.retired) else { return false }
            guard try marker == binding.bytes else { throw UninstallDrainError.invalidRecord }
            let phase = try journal.phase(plan, binding: binding)
            guard phase == nil || phase == .unregisterIntent else { throw UninstallDrainError.invalidRecord }
            return true
        }

        fileprivate func record(_ kind: Record) throws -> Data? {
            try UninstallFinalizerAttempts.read(kind, in: journal.directory, owner: journal.owner)
        }
    }

    let directory: ProtectedSetupDirectory
    let owner: uid_t

    func reserve(plan: UninstallRemovalPlan, binding proposed: UninstallFinalizerBinding,
                 verify: () throws -> Void, requireRegistered: () throws -> Void,
                 requireChildExited: (RetainedSetupProcessIdentity) throws -> Void) throws -> Attempt {
        try checkLegacy()
        try verify()
        let plans = UninstallRemovalJournal(directory: directory, owner: owner)
        try plans.retain(plan, verify: verify)
        guard try proposed.planDigest == plan.digest else { throw UninstallDrainError.invalidRecord }
        guard let current = try latest(plan: plan, protectedRoot: proposed.protectedRoot) else {
            return try append(proposed, after: nil, verify: verify)
        }
        let phase = try current.journal.phase(plan, binding: current.binding)
        if phase == nil, try current.childIdentity() != nil { throw UninstallDrainError.invalidRecord }
        let retired = try current.isRetired(plan: plan)
        if !retired, phase == nil, current.binding.daemonPID == proposed.daemonPID { return current }
        if !retired {
            guard phase == nil || phase == .unregisterIntent else { throw UninstallDrainError.alreadyStarted }
            func verifyRetirement() throws {
                try verify()
                try requireRegistered()
                guard try current.journal.phase(plan, binding: current.binding) == phase else {
                    throw UninstallDrainError.alreadyStarted
                }
                if phase == .unregisterIntent {
                    guard let child = try current.childIdentity() else { throw UninstallDrainError.alreadyStarted }
                    try requireChildExited(child)
                }
            }
            try verifyRetirement()
            try Self.publish(current.binding.bytes, .retired, in: current.journal.directory, owner: owner,
                verify: verifyRetirement)
        }
        try verify()
        try requireRegistered()
        return try append(proposed, after: current, verify: verify)
    }

    func current(plan: UninstallRemovalPlan, binding: UninstallFinalizerBinding) throws -> Attempt {
        try checkLegacy()
        guard let attempt = try latest(plan: plan, protectedRoot: binding.protectedRoot),
              attempt.binding == binding, try !attempt.isRetired(plan: plan) else {
            throw UninstallFinalizerExecution.Failure.wrongAttempt
        }
        return attempt
    }

    func recoveryHistory(plan: UninstallRemovalPlan) throws -> [Attempt] {
        try checkLegacy()
        guard let first = try Self.read(.first, in: directory, owner: owner) else {
            throw UninstallDrainError.invalidRecord
        }
        let binding = try UninstallFinalizerBinding.decode(first)
        let attempts = try history(plan: plan, protectedRoot: binding.protectedRoot)
        guard let terminal = attempts.last, try !terminal.isRetired(plan: plan),
              try terminal.journal.phase(plan, binding: terminal.binding) == .complete,
              try terminal.childIdentity() != nil else { throw UninstallDrainError.invalidRecord }
        return attempts
    }

    func canPrepare(plan: UninstallRemovalPlan, protectedRoot: UninstallPreview.FileIdentity,
                    childExited: (RetainedSetupProcessIdentity) -> Bool) throws -> Bool {
        try checkLegacy()
        guard let attempt = try latest(plan: plan, protectedRoot: protectedRoot) else { return true }
        if try attempt.isRetired(plan: plan) { return true }
        let phase = try attempt.journal.phase(plan, binding: attempt.binding)
        let child = try attempt.childIdentity()
        switch phase {
        case nil: return child == nil
        case .unregisterIntent: return child.map(childExited) ?? false
        default: return false
        }
    }

    private func latest(plan: UninstallRemovalPlan, protectedRoot: UninstallPreview.FileIdentity) throws -> Attempt? {
        try history(plan: plan, protectedRoot: protectedRoot).last
    }

    private func history(plan: UninstallRemovalPlan, protectedRoot: UninstallPreview.FileIdentity) throws -> [Attempt] {
        guard try UninstallRemovalJournal(directory: directory, owner: owner).plan() == plan else {
            throw UninstallDrainError.invalidRecord
        }
        let digest = try plan.digest
        var link = try Self.read(.first, in: directory, owner: owner)
        var attempts: [Attempt] = []
        var visited = Set<UUID>()
        while let bytes = link {
            let binding = try UninstallFinalizerBinding.decode(bytes)
            guard binding.planDigest == digest, binding.protectedRoot == protectedRoot,
                  visited.insert(binding.attempt).inserted else { throw UninstallDrainError.invalidRecord }
            let attempt = try open(binding, create: false)
            link = try attempt.record(.successor)
            if link != nil, try !attempt.isRetired(plan: plan) { throw UninstallDrainError.invalidRecord }
            attempts.append(attempt)
        }
        return attempts
    }

    private func checkLegacy() throws {
        for phase in UninstallFinalizerJournal.Phase.allCases {
            let bytes = try ProtectedServiceConfiguration.readOptionalPrivate(anchor: directory.path,
                relativePath: phase.fileName, owner: owner)
            guard bytes == nil else { throw UninstallDrainError.alreadyStarted }
        }
        try directory.validate()
    }

    private func append(_ binding: UninstallFinalizerBinding, after old: Attempt?,
                        verify: () throws -> Void) throws -> Attempt {
        try verify()
        let attempt = try open(binding, create: true)
        guard attempt.journal.directory.created else { throw UninstallDrainError.alreadyStarted }
        let parent = old?.journal.directory ?? directory
        try Self.publish(binding.bytes, old == nil ? .first : .successor, in: parent, owner: owner, verify: verify)
        return attempt
    }

    private func open(_ binding: UninstallFinalizerBinding, create: Bool) throws -> Attempt {
        try directory.validate()
        let path = "attempt-" + binding.attempt.uuidString.lowercased()
        let attempt = try ProtectedSetupDirectory(anchor: directory.path, relativePath: path, owner: owner,
            createIfMissing: create)
        try directory.validate()
        return .init(binding: binding, journal: .init(directory: attempt, owner: owner))
    }

    private static func read(_ record: Record, in directory: ProtectedSetupDirectory, owner: uid_t) throws -> Data? {
        try directory.validate()
        let bytes = try ProtectedServiceConfiguration.readOptionalPrivate(anchor: directory.path,
            relativePath: record.rawValue + ".cbor", owner: owner)
        try directory.validate()
        return bytes
    }

    private static func publish(_ bytes: Data, _ record: Record, in directory: ProtectedSetupDirectory, owner: uid_t,
                                verify: () throws -> Void) throws {
        _ = try AdministrativeSetupPublication.publish(bytes, file: .uninstallAttempt(record), directory: directory,
            owner: owner, verify: verify)
        guard try read(record, in: directory, owner: owner) == bytes else { throw UninstallDrainError.invalidRecord }
    }
}
