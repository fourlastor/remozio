import Foundation

enum SetupRetainedActivationDispatcher {
    typealias Wire = SetupRetainedActivationContract
    typealias Capture = MachineUpdateRetainedSetupActivationCapture
    typealias Native = MachineUpdateRetainedSetupRuntimeNativeContext
    typealias Authority = MachineUpdateRetainedSetupRuntimeNativeAuthority

    /// The frame is immutable. It contains protected observations, with no storage lease or right to write.
    struct Frame: @unchecked Sendable {
        let binding: SetupRetainedCallerBinding.Identity
        let callerState: SetupRetainedCallerBinding.State
        let inputs: MachineUpdateRetainedSetupRuntimeInputs
        let activation: MachineUpdateRetainedSetupActivationSnapshot
        let completion: MachineUpdateRetainedSetupCompletionIntentRecord?
        let promotion: MachineUpdateRetainedSetupPromotionIntentRecord?

        var phase: Wire.Phase {
            if activation.state.plan == nil { return .plan }
            if activation.runtime.setup.account?.inInventory != true { return .enrollment }
            if !activation.state.jobsRegistered { return .registration }
            switch promotion?.phase {
            case .filesPublished: return .ordinary
            case .publishing: return .promotionPublishing
            case .prepared: return .promotionPrepared
            case nil:
                switch completion?.phase {
                case .recorded: return .promotion
                case .writing: return .completionRecovery
                case .prepared, nil: return .completion
                }
            }
        }

        var state: Wire.State {
            if activation.state.jobsRegistered && completion == nil { return .ineligible }
            return phase == .completionRecovery || phase == .promotionPublishing ? .recoveryRequired : .waiting
        }

        func requireSame(as prior: Self) throws {
            try binding.requireSame(as: prior.binding)
            try callerState.requireSame(as: prior.callerState)
            try activation.requireSame(as: prior.activation)
            try inputs.requireSame(as: prior.inputs)
            guard completion == prior.completion, promotion == prior.promotion else {
                throw PreparationStoreError.staleRevision
            }
        }

        func requireScope(of prior: Self) throws {
            try binding.requireSame(as: prior.binding)
            guard activation.runtime.preparation.accountID == prior.activation.runtime.preparation.accountID else {
                throw PreparationStoreError.staleRevision
            }
        }
    }

    /// Captures the v6 row before and after the import inputs. No ordinary activation decoder enters this path.
    static func capture(machine: PreparationIntentStore, candidate: SignedReleaseEvidence, peer: XPCPeerCredentials,
        incarnation: UUID, policy: XPCPeerPolicy, lookup: (UInt32) throws -> LocalAccountIdentity,
        verifyHost: (SetupRetainedCallerBinding.Identity) throws -> Void,
        readInputs: (MachineUpdateStableRuntimePreparationSnapshot) throws -> MachineUpdateRetainedSetupRuntimeInputs,
        verify: () throws -> Void) throws -> Frame? {
        try verify()
        let state = try machine.retainedSetupCallerState(candidate: candidate)
        guard let target = try state.activationTarget(peerUID: peer.userID) else {
            try verify()
            return nil
        }
        let owner = try lookup(target.ownerUID)
        let activation = try machine.retainedSetupActivationSnapshot(owner: owner, candidate: candidate)
        guard activation.runtime.state.configurationPublished, activation.intent.phase == .recorded else {
            throw RuntimeActivationError.incomplete
        }
        let identity = try SetupRetainedCallerBinding.resolveIdentity(state: state, target: target, peer: peer,
            incarnation: incarnation, accepted: policy, runtime: activation.runtime, lookup: lookup)
        try verifyHost(identity)
        let inputs = try readInputs(activation.runtime)
        let completion = try activation.state.jobsRegistered
            ? machine.retainedSetupCompletionSnapshot(owner: owner, candidate: candidate) : nil
        let promotion = try completion?.intent?.phase == .recorded
            ? machine.retainedSetupPromotionSnapshot(owner: owner, candidate: candidate) : nil
        if let completion { try completion.activation.requireSame(as: activation) }
        if let promotion, let completion { try promotion.completion.requireSame(as: completion) }
        try machine.retainedSetupCallerState(candidate: candidate).requireSame(as: state)
        try activation.requireCurrent(machine: machine, candidate: candidate)
        try verify()
        return .init(binding: identity, callerState: state, inputs: inputs, activation: activation,
            completion: completion?.intent, promotion: promotion?.intent)
    }

    static func refusal(for action: Wire.Action, phase: Wire.Phase, state: Wire.State) -> Wire.Refusal? {
        if action == .repairOrdinary {
            return phase == .ordinary && state.offersRepair ? nil : .incomplete
        }
        if phase == .plan && action == .resume { return .incomplete }
        if state == .ineligible { return .unavailable }
        return nil
    }

    private typealias Snapshot = MachineUpdateRetainedSetupActivationSnapshot
    struct Operations {
        let retain: (Frame, SetupRetainedInvocationContext.Scope) throws -> MachineUpdateRetainedSetupActivationSnapshot
        let enroll: (Frame, SetupRetainedInvocationContext.Scope) throws -> MachineUpdateRetainedSetupActivationSnapshot
        let publish: (Frame, SetupRetainedInvocationContext.Scope) throws -> MachineUpdateRetainedSetupActivationSnapshot
        let register: (Frame, SetupRetainedInvocationContext.Scope) throws -> MachineUpdateRetainedSetupActivationSnapshot
    }

    static func run(_ request: Wire.Request, expected: Frame, owner: SetupAccountOwner, candidate: SignedReleaseEvidence,
        invocation: SetupRetainedInvocation, scope: SetupRetainedInvocationContext.Scope) throws -> Frame {
        try advance(expected: expected, phase: request.expected.phase, action: request.action, offeredState: request.expected.state,
            scope: scope, operations: native(candidate: candidate, repair: request.action == .repairOrdinary), capture: {
                try invocation.activationFrame(owner: owner, candidate: candidate, scope: scope)
            })
    }

    static func runBorrowed(expected: Frame, candidate: SignedReleaseEvidence, scope: SetupRetainedInvocationContext.Scope,
        capture: () throws -> Frame) throws -> Frame {
        try advance(expected: expected, phase: expected.phase, action: expected.phase == .plan ? .start : .resume,
            offeredState: expected.state, scope: scope, operations: native(candidate: candidate, repair: false), capture: capture)
    }

    static func runBorrowedOwned(expected: Frame, scope: SetupRetainedInvocationContext.Scope, operations: Operations,
        capture: () throws -> Frame) throws -> Frame {
        try RuntimeMaintenanceOwnedControl.require()
        return try advance(expected: expected, phase: expected.phase, action: expected.phase == .plan ? .start : .resume,
            offeredState: expected.state, scope: scope, operations: operations, capture: capture)
    }

    private static func advance(expected: Frame, phase: Wire.Phase, action: Wire.Action, offeredState: Wire.State,
        scope: SetupRetainedInvocationContext.Scope, operations: Operations, capture: () throws -> Frame) throws -> Frame {
        try scope.verify()
        var current = try capture()
        try current.requireSame(as: expected)
        let state = action == .repairOrdinary ? offeredState : current.state
        guard phase == current.phase, refusal(for: action, phase: current.phase, state: state) == nil else {
            throw RuntimeActivationError.incomplete
        }
        func reconcile(_ actual: Snapshot) throws -> Frame {
            try scope.verify()
            let frame = try capture()
            try frame.requireScope(of: expected)
            try frame.activation.requireSame(as: actual)
            return frame
        }
        if current.phase == .plan {
            try scope.verify()
            current = try reconcile(operations.retain(current, scope))
        }
        if current.phase == .enrollment {
            try scope.verify()
            current = try reconcile(operations.enroll(current, scope))
        }
        if current.phase == .registration {
            try scope.verify()
            current = try reconcile(operations.publish(current, scope))
        }
        try scope.verify()
        let settled = try operations.register(current, scope)
        let readback = RuntimeMaintenanceBootstrapGuard.RestartReadWindow(
            deadline: .now.advanced(by: .seconds(5)), verify: scope.verify)
        let ordinary = try readback.read { try reconcile(settled) }
        guard ordinary.phase == .ordinary else { throw RuntimeActivationError.completionRecoveryRequired }
        return ordinary
    }

    private static func native(candidate: SignedReleaseEvidence, repair: Bool) -> Operations {
        .init(retain: { try retain($0, candidate: candidate, verify: $1.verify) },
            enroll: { frame, scope in
                try Capture.enroll(activation: frame.activation, inputs: frame.inputs, candidate: candidate,
                    currentAuthorityAccountID: frame.binding.authorityAccountID, verifyInvocation: scope.verify)
            }, publish: { frame, scope in
                try MachineUpdateRetainedSetupActivationPublication.publishNative(expected: frame.activation,
                    inputs: frame.inputs, candidate: candidate, currentAuthorityAccountID: frame.binding.authorityAccountID,
                    verifyInvocation: scope.verify)
            }, register: { frame, scope in
                try MachineUpdateRetainedSetupJobRegistration.runNative(expected: frame.activation, inputs: frame.inputs,
                    candidate: candidate, currentAuthorityAccountID: frame.binding.authorityAccountID, invocation: scope,
                    repairOrdinary: repair)
            })
    }

    private static func retain(_ current: Frame, candidate: SignedReleaseEvidence, verify: @escaping () throws -> Void)
        throws -> MachineUpdateRetainedSetupActivationSnapshot {
        let entry = try current.activation.retentionProposalEntry(candidate: candidate)
        let frame: PreparationIntentStore.RetainedImportFrame = (entry, current.inputs)
        try verify()
        return try Authority.withNativeScope(expected: frame, candidate: candidate,
            currentAuthorityAccountID: current.binding.authorityAccountID, retention: current.activation) { authority, custody in
                try Native.withCurrentAuthorityApproval(from: authority) { approval in
                    try Native.withNativeContext(custody: custody, approval: approval, expected: frame, candidate: candidate) { context in
                        try Capture.retain(context: context, authority: authority, expected: frame, candidate: candidate,
                            retention: current.activation, verifyInvocation: verify)
                    }
                }
            }
    }
}
