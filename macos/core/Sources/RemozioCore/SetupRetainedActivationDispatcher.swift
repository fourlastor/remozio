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

    static func run(_ request: Wire.Request, expected: Frame, owner: SetupAccountOwner, candidate: SignedReleaseEvidence,
        invocation: SetupRetainedInvocation, scope: SetupRetainedInvocationContext.Scope) throws -> Frame {
        var current = try invocation.activationFrame(owner: owner, candidate: candidate, scope: scope)
        try current.requireSame(as: expected)
        let repair = request.action == .repairOrdinary
        let state = repair ? request.expected.state : current.state
        guard request.expected.phase == current.phase,
              refusal(for: request.action, phase: current.phase, state: state) == nil else {
            throw RuntimeActivationError.incomplete
        }

        let authorityID = current.binding.authorityAccountID
        func reconcile(_ actual: MachineUpdateRetainedSetupActivationSnapshot) throws -> Frame {
            let frame = try invocation.activationFrame(owner: owner, candidate: candidate, scope: scope)
            try frame.requireScope(of: expected)
            try frame.activation.requireSame(as: actual)
            return frame
        }
        if current.phase == .plan {
            let retained = try retain(current, candidate: candidate, verify: scope.verify)
            current = try reconcile(retained)
        }
        if current.phase == .enrollment {
            try scope.verify()
            let enrolled = try Capture.enroll(activation: current.activation, inputs: current.inputs, candidate: candidate,
                currentAuthorityAccountID: authorityID, verifyInvocation: scope.verify)
            current = try reconcile(enrolled)
        }
        if current.phase == .registration {
            try scope.verify()
            let published = try MachineUpdateRetainedSetupActivationPublication.publishNative(expected: current.activation,
                inputs: current.inputs, candidate: candidate, currentAuthorityAccountID: authorityID, verifyInvocation: scope.verify)
            current = try reconcile(published)
        }
        let settled = try MachineUpdateRetainedSetupJobRegistration.runNative(expected: current.activation, inputs: current.inputs,
            candidate: candidate, currentAuthorityAccountID: authorityID, invocation: scope, repairOrdinary: repair)
        let readback = RuntimeMaintenanceBootstrapGuard.RestartReadWindow(
            deadline: .now.advanced(by: .seconds(5)), verify: scope.verify)
        let ordinary = try readback.read { try reconcile(settled) }
        guard ordinary.phase == .ordinary else { throw RuntimeActivationError.completionRecoveryRequired }
        return ordinary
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
