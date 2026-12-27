import Foundation

/// The native facade installs these operations only for a declared signed release.
struct SetupRunEndpointOperations {
    struct Offer {
        let binding: SetupRunAdmission.Binding
        let retained: SetupRetainedActivationDispatcher.Frame?

        func requireSame(as expected: Self) throws {
            guard binding == expected.binding else { throw AdministrativeSetupError.staleProgress }
            switch (retained, expected.retained) {
            case (nil, nil): return
            case (let actual?, let expected?): try actual.requireSame(as: expected)
            default: throw AdministrativeSetupError.staleProgress
            }
        }
    }

    let offer: (SetupRunWire.Request) throws -> Offer
    let admit: (Offer, Data) throws -> Void
    let revoke: (SetupRunAdmission.Revocation) -> Void
    let result: () -> SetupRunWire.Outcome?

    init(offer: @escaping (SetupRunWire.Request) throws -> Offer,
         admit: @escaping (Offer, Data) throws -> Void,
         revoke: @escaping (SetupRunAdmission.Revocation) -> Void,
         result: @escaping () -> SetupRunWire.Outcome? = { nil }) {
        self.offer = offer
        self.admit = admit
        self.revoke = revoke
        self.result = result
    }

    static func native(owner: SetupAccountOwner, invocation: XPCInvocationGuard,
                       release: SignedReleaseEvidence) -> Self {
        let outcome = SetupRunOutcomeCell()
        func capture(_ request: SetupRunWire.Request, peer: XPCPeerCredentials) throws -> Offer {
            let frame: SetupRetainedActivationDispatcher.Frame?
            if request.targetUID != peer.userID {
                try SetupRetainedActivationContract.requireFormats(release)
                frame = try owner.retainedActivationFrame(peer: peer, incarnation: invocation.incarnation,
                    policy: invocation.acceptedPeerPolicy, candidate: release) {
                        guard try invocation.verifyInvocation() == peer else { throw XPCPeerPolicyError.wrongPeer }
                    }
                guard let binding = frame?.binding, binding.targetOwner.uid == request.targetUID else {
                    throw AdministrativeSetupError.wrongAccount
                }
            } else {
                frame = nil
            }
            let binding = try owner.setupRunBinding(request, peer: peer, incarnation: invocation.incarnation,
                retainedTarget: frame?.binding.targetOwner)
            if let frame {
                guard frame.callerState.source.actual.inventory.revision == binding.inventoryRevision,
                      frame.activation.runtime.preparation.revision == binding.enrollmentRevision,
                      frame.binding.authorityOwner == binding.owner, frame.binding.targetOwner == binding.target else {
                    throw AdministrativeSetupError.staleProgress
                }
            }
            return Offer(binding: binding, retained: frame)
        }
        return .init(offer: { request in
            try invocation.withRetainedConnection { _, _, peer in try capture(request, peer: peer) }
        }, admit: { offer, authorization in
            do {
                let (worker, proof) = try invocation.withRetainedConnection { connection, policy, peer in
                    let binding = offer.binding
                    let request = try SetupRunWire.Request(targetUID: binding.target.uid, enrollment: binding.request,
                        fileCustodyAccepted: binding.fileCustodyAccepted)
                    try capture(request, peer: peer).requireSame(as: offer)
                    let worker = try owner.admitSetupRun(binding) {
                        try SetupAdministratorAuthorization.validate(externalForm: authorization, invocation: invocation)
                    }
                    let proof = SetupRunConnectionProof(connection: connection, invocation: invocation, policy: policy, peer: peer)
                    return (worker, proof)
                }
                if SetupRunWire.supportsExecution(release) {
                    try owner.startSetupRun(worker, proof: proof, outcome: outcome, retained: offer.retained, release: release)
                }
            } catch {
                owner.revokeSetupRun(incarnation: invocation.incarnation, reason: .disconnected)
                throw error
            }
        }, revoke: { reason in
            owner.revokeSetupRun(incarnation: invocation.incarnation, reason: reason)
        }, result: outcome.read)
    }
}
