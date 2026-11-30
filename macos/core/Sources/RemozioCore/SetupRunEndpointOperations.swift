import Foundation

/// The native facade installs these operations only for a declared signed release.
struct SetupRunEndpointOperations {
    let offer: (SetupRunWire.Request) throws -> SetupRunAdmission.Binding
    let admit: (SetupRunAdmission.Binding, Data) throws -> Void
    let revoke: (SetupRunAdmission.Revocation) -> Void
    let result: () -> SetupRunWire.Outcome?

    init(offer: @escaping (SetupRunWire.Request) throws -> SetupRunAdmission.Binding,
         admit: @escaping (SetupRunAdmission.Binding, Data) throws -> Void,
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
        func capture(_ request: SetupRunWire.Request, peer: XPCPeerCredentials) throws -> SetupRunAdmission.Binding {
            let target: LocalAccountIdentity?
            if request.targetUID != peer.userID {
                let frame = try owner.retainedActivationFrame(peer: peer, incarnation: invocation.incarnation,
                    policy: invocation.acceptedPeerPolicy, candidate: release) {
                        guard try invocation.verifyInvocation() == peer else { throw XPCPeerPolicyError.wrongPeer }
                    }
                guard let binding = frame?.binding, binding.targetOwner.uid == request.targetUID else {
                    throw AdministrativeSetupError.wrongAccount
                }
                target = binding.targetOwner
            } else {
                target = nil
            }
            return try owner.setupRunBinding(request, peer: peer, incarnation: invocation.incarnation, retainedTarget: target)
        }
        return .init(offer: { request in
            try invocation.withRetainedConnection { _, _, peer in try capture(request, peer: peer) }
        }, admit: { offer, authorization in
            do {
                let (worker, proof) = try invocation.withRetainedConnection { connection, policy, peer in
                    let request = try SetupRunWire.Request(targetUID: offer.target.uid, enrollment: offer.request,
                        fileCustodyAccepted: offer.fileCustodyAccepted)
                    guard try capture(request, peer: peer) == offer else { throw AdministrativeSetupError.staleProgress }
                    let worker = try owner.admitSetupRun(offer) {
                        try SetupAdministratorAuthorization.validate(externalForm: authorization, invocation: invocation)
                    }
                    let proof = SetupRunConnectionProof(connection: connection, invocation: invocation, policy: policy, peer: peer)
                    return (worker, proof)
                }
                if SetupRunWire.supportsExecution(release) {
                    try owner.startSetupRun(worker, proof: proof, outcome: outcome)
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
