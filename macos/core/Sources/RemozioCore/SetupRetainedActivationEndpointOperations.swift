import Foundation

struct SetupRetainedActivationEndpointOperations {
    typealias Dispatcher = SetupRetainedActivationDispatcher
    typealias Wire = SetupRetainedActivationContract

    struct Work: Sendable {
        let cancel: @Sendable () -> Void
        let run: @Sendable () -> Wire.Result?
    }
    let requireRelease: () throws -> Void
    let capture: () throws -> Dispatcher.Frame?
    let open: (Wire.Request, Dispatcher.Frame, Data) throws -> Work

    static func native(owner: SetupAccountOwner, connection: XPCInvocationGuard) -> Self {
        .init(requireRelease: {
            try Wire.requireFormats(owner.retainedActivationRelease())
        }, capture: {
            let peer = try connection.verifyInvocation()
            return try owner.retainedActivationFrame(peer: peer, incarnation: connection.incarnation,
                policy: connection.acceptedPeerPolicy, candidate: owner.retainedActivationRelease()) {
                    guard try connection.verifyInvocation() == peer else { throw XPCPeerPolicyError.wrongPeer }
                }
        }, open: { request, frame, externalForm in
            let candidate = try owner.retainedActivationRelease()
            let invocation = try SetupRetainedInvocation.open(owner: owner, invocation: connection, externalForm: externalForm)
            do { try invocation.bindActivation(frame, owner: owner, invocation: connection, candidate: candidate) }
            catch { try? invocation.close(); throw error }
            let incarnation = connection.incarnation
            let run: @Sendable () -> Wire.Result? = {
                defer { try? invocation.close() }
                var observed = frame
                func response(_ state: Wire.State, _ refusal: Wire.Refusal?, _ rights: SetupRetainedInvocation.RightsState) -> Wire.Result? {
                    let progress = try? Wire.Progress(requestID: request.expected.requestID, token: request.expected.token,
                        phase: observed.phase, state: state)
                    return progress.flatMap {
                        try? Wire.Result(progress: $0, refusal: refusal, cancelled: rights.cancelled, expired: rights.expired)
                    }
                }
                do {
                    var result: Wire.Result?
                    try invocation.run(work: {
                        try invocation.withWorkerContext { scope -> Wire.State in
                            do {
                                observed = try Dispatcher.run(request, expected: frame, owner: owner, candidate: candidate,
                                    invocation: invocation, scope: scope)
                                return .completed
                            } catch {
                                let current = try? invocation.activationFrame(owner: owner, candidate: candidate, scope: scope)
                                if let current, (try? current.requireScope(of: frame)) != nil { observed = current }
                                if error as? RuntimeActivationError == .completionIneligible { return .ineligible }
                                try scope.verify()
                                if let current, current.phase == .ordinary, (try? current.requireSame(as: frame)) != nil,
                                   let unavailable = error as? MachineUpdateRetainedSetupJobRegistration.OrdinaryUnavailable {
                                    return unavailable == .processMissing ? .ordinaryProcessMissing : .ordinaryNotResponding
                                }
                                return .recoveryRequired
                            }
                        }
                    }, reply: { state, rights in
                        let settled: Wire.State = rights.cancelled || rights.expired ? .recoveryRequired : state
                        result = response(settled, settled == .completed ? nil : .unavailable, rights)
                    })
                    return result
                } catch {
                    return response(.recoveryRequired, .unavailable, invocation.activationRightsState())
                }
            }
            return Work(cancel: { invocation.cancel(incarnation: incarnation) }, run: {
                if request.action == .repairOrdinary { return run() }
                return owner.observeSetupPhase(.startServices, peer: frame.binding.peer,
                    outcome: { $0?.progress.state == .completed ? .completed : .failed }, run)
            })
        })
    }
}
