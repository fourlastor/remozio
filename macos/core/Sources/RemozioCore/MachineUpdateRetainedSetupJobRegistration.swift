import Darwin
import Foundation

/// Setup owns registration, the durable marker, and restart under one retained operation.
enum MachineUpdateRetainedSetupJobRegistration {
    typealias Snapshot = MachineUpdateRetainedSetupActivationSnapshot
    typealias Native = MachineUpdateRetainedSetupRuntimeNativeContext
    typealias Authority = MachineUpdateRetainedSetupRuntimeNativeAuthority
    typealias Verify = () throws -> Void
    typealias RestartReadWindow = RuntimeMaintenanceBootstrapGuard.RestartReadWindow

    struct Operations {
        let verify: Verify
        let read: () throws -> Snapshot
        let readPlist: (InstalledAccountJobManifest) throws -> Data
        let register: (InstalledAccountJobManifest, Verify) throws -> Void
        let inspect: (InstalledAccountJobManifest) throws -> RuntimeJobRegistration.Observation
        let authenticateHealth: (MachineUpdateRetainedSetupHealthScope) throws -> Void
        let mark: (Verify) throws -> Snapshot
        let captureProcess: (MachineUpdateRetainedSetupHealthPin) throws -> RetainedSetupProcessIdentity?
        let kickstart: (InstalledAccountJobManifest, RestartReadWindow, Verify) throws -> Void
        let ordinary: (MachineUpdateRetainedSetupHealthPin, RetainedSetupProcessIdentity?, RestartReadWindow) throws -> RetainedSetupProcessIdentity
        var now: () -> ContinuousClock.Instant = { .now }
        var pause: () -> Void = { Thread.sleep(forTimeInterval: 0.1) }
        var observeOrdinary: ((MachineUpdateRetainedSetupHealthPin, RetainedSetupProcessIdentity?, RestartReadWindow) throws -> RetainedSetupProcessIdentity?)?
    }

    enum OrdinaryUnavailable: Error, Equatable {
        case processMissing, notResponding
    }

    struct PublishedObservation {
        typealias Promotion = MachineUpdateRetainedSetupPromotionSnapshot
        let expected: Promotion
        let read: () throws -> Promotion
        let verifySelected: (RuntimeRetainedSetupCompletionPublication, RestartReadWindow) throws -> Void
        let hello: (MachineUpdateRetainedSetupHealthPin, RetainedSetupProcessIdentity, RestartReadWindow) throws -> Void
        var repair: ((MachineUpdateRetainedSetupHealthPin, RestartReadWindow, Verify, () throws -> Bool) throws -> Bool)?
    }

    /// Ordinary-owner fixtures exercise the sequence and the actual marker writer without native jobs.
    static func runOwned(expected: Snapshot, candidate: SignedReleaseEvidence, operations: Operations,
        settleCompletion: ((Snapshot, RetainedSetupProcessIdentity?, RestartReadWindow) throws -> Snapshot)? = nil,
        settlePromotion: ((Snapshot, RestartReadWindow, Verify) throws -> Snapshot)? = nil,
        published: PublishedObservation? = nil) throws -> Snapshot {
        try RuntimeMaintenanceOwnedControl.require()
        return try run(expected: expected, candidate: candidate, operations: operations, settleCompletion: settleCompletion,
            settlePromotion: settlePromotion, published: published)
    }

    private static func run(expected: Snapshot, candidate: SignedReleaseEvidence, operations: Operations,
        settleCompletion: ((Snapshot, RetainedSetupProcessIdentity?, RestartReadWindow) throws -> Snapshot)? = nil,
        settlePromotion: ((Snapshot, RestartReadWindow, Verify) throws -> Snapshot)? = nil,
        published: PublishedObservation? = nil) throws -> Snapshot {
        guard let plan = expected.state.plan else { throw RuntimeActivationError.incomplete }
        try expected.requirePlan(plan, candidate: candidate)
        try expected.requireExactEnrolledInventory(plan)
        let pins = try MachineUpdateRetainedSetupHealthScope(registration: expected, candidate: candidate)
        let peers = [pins.authority, pins.transport]
        let inventory = expected.runtime.setup.source.actual.inventory
        func exactPlists() throws {
            try operations.verify()
            for peer in peers {
                let job = peer.job
                try job.validate(operations.readPlist(job), inventory: inventory, release: candidate)
            }
            try operations.verify()
        }
        func exactJobs() throws {
            try exactPlists()
            for peer in peers {
                guard try operations.inspect(peer.job) == .matching else { throw RuntimeActivationError.changedScope }
            }
            try exactPlists()
        }
        func frame(_ snapshot: Snapshot) throws {
            try operations.verify()
            try operations.read().requireSame(as: snapshot)
            try operations.verify()
        }

        guard published == nil || expected.state.jobsRegistered else { throw RuntimeActivationError.changedScope }
        var registered: Snapshot
        var activationProcess: RetainedSetupProcessIdentity?
        if expected.state.jobsRegistered {
            registered = expected
        } else {
            func beforeHealth() throws { try frame(expected); try exactPlists() }
            for peer in peers {
                try beforeHealth()
                try operations.register(peer.job, beforeHealth)
            }
            try frame(expected); try exactJobs()
            try operations.authenticateHealth(pins)
            if settleCompletion != nil { activationProcess = try operations.captureProcess(pins.authority) }
            // The writer reads the frame again in its immediate transaction and calls exactJobs before the CAS.
            // The authenticated health processes can have retired by then.
            registered = try operations.mark(exactJobs)
            try registered.requireRegistrationMarker(plan, from: expected)
        }

        let restartWindow = RestartReadWindow(now: operations.now, pause: operations.pause,
            deadline: operations.now().advanced(by: .seconds(30)), verify: operations.verify)
        func requireRegistered(in window: RestartReadWindow) throws {
            try window.read(operations.read).requireSame(as: registered)
            try exactJobs()
            try window.check()
        }
        func requireRegistered() throws { try requireRegistered(in: restartWindow) }
        try requireRegistered()
        if let published {
            try observePublished(published, registered: registered, peers: peers, operations: operations,
                window: restartWindow, verifyJobs: requireRegistered(in:))
            return registered
        }
        if let settleCompletion {
            registered = try settleCompletion(registered, activationProcess, restartWindow)
            try requireRegistered()
        }
        let previous = try peers.map(operations.captureProcess)
        if let settlePromotion {
            registered = try settlePromotion(registered, restartWindow, exactJobs)
            try requireRegistered()
        }
        if settleCompletion == nil {
            for peer in peers { try operations.kickstart(peer.job, restartWindow, requireRegistered) }
        }
        let ordinary = try peers.enumerated().map { index, peer in
            try requireRegistered()
            let predecessor = settlePromotion != nil || peer.requirement.role == .transport ? previous[index] : activationProcess
            if settleCompletion != nil,
               let running = try operations.observeOrdinary?(peer, predecessor, restartWindow) {
                return running
            }
            if settleCompletion != nil { try operations.kickstart(peer.job, restartWindow, requireRegistered) }
            return try operations.ordinary(peer, previous[index], restartWindow)
        }
        try requireRegistered()
        for (index, peer) in peers.enumerated() {
            let requiresNewProcess = settleCompletion == nil || peer.requirement.role == .transport
            guard (!requiresNewProcess || ordinary[index] != previous[index]),
                  try operations.captureProcess(peer) == ordinary[index] else {
                throw RuntimeActivationError.changedScope
            }
        }
        try requireRegistered()
        return registered
    }

    private static func observePublished(_ published: PublishedObservation, registered: Snapshot,
        peers: [MachineUpdateRetainedSetupHealthPin], operations: Operations, window: RestartReadWindow,
        verifyJobs: (RestartReadWindow) throws -> Void) throws {
        try published.expected.completion.activation.requireSame(as: registered)
        guard let record = published.expected.intent, record.phase == .filesPublished,
              registered.runtime.setup.source.actual.schemaVersion == RuntimeMaintenanceWindowStorage.schemaVersion,
              try published.expected.completion.intent?.committedPolicy?.snapshot().policy != nil else {
            throw RuntimeActivationError.incomplete
        }
        let publication = try record.publication()
        func verifyPublication(in readWindow: RestartReadWindow) throws {
            try readWindow.read(published.read).requireSame(as: published.expected)
            try published.verifySelected(publication, readWindow)
            try verifyJobs(readWindow)
        }
        func probe(_ peer: MachineUpdateRetainedSetupHealthPin, process: RetainedSetupProcessIdentity?) throws -> OrdinaryUnavailable? {
            try window.check()
            guard let process else { return .processMissing }
            do {
                try published.hello(peer, process, window)
                return nil
            } catch MachineUpdateConsumerHealthChannelError.closed {
                return .notResponding
            } catch MachineUpdateConsumerHealthChannelError.timedOut {
                return .notResponding
            }
        }
        try verifyPublication(in: window)
        var processes = try peers.map { peer in
            try window.check()
            return try operations.captureProcess(peer)
        }
        var availability = try zip(peers, processes).map { try probe($0.0, process: $0.1) }
        if let repair = published.repair {
            var restarted: [Int] = []
            for index in peers.indices where availability[index] != nil {
                let peer = peers[index]
                try verifyPublication(in: window)
                let didRestart = try repair(peer, window, { try verifyJobs(window) }, {
                    let current = try operations.captureProcess(peer)
                    guard let unavailable = try probe(peer, process: current) else {
                        processes[index] = current
                        availability[index] = nil
                        return false
                    }
                    guard current == processes[index] else { throw RuntimeActivationError.changedScope }
                    availability[index] = unavailable
                    return true
                })
                if didRestart { restarted.append(index) }
            }
            for index in restarted {
                let previous = processes[index]
                do {
                    let ready = try operations.ordinary(peers[index], previous, window)
                    guard ready != previous else { throw RuntimeActivationError.changedScope }
                    processes[index] = ready
                    availability[index] = nil
                } catch MachineUpdateConsumerHealthChannelError.timedOut {
                    let readback = RestartReadWindow(now: operations.now, pause: operations.pause,
                        deadline: operations.now().advanced(by: .seconds(5)), verify: operations.verify)
                    try verifyPublication(in: readback)
                    throw OrdinaryUnavailable.notResponding
                }
            }
        }
        try verifyPublication(in: window)
        for (peer, process) in zip(peers, processes) {
            guard try operations.captureProcess(peer) == process else { throw RuntimeActivationError.changedScope }
        }
        try window.check()
        if availability.contains(.processMissing) { throw OrdinaryUnavailable.processMissing }
        if availability.contains(.notResponding) { throw OrdinaryUnavailable.notResponding }
    }

    /// The invocation supplies the existing worker loan. It stays on the worker across both RPCs and the marker.
    static func runNative(expected: Snapshot, inputs: MachineUpdateRetainedSetupRuntimeInputs,
        candidate: SignedReleaseEvidence, currentAuthorityAccountID: Data, invocation: SetupRetainedInvocationContext.Scope,
        repairOrdinary: Bool) throws -> Snapshot {
        try invocation.verify()
        guard !repairOrdinary || expected.state.jobsRegistered else { throw RuntimeActivationError.incomplete }
        guard let plan = expected.state.plan else { throw RuntimeActivationError.incomplete }
        try expected.requireExactEnrolledInventory(plan)
        let runtime = expected.runtime
        guard currentAuthorityAccountID != plan.accountID else { throw RuntimeActivationError.changedScope }
        return try Authority.withInventoryEnrollmentScope(activation: expected, inputs: inputs, candidate: candidate,
            currentAuthorityAccountID: currentAuthorityAccountID, exactEnrollment: true) { authority, custody in
                try custody.withResources { directory, admission in
                    func verify() throws {
                        try invocation.verify()
                        try authority.verifyCode()
                        try admission.validateMachineBoundary(directory: directory, expected: runtime.setup.source.actual.admission.machine)
                        try invocation.verify()
                    }
                    func read() throws -> Snapshot {
                        try verify()
                        return try Native.withOpenedMachine(open: {
                            try Native.openNativeMachine(macID: runtime.preparation.macID, opening: .retainedPolicyVerification)
                        }, perform: { machine in
                            try machine.retainedSetupActivationSnapshot(owner: runtime.setup.owner, candidate: candidate)
                        })
                    }
                    func readPromotion() throws -> PublishedObservation.Promotion {
                        try Native.withOpenedMachine(open: {
                            try Native.openNativeMachine(macID: runtime.preparation.macID, opening: .retainedPolicyVerification)
                        }) { try $0.retainedSetupPromotionSnapshot(owner: runtime.setup.owner, candidate: candidate) }
                    }
                    var published: PublishedObservation?
                    if expected.state.jobsRegistered {
                        let window = RestartReadWindow(deadline: .now.advanced(by: .seconds(5)), verify: verify)
                        let promotion = try window.read {
                            try Native.withOpenedMachine(open: {
                                try Native.openNativeMachine(macID: runtime.preparation.macID, opening: .retainedPolicyVerification)
                            }) { machine -> PublishedObservation.Promotion? in
                                let snapshot = try machine.retainedSetupCompletionSnapshot(owner: runtime.setup.owner, candidate: candidate)
                                try snapshot.activation.requireSame(as: expected)
                                guard let intent = snapshot.intent else { throw RuntimeActivationError.completionIneligible }
                                guard intent.phase == .recorded else { return nil }
                                let promotion = try machine.retainedSetupPromotionSnapshot(owner: runtime.setup.owner, candidate: candidate)
                                try promotion.completion.requireSame(as: snapshot)
                                return promotion
                            }
                        }
                        if let promotion, promotion.intent?.phase == .filesPublished {
                            published = PublishedObservation(expected: promotion, read: readPromotion, verifySelected: { publication, window in
                                try MachineUpdateRetainedSetupPromotionFiles.requireSelectedNative(publication, verify: window.check)
                            }, hello: RetainedSetupJobReadiness.authenticateOrdinary)
                            if repairOrdinary {
                                published?.repair = { peer, window, current, shouldRestart in
                                    try authority.verifyRelease(runtime: runtime, candidate: candidate)
                                    return try restart(peer.job, window: window, verifyRegistered: current, shouldRestart: shouldRestart)
                                }
                            }
                        } else {
                            guard !repairOrdinary else { throw RuntimeActivationError.incomplete }
                            let pins = try MachineUpdateRetainedSetupHealthScope(registration: expected, candidate: candidate)
                            for pin in [pins.authority, pins.transport] {
                                if try RetainedSetupJobReadiness.observeOrdinary(pin, previous: nil, window: window) != nil {
                                    throw RuntimeActivationError.completionIneligible
                                }
                            }
                        }
                    }
                    return try run(expected: expected, candidate: candidate, operations: Operations(verify: verify, read: read,
                        readPlist: { try ProtectedServiceConfiguration.readPublic(path: $0.path) },
                        register: { job, current in
                            try RuntimeJobRegistration.ensure(job, verifyCurrent: current, verifyBoundary: {
                                try authority.verifyRelease(runtime: runtime, candidate: candidate)
                            })
                        }, inspect: RuntimeJobRegistration.inspect,
                        authenticateHealth: { try RetainedSetupJobReadiness.checkHealth($0, verify: verify) },
                        mark: { verifyJobs in
                            try authority.verifyRelease(runtime: runtime, candidate: candidate)
                            return try withTargetPairAtMarker(authority: authority, expected: expected, verify: verify) { readPair in
                                try writeNativeMarker(expected: expected, inputs: inputs, candidate: candidate,
                                    directory: directory, admission: admission, readPair: readPair,
                                    verify: verifyJobs)
                            }
                        }, captureProcess: RetainedSetupJobReadiness.captureProcess,
                        kickstart: { job, window, current in
                            try authority.verifyRelease(runtime: runtime, candidate: candidate)
                            try restart(job, window: window, verifyRegistered: current)
                        }, ordinary: RetainedSetupJobReadiness.requireOrdinary,
                        observeOrdinary: { try RetainedSetupJobReadiness.observeOrdinary($0, previous: $1, window: $2) }),
                        settleCompletion: { registered, predecessor, window in
                            try settleNativeCompletion(registered: registered, predecessor: predecessor, candidate: candidate,
                                directory: directory, admission: admission, window: window, verify: verify)
                        }, settlePromotion: { registered, window, verifyJobs in
                            let result = try MachineUpdateRetainedSetupPromotion.publishNative(registered: registered,
                                candidate: candidate, directory: directory, admission: admission, verify: window.check, verifyJobs: verifyJobs)
                            guard result.published else { throw PreparationStoreError.staleRevision }
                            return result.0.completion.activation
                        }, published: published)
                }
            }
    }

    /// Both exclusive store leases stay held across COMMIT. Retry only a busy acquisition before entry.
    private static func withTargetPairAtMarker(authority: Authority.HeldScope, expected: Snapshot, verify: Verify,
        mark: (@escaping () throws -> AuthorityJournal.MachineUpdatePolicyBoundary) throws -> Snapshot) throws -> Snapshot {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while ContinuousClock.now < deadline {
            try verify()
            var acquired = false
            do {
                return try Authority.withTargetPair(scope: authority, runtime: expected.runtime, intent: expected.intent,
                    didAcquire: { acquired = true }) { readPair in
                    return try mark(readPair)
                }
            } catch JournalLeaseError.busy where !acquired {
                Thread.sleep(forTimeInterval: 0.1)
            }
        }
        throw JournalLeaseError.busy
    }

    private static func settleNativeCompletion(registered: Snapshot, predecessor: RetainedSetupProcessIdentity?,
        candidate: SignedReleaseEvidence, directory: ReleaseDestinationLease, admission: UpdateOrdinaryAdmissionLease,
        window: RestartReadWindow, verify: Verify) throws -> Snapshot {
        typealias Completion = MachineUpdateRetainedSetupCompletionSnapshot
        typealias Scope = NativeRetainedSetupCompletionHealthScope
        typealias Record = MachineUpdateRetainedSetupCompletionIntentRecord
        let owner = registered.runtime.setup.owner, macID = registered.runtime.preparation.macID
        try MachineUpdateRetainedSetupCompletionStorage.requireWriterFormats(candidate,
            schema: registered.runtime.setup.source.actual.schemaVersion)

        func read() throws -> Completion {
            try window.read { try Scope.readMachine(macID: macID, ownerUID: owner.uid, candidate: candidate) }
        }
        func store(_ next: Record, expected: Completion, journal: AuthorityJournal, initial: AuthorityInitializationIntent,
            check: () throws -> Void) throws -> Completion {
            let boundary = try journal.captureRetainedSetupPolicyBoundary(expected: initial)
            return try Native.withOpenedMachine(open: {
                try check()
                return try Native.openNativeMachine(macID: macID, opening: .mutable)
            }) { machine in
                try machine.advanceRetainedSetupCompletionNative(next, expected: expected, boundary: boundary,
                    candidate: candidate, directory: directory, admission: admission, verify: {
                        try window.check(); try check()
                        guard try journal.captureRetainedSetupPolicyBoundary(expected: initial) == boundary else {
                            throw PreparationStoreError.staleRevision
                        }
                        try check()
                    })
            }
        }

        func recoverWriting(_ writing: Completion, allowRearm: Bool) throws -> Completion {
            guard let pending = writing.intent, pending.phase == .writing else { throw PreparationStoreError.invalidTransition }
            return try Scope.withPair(writing, side: .setup) { journal, initialization in
                func readPair() throws -> AuthorityJournal.MachineUpdatePolicyBoundary {
                    try journal.captureRetainedSetupPolicyBoundary(expected: initialization)
                }
                switch try pending.reconciling(readPair()) {
                case .recorded(let proposal):
                    return try store(proposal, expected: writing, journal: journal, initial: initialization, check: verify)
                case .sourceUnchanged:
                    guard allowRearm, let retired = pending.writingIncarnation else {
                        throw RuntimeActivationError.completionRecoveryRequired
                    }
                    let pins = try MachineUpdateRetainedSetupHealthScope(registration: writing.activation, candidate: candidate)
                    let witness = try RetainedSetupJobReadiness.captureRearmWitness(pins.authority, retired: retired, window: window)
                    // Both pair leases exclude any floor writer until the machine CAS commits.
                    return try Native.withOpenedMachine(open: {
                        try window.check()
                        return try Native.openNativeMachine(macID: macID, opening: .mutable)
                    }) { machine in
                        try machine.rearmRetainedSetupCompletionNative(expected: writing, candidate: candidate, directory: directory,
                            admission: admission, readPair: readPair, witness: witness, verify: window.check)
                    }
                }
            }
        }

        var current = try read()
        try current.activation.requireSame(as: registered)
        guard let starting = current.intent else { throw RuntimeActivationError.completionIneligible }
        if starting.phase == .writing {
            // Only a writing row observed at the start of this invocation can re-arm.
            current = try recoverWriting(current, allowRearm: true)
        }
        if let intent = current.intent, intent.phase == .prepared {
            let initial = current
            let pins = try MachineUpdateRetainedSetupHealthScope(registration: initial.activation, candidate: candidate)
            var restarted = false
            var session: (NativeRetainedSetupHealthConnection, NativeRetainedSetupCompletionWriteLoan)?
            while session == nil {
                try window.check()
                try read().requireSame(as: initial)
                do {
                    let scope = try window.read { try Scope.capture(expected: initial, candidate: candidate, side: .setup) }
                    session = try RetainedSetupJobReadiness.beginCompletion(scope, window: window)
                } catch let error as MachineUpdateConsumerHealthChannelError
                        where error == .closed || error == .timedOut || error == .invalidReply {
                    // KeepAlive may already have started completion health. Restart only the known activation process.
                    if !restarted, let predecessor, try RetainedSetupJobReadiness.captureProcess(pins.authority) == predecessor {
                        try restart(pins.authority.job, window: window, verifyRegistered: {
                            try read().requireSame(as: initial)
                        })
                        restarted = true
                    }
                    try window.check(); window.pause()
                }
            }
            guard let (connection, loan) = session else { throw JournalLeaseError.invalidated }
            defer { connection.close() }
            current = try Scope.withPair(initial, side: .setup) { journal, initialization in
                let pair = try journal.captureRetainedSetupPolicyBoundary(expected: initialization)
                let writing = try loan.prepare(intent, boundary: pair)
                return try store(writing, expected: initial, journal: journal, initial: initialization,
                    check: loan.requireCurrent)
            }
            guard let writing = current.intent, writing.phase == .writing else { throw PreparationStoreError.staleRevision }
            do {
                try RetainedSetupJobReadiness.applyCompletion(writing, connection: connection, loan: loan, window: window)
            } catch let error as MachineUpdateConsumerHealthChannelError
                    where error == .closed || error == .timedOut || error == .invalidReply {
                // An acknowledgement can be lost after the floor commits. The paired read decides recovery.
            }
            try verify()
            try read().requireSame(as: current)
        }
        if current.intent?.phase == .recorded { return current.activation }
        return try recoverWriting(current, allowRearm: false).activation
    }

    /// This path only receives either job from the verified retained v6 plan.
    @discardableResult
    private static func restart(_ job: InstalledAccountJobManifest, window: RestartReadWindow, verifyRegistered: Verify,
        shouldRestart: () throws -> Bool = { true }) throws -> Bool {
        var restarted = false
        try RuntimeMaintenanceBootstrapGuard.withNativeRegistration(job, restart: window) { verifyAdmission in
            try verifyRegistered(); try verifyAdmission()
            guard try RuntimeJobRegistration.inspect(job) == .matching else { throw RuntimeActivationError.changedScope }
            try verifyRegistered(); try verifyAdmission()
            try window.check()
            guard try shouldRestart() else { return }
            try verifyAdmission(); try verifyRegistered()
            try window.check()
            let remaining = window.now().duration(to: window.deadline).components
            let milliseconds = remaining.seconds * 1000 + remaining.attoseconds / 1_000_000_000_000_000
            guard milliseconds >= 10 else { throw MachineUpdateConsumerHealthChannelError.timedOut }
            let result = try BoundedNativeCommand.run(executable: "/bin/launchctl",
                arguments: ["kickstart", "-k", "system/" + job.declaration.label], timeoutMilliseconds: UInt64(min(milliseconds, 10_000)))
            guard result.exitCode == 0, result.errorOutput.isEmpty else { throw RuntimeActivationError.unavailable }
            try verifyAdmission(); try verifyRegistered()
            restarted = true
        }
        return restarted
    }
}
