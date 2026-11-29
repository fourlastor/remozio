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
    }

    /// Ordinary-owner fixtures exercise the sequence and the actual marker writer without native jobs.
    static func runOwned(expected: Snapshot, candidate: SignedReleaseEvidence, operations: Operations) throws -> Snapshot {
        try RuntimeMaintenanceOwnedControl.require()
        return try run(expected: expected, candidate: candidate, operations: operations)
    }

    private static func run(expected: Snapshot, candidate: SignedReleaseEvidence, operations: Operations) throws -> Snapshot {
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

        let registered: Snapshot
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
            // The writer reads the frame again in its immediate transaction and calls exactJobs before the CAS.
            // The authenticated health processes can have retired by then.
            registered = try operations.mark(exactJobs)
            try registered.requireRegistrationMarker(plan, from: expected)
        }

        let restartWindow = RestartReadWindow(now: operations.now, pause: operations.pause,
            deadline: operations.now().advanced(by: .seconds(30)), verify: operations.verify)
        func requireRegistered() throws {
            try restartWindow.read(operations.read).requireSame(as: registered)
            try exactJobs()
            try restartWindow.check()
        }
        try requireRegistered()
        let previous = try peers.map(operations.captureProcess)
        for peer in peers { try operations.kickstart(peer.job, restartWindow, requireRegistered) }
        let ordinary = try zip(peers, previous).map { peer, old in
            try requireRegistered()
            return try operations.ordinary(peer, old, restartWindow)
        }
        try requireRegistered()
        for (index, peer) in peers.enumerated() {
            guard ordinary[index] != previous[index], try operations.captureProcess(peer) == ordinary[index] else {
                throw RuntimeActivationError.changedScope
            }
        }
        try requireRegistered()
        return registered
    }

    /// The invocation supplies the existing worker loan. It stays on the worker across both RPCs and the marker.
    static func runNative(expected: Snapshot, inputs: MachineUpdateRetainedSetupRuntimeInputs,
        candidate: SignedReleaseEvidence, currentAuthorityAccountID: Data, invocation: SetupRetainedInvocationContext.Scope) throws -> Snapshot {
        try invocation.verify()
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
                                    directory: directory, admission: admission, verify: {
                                        try expected.requirePair(readPair())
                                        try verifyJobs()
                                    })
                            }
                        }, captureProcess: RetainedSetupJobReadiness.captureProcess,
                        kickstart: { job, window, current in
                            try authority.verifyRelease(runtime: runtime, candidate: candidate)
                            try restart(job, window: window, verifyRegistered: current)
                        }, ordinary: RetainedSetupJobReadiness.requireOrdinary))
                }
            }
    }

    /// Both exclusive store leases stay held across COMMIT. Retry only a busy acquisition before entry.
    private static func withTargetPairAtMarker(authority: Authority.HeldScope, expected: Snapshot, verify: Verify,
        mark: (() throws -> AuthorityJournal.MachineUpdatePolicyBoundary) throws -> Snapshot) throws -> Snapshot {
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

    /// This path only receives either job from the verified retained v6 plan.
    private static func restart(_ job: InstalledAccountJobManifest, window: RestartReadWindow, verifyRegistered: Verify) throws {
        try RuntimeMaintenanceBootstrapGuard.withNativeRegistration(job, restart: window) { verifyAdmission in
            try verifyRegistered(); try verifyAdmission()
            guard try RuntimeJobRegistration.inspect(job) == .matching else { throw RuntimeActivationError.changedScope }
            try verifyRegistered(); try verifyAdmission()
            try window.check()
            let remaining = window.now().duration(to: window.deadline).components
            let milliseconds = remaining.seconds * 1000 + remaining.attoseconds / 1_000_000_000_000_000
            guard milliseconds >= 10 else { throw MachineUpdateConsumerHealthChannelError.timedOut }
            let result = try BoundedNativeCommand.run(executable: "/bin/launchctl",
                arguments: ["kickstart", "-k", "system/" + job.declaration.label], timeoutMilliseconds: UInt64(min(milliseconds, 10_000)))
            guard result.exitCode == 0, result.errorOutput.isEmpty else { throw RuntimeActivationError.unavailable }
            try verifyAdmission(); try verifyRegistered()
        }
    }
}
