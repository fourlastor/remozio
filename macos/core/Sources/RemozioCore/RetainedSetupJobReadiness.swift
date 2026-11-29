import Darwin
import Foundation
import Synchronization

/// Only the Setup worker owns native custody. This file moves bounded read replies back to that worker.
enum RetainedSetupJobReadiness {
    private typealias Pin = MachineUpdateRetainedSetupHealthPin

    private final class Reply<Value: Sendable>: Sendable {
        private let result = Mutex<Result<Value, any Error>?>(nil)
        private let ready = DispatchSemaphore(value: 0)

        func complete(_ value: Result<Value, any Error>) {
            result.withLock { result in
                guard result == nil else { return }
                result = value
                ready.signal()
            }
        }

        func wait(until deadline: ContinuousClock.Instant, verify: () throws -> Void) throws -> Value {
            while ContinuousClock.now < deadline {
                try verify()
                if ready.wait(timeout: .now() + .milliseconds(100)) == .success {
                    try verify()
                    guard ContinuousClock.now < deadline, let value = result.withLock({ $0 }) else { break }
                    return try value.get()
                }
            }
            throw MachineUpdateConsumerHealthChannelError.timedOut
        }
    }

    static func checkHealth(_ scope: MachineUpdateRetainedSetupHealthScope, verify: () throws -> Void) throws {
        let accountID = scope.authority.requirement.binding.accountID
        let authority = try NativeRetainedSetupHealthConnection(
            serviceName: MachineUpdateRetainedSetupHealthService.authority(accountID: accountID), pin: scope.authority)
        let transport = try NativeRetainedSetupHealthConnection(
            serviceName: GatewaySettingsConsumerRole.transport.recoveryServiceName(accountID: accountID), pin: scope.transport)
        let reply = Reply<Void>()
        try verify()
        // The Setup worker keeps its thread-bound scope. It checks the scope while waiting and before accepting the results.
        let worker = Task.detached {
            let authorityClient = MachineUpdateRetainedSetupHealthClient(pin: scope.authority, connection: authority, requireReadScope: {})
            let transportClient = MachineUpdateRetainedSetupHealthClient(pin: scope.transport, connection: transport, requireReadScope: {})
            do {
                async let authorityResult: Void = authorityClient.check()
                async let transportResult: Void = transportClient.check()
                _ = try await (authorityResult, transportResult)
                reply.complete(.success(()))
            } catch { reply.complete(.failure(error)) }
        }
        defer { worker.cancel(); authority.close(); transport.close() }
        try reply.wait(until: .now.advanced(by: .seconds(6)), verify: verify)
    }

    static func beginCompletion(_ scope: NativeRetainedSetupCompletionHealthScope,
        window: RuntimeMaintenanceBootstrapGuard.RestartReadWindow) throws
        -> (NativeRetainedSetupHealthConnection, NativeRetainedSetupCompletionWriteLoan) {
        try window.check()
        let connection = try NativeRetainedSetupHealthConnection(completion: scope)
        let reply = Reply<NativeRetainedSetupCompletionWriteLoan>()
        let deadline = min(window.deadline, ContinuousClock.now.advanced(by: .seconds(5)))
        let task = Task.detached {
            do { reply.complete(.success(try await connection.beginCompletionWrite(until: deadline))) }
            catch { reply.complete(.failure(error)) }
        }
        do {
            let loan = try reply.wait(until: deadline, verify: window.check)
            return (connection, loan)
        } catch {
            task.cancel(); connection.close()
            throw error
        }
    }

    static func applyCompletion(_ record: MachineUpdateRetainedSetupCompletionIntentRecord,
        connection: NativeRetainedSetupHealthConnection, loan: NativeRetainedSetupCompletionWriteLoan,
        window: RuntimeMaintenanceBootstrapGuard.RestartReadWindow) throws {
        try window.check()
        let reply = Reply<Void>()
        let task = Task.detached {
            do {
                try await connection.applyCompletionFloor(record, loan: loan)
                reply.complete(.success(()))
            } catch { reply.complete(.failure(error)) }
        }
        defer { task.cancel() }
        try reply.wait(until: min(window.deadline, loan.expiresAt), verify: window.check)
    }

    static func observeOrdinary(_ pin: MachineUpdateRetainedSetupHealthPin, previous: RetainedSetupProcessIdentity?,
        window: RuntimeMaintenanceBootstrapGuard.RestartReadWindow) throws -> RetainedSetupProcessIdentity? {
        try window.check()
        guard let process = try captureProcess(pin), process != previous else { return nil }
        do {
            try authenticateOrdinary(pin, process: process, window: window)
            return process
        } catch MachineUpdateConsumerHealthChannelError.closed { return nil }
        catch MachineUpdateConsumerHealthChannelError.timedOut { return nil }
    }

    static func authenticateOrdinary(_ pin: MachineUpdateRetainedSetupHealthPin, process: RetainedSetupProcessIdentity,
        window: RuntimeMaintenanceBootstrapGuard.RestartReadWindow) throws {
        try hello(pin, process: process, until: min(window.deadline, .now.advanced(by: .seconds(1))), verify: window.check)
        try window.check()
    }

    /// Holds a signed observation of the current job and the exact historical writer.
    final class RearmWitness {
        private let retired: RetainedSetupProcessIdentity
        private let current: RuntimeJobProcessObservation
        private let identity: RetainedSetupProcessIdentity
        private let window: RuntimeMaintenanceBootstrapGuard.RestartReadWindow

        fileprivate init(retired: RetainedSetupProcessIdentity, current: RuntimeJobProcessObservation,
            window: RuntimeMaintenanceBootstrapGuard.RestartReadWindow) throws {
            self.retired = retired; self.current = current; self.window = window
            identity = try current.retainedSetupIdentity()
        }

        func requireExit(of expected: RetainedSetupProcessIdentity) throws -> RetainedSetupProcessIdentity.ExitObservation {
            try window.check()
            guard retired == expected, identity != retired, try current.retainedSetupIdentity() == identity else {
                throw XPCPeerPolicyError.wrongPeer
            }
            let observation = retired.observeExit(until: window.deadline)
            guard observation != .unconfirmed, try current.retainedSetupIdentity() == identity else {
                throw RuntimeActivationError.completionRecoveryRequired
            }
            try window.check()
            return observation
        }
    }

    static func captureRearmWitness(_ pin: MachineUpdateRetainedSetupHealthPin, retired: RetainedSetupProcessIdentity,
        window: RuntimeMaintenanceBootstrapGuard.RestartReadWindow) throws -> RearmWitness {
        try window.check()
        guard pin.requirement.role == .authority,
              retired.observeExit(until: window.deadline) != .unconfirmed,
              let current = try observeProcess(pin) else { throw RuntimeActivationError.completionRecoveryRequired }
        let witness = try RearmWitness(retired: retired, current: current, window: window)
        _ = try witness.requireExit(of: retired)
        return witness
    }

    static func captureProcess(_ pin: MachineUpdateRetainedSetupHealthPin) throws -> RetainedSetupProcessIdentity? {
        try observeProcess(pin)?.retainedSetupIdentity()
    }

    private static func observeProcess(_ pin: MachineUpdateRetainedSetupHealthPin) throws -> RuntimeJobProcessObservation? {
        let job = pin.job
        let result = try BoundedNativeCommand.run(executable: "/bin/launchctl",
            arguments: ["print", "system/" + job.declaration.label], timeoutMilliseconds: 5000)
        guard case .matching(let pid) = try RuntimeJobStopSession.classify(result, job: job) else {
            throw RuntimeActivationError.changedScope
        }
        guard let pid else { return nil }
        return try RuntimeJobProcessObservation.open(job: job, code: pin.requirement.code, processID: pid)
    }

    static func requireOrdinary(_ pin: MachineUpdateRetainedSetupHealthPin, previous: RetainedSetupProcessIdentity?,
        window: RuntimeMaintenanceBootstrapGuard.RestartReadWindow) throws -> RetainedSetupProcessIdentity {
        let deadline = window.deadline
        while ContinuousClock.now < deadline {
            try window.check()
            if let process = try captureProcess(pin), process != previous {
                do {
                    try hello(pin, process: process, until: min(deadline, .now.advanced(by: .seconds(3))), verify: window.check)
                    return process
                } catch MachineUpdateConsumerHealthChannelError.closed {
                    // The signed process can appear before it opens its ordinary listener.
                } catch MachineUpdateConsumerHealthChannelError.timedOut {
                    // Only an authenticated positive greeting can settle this wait.
                }
            }
            Thread.sleep(forTimeInterval: 0.2)
        }
        throw MachineUpdateConsumerHealthChannelError.timedOut
    }

    private static func hello(_ pin: Pin, process: RetainedSetupProcessIdentity, until deadline: ContinuousClock.Instant,
        verify: () throws -> Void) throws {
        let binding = pin.requirement.binding
        let isAuthority = pin.requirement.role == .authority
        let name = try isAuthority ? AuthorityMaintenanceChannelScope.serviceName(accountID: binding.accountID)
            : GatewaySettingsConsumerRole.transport.serviceName(accountID: binding.accountID)
        guard pin.job.machServices.contains(name) else { throw RuntimeActivationError.changedScope }
        let connection = NSXPCConnection(machServiceName: name, options: .privileged)
        defer { connection.invalidate() }
        pin.policy.configure(connection)
        connection.remoteObjectInterface = isAuthority ? NSXPCInterface(with: AuthorityMaintenanceXPCProtocol.self)
            : NSXPCInterface(with: GatewaySettingsConsumerXPCProtocol.self)
        let reply = Reply<Void>()
        let closed: @Sendable () -> Void = { reply.complete(.failure(MachineUpdateConsumerHealthChannelError.closed)) }
        connection.invalidationHandler = closed
        connection.interruptionHandler = closed
        connection.activate()
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in closed() }
        if isAuthority, let peer = proxy as? any AuthorityMaintenanceXPCProtocol {
            peer.hello { version in
                guard version == AuthorityMaintenanceChannelScope.protocolVersion else {
                    reply.complete(.failure(MachineUpdateConsumerHealthChannelError.invalidReply)); return
                }
                reply.complete(.success(()))
            }
        } else if !isAuthority, let peer = proxy as? any GatewaySettingsConsumerXPCProtocol {
            peer.hello { version, bytes in
                reply.complete(Result {
                    guard version == GatewaySettingsConsumerInterface.version, let bytes else {
                        throw MachineUpdateConsumerHealthChannelError.invalidReply
                    }
                    let actual = try GatewaySettingsConsumerBinding.decode(bytes)
                    guard actual.role == .transport, actual.macID == binding.macID, actual.accountID == binding.accountID else {
                        throw RuntimeActivationError.changedScope
                    }
                })
            }
        } else { throw MachineUpdateConsumerHealthChannelError.invalidReply }
        try reply.wait(until: deadline, verify: verify)
        let credentials = try pin.policy.verifyCredentials(connection)
        guard credentials.processID == process.processID, try captureProcess(pin) == process,
              try pin.policy.verifyCredentials(connection) == credentials else { throw XPCPeerPolicyError.wrongPeer }
        // These two ordinary handshakes exist only on the non-health branch in each exact process.
        try verify()
    }
}
