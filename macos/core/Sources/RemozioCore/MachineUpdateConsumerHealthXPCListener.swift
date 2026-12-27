import Foundation

/// Shared settlement only. Each endpoint keeps its own peer, codec and owner checks.
protocol MachineUpdateHealthEndpoint: AnyObject, Sendable {
    func close()
    func closeAndWait() async throws
}
extension MachineUpdateConsumerHealthXPCEndpoint: MachineUpdateHealthEndpoint {}

protocol MachineUpdateConsumerHealthEndpointBuilding: Sendable {
    func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
        onHandshake: @escaping @Sendable () -> Void,
        onClose: @escaping @Sendable () -> Void) throws -> any MachineUpdateHealthEndpoint
}

private struct NativeMachineUpdateHealthEndpointBuilder: MachineUpdateConsumerHealthEndpointBuilding {
    let configurationPath: String
    let scope: GatewaySettingsConsumerNativeScope
    let release: SignedReleaseEvidence
    func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
        onHandshake: @escaping @Sendable () -> Void,
        onClose: @escaping @Sendable () -> Void) throws -> any MachineUpdateHealthEndpoint {
        try MachineUpdateConsumerHealthXPCEndpoint(connection: connection, configurationPath: configurationPath, scope: scope, release: release,
            budget: budget, onHandshake: onHandshake, onClose: onClose)
    }
}

private struct NativeMachineUpdateAuthorityReadinessEndpointBuilder: MachineUpdateConsumerHealthEndpointBuilding {
    let scope: MachineUpdateAuthorityReadinessScope
    let answer: @Sendable (MachineUpdateConsumerHealthRequest) async throws -> Data
    func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
        onHandshake: @escaping @Sendable () -> Void,
        onClose: @escaping @Sendable () -> Void) throws -> any MachineUpdateHealthEndpoint {
        try MachineUpdateConsumerHealthXPCEndpoint(connection: connection, authority: scope, budget: budget,
            onHandshake: onHandshake, onClose: onClose, answer: answer)
    }
}

/// Retained health uses the existing bounded listener and its independent endpoint protocol checks.
private struct RetainedSetupHealthEndpointBuilder: MachineUpdateConsumerHealthEndpointBuilding {
    enum Key: Sendable {
        case authority(EnclaveAuthorityRequestSigner, sign: @Sendable (Data) throws -> Data)
        case transport(MachineUpdateTransportHealthKey.LiveIdentity, publicKeyInfo: Data)
    }
    let pin: MachineUpdateRetainedSetupHealthPin
    let setup: AuthorityCodeEntry
    let key: Key
    let verifyCurrent: @Sendable () throws -> Void
    let onDrained: @Sendable () -> Void

    func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
        onHandshake: @escaping @Sendable () -> Void,
        onClose: @escaping @Sendable () -> Void) throws -> any MachineUpdateHealthEndpoint {
        switch key {
        case .authority(let signer, let sign):
            try RetainedSetupHealthXPCEndpoint.authority(connection: connection, pin: pin, setup: setup,
                signer: signer, sign: sign, validateScope: verifyCurrent, onHandshake: onHandshake, onClose: onClose, onDrained: onDrained)
        case .transport(let identity, let publicKeyInfo):
            try RetainedSetupHealthXPCEndpoint.transport(connection: connection, pin: pin, setup: setup,
                identity: identity, publicKeyInfo: publicKeyInfo, validateScope: verifyCurrent,
                onHandshake: onHandshake, onClose: onClose, onDrained: onDrained)
        }
    }
}

private struct RetainedSetupCompletionHealthEndpointBuilder: MachineUpdateConsumerHealthEndpointBuilding {
    let scope: NativeRetainedSetupCompletionHealthScope
    let signer: EnclaveAuthorityRequestSigner
    let complete: RetainedSetupHealthXPCEndpoint.CompletionWrite?

    func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
        onHandshake: @escaping @Sendable () -> Void,
        onClose: @escaping @Sendable () -> Void) throws -> any MachineUpdateHealthEndpoint {
        try RetainedSetupHealthXPCEndpoint.completionAuthority(connection: connection, scope: scope, signer: signer,
            completionWrite: complete, onHandshake: onHandshake, onClose: onClose)
    }
}

private struct RetainedSetupStartupViewEndpointBuilder: MachineUpdateConsumerHealthEndpointBuilding {
    let scope: RetainedSetupTransportStartupScope
    let job: InstalledAccountJobManifest
    let release: SignedReleaseEvidence
    let promotedOrdinary: Bool
    let verifyCurrent: @Sendable () throws -> Void

    func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
        onHandshake: @escaping @Sendable () -> Void,
        onClose: @escaping @Sendable () -> Void) throws -> any MachineUpdateHealthEndpoint {
        try RetainedSetupTransportStartupEndpoint.native(connection: connection, scope: scope, authorityJob: job,
            candidate: release, promotedOrdinary: promotedOrdinary, requireReadScope: verifyCurrent, onHandshake: onHandshake, onClose: onClose)
    }
}

private final class NativeMachineUpdateHealthConnection: OwnedAuthorityConnection, @unchecked Sendable {
    let connection: NSXPCConnection
    let endpoint: any MachineUpdateHealthEndpoint
    init(connection: NSXPCConnection, endpoint: any MachineUpdateHealthEndpoint) {
        self.connection = connection; self.endpoint = endpoint
    }
    func activate() { connection.activate() }
    func close() { endpoint.close(); connection.invalidate() }
}

/// Owns the health listener and its admitted endpoints. Failed settlement retains its resources and budget.
final class MachineUpdateConsumerHealthXPCListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private let listener: NSXPCListener
    private let registry: AuthorityConnectionRegistry
    private let budget: AuthorityXPCWorkBudget
    private let builder: any MachineUpdateConsumerHealthEndpointBuilding
    private let verifyCurrent: @Sendable () throws -> Void
    private let makeConnection: @Sendable (NSXPCConnection, any MachineUpdateHealthEndpoint) -> any OwnedAuthorityConnection
    private var active: [UUID: any MachineUpdateHealthEndpoint] = [:]
    private var retired: [UUID: any MachineUpdateHealthEndpoint] = [:]
    private var started = false
    private var closed = false

    convenience init(configurationPath: String, scope: GatewaySettingsConsumerNativeScope,
        release: SignedReleaseEvidence) throws {
        try scope.validate()
        try MachineUpdateConsumerHealthReleaseValidation.validate(release, host: scope.configuration)
        let pins = try GatewaySettingsRecoveryNativePolicy(host: scope.configuration, release: release)
        let root = try XPCPeerPolicy(teamID: pins.authority.teamID, componentIdentifier: pins.authority.identifier,
            approvedCodeDirectoryHashes: [pins.authority.codeDirectoryHash], expectedUserID: 0)
        let host = scope.configuration
        let serviceName = try host.role.recoveryServiceName(accountID: host.runtime.services.accountID)
        let listener = NSXPCListener(machServiceName: serviceName)
        root.configure(listener)
        try self.init(listener: listener, builder: NativeMachineUpdateHealthEndpointBuilder(
            configurationPath: configurationPath, scope: scope, release: release), verifyCurrent: { try scope.validate() })
    }

    convenience init(authority scope: MachineUpdateAuthorityReadinessScope,
        answer: @escaping @Sendable (MachineUpdateConsumerHealthRequest) async throws -> Data) throws {
        try scope.validate()
        let listener = NSXPCListener(machServiceName: try scope.serviceName)
        scope.rootPolicy.configure(listener)
        try self.init(listener: listener, builder: NativeMachineUpdateAuthorityReadinessEndpointBuilder(scope: scope, answer: answer),
            verifyCurrent: { try scope.validate() })
    }

    convenience init(retainedTransport pin: MachineUpdateRetainedSetupHealthPin,
        scope: GatewaySettingsConsumerNativeScope, bootstrap: TransportSettingsConsumerBootstrap,
        onDrained: @escaping @Sendable () -> Void) throws {
        let host = scope.configuration, configuration = bootstrap.base.transport
        guard bootstrap.host == host, pin.requirement.binding == host.retainedSetupBinding,
              pin.requirement.code == host.consumerCode else { throw GatewayPreparationError.changedScope }
        try scope.validate()
        let identity = try ApprovalTransportIdentity.load(configuration: configuration)
        try scope.validate()
        let name = try GatewaySettingsConsumerRole.transport.recoveryServiceName(accountID: host.runtime.services.accountID)
        try self.init(retained: pin, setup: host.setupCode, serviceName: name,
            key: .transport(.init(identity), publicKeyInfo: configuration.identityPublicKeyInfo),
            verifyCurrent: scope.validate, onDrained: onDrained)
    }

    convenience init(retainedStartupView scope: RetainedSetupTransportStartupScope, job: InstalledAccountJobManifest,
        release: SignedReleaseEvidence, promotedOrdinary: Bool,
        verifyCurrent: @escaping @Sendable () throws -> Void) throws {
        let name = try MachineUpdateRetainedSetupHealthService.transportStartupView(accountID: scope.binding.accountID)
        guard job.machServices.contains(name) else { throw XPCPeerPolicyError.wrongPeer }
        try verifyCurrent()
        let listener = NSXPCListener(machServiceName: name)
        let code = scope.transportCode
        let policy = try XPCPeerPolicy(teamID: code.teamID, componentIdentifier: code.identifier,
            approvedCodeDirectoryHashes: [code.codeDirectoryHash], expectedUserID: scope.job.declaration.executionUID)
        policy.configure(listener)
        try self.init(listener: listener, builder: RetainedSetupStartupViewEndpointBuilder(
            scope: scope, job: job, release: release, promotedOrdinary: promotedOrdinary, verifyCurrent: verifyCurrent),
            maximumConnections: 1, verifyCurrent: verifyCurrent)
    }

    convenience init(retainedAuthority pin: MachineUpdateRetainedSetupHealthPin, setup: AuthorityCodeEntry,
        signer: EnclaveAuthorityRequestSigner, sign: @escaping @Sendable (Data) throws -> Data,
        verifyCurrent: @escaping @Sendable () throws -> Void, onDrained: @escaping @Sendable () -> Void) throws {
        let name = try MachineUpdateRetainedSetupHealthService.authority(accountID: pin.requirement.binding.accountID)
        try self.init(retained: pin, setup: setup, serviceName: name, key: .authority(signer, sign: sign),
            verifyCurrent: verifyCurrent, onDrained: onDrained)
    }

    /// Startup selects at most one listener for this per-account address in a process.
    /// Completion uses its own endpoint and transcript at the address shared with activation health.
    convenience init(retainedCompletion scope: NativeRetainedSetupCompletionHealthScope, signer: EnclaveAuthorityRequestSigner,
        complete: RetainedSetupHealthXPCEndpoint.CompletionWrite? = nil) throws {
        guard scope.side == .authority else { throw XPCPeerPolicyError.wrongPeer }
        try scope.requireCurrent()
        let pin = scope.pin
        let name = try MachineUpdateRetainedSetupHealthService.authority(accountID: pin.requirement.binding.accountID)
        guard pin.job.machServices.contains(name) else { throw XPCPeerPolicyError.wrongPeer }
        let setup = scope.setup
        let policy = try XPCPeerPolicy(teamID: setup.teamID, componentIdentifier: setup.identifier,
            approvedCodeDirectoryHashes: [setup.codeDirectoryHash], expectedUserID: 0)
        let listener = NSXPCListener(machServiceName: name)
        policy.configure(listener)
        try self.init(listener: listener, builder: RetainedSetupCompletionHealthEndpointBuilder(scope: scope, signer: signer, complete: complete),
            maximumConnections: 1, verifyCurrent: scope.requireCurrent)
    }

    private convenience init(retained pin: MachineUpdateRetainedSetupHealthPin, setup: AuthorityCodeEntry,
        serviceName: String, key: RetainedSetupHealthEndpointBuilder.Key,
        verifyCurrent: @escaping @Sendable () throws -> Void, onDrained: @escaping @Sendable () -> Void) throws {
        guard setup.role == .setupController, setup.active,
              pin.job.machServices.contains(serviceName) else { throw XPCPeerPolicyError.wrongPeer }
        try verifyCurrent()
        let listener = NSXPCListener(machServiceName: serviceName)
        let policy = try XPCPeerPolicy(teamID: setup.teamID, componentIdentifier: setup.identifier,
            approvedCodeDirectoryHashes: [setup.codeDirectoryHash], expectedUserID: 0)
        policy.configure(listener)
        try self.init(listener: listener, builder: RetainedSetupHealthEndpointBuilder(pin: pin,
            setup: setup, key: key, verifyCurrent: verifyCurrent, onDrained: onDrained),
            maximumConnections: 1, verifyCurrent: verifyCurrent)
    }

    /// Anonymous listeners and owned builders prove lifecycle behavior only. They grant no native admission.
    init(listener: NSXPCListener, builder: any MachineUpdateConsumerHealthEndpointBuilding,
        maximumConnections: Int = 2, handshakeTimeoutMilliseconds: UInt64 = 5000,
        verifyCurrent: @escaping @Sendable () throws -> Void,
        makeConnection: @escaping @Sendable (NSXPCConnection, any MachineUpdateHealthEndpoint) -> any OwnedAuthorityConnection = {
            NativeMachineUpdateHealthConnection(connection: $0, endpoint: $1)
        }) throws {
        self.makeConnection = makeConnection
        self.listener = listener; self.builder = builder; self.verifyCurrent = verifyCurrent
        registry = try .init(maximum: maximumConnections, timeoutMilliseconds: handshakeTimeoutMilliseconds)
        budget = try .init(maximum: 1)
        super.init(); listener.delegate = self
    }
    deinit {
        listener.invalidate(); registry.close()
        let pending = Array(active.values) + Array(retired.values)
        for endpoint in pending {
            Task {
                while true {
                    do { try await endpoint.closeAndWait(); return }
                    catch { try? await Task.sleep(for: .milliseconds(100)) }
                }
            }
        }
    }
    func start() throws {
        try lock.withLock {
            guard !closed, !started else { throw MachineUpdateRoleChallengeError.unavailable }
            try verifyCurrent(); try registry.start(); started = true; listener.activate()
        }
    }
    func close() {
        lock.withLock {
            closed = true; listener.invalidate(); listener.delegate = nil
            for (id, endpoint) in active { retired[id] = endpoint }
            active.removeAll()
        }
        registry.close()
    }
    /// The host must retain its native scope when this throws. No failed close is converted into a successful health result.
    func closeAndWait() async throws {
        close()
        let pending = lock.withLock { retired }
        var failure: Error?
        for (id, endpoint) in pending {
            do { try await endpoint.closeAndWait(); reaped(id) }
            catch { if failure == nil { failure = error } }
        }
        if let failure { throw failure }
    }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        lock.withLock {
            guard listener === self.listener, started, !closed, let id = registry.reserve() else {
                connection.invalidate(); return false
            }
            do {
                try verifyCurrent()
                let endpoint = try builder.make(connection: connection, budget: budget,
                    onHandshake: { [weak registry] in registry?.handshake(id) },
                    onClose: { [weak self] in self?.retire(id) })
                active[id] = endpoint
                return registry.install(makeConnection(connection, endpoint), id: id)
            } catch { registry.remove(id); connection.invalidate(); return false }
        }
    }
    private func retire(_ id: UUID) {
        let endpoint = lock.withLock { () -> (any MachineUpdateHealthEndpoint)? in
            guard let endpoint = active.removeValue(forKey: id) else { return nil }
            retired[id] = endpoint; return endpoint
        }
        registry.remove(id)
        if let endpoint {
            Task { [weak self] in
                do { try await endpoint.closeAndWait(); self?.reaped(id) }
                catch { /* Retain the failed owner until the enclosing host retries settlement. */ }
            }
        }
    }
    private func reaped(_ id: UUID) { lock.withLock { retired[id] = nil } }
}
