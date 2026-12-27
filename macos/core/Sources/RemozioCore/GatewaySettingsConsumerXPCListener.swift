import Darwin
import Foundation

protocol GatewaySettingsConsumerEndpointBuilding: Sendable {
    func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
              onHandshake: @escaping @Sendable () -> Void,
              onClose: @escaping @Sendable () -> Void) throws -> GatewaySettingsConsumerXPCEndpoint
}

private struct NativeGatewaySettingsConsumerEndpointBuilder: GatewaySettingsConsumerEndpointBuilding {
    let setupCode: AuthorityCodeEntry
    let access: GatewaySettingsConsumerAccess
    let acquireActivity: @Sendable () throws -> any OwnedReleaseActivity
    func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
              onHandshake: @escaping @Sendable () -> Void,
              onClose: @escaping @Sendable () -> Void) throws -> GatewaySettingsConsumerXPCEndpoint {
        try .init(connection: connection, setupCode: setupCode, access: access, budget: budget,
            acquireActivity: acquireActivity, onHandshake: onHandshake, onClose: onClose)
    }
}

/// Builds Transport endpoints that answer only hello, for the setup controller running as root.
struct TransportHostHelloEndpointBuilder: GatewaySettingsConsumerEndpointBuilding {
    let setupCode: AuthorityCodeEntry
    let binding: GatewaySettingsConsumerBinding
    let requireNativeProcess: @Sendable () throws -> Void
    let verifyCurrent: @Sendable () throws -> Void
    func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
              onHandshake: @escaping @Sendable () -> Void,
              onClose: @escaping @Sendable () -> Void) throws -> GatewaySettingsConsumerXPCEndpoint {
        try .init(helloConnection: connection, setupCode: setupCode, binding: binding,
            requireNativeProcess: requireNativeProcess, verifyCurrent: verifyCurrent, budget: budget,
            onHandshake: onHandshake, onClose: onClose)
    }
}

private final class NativeGatewaySettingsConsumerConnection: OwnedAuthorityConnection, @unchecked Sendable {
    let connection: NSXPCConnection
    let endpoint: GatewaySettingsConsumerXPCEndpoint
    init(_ connection: NSXPCConnection, _ endpoint: GatewaySettingsConsumerXPCEndpoint) {
        self.connection = connection; self.endpoint = endpoint
    }
    func activate() { connection.activate() }
    func close() { endpoint.close(); connection.invalidate() }
}

/// Owns a separate settings endpoint and joins disconnected work before the runtime can close its journal.
final class GatewaySettingsConsumerXPCListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private let listener: NSXPCListener
    private let registry: AuthorityConnectionRegistry
    private let budget: AuthorityXPCWorkBudget
    private let builder: any GatewaySettingsConsumerEndpointBuilding
    private let verifyCurrent: @Sendable () throws -> Void
    private var endpoints: [UUID: GatewaySettingsConsumerXPCEndpoint] = [:]
    private var retired: [UUID: GatewaySettingsConsumerXPCEndpoint] = [:]
    private var started = false
    private var closed = false

    convenience init(consumerCode: AuthorityCodeEntry, setupCode: AuthorityCodeEntry,
                     release: SignedReleaseEvidence, access: GatewaySettingsConsumerAccess,
                     acquireActivity: @escaping @Sendable () throws -> any OwnedReleaseActivity) throws {
        try self.init(binding: access.binding, serviceUID: access.serviceUID, requireNativeProcess: access.requireNativeProcess,
            verifyCurrent: access.verifyCurrent, consumerCode: consumerCode, setupCode: setupCode, release: release,
            builder: NativeGatewaySettingsConsumerEndpointBuilder(setupCode: setupCode, access: access, acquireActivity: acquireActivity))
    }

    /// Transport's listener only answers setup's readiness hello. It admits the same setup peer and checks the same release and code.
    static func transportHost(host: GatewaySettingsConsumerHostConfiguration, release: SignedReleaseEvidence,
                              verifyCurrent: @escaping @Sendable () throws -> Void) throws -> GatewaySettingsConsumerXPCListener {
        let services = host.runtime.services
        guard host.role == .transport, let claim = services.claims.first(where: { $0.role == .transport }) else {
            throw GatewayPreparationError.changedScope
        }
        let binding = try GatewaySettingsConsumerBinding(role: .transport, macID: services.macID, accountID: services.accountID)
        let serviceUID = claim.number, ownerUID = services.ownerUID, setupCode = host.setupCode
        let requireNativeProcess: @Sendable () throws -> Void = {
            try DedicatedServiceAccount.requireCurrent(serviceUID: serviceUID, ownerUID: ownerUID)
        }
        return try .init(binding: binding, serviceUID: serviceUID, requireNativeProcess: requireNativeProcess,
            verifyCurrent: verifyCurrent, consumerCode: host.consumerCode, setupCode: setupCode, release: release,
            builder: TransportHostHelloEndpointBuilder(setupCode: setupCode, binding: binding,
                requireNativeProcess: requireNativeProcess, verifyCurrent: verifyCurrent))
    }

    private convenience init(binding: GatewaySettingsConsumerBinding, serviceUID: UInt32,
                             requireNativeProcess: @escaping @Sendable () throws -> Void,
                             verifyCurrent: @escaping @Sendable () throws -> Void,
                             consumerCode: AuthorityCodeEntry, setupCode: AuthorityCodeEntry, release: SignedReleaseEvidence,
                             builder: any GatewaySettingsConsumerEndpointBuilding) throws {
        try requireNativeProcess()
        try GatewaySettingsConsumerReleaseValidation.validate(release, role: binding.role, consumer: consumerCode, setup: setupCode)
        let localPolicy = try XPCPeerPolicy(teamID: consumerCode.teamID, componentIdentifier: consumerCode.identifier,
            approvedCodeDirectoryHashes: [consumerCode.codeDirectoryHash], expectedUserID: serviceUID)
        let setupPolicy = try XPCPeerPolicy(teamID: setupCode.teamID, componentIdentifier: setupCode.identifier,
            approvedCodeDirectoryHashes: [setupCode.codeDirectoryHash], expectedUserID: 0)
        let verify: @Sendable () throws -> Void = {
            try requireNativeProcess()
            try DynamicCodeValidation.validateSelf(requirement: localPolicy.requirement)
            try verifyCurrent()
        }
        try verify()
        let listener = NSXPCListener(machServiceName: try binding.role.serviceName(accountID: binding.accountID))
        setupPolicy.configure(listener)
        try self.init(listener: listener, builder: builder, verifyCurrent: verify)
    }

    // Anonymous listeners and owned builders test lifecycle behavior without granting native peer admission.
    init(listener: NSXPCListener, builder: any GatewaySettingsConsumerEndpointBuilding,
         maximumConnections: Int = 2, maximumOperations: Int = 1, handshakeTimeoutMilliseconds: UInt64 = 5000,
         verifyCurrent: @escaping @Sendable () throws -> Void) throws {
        self.listener = listener; self.builder = builder; self.verifyCurrent = verifyCurrent
        registry = try .init(maximum: maximumConnections, timeoutMilliseconds: handshakeTimeoutMilliseconds)
        budget = try .init(maximum: maximumOperations)
        super.init(); listener.delegate = self
    }
    deinit {
        listener.invalidate(); registry.close()
        let pending = Array(endpoints.values) + Array(retired.values)
        Task { for endpoint in pending { await endpoint.closeAndWait() } }
    }
    func start() throws {
        try lock.withLock {
            guard !started, !closed else { throw GatewayPreparationError.changedScope }
            try verifyCurrent(); try registry.start(); started = true; listener.activate()
        }
    }
    func close() {
        lock.withLock {
            closed = true; listener.invalidate(); listener.delegate = nil
            for (id, endpoint) in endpoints { retired[id] = endpoint }
            endpoints.removeAll()
        }
        registry.close()
    }
    func closeAndWait() async {
        close()
        let pending = lock.withLock { Array(retired.values) }
        for endpoint in pending { await endpoint.closeAndWait() }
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
                endpoints[id] = endpoint
                return registry.install(NativeGatewaySettingsConsumerConnection(connection, endpoint), id: id)
            } catch { registry.remove(id); connection.invalidate(); return false }
        }
    }
    private func retire(_ id: UUID) {
        let endpoint = lock.withLock { () -> GatewaySettingsConsumerXPCEndpoint? in
            guard let endpoint = endpoints.removeValue(forKey: id) else { return nil }
            retired[id] = endpoint; return endpoint
        }
        registry.remove(id)
        if let endpoint {
            Task { [weak self] in
                await endpoint.closeAndWait()
                self?.reaped(id)
            }
        }
    }
    private func reaped(_ id: UUID) { lock.withLock { retired[id] = nil } }
}
