import Foundation

/// The long-running Transport process. It starts its control listener and the push relay forwarder
/// before direct routes, and runs the relay connector beside them.
/// Fresh activation waits for Root restart recovery and update coordination.
public final class TransportHost: Sendable {
    private let host: any OwnedSettingsConsumerHost
    private let retainedLifetime: RetainedSetupHealthLifetime?

    private init(host: any OwnedSettingsConsumerHost, retainedLifetime: RetainedSetupHealthLifetime? = nil) {
        self.host = host
        self.retainedLifetime = retainedLifetime
    }

    public static func openForStartup(path: String,
        reportDirect: @escaping @Sendable (DirectHostState) -> Void = { _ in },
        reportRelay: @escaping @Sendable (ApprovalRelayCoordinator.Status) -> Void = { _ in },
        reportForwarding: @escaping @Sendable (PushRelayForwardingStatus) -> Void = { _ in }) async throws -> TransportHost? {
        let processStarted = ContinuousClock.now
        let (scope, release, bootstrap, mode) = try GatewaySettingsConsumerNativeScope.openTransport(path: path, allowRetainedSetup: true)
        do {
            switch mode {
            case .ordinary:
                return try ordinary(scope: scope, release: release, bootstrap: bootstrap,
                    reportDirect: reportDirect, reportRelay: reportRelay, reportForwarding: reportForwarding)
            case .updateHealth:
                return .init(host: try MachineUpdateConsumerHealthHost.open(path: path, scope: scope, release: release))
            case .retainedSetup:
                return try await routeStartup(host: bootstrap.host, requireCurrent: scope.validate, promotionPending: {
                    scope.close()
                    try await waitForPromotion(path: path, original: bootstrap.host)
                }, ordinary: {
                    try ordinary(scope: scope, release: release, bootstrap: bootstrap,
                        reportDirect: reportDirect, reportRelay: reportRelay, reportForwarding: reportForwarding)
                }, health: { pin in
                    let lifetime = RetainedSetupHealthLifetime(processStarted: processStarted)
                    let listener = try MachineUpdateConsumerHealthXPCListener(retainedTransport: pin,
                        scope: scope, bootstrap: bootstrap, onDrained: lifetime.retireAfterCompletedSession)
                    return .init(host: MachineUpdateConsumerHealthHost(listener: listener, activity: scope),
                        retainedLifetime: lifetime)
                })
            }
        } catch { scope.close(); throw error }
    }
    private static func waitForPromotion(path: String, original: GatewaySettingsConsumerHostConfiguration) async throws {
        guard let expected = try RetainedSetupTransportStartupScope.select(original) else {
            throw GatewayPreparationError.changedScope
        }
        try await RetainedSetupTransportStartupClient.waitForPromotion {
            let before = try ProtectedServiceConfiguration.readPublic(path: path)
            do {
                let (scope, _, bootstrap, mode) = try GatewaySettingsConsumerNativeScope.openTransport(path: path, allowRetainedSetup: true)
                defer { scope.close() }
                guard mode == .retainedSetup, let current = try RetainedSetupTransportStartupScope.select(bootstrap.host),
                      current.binding == expected.binding, current.job.bytes == expected.job.bytes,
                      current.reference == expected.reference else { throw GatewayPreparationError.changedScope }
                let projection = try await RetainedSetupTransportStartupClient.select(host: bootstrap.host, requireCurrent: scope.validate)
                guard projection != .ordinary || current.completedBinding != nil else { throw GatewayPreparationError.changedScope }
                return projection
            } catch GatewayPreparationError.changedScope {
                guard try ProtectedServiceConfiguration.readPublic(path: path) != before else { throw GatewayPreparationError.changedScope }
                return .promotionPending
            }
        }
    }

    /// A pending process leaves this entry point after a clean wait so launchd can select a new process.
    static func routeStartup<Value>(host: GatewaySettingsConsumerHostConfiguration, requireCurrent: () throws -> Void,
        read: RetainedSetupTransportStartupClient.Read? = nil,
        promotionPending: () async throws -> Void = {},
        ordinary: () throws -> Value, health: (MachineUpdateRetainedSetupHealthPin) throws -> Value) async throws -> Value? {
        switch try await RetainedSetupTransportStartupClient.select(host: host, requireCurrent: requireCurrent, read: read) {
        case .ordinary:
            return try ordinary()
        case .promotionPending:
            try await promotionPending()
            return nil
        case .activationHealth(let digests):
            guard let scope = try RetainedSetupTransportStartupScope.select(host) else {
                throw GatewayPreparationError.changedScope
            }
            return try health(digests.pin(scope: scope))
        }
    }

    public static func open(path: String, reportDirect: @escaping @Sendable (DirectHostState) -> Void = { _ in },
                            reportRelay: @escaping @Sendable (ApprovalRelayCoordinator.Status) -> Void = { _ in },
                            reportForwarding: @escaping @Sendable (PushRelayForwardingStatus) -> Void = { _ in }) throws -> TransportHost {
        let (scope, release, bootstrap, mode) = try GatewaySettingsConsumerNativeScope.openTransport(path: path)
        if mode == .updateHealth {
            return .init(host: try MachineUpdateConsumerHealthHost.open(path: path, scope: scope, release: release))
        }
        return try ordinary(scope: scope, release: release, bootstrap: bootstrap,
            reportDirect: reportDirect, reportRelay: reportRelay, reportForwarding: reportForwarding)
    }

    private static func ordinary(scope: GatewaySettingsConsumerNativeScope,
        release: SignedReleaseEvidence, bootstrap: TransportSettingsConsumerBootstrap,
        reportDirect: @escaping @Sendable (DirectHostState) -> Void,
        reportRelay: @escaping @Sendable (ApprovalRelayCoordinator.Status) -> Void,
        reportForwarding: @escaping @Sendable (PushRelayForwardingStatus) -> Void) throws -> TransportHost {
        var controlActivity: (any OwnedReleaseActivity)?
        do {
            let listener = try GatewaySettingsConsumerXPCListener.transportHost(host: bootstrap.host, release: release,
                verifyCurrent: scope.validate)
            let activity = try scope.acquireActivity(); controlActivity = activity
            let transport = bootstrap.base.transport
            let phoneRelayPort = PhoneRelayPort()
            let control = try TransportHostControl(listener: listener, activity: activity, makeForwarder: {
                try .native(transport: transport, intervalMilliseconds: TransportPushRelayRuntime.idlePollMilliseconds,
                    verifyCurrent: scope.validate, verifyPolling: scope.validatePolling, phoneRelayPort: phoneRelayPort,
                    report: reportForwarding)
            })
            let connector = try RelayConnectorRuntime.native(scope: scope, bootstrap: bootstrap, release: release)
            let host = try TransportSettingsConsumerHost(control: control, lifetime: scope, connector: connector, makeForeground: {
                try TransportSettingsForegroundRuntime(bootstrap: bootstrap, verifyCurrent: scope.validate,
                    verifyPolling: scope.validatePolling, phoneRelayPort: phoneRelayPort, report: reportDirect, reportRelay: reportRelay)
            })
            // Closing starts at once, even while a poll waits. The main loop then fails and the process exits.
            try scope.startAccountTrust(lost: { [weak host] in Task { try? await host?.close() } })
            return .init(host: host)
        } catch { controlActivity?.close(); scope.close(); throw error }
    }
    public func start() async throws {
        try await host.start()
        retainedLifetime?.listenerReady()
    }
    public var shouldRetire: Bool { retainedLifetime?.shouldRetire() ?? false }
    public func poll() async throws { try await host.poll() }
    public func close() async throws { try await host.close() }
}
