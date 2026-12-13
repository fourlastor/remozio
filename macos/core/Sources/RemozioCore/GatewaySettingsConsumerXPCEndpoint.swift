import Darwin
import Foundation

@objc public protocol GatewaySettingsConsumerXPCProtocol {
    func hello(reply: @escaping @Sendable (UInt64, Data?) -> Void)
    func control(_ payload: Data, reply: @escaping @Sendable (Data?) -> Void)
}

/// One authenticated operation per connection. This endpoint is separate from app and phone interfaces.
/// Disconnect cancels admitted work. Its budget remains held until that work actually settles.
final class GatewaySettingsConsumerXPCEndpoint: NSObject, GatewaySettingsConsumerXPCProtocol, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private let binding: GatewaySettingsConsumerBinding
    private let requestVersion: UInt64
    private let verify: () throws -> Void
    private let verifyCurrent: @Sendable () throws -> Void
    private let acquireActivity: @Sendable () throws -> (any OwnedReleaseActivity)?
    private let budget: AuthorityXPCWorkBudget
    private let execute: @Sendable (GatewaySettingsConsumerRequest) async throws -> GatewaySettingsConsumerObservation
    private let onHandshake: @Sendable () -> Void
    private let invalidate: () -> Void
    private var ready = false
    private var closed = false
    private var consumed = false
    private var task: Task<Void, Never>?
    private var operationID: UUID?

    convenience init(connection: NSXPCConnection, setupCode: AuthorityCodeEntry, access: GatewaySettingsConsumerAccess,
                     budget: AuthorityXPCWorkBudget,
                     acquireActivity: @escaping @Sendable () throws -> any OwnedReleaseActivity,
                     onHandshake: @escaping @Sendable () -> Void, onClose: @escaping @Sendable () -> Void) throws {
        try self.init(setupConnection: connection, setupCode: setupCode, binding: access.binding,
            requireNativeProcess: access.requireNativeProcess, verifyCurrent: access.verifyCurrent,
            acquireActivity: acquireActivity, budget: budget, onHandshake: onHandshake, onClose: onClose,
            execute: { try await access.execute($0) })
    }
    /// Transport has no settings control. Setup can still prove that the ordinary process is up with hello, and every control request fails.
    convenience init(helloConnection connection: NSXPCConnection, setupCode: AuthorityCodeEntry,
                     binding: GatewaySettingsConsumerBinding, requireNativeProcess: @escaping @Sendable () throws -> Void,
                     verifyCurrent: @escaping @Sendable () throws -> Void, budget: AuthorityXPCWorkBudget,
                     onHandshake: @escaping @Sendable () -> Void, onClose: @escaping @Sendable () -> Void) throws {
        try self.init(setupConnection: connection, setupCode: setupCode, binding: binding,
            requireNativeProcess: requireNativeProcess, verifyCurrent: verifyCurrent, acquireActivity: { nil },
            budget: budget, onHandshake: onHandshake, onClose: onClose, execute: Self.refuseControl)
    }
    /// Transport answers only `hello`. A control request is refused with its own error, not as a changed scope.
    enum TransportControlError: Error, Equatable { case refused }
    static let refuseControl: @Sendable (GatewaySettingsConsumerRequest) async throws -> GatewaySettingsConsumerObservation = { _ in
        throw TransportControlError.refused
    }
    private convenience init(setupConnection connection: NSXPCConnection, setupCode: AuthorityCodeEntry,
                             binding: GatewaySettingsConsumerBinding, requireNativeProcess: () throws -> Void,
                             verifyCurrent: @escaping @Sendable () throws -> Void,
                             acquireActivity: @escaping @Sendable () throws -> (any OwnedReleaseActivity)?,
                             budget: AuthorityXPCWorkBudget, onHandshake: @escaping @Sendable () -> Void,
                             onClose: @escaping @Sendable () -> Void,
                             execute: @escaping @Sendable (GatewaySettingsConsumerRequest) async throws -> GatewaySettingsConsumerObservation) throws {
        try requireNativeProcess()
        guard setupCode.role == .setupController, setupCode.active else {
            throw GatewayPreparationError.changedScope
        }
        let policy = try XPCPeerPolicy(teamID: setupCode.teamID, componentIdentifier: setupCode.identifier,
            approvedCodeDirectoryHashes: [setupCode.codeDirectoryHash], expectedUserID: 0)
        _ = try policy.verifyCredentials(connection)
        let invocation = XPCInvocationGuard(connection: connection, policy: policy)
        self.init(binding: binding, verify: { _ = try invocation.verifyInvocation() }, verifyCurrent: verifyCurrent,
            acquireActivity: acquireActivity, budget: budget, onHandshake: onHandshake,
            invalidate: { [weak connection] in connection?.invalidate(); onClose() }, execute: execute)
        policy.configure(connection)
        connection.exportedInterface = NSXPCInterface(with: GatewaySettingsConsumerXPCProtocol.self)
        connection.exportedObject = self
        connection.interruptionHandler = { [weak self] in self?.close() }
        connection.invalidationHandler = { [weak self] in self?.close() }
    }
    /// Authority recovery uses its own code pin and accepts only unchanged-commit request2.
    convenience init(recoveryConnection connection: NSXPCConnection, authorityCode: AuthorityCodeEntry,
                     access: GatewaySettingsConsumerAccess, budget: AuthorityXPCWorkBudget,
                     acquireActivity: @escaping @Sendable () throws -> any OwnedReleaseActivity,
                     onHandshake: @escaping @Sendable () -> Void, onClose: @escaping @Sendable () -> Void) throws {
        try access.requireNativeProcess()
        guard authorityCode.role == .authority, authorityCode.active else { throw GatewayPreparationError.changedScope }
        let policy = try XPCPeerPolicy(teamID: authorityCode.teamID, componentIdentifier: authorityCode.identifier,
            approvedCodeDirectoryHashes: [authorityCode.codeDirectoryHash], expectedUserID: 0)
        _ = try policy.verifyCredentials(connection)
        let invocation = XPCInvocationGuard(connection: connection, policy: policy)
        self.init(binding: access.binding, requestVersion: 2, verify: { _ = try invocation.verifyInvocation() },
            verifyCurrent: access.verifyCurrent, acquireActivity: acquireActivity, budget: budget, onHandshake: onHandshake,
            invalidate: { [weak connection] in connection?.invalidate(); onClose() }, execute: { try await access.execute($0) })
        policy.configure(connection)
        connection.exportedInterface = NSXPCInterface(with: GatewaySettingsConsumerXPCProtocol.self)
        connection.exportedObject = self
        connection.interruptionHandler = { [weak self] in self?.close() }
        connection.invalidationHandler = { [weak self] in self?.close() }
    }
    // Owned invocation controls cannot prove native UID or code admission.
    init(binding: GatewaySettingsConsumerBinding, requestVersion: UInt64 = 1, verify: @escaping () throws -> Void,
         verifyCurrent: @escaping @Sendable () throws -> Void,
         acquireActivity: @escaping @Sendable () throws -> (any OwnedReleaseActivity)? = { nil },
         budget: AuthorityXPCWorkBudget, onHandshake: @escaping @Sendable () -> Void = {},
         invalidate: @escaping () -> Void,
         execute: @escaping @Sendable (GatewaySettingsConsumerRequest) async throws -> GatewaySettingsConsumerObservation) {
        self.binding = binding; self.requestVersion = requestVersion; self.verify = verify; self.verifyCurrent = verifyCurrent; self.acquireActivity = acquireActivity
        self.budget = budget; self.onHandshake = onHandshake; self.invalidate = invalidate; self.execute = execute
    }
    func close() {
        let result = lock.withLock { () -> (Bool, Task<Void, Never>?) in
            guard !closed else { return (false, nil) }
            closed = true; ready = false; return (true, task)
        }
        if result.0 { invalidate(); result.1?.cancel() }
    }
    /// Join admitted work before the enclosing consumer releases its runtime scope.
    func closeAndWait() async {
        close()
        let pending = lock.withLock { task }
        await pending?.value
    }
    func hello(reply: @escaping @Sendable (UInt64, Data?) -> Void) {
        do {
            try verify(); try verifyCurrent()
            let bytes = try binding.encoded
            try lock.withLock {
                guard !closed, !ready, !consumed else { throw GatewayPreparationError.changedScope }
                ready = true; onHandshake(); reply(GatewaySettingsConsumerInterface.version, bytes)
            }
        } catch { close(); reply(0, nil) }
    }
    func control(_ payload: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            // Authenticate on the exported invocation stack, before crossing to an asynchronous operation.
            try verify()
            let request = try GatewaySettingsConsumerRequest.decode(payload)
            try lock.withLock {
                guard ready, !closed, !consumed, request.change.version == requestVersion, request.binding == binding, budget.acquire() else {
                    throw GatewayPreparationError.changedScope
                }
                consumed = true
                let id = UUID(); operationID = id
                task = Task { [self] in
                    defer { finish(id) }
                    do {
                        let bytes = try await response(for: request)
                        lock.withLock { finish(id); if !closed { reply(bytes) } }
                    } catch { lock.withLock { finish(id); if !closed { reply(nil) } } }
                }
            }
        } catch { close(); reply(nil) }
    }
    /// Finish the scoped lease before releasing the operation budget or invoking a completion callback.
    private func response(for request: GatewaySettingsConsumerRequest) async throws -> Data {
        let activity = try acquireActivity(); defer { activity?.close() }
        try verifyCurrent(); try activity?.validate(); try Task.checkCancellation()
        let observation = try await execute(request)
        try verifyCurrent(); try activity?.validate(); try Task.checkCancellation()
        return try GatewaySettingsConsumerResponse(request: request, observation: observation).encoded
    }
    private func finish(_ id: UUID) {
        lock.withLock {
            guard operationID == id else { return }
            operationID = nil; task = nil; budget.release()
        }
    }
}
