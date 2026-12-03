import Darwin
import Foundation
import Security

enum MacSetupRecoveryLane: Equatable, Sendable { case status, recovery, uninstall }

enum MacSetupUninstallCall: Sendable {
    case offer, status, removalScope
    case begin(Data, authorization: Data)
    case cancel(authorization: Data?)
    case prepareFinalizer(Data, authorization: Data)
}

enum MacSetupRecoveryCall: Sendable {
    case status(Data)
    case hello
    case start(Data, authorization: Data)
    case progress(Data)
    case uninstall(MacSetupUninstallCall)
}

protocol MacSetupRecoveryChannelDriver: Sendable {
    func activate(onClose: @escaping @Sendable () -> Void)
    func peer() throws -> XPCPeerCredentials
    func send(_ call: MacSetupRecoveryCall, reply: @escaping @Sendable (SetupClientReply) -> Void)
    func close()
}

private final class NativeMacSetupRecoveryChannelDriver: MacSetupRecoveryChannelDriver, @unchecked Sendable {
    private let connection: NSXPCConnection
    private let policy: XPCPeerPolicy

    init(lane: MacSetupRecoveryLane, policy: XPCPeerPolicy) {
        self.policy = policy
        connection = NSXPCConnection(machServiceName: AdministrativeSetupConfiguration.serviceName, options: .privileged)
        switch lane {
        case .status: connection.remoteObjectInterface = NSXPCInterface(with: RetainedSetupStatusXPCProtocol.self)
        case .recovery: connection.remoteObjectInterface = NSXPCInterface(with: RetainedSetupRecoveryXPCProtocol.self)
        case .uninstall: connection.remoteObjectInterface = NSXPCInterface(with: SetupUninstallXPCProtocol.self)
        }
        policy.configure(connection)
    }

    func activate(onClose: @escaping @Sendable () -> Void) {
        connection.interruptionHandler = onClose
        connection.invalidationHandler = onClose
        connection.activate()
    }

    func peer() throws -> XPCPeerCredentials { try policy.verifyCredentials(connection) }

    func send(_ call: MacSetupRecoveryCall, reply: @escaping @Sendable (SetupClientReply) -> Void) {
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in reply(.failed) }
        if case .status(let request) = call {
            guard let status = proxy as? any RetainedSetupStatusXPCProtocol else { reply(.failed); return }
            status.retainedInvocationStatus(request) { reply(.progress($0)) }
            return
        }
        if case .uninstall(let operation) = call {
            guard let uninstall = proxy as? any SetupUninstallXPCProtocol else { reply(.failed); return }
            switch operation {
            case .offer: uninstall.uninstallOffer { reply(.progress($0)) }
            case .status: uninstall.uninstallStatus { reply(.progress($0)) }
            case .removalScope: uninstall.uninstallRemovalScope { reply(.progress($0)) }
            case .begin(let request, let authorization):
                uninstall.uninstallBegin(request, authorization: authorization) { reply(.progress($0)) }
            case .cancel(let authorization): uninstall.uninstallCancel(authorization) { reply(.progress($0)) }
            case .prepareFinalizer(let digest, let authorization):
                uninstall.uninstallPrepareFinalizer(digest, authorization: authorization) {
                    reply(.uninstallFinalizer($0, $1))
                }
            }
            return
        }
        guard let recovery = proxy as? any RetainedSetupRecoveryXPCProtocol else { reply(.failed); return }
        switch call {
        case .status, .uninstall: preconditionFailure("Each Setup lane uses its own connection")
        case .hello: recovery.recoveryHello { reply(.version($0)) }
        case .start(let request, let authorization):
            recovery.startRecovery(request, authorization: authorization) { reply(.progress($0)) }
        case .progress(let request): recovery.recoveryProgress(request) { reply(.progress($0)) }
        }
    }

    func close() { connection.invalidate() }
}

/// A checked Setup connection selects one lane for its lifetime.
actor MacSetupRecoveryChannel {
    typealias Wire = SetupOrphanRecoveryWire
    typealias ScheduleTimeout = @Sendable (@escaping @Sendable () async -> Void) -> Task<Void, Never>?
    private enum State { case new, opening, open, closed }

    private let lane: MacSetupRecoveryLane
    private let statusV3: Bool
    private let supportsPhaseStatus: Bool
    private let driver: any MacSetupRecoveryChannelDriver
    private let scheduleTimeout: ScheduleTimeout
    private let verifyAccount: @Sendable () throws -> Void
    private let lifetime = SetupClientLifetime()
    private var state = State.new
    private var peer: XPCPeerCredentials?
    private var reserved = false
    private var submission: Wire.Request?
    private var pending: (id: UUID, continuation: CheckedContinuation<SetupClientReply, any Error>)?
    private var timer: Task<Void, Never>?
    private var onClose: (@Sendable () -> Void)?

    /// Only the installed Setup factory supplies the verified release.
    init(lane: MacSetupRecoveryLane, verifiedRelease: SignedReleaseEvidence) throws {
        try Self.requireFormats(lane: lane, release: verifiedRelease)
        guard let component = verifiedRelease.manifest.components.first(where: { $0.role == .setupController }),
              let team = component.teamID, let hash = verifiedRelease.codeDirectoryHashes[.setupController] else {
            throw AdministrativeSetupChannelError.invalidConfiguration
        }
        let uid = getuid(), pid = getpid()
        guard uid > 0, uid < UInt32.max, uid == geteuid() else { throw AdministrativeSetupChannelError.wrongAccount }
        let policy = try XPCPeerPolicy(teamID: team, componentIdentifier: component.identifier,
            approvedCodeDirectoryHashes: [hash], expectedUserID: 0)
        self.init(lane: lane, driver: NativeMacSetupRecoveryChannelDriver(lane: lane, policy: policy),
            statusV3: SetupRetainedStatusV3Wire.supports(verifiedRelease),
            supportsPhaseStatus: SetupPhaseStatusWire.supports(verifiedRelease),
            scheduleTimeout: { expire in
                Task {
                    do { try await Task.sleep(for: lane == .uninstall ? .seconds(60) : .seconds(5)) }
                    catch { return }
                    await expire()
                }
            },
            verifyAccount: {
                guard getpid() == pid, getuid() == uid, geteuid() == uid else {
                    throw AdministrativeSetupChannelError.wrongAccount
                }
            })
    }

    static func requireFormats(lane: MacSetupRecoveryLane, release: SignedReleaseEvidence) throws {
        if lane == .recovery { try Wire.requireFormats(release) }
    }

    init(lane: MacSetupRecoveryLane, driver: any MacSetupRecoveryChannelDriver, statusV3: Bool = false,
         supportsPhaseStatus: Bool = false,
         scheduleTimeout: @escaping ScheduleTimeout = { expire in
             Task {
                 do { try await Task.sleep(for: .seconds(5)) } catch { return }
                 await expire()
             }
         }, verifyAccount: @escaping @Sendable () throws -> Void = {}) {
        self.lane = lane
        self.statusV3 = statusV3
        self.supportsPhaseStatus = supportsPhaseStatus
        self.driver = driver
        self.scheduleTimeout = scheduleTimeout
        self.verifyAccount = verifyAccount
    }

    deinit { timer?.cancel(); driver.close() }

    func readStatus() async throws -> SetupRetainedStatusWire.Observation {
        guard lane == .status, state == .new else { throw AdministrativeSetupChannelError.closed }
        state = .opening
        defer { close() }
        let request = try SetupRetainedStatusWire.Request(requestID: AccountPreparationIntent.randomID())
        let versioned = SetupRetainedStatusV3Wire.Request(legacy: request)
        let bytes = try statusV3 ? versioned.bytes : request.bytes
        guard case .progress(let data) = try await invoke(.status(bytes), opening: true), let data else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        if statusV3 { return try SetupRetainedStatusV3Wire.decodeReply(data, matching: versioned) }
        return try SetupRetainedStatusWire.decodeReply(data, matching: request)
    }

    func readSetupPhaseStatus() async throws -> SetupPhaseStatus.Observation? {
        guard lane == .status, state == .new else { throw AdministrativeSetupChannelError.closed }
        guard supportsPhaseStatus else { throw AdministrativeSetupChannelError.unsupportedVersion }
        state = .opening
        defer { close() }
        let request = try SetupPhaseStatusWire.Request(requestID: AccountPreparationIntent.randomID())
        guard case .progress(let data) = try await invoke(.status(request.bytes), opening: true), let data else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        return try SetupPhaseStatusWire.decodeReply(data, matching: request)
    }

    func uninstallOffer() async throws -> SetupUninstallWire.Offer {
        try SetupUninstallWire.decodeOffer(await uninstallRequest(.offer, canOpen: true))
    }

    func uninstallStatus() async throws -> UninstallDrainStatus {
        try SetupUninstallWire.decodeStatus(await uninstallRequest(.status, canOpen: true))
    }

    func uninstallRemovalScope() async throws -> SetupUninstallWire.RemovalScope? {
        try SetupUninstallWire.decodeRemovalScope(await uninstallRequest(.removalScope))
    }

    func uninstallPrepareFinalizer(previewDigest: Data, readAuthorization: @Sendable () throws -> Data)
        async throws -> (attempt: UUID, endpoint: FileHandle)? {
        var diagnostic = SetupUninstallDiagnostics(.prepareFinalizer, stage: .clientAuthorization)
        do {
            guard previewDigest.count == 32 else { throw AdministrativeSetupChannelError.invalidMessage }
            let form = try uninstallAuthorization(readAuthorization)
            guard form.count == MemoryLayout<AuthorizationExternalForm>.size else {
                throw AdministrativeSetupChannelError.invalidMessage
            }
            diagnostic.begin(.clientRequest)
            let reply = try await invoke(.uninstall(.prepareFinalizer(previewDigest, authorization: form)))
            diagnostic.begin(.clientReply)
            guard case .uninstallFinalizer(let data, let handle) = reply else {
                throw AdministrativeSetupChannelError.invalidMessage
            }
            do {
                if let error = try? SetupUninstallReplyError.decode(data) { throw error }
                switch (try SetupUninstallWire.decodeFinalizerProgress(data), handle) {
                case (.pending, nil):
                    diagnostic.finishedStage()
                    return nil
                case (.ready(let attempt), let endpoint?):
                    diagnostic.finishedStage()
                    return (attempt, endpoint)
                default: throw AdministrativeSetupChannelError.invalidMessage
                }
            } catch {
                try? handle?.close()
                throw error
            }
        } catch {
            diagnostic.failed(error, reply: error as? SetupUninstallReplyError)
            throw error
        }
    }

    func uninstallBegin(_ request: UninstallDrainRequest,
                        readAuthorization: @Sendable () throws -> Data) async throws -> UninstallDrainStatus {
        let bytes = try SetupUninstallWire.begin(request)
        let form = try uninstallAuthorization(readAuthorization)
        let status = try SetupUninstallWire.decodeStatus(await uninstallRequest(.begin(bytes, authorization: form)))
        guard status == .admissionClosed else { throw AdministrativeSetupChannelError.invalidMessage }
        return status
    }

    func uninstallCancel(readAuthorization: (@Sendable () throws -> Data)?) async throws -> UninstallDrainStatus {
        let form = try readAuthorization.map { try uninstallAuthorization($0) }
        let status = try SetupUninstallWire.decodeStatus(await uninstallRequest(.cancel(authorization: form)))
        guard status == .inactive else { throw AdministrativeSetupChannelError.invalidMessage }
        return status
    }

    private func uninstallAuthorization(_ read: @Sendable () throws -> Data) throws -> Data {
        guard lane == .uninstall, state == .open, pending == nil, lifetime.ifOpen({}) else {
            throw AdministrativeSetupChannelError.closed
        }
        try requirePeer()
        return try read()
    }

    private func uninstallRequest(_ call: MacSetupUninstallCall, canOpen: Bool = false) async throws -> Data {
        let opening = state == .new && canOpen
        guard lane == .uninstall, opening || state == .open else { throw AdministrativeSetupChannelError.closed }
        if opening { state = .opening }
        do {
            guard case .progress(let bytes?) = try await invoke(.uninstall(call), opening: opening) else {
                throw AdministrativeSetupChannelError.invalidMessage
            }
            if opening { state = .open }
            if let error = try? SetupUninstallReplyError.decode(bytes) { throw error }
            return bytes
        } catch { close(); throw error }
    }

    func open(onClose: (@Sendable () -> Void)? = nil) async throws {
        guard lane == .recovery, state == .new else { throw AdministrativeSetupChannelError.closed }
        self.onClose = onClose
        state = .opening
        do {
            guard case .version(let version) = try await invoke(.hello, opening: true), version == Wire.ipcVersion else {
                throw AdministrativeSetupChannelError.unsupportedVersion
            }
            state = .open
        } catch { close(); throw error }
    }

    /// The synchronous reader exports an already authorized form. It must not prompt.
    func start(_ request: Wire.Request, readAuthorization: @Sendable () throws -> Data) async throws -> Wire.Code {
        guard lane == .recovery, state == .open else { throw AdministrativeSetupChannelError.closed }
        guard !reserved, pending == nil else { throw AdministrativeSetupChannelError.busy }
        guard request.identity != nil else { throw AdministrativeSetupChannelError.invalidMessage }
        reserved = true
        do {
            let bytes = try request.bytes
            try requirePeer()
            guard lifetime.ifOpen({}) else { throw AdministrativeSetupChannelError.closed }
            let form = try readAuthorization()
            guard form.count == MemoryLayout<AuthorizationExternalForm>.size else {
                throw AdministrativeSetupChannelError.invalidMessage
            }
            let reply = try await invoke(.start(bytes, authorization: form), submitting: request)
            guard case .progress(let data) = reply, let data else { throw AdministrativeSetupChannelError.invalidMessage }
            let value = try Wire.Reply.decode(data)
            guard value.requestID == request.requestID, value.code == .requestRecorded || value.code == .refusedUnavailable else {
                throw AdministrativeSetupChannelError.invalidMessage
            }
            return value.code
        } catch AdministrativeSetupChannelError.timedOut {
            // The send may have reached this endpoint. A later read uses this connection and request ID only.
            throw AdministrativeSetupChannelError.timedOut
        } catch { close(); throw error }
    }

    var didDispatchStart: Bool { submission != nil }
    var isOpen: Bool { state == .open && lifetime.ifOpen({}) }

    func readProgress() async throws -> Wire.Code {
        guard lane == .recovery, state == .open, let submission else { throw AdministrativeSetupChannelError.closed }
        do {
            let request = try Wire.Progress(requestID: submission.requestID)
            guard case .progress(let data) = try await invoke(.progress(request.bytes)), let data else {
                throw AdministrativeSetupChannelError.invalidMessage
            }
            let value = try Wire.Reply.decode(data)
            guard value.requestID == submission.requestID, value.code != .requestRecorded,
                  value.code != .released || submission.action == .releaseWindowFree,
                  value.code != .restored || submission.action != .releaseWindowFree else {
                throw AdministrativeSetupChannelError.invalidMessage
            }
            return value.code
        } catch AdministrativeSetupChannelError.busy { throw AdministrativeSetupChannelError.busy }
        catch { close(); throw error }
    }

    func close() { finish(.closed) }

    private func requirePeer() throws {
        try verifyAccount()
        try Task.checkCancellation()
        let current = try driver.peer()
        guard current.userID == 0, let peer, current == peer else { throw XPCPeerPolicyError.wrongPeer }
    }

    private func invoke(_ call: MacSetupRecoveryCall, opening: Bool = false,
                        submitting: Wire.Request? = nil) async throws -> SetupClientReply {
        try verifyAccount()
        try Task.checkCancellation()
        guard pending == nil else { throw AdministrativeSetupChannelError.busy }
        let id = UUID(), lifetime = self.lifetime, driver = self.driver
        let reply: SetupClientReply = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                pending = (id, continuation)
                timer = scheduleTimeout { [weak self] in
                    await self?.expire(id, preserveConnection: submitting != nil)
                }
                guard lifetime.ifOpen({
                    do {
                        if opening {
                            driver.activate { [weak self] in lifetime.close(); Task { await self?.close() } }
                        } else {
                            try requirePeer()
                        }
                        submission = submitting ?? submission
                        driver.send(call) { [weak self] value in
                            Task {
                                guard let self else { Self.discardEndpoint(value); return }
                                await self.complete(id, with: value)
                            }
                        }
                    } catch { finish(.closed) }
                }) else { close(); return }
            }
        } onCancel: { [weak self] in
            lifetime.close()
            driver.close()
            Task { await self?.close() }
        }
        do {
            try Task.checkCancellation()
            guard state != .closed, lifetime.ifOpen({}) else { throw AdministrativeSetupChannelError.closed }
            return reply
        } catch {
            Self.discardEndpoint(reply)
            throw error
        }
    }

    private func complete(_ id: UUID, with reply: SetupClientReply) {
        guard pending?.id == id else { Self.discardEndpoint(reply); return }
        guard lifetime.ifOpen({}) else { Self.discardEndpoint(reply); close(); return }
        if case .failed = reply { close(); return }
        do {
            try verifyAccount()
            let current = try driver.peer()
            guard current.userID == 0, peer == nil || peer == current else { throw XPCPeerPolicyError.wrongPeer }
            peer = current
            resolve(.success(reply))
        } catch { Self.discardEndpoint(reply); close() }
    }

    private static func discardEndpoint(_ reply: SetupClientReply) {
        if case .uninstallFinalizer(_, let handle) = reply { try? handle?.close() }
    }

    private func expire(_ id: UUID, preserveConnection: Bool) {
        guard pending?.id == id else { return }
        if preserveConnection { resolve(.failure(AdministrativeSetupChannelError.timedOut)) }
        else { finish(.timedOut) }
    }

    private func finish(_ error: AdministrativeSetupChannelError) {
        guard state != .closed else { return }
        state = .closed
        lifetime.close()
        driver.close()
        resolve(.failure(error))
        let notify = onClose
        onClose = nil
        notify?()
    }

    private func resolve(_ result: Result<SetupClientReply, any Error>) {
        let continuation = pending?.continuation
        pending = nil
        timer?.cancel()
        timer = nil
        continuation?.resume(with: result)
    }
}
