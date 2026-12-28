import Darwin
import Foundation
import Observation

struct MacOrdinarySetupTransport: Sendable {
    let release: SignedReleaseEvidence

    static func supports(_ release: SignedReleaseEvidence) -> Bool {
        SetupRunWire.supports(release) && SetupRunWire.supportsExecution(release)
    }

    func runChannel() throws -> AdministrativeSetupChannel {
        guard Self.supports(release),
              let setup = release.manifest.components.first(where: { $0.role == .setupController }),
              let team = setup.teamID, let hash = release.codeDirectoryHashes[.setupController] else {
            throw AdministrativeSetupChannelError.unsupportedVersion
        }
        let root = try XPCPeerPolicy(teamID: team, componentIdentifier: setup.identifier,
            approvedCodeDirectoryHashes: [hash], expectedUserID: 0)
        return try .init(serviceName: AdministrativeSetupConfiguration.serviceName, rootPolicy: root,
            ownerUID: getuid(), setupRun: true, timeoutMilliseconds: SetupConnectionTiming.ordinaryTimeoutMilliseconds)
    }

    func phase() async throws -> SetupPhaseStatus.Observation? {
        let status = try MacSetupRecoveryChannel(lane: .status, verifiedRelease: release)
        return try await status.readSetupPhaseStatus()
    }
}

protocol MacOrdinarySetupDriver: Sendable {
    func supportsRun() async throws -> Bool
    func phase() async throws -> SetupPhaseStatus.Observation?
    func admit(_ request: AccountEnrollmentRequest, custodyAccepted: Bool) async throws
    func result() async throws -> SetupRunWire.Outcome
    func cancel() async throws
    func close() async
}

actor NativeMacOrdinarySetupDriver: MacOrdinarySetupDriver {
    private var transport: MacOrdinarySetupTransport?
    private var channel: AdministrativeSetupChannel?

    func supportsRun() async throws -> Bool {
        transport = try await MacAccountSetupConnection.ordinarySetupTransport()
        return transport != nil
    }
    func phase() async throws -> SetupPhaseStatus.Observation? {
        guard let transport else { throw AdministrativeSetupChannelError.unsupportedVersion }
        return try await transport.phase()
    }
    func admit(_ request: AccountEnrollmentRequest, custodyAccepted: Bool) async throws {
        guard channel == nil else { throw AdministrativeSetupChannelError.busy }
        guard let transport = try await MacAccountSetupConnection.ordinarySetupTransport() else {
            throw AdministrativeSetupChannelError.unsupportedVersion
        }
        let selected = try transport.runChannel()
        let offer = try SetupRunWire.Request(targetUID: getuid(), enrollment: request, fileCustodyAccepted: custodyAccepted)
        self.transport = transport
        do {
            try await Self.requestAdmission(selected, offer) { channel in
                // The native prompt runs on the driver actor. Destroy the reference when admission returns.
                let session = try SetupAdministratorSession()
                defer { session.close() }
                try session.authorize()
                try Task.checkCancellation()
                try await channel.admitSetupRun(session.externalForm())
            }
            channel = selected
        } catch { await selected.close(); throw error }
    }

    static func requestAdmission(_ channel: AdministrativeSetupChannel, _ request: SetupRunWire.Request,
        authorize: @Sendable (AdministrativeSetupChannel) async throws -> Void) async throws {
        try await channel.start()
        try await channel.offerSetupRun(request)
        try Task.checkCancellation()
        try await authorize(channel)
    }

    func result() async throws -> SetupRunWire.Outcome {
        guard let channel else { throw AdministrativeSetupChannelError.closed }
        return try await channel.setupRunResult()
    }
    func cancel() async throws {
        guard let channel else { throw AdministrativeSetupChannelError.closed }
        try await channel.cancelSetupRun()
    }
    func close() async {
        let active = channel
        channel = nil
        await active?.close()
    }
}

/// State for the ordinary compound sheet. Only explicit start or continue can cause a native authorization prompt.
@MainActor @Observable
public final class MacOrdinarySetupControls {
    public enum Mode: Equatable, Sendable { case checking, compound, legacy, unavailable }
    public enum Phase: UInt64, CaseIterable, Equatable, Sendable {
        case account = 1, serviceAccounts, runtimeFiles, startServices
    }
    public enum State: Equatable, Sendable {
        /// `unknown` means that no saved progress and no run tells the state of the step.
        case unknown, pending, running, done, failed, incomplete, interrupted
    }
    public enum Notice: Equatable, Sendable {
        case authorizing, running, stopping, cancelled, authorizationFailed, interrupted, incomplete, retained, unavailable
    }
    public enum StartRequirement: Equatable, Sendable {
        case serviceReady, availableProgress, commandPolicyAndFileCustody, commandPolicy, fileCustody, validTargetUIDs, setupFile
    }
    public struct Row: Identifiable, Equatable, Sendable {
        public let phase: Phase
        public let state: State
        public let elapsedMilliseconds: UInt64?
        public var id: Phase { phase }
        public init(phase: Phase, state: State, elapsedMilliseconds: UInt64? = nil) {
            self.phase = phase
            self.state = state
            self.elapsedMilliseconds = elapsedMilliseconds
        }
    }

    public private(set) var mode = Mode.checking
    public private(set) var notice: Notice?
    public private(set) var working = false
    public private(set) var canCancel = false
    /// `load()` is waiting to read progress again, or is reading it again.
    public private(set) var retrying = false
    public let progress: MacAccountSetupControls
    @ObservationIgnored private let driver: any MacOrdinarySetupDriver
    @ObservationIgnored private let pause: @Sendable () async throws -> Void
    private var observation: SetupPhaseStatus.Observation?
    private var cancellationRequested = false
    private var runCompleted = false
    /// The last refresh failed because the setup service closed the connection.
    @ObservationIgnored private var closedByService = false
    @ObservationIgnored private let retryWait: @Sendable (Duration) async throws -> Void
    /// The waits between automatic reads, 23.5 seconds in total. After the last one, only Refresh reads again.
    static let retryDelays: [Duration] = [.milliseconds(500), .seconds(1), .seconds(2), .seconds(4), .seconds(8), .seconds(8)]

    public convenience init() { self.init(driver: NativeMacOrdinarySetupDriver(), progress: .init()) }
    init(driver: any MacOrdinarySetupDriver, progress: MacAccountSetupControls,
        pause: @escaping @Sendable () async throws -> Void = { try await Task.sleep(for: .milliseconds(450)) },
        retryWait: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }) {
        self.driver = driver
        self.progress = progress
        self.pause = pause
        self.retryWait = retryWait
    }

    public var canClose: Bool { !working || retrying }
    public var completed: Bool { runCompleted || (progress.loaded && progress.activation?.jobsRegistered == true) }
    public var canStart: Bool {
        mode == .compound && progress.loaded && !working && !completed && notice != .retained && notice != .unavailable
    }
    public func missingStartRequirement(policyAccepted: Bool, custodyAccepted: Bool,
                                        requestIsValid: Bool) -> StartRequirement? {
        if retrying { return .serviceReady }
        if notice == .retained && !completed { return .setupFile }
        guard canStart else { return needsRefreshToStart ? .availableProgress : nil }
        switch (policyAccepted, custodyAccepted) {
        case (false, false): return .commandPolicyAndFileCustody
        case (false, true): return .commandPolicy
        case (true, false): return .fileCustody
        case (true, true): return requestIsValid ? nil : .validTargetUIDs
        }
    }
    /// Only a successful refresh can enable Start. Setup cannot continue a retained setup.
    private var needsRefreshToStart: Bool {
        mode == .compound && !working && !completed && notice != .retained && (notice == .unavailable || !progress.loaded)
    }
    /// Setup saved its progress and then stopped. Another copy of the app can still be running it.
    public var hasUnfinishedSetup: Bool {
        progress.loaded && progress.progress != nil && !completed && observation?.state != .running
    }
    public var isContinuing: Bool {
        progress.progress != nil || notice == .interrupted || notice == .incomplete
    }
    public var rows: [Row] {
        let durable = [progress.progress?.storagePrepared == true, progress.services?.complete == true,
            progress.runtime?.configurationPublished == true, progress.activation?.jobsRegistered == true].map { progress.loaded && $0 }
        let observed = observation.flatMap { Phase(rawValue: $0.phase.rawValue) }
        return Phase.allCases.map { phase in
            let state: State
            if runCompleted || durable[Int(phase.rawValue) - 1] {
                state = .done
            } else if phase == observed {
                switch observation?.state {
                case .running: state = .running
                case .completed: state = working || !progress.loaded ? .done : .pending
                case .incomplete: state = .incomplete
                case .failed: state = .interrupted
                case nil: state = .pending
                }
            } else if let observed, phase.rawValue < observed.rawValue, working || !progress.loaded {
                // A run reaches a step only after the ones before it.
                state = .done
            } else if notice == .authorizationFailed && durable.prefix(Int(phase.rawValue) - 1).allSatisfy({ $0 }) {
                state = .failed
            } else {
                state = progress.loaded || observed != nil ? .pending : .unknown
            }
            return Row(phase: phase, state: state, elapsedMilliseconds: phase == observed ? observation?.elapsedMilliseconds : nil)
        }
    }

    /// Reads progress when the sheet opens. The setup service closes connections until its startup checks finish,
    /// so only that failure is read again. Cancelling the task stops the retries.
    public func load() async {
        await refresh()
        defer { retrying = false }
        for delay in Self.retryDelays {
            guard closedByService, !Task.isCancelled else { return }
            retrying = true
            do { try await retryWait(delay) } catch { return }
            await refresh()
        }
    }

    /// Reads progress for the main window until the task is cancelled or the setup needs no attention.
    /// Another copy of the app can continue the setup, so an unfinished setup is read again.
    /// So is one that could not be read: the setup service can refuse a read while it answers another one.
    public func watchUnfinishedSetup() async {
        while !Task.isCancelled {
            await load()
            guard hasUnfinishedSetup || notice == .unavailable else { return }
            do { try await retryWait(.seconds(10)) } catch { return }
        }
    }

    public func refresh() async {
        guard !working else { return }
        working = true
        closedByService = false
        defer { working = false }
        var diagnostic = SetupProgressDiagnostics(.ordinaryRefresh, phase: .capability)
        do {
            mode = try await driver.supportsRun() ? .compound : .legacy
            guard mode == .compound else { return }
            let previousNotice = notice
            diagnostic.begin(.phaseStatus)
            observation = try await driver.phase()
            if observation?.state == .running {
                notice = .running
                retrying = false
                while observation?.state == .running {
                    diagnostic.begin(.waitForRun)
                    try await pause()
                    diagnostic.begin(.phaseStatus)
                    observation = try await driver.phase()
                }
            }
            await progress.refresh()
            if progress.loaded { runCompleted = false }
            if completed { notice = nil }
            else if !progress.loaded { notice = .unavailable; closedByService = progress.closedByService }
            else if observation?.state == .failed || previousNotice == .interrupted { notice = .interrupted }
            else if observation?.state == .incomplete { notice = .incomplete }
            else if previousNotice == .retained { notice = .retained }
            else { notice = nil }
        } catch {
            diagnostic.failed(error)
            guard !(error is CancellationError) else { return }
            if mode == .checking { mode = .unavailable }
            notice = .unavailable
            closedByService = (error as? AdministrativeSetupChannelError) == .closed
        }
    }

    public func start(_ request: AccountEnrollmentRequest, custodyAccepted: Bool) async {
        guard custodyAccepted, canStart,
              progress.progress == nil || progress.progress?.allowedTargetUIDs == request.allowedTargetUIDs else { return }
        working = true
        canCancel = false
        cancellationRequested = false
        notice = .authorizing
        observation = nil
        defer { working = false; canCancel = false }
        do {
            try await driver.admit(request, custodyAccepted: custodyAccepted)
            notice = .running
            canCancel = true
            let outcome = try await watchRun()
            canCancel = false
            await driver.close()
            try Task.checkCancellation()
            if outcome != .completed { await progress.refresh() }
            switch outcome {
            case .completed:
                runCompleted = true
                notice = nil
            case .incomplete: notice = unfinished(.incomplete)
            case .failed, .revoked, .running: notice = unfinished(.interrupted)
            case .retainedUnsupported: notice = .retained
            }
        } catch is CancellationError { await driver.close() }
        catch SetupAdministratorAuthorizationError.cancelled {
            await driver.close()
            notice = .cancelled
        } catch is SetupAdministratorAuthorizationError {
            await driver.close()
            notice = .authorizationFailed
        } catch {
            await driver.close()
            await progress.refresh()
            notice = unfinished(.interrupted)
        }
    }

    /// Continue needs the saved progress. Without it, only Refresh helps.
    private func unfinished(_ reason: Notice) -> Notice? {
        completed ? nil : progress.loaded ? reason : .unavailable
    }

    public func cancel() {
        guard canCancel else { return }
        cancellationRequested = true
        canCancel = false
        notice = .stopping
    }

    private func watchRun() async throws -> SetupRunWire.Outcome {
        while true {
            try Task.checkCancellation()
            if cancellationRequested {
                cancellationRequested = false
                try await driver.cancel()
            }
            let outcome = try await driver.result()
            if outcome == .completed { return outcome }
            if let phase = try? await driver.phase() { observation = phase }
            if outcome != .running { return outcome }
            try await pause()
        }
    }
}
