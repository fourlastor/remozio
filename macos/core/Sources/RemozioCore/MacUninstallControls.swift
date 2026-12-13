import Darwin
import Foundation
import Observation

@MainActor @Observable
public final class MacUninstallControls {
    public enum RemovalResult: Equatable, Sendable {
        case completed(fullDiskAccessReset: Bool)
        case unconfirmed
    }

    public private(set) var status: UninstallDrainStatus?
    public private(set) var failure: SetupUninstallReplyError?
    public private(set) var busy = false
    public private(set) var removing = false
    public private(set) var removalResult: RemovalResult?
    @ObservationIgnored private var current: MacSetupRecoveryChannel?
    @ObservationIgnored private var closed = false
    @ObservationIgnored private let openChannel: @MainActor () async throws -> MacSetupRecoveryChannel
    @ObservationIgnored private let makeAuthorization: @MainActor () throws -> SetupOperatorAuthorization
    @ObservationIgnored private let finishRemoval: @MainActor (UUID, FileHandle) async throws -> Bool

    public convenience init() {
        self.init(openChannel: { try await MacAccountSetupConnection.openRecoveryClient(lane: .uninstall) },
                  makeAuthorization: SetupOperatorAuthorization.native, finishRemoval: Self.finishNativeRemoval)
    }

    init(openChannel: @escaping @MainActor () async throws -> MacSetupRecoveryChannel,
         makeAuthorization: @escaping @MainActor () throws -> SetupOperatorAuthorization,
         finishRemoval: @escaping @MainActor (UUID, FileHandle) async throws -> Bool = { _, _ in
             throw AdministrativeSetupChannelError.invalidMessage
         }) {
        self.openChannel = openChannel
        self.makeAuthorization = makeAuthorization
        self.finishRemoval = finishRemoval
    }

    public var canStart: Bool {
        !busy && !closed && failure == nil && (status == .inactive || status == .activityTimedOut)
    }

    public func refresh() async {
        guard !busy, !closed, removalResult == nil else { return }
        busy = true
        failure = nil
        defer { busy = false }
        do {
            let channel = try await connection()
            let observation = try await channel.uninstallStatus()
            status = observation
            if observation == .admissionClosed || observation == .activityQuiesced || observation == .removalCommitted {
                try await finishOperation(on: channel)
            } else {
                await disconnect()
            }
        } catch { await report(error) }
    }

    public func uninstall() async {
        guard canStart else { return }
        busy = true
        failure = nil
        removalResult = nil
        defer { busy = false }
        do {
            // Recheck the authenticated service before showing an authorization prompt.
            let preflight = try await connection()
            try await requireStartable(on: preflight)
            await disconnect()
            let channel = try await begin()
            try await finishOperation(on: channel)
        } catch { await report(error) }
    }

    private func requireStartable(on channel: MacSetupRecoveryChannel) async throws {
        let observation = try await channel.uninstallStatus()
        status = observation
        guard observation == .inactive || observation == .activityTimedOut else {
            throw SetupUninstallReplyError.alreadyStarted
        }
    }

    private func begin() async throws -> MacSetupRecoveryChannel {
        try Task.checkCancellation()
        guard !closed else { throw AdministrativeSetupChannelError.closed }
        let grant = try makeAuthorization()
        defer { grant.close() }
        try await grant.prepare()
        // The authorization prompt can stay open longer than the Setup connection's idle lifetime.
        let channel = try await connection()
        try await requireStartable(on: channel)
        status = try await channel.uninstallBegin(readAuthorization: grant.readForm)
        return channel
    }

    private func finishOperation(on channel: MacSetupRecoveryChannel) async throws {
        removing = true
        defer { removing = false; if closed { close() } }
        let deadline = ContinuousClock.now + .seconds(600)
        var remainingSteps = UninstallRemovalPlan.maximumEffects
        while ContinuousClock.now < deadline, remainingSteps > 0 {
            try Task.checkCancellation()
            let observed = try await channel.uninstallStatus()
            status = observed
            switch observed {
            case .admissionClosed, .retry:
                try await Task.sleep(for: .seconds(1))
            case .activityQuiesced, .removalCommitted:
                remainingSteps -= 1
                if let finalizer = try await channel.uninstallAdvance() {
                    status = .removalCommitted
                    defer { try? finalizer.endpoint.close() }
                    do {
                        let reset = try await finishRemoval(finalizer.attempt, finalizer.endpoint)
                        removalResult = .completed(fullDiskAccessReset: reset)
                    } catch { removalResult = .unconfirmed }
                    await disconnect()
                    return
                }
            case .activityTimedOut:
                throw SetupUninstallReplyError.activityTimedOut
            case .inactive, .cancelOnly, .recoveryRequired:
                throw SetupUninstallReplyError.uninstallRecoveryRequired
            }
        }
        throw AdministrativeSetupChannelError.timedOut
    }

    public func close() {
        closed = true
        guard !removing else { return }
        let previous = current
        current = nil
        Task { await previous?.close() }
    }

    public func reportCompletionAfterDismissal(_ report: (Bool) -> Void) {
        guard closed, case let .completed(fullDiskAccessReset)? = removalResult else { return }
        removalResult = nil
        report(fullDiskAccessReset)
    }

    private func connection() async throws -> MacSetupRecoveryChannel {
        if let current { return current }
        guard !closed, !Task.isCancelled else { throw AdministrativeSetupChannelError.closed }
        let opened = try await openChannel()
        guard !closed, !Task.isCancelled else {
            await opened.close()
            throw AdministrativeSetupChannelError.closed
        }
        current = opened
        return opened
    }

    private func disconnect() async {
        let previous = current
        current = nil
        await previous?.close()
    }

    private func report(_ error: any Error) async {
        failure = Self.problem(error)
        await disconnect()
    }

    private static func finishNativeRemoval(_ attempt: UUID, _ endpoint: FileHandle) async throws -> Bool {
        let fd = fcntl(endpoint.fileDescriptor, F_DUPFD_CLOEXEC, 32)
        guard fd >= 0 else { throw JournalLeaseError.system(errno) }
        let channel = try UninstallFinalizerChannel(taking: fd)
        try endpoint.close()
        let deadline = ContinuousClock.now + UninstallFinalizerExecution.maximumLifetime
        try UninstallFinalizerServiceManagement.unregisterLoginItem(
            verifyInstalledApp: MacAccountSetupConnection.requireInstalledUninstallDriver)
        try UninstallFinalizerServiceManagement.unregisterSetup(deadline: deadline,
            verifyInstalledApp: MacAccountSetupConnection.requireInstalledUninstallDriver)
        return try await channel.waitForCompletion(attempt: attempt, until: deadline)
    }

    private static func problem(_ error: any Error) -> SetupUninstallReplyError {
        if let failure = error as? SetupUninstallReplyError { return failure }
        if error is SetupAdministratorAuthorizationError { return .authorizationDenied }
        return .unavailable
    }
}
