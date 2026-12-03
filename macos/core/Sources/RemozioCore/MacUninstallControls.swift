import Darwin
import Foundation
import Observation

@MainActor @Observable
public final class MacUninstallControls {
    public struct Selection: Equatable, Sendable {
        fileprivate let offer: SetupUninstallWire.Offer
        fileprivate let expiresAt: ContinuousClock.Instant
        public var preview: MacUninstallPreview { offer.preview }
    }

    public struct RemovalSelection: Equatable, Sendable {
        fileprivate let scope: SetupUninstallWire.RemovalScope
        public var preview: MacUninstallPreview { scope.preview }
    }

    public enum RemovalResult: Equatable, Sendable { case completed, unconfirmed }

    public private(set) var status: UninstallDrainStatus?
    public private(set) var selection: Selection?
    public private(set) var failure: SetupUninstallReplyError?
    public private(set) var busy = false
    public private(set) var removing = false
    public private(set) var removalSelection: RemovalSelection?
    public private(set) var removalResult: RemovalResult?
    @ObservationIgnored private var current: MacSetupRecoveryChannel?
    private var ownsDrain = false
    @ObservationIgnored private var closed = false
    @ObservationIgnored private let openChannel: @MainActor () async throws -> MacSetupRecoveryChannel
    @ObservationIgnored private let makeAuthorization: @MainActor () throws -> SetupOperatorAuthorization
    @ObservationIgnored private let finishRemoval: @MainActor (UUID, FileHandle) async throws -> Void
    @ObservationIgnored private let now: @MainActor () -> ContinuousClock.Instant

    public convenience init() {
        self.init(openChannel: { try await MacAccountSetupConnection.openRecoveryClient(lane: .uninstall) },
                  makeAuthorization: SetupOperatorAuthorization.native, finishRemoval: Self.finishNativeRemoval)
    }

    init(openChannel: @escaping @MainActor () async throws -> MacSetupRecoveryChannel,
         makeAuthorization: @escaping @MainActor () throws -> SetupOperatorAuthorization,
         finishRemoval: @escaping @MainActor (UUID, FileHandle) async throws -> Void = { _, _ in
             throw AdministrativeSetupChannelError.invalidMessage
         }, now: @escaping @MainActor () -> ContinuousClock.Instant = { .now }) {
        self.openChannel = openChannel
        self.makeAuthorization = makeAuthorization
        self.finishRemoval = finishRemoval
        self.now = now
    }

    public var canCancel: Bool {
        !removing && (status == .admissionClosed || status == .activityQuiesced || status == .cancelOnly)
    }

    public var cancellationNeedsAuthorization: Bool { canCancel && (!ownsDrain || status == .cancelOnly) }

    public func refresh() async {
        guard !busy, !closed else { return }
        busy = true
        defer { busy = false }
        failure = nil
        selection = nil
        removalSelection = nil
        let diagnostic = SetupUninstallDiagnostics(.status, stage: .client)
        do {
            try await readCurrentStatus()
        } catch {
            diagnostic.failed(error, reply: error as? SetupUninstallReplyError)
            await disconnect()
            status = nil
            failure = Self.problem(error)
        }
    }

    public func readPreview() async {
        guard !busy, !closed, status == .inactive else { return }
        busy = true
        defer { busy = false }
        failure = nil
        selection = nil
        let diagnostic = SetupUninstallDiagnostics(.offer, stage: .client)
        do {
            let offer = try await connection().uninstallOffer()
            guard !closed else { return }
            // Setup created the offer before replying, so it expires no later than this time.
            selection = Selection(offer: offer, expiresAt: now() + SetupUninstallWire.offerLifetime)
        } catch {
            diagnostic.failed(error, reply: error as? SetupUninstallReplyError)
            await reconcile(error)
        }
    }

    public func begin(_ confirmed: Selection) async {
        guard !busy, !closed, status == .inactive, confirmed == selection, let current else { return }
        busy = true
        defer { busy = false }
        selection = nil
        failure = nil
        guard now() < confirmed.expiresAt else {
            await reconcile(SetupUninstallReplyError.offerExpired)
            return
        }
        let grant: SetupOperatorAuthorization
        do {
            grant = try makeAuthorization()
        } catch {
            failure = Self.problem(error)
            return
        }
        defer { grant.close() }
        do {
            try await grant.prepare()
            try Task.checkCancellation()
        } catch {
            failure = Self.problem(error)
            return
        }
        guard !closed else { return }
        guard now() < confirmed.expiresAt else {
            await reconcile(SetupUninstallReplyError.offerExpired)
            return
        }
        do {
            status = try await current.uninstallBegin(confirmed.offer.request, readAuthorization: grant.readForm)
            ownsDrain = status == .admissionClosed || status == .activityQuiesced
        } catch {
            await reconcile(error)
        }
    }

    public func cancel() async {
        guard !busy, !closed, canCancel, let current else { return }
        busy = true
        defer { busy = false }
        failure = nil
        do {
            if cancellationNeedsAuthorization {
                let grant = try makeAuthorization()
                defer { grant.close() }
                try await grant.prepare()
                try Task.checkCancellation()
                guard !closed else { return }
                status = try await current.uninstallCancel(readAuthorization: grant.readForm)
            } else {
                status = try await current.uninstallCancel(readAuthorization: nil)
            }
            if status == .inactive { ownsDrain = false; removalSelection = nil }
        } catch {
            await reconcile(error)
        }
    }

    public func remove(_ confirmed: RemovalSelection) async {
        guard !busy, !closed, removalSelection == confirmed, let current,
              status == .activityQuiesced || status == .removalCommitted else { return }
        busy = true
        removing = true
        failure = nil
        removalResult = nil
        defer {
            busy = false
            removing = false
            if closed { close() }
        }
        let grant: SetupOperatorAuthorization
        do {
            grant = try makeAuthorization()
        } catch {
            failure = Self.problem(error)
            return
        }
        defer { grant.close() }
        do {
            try await grant.prepare()
            try Task.checkCancellation()
        } catch {
            failure = Self.problem(error)
            return
        }
        guard !closed else { return }
        removalSelection = nil
        let deadline = ContinuousClock.now + .seconds(600)
        do {
            for _ in 0..<UninstallRemovalPlan.maximumEffects {
                guard ContinuousClock.now < deadline else { throw AdministrativeSetupChannelError.timedOut }
                if let finalizer = try await current.uninstallPrepareFinalizer(previewDigest: confirmed.scope.previewDigest,
                    readAuthorization: grant.readForm) {
                    status = .removalCommitted
                    defer { try? finalizer.endpoint.close() }
                    let diagnostic = SetupUninstallDiagnostics(.prepareFinalizer, stage: .clientHandoff)
                    do {
                        try await finishRemoval(finalizer.attempt, finalizer.endpoint)
                        diagnostic.finishedStage()
                        removalResult = .completed
                    } catch {
                        diagnostic.failed(error, reply: error as? SetupUninstallReplyError)
                        removalResult = .unconfirmed
                    }
                    await disconnect()
                    return
                }
                status = .removalCommitted
            }
            throw AdministrativeSetupChannelError.timedOut
        } catch {
            await reconcile(error)
            if status == nil || status == .recoveryRequired { removalResult = .unconfirmed }
        }
    }

    public func close() {
        closed = true
        selection = nil
        removalSelection = nil
        // The confirmation owns the live handoff even if its sheet disappears.
        guard !removing else { return }
        let previous = current
        current = nil
        Task { await previous?.close() }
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
        ownsDrain = false
        await previous?.close()
    }

    private func reconcile(_ error: any Error) async {
        failure = Self.problem(error)
        status = nil
        removalSelection = nil
        await disconnect()
        guard !closed, !Task.isCancelled else { return }
        do {
            // A lost Begin reply can still leave a durable drain. Check on a fresh lane without repeating Begin.
            try await readCurrentStatus()
        } catch {
            await disconnect()
        }
    }

    private func readCurrentStatus() async throws {
        let reusedConnection = current != nil
        var channel = try await connection()
        let observation: UninstallDrainStatus
        do {
            observation = try await channel.uninstallStatus()
        } catch AdministrativeSetupChannelError.closed where reusedConnection {
            // A cached lane can close between two reads. Retry only the status read.
            await disconnect()
            channel = try await connection()
            observation = try await channel.uninstallStatus()
        }
        var scope: SetupUninstallWire.RemovalScope?
        if observation == .activityQuiesced || observation == .removalCommitted {
            do {
                scope = try await channel.uninstallRemovalScope()
            } catch {
                failure = Self.problem(error)
                await disconnect()
            }
        }
        guard !closed else { return }
        removalSelection = scope.map(RemovalSelection.init)
        removalResult = nil
        if observation == .inactive { ownsDrain = false }
        status = observation
    }

    private static func finishNativeRemoval(_ attempt: UUID, _ endpoint: FileHandle) async throws {
        let fd = fcntl(endpoint.fileDescriptor, F_DUPFD_CLOEXEC, 32)
        guard fd >= 0 else { throw JournalLeaseError.system(errno) }
        let channel = try UninstallFinalizerChannel(taking: fd)
        try endpoint.close()
        let deadline = ContinuousClock.now + UninstallFinalizerExecution.maximumLifetime
        try UninstallFinalizerServiceManagement.unregisterLoginItem(
            verifyInstalledApp: MacAccountSetupConnection.requireInstalledUninstallDriver)
        try UninstallFinalizerServiceManagement.unregisterSetup(deadline: deadline,
            verifyInstalledApp: MacAccountSetupConnection.requireInstalledUninstallDriver)
        try await channel.waitForCompletion(attempt: attempt, until: deadline)
    }

    private static func problem(_ error: any Error) -> SetupUninstallReplyError {
        if let failure = error as? SetupUninstallReplyError { return failure }
        if error is SetupAdministratorAuthorizationError { return .authorizationDenied }
        return .unavailable
    }
}
