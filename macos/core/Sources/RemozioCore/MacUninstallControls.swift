import Foundation
import Observation

@MainActor @Observable
public final class MacUninstallControls {
    public struct Selection: Equatable, Sendable {
        fileprivate let offer: SetupUninstallWire.Offer
        public var preview: MacUninstallPreview { offer.preview }
    }

    public private(set) var status: UninstallDrainStatus?
    public private(set) var selection: Selection?
    public private(set) var failure: SetupUninstallReplyError?
    public private(set) var busy = false
    @ObservationIgnored private var current: MacSetupRecoveryChannel?
    private var ownsDrain = false
    @ObservationIgnored private var closed = false
    @ObservationIgnored private let openChannel: @MainActor () async throws -> MacSetupRecoveryChannel
    @ObservationIgnored private let makeAuthorization: @MainActor () throws -> SetupOperatorAuthorization

    public convenience init() {
        self.init(openChannel: { try await MacAccountSetupConnection.openRecoveryClient(lane: .uninstall) },
                  makeAuthorization: SetupOperatorAuthorization.native)
    }

    init(openChannel: @escaping @MainActor () async throws -> MacSetupRecoveryChannel,
         makeAuthorization: @escaping @MainActor () throws -> SetupOperatorAuthorization) {
        self.openChannel = openChannel
        self.makeAuthorization = makeAuthorization
    }

    public var canCancel: Bool {
        status == .admissionClosed || status == .activityQuiesced || status == .cancelOnly
    }

    public var cancellationNeedsAuthorization: Bool { canCancel && (!ownsDrain || status == .cancelOnly) }

    public func refresh() async {
        guard !busy, !closed else { return }
        busy = true
        defer { busy = false }
        failure = nil
        selection = nil
        do {
            status = try await connection().uninstallStatus()
            if status == .inactive { ownsDrain = false }
        } catch {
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
        do {
            let offer = try await connection().uninstallOffer()
            guard !closed else { return }
            selection = Selection(offer: offer)
        } catch {
            await reconcile(error)
        }
    }

    public func begin(_ confirmed: Selection) async {
        guard !busy, !closed, status == .inactive, confirmed == selection, let current else { return }
        busy = true
        defer { busy = false }
        selection = nil
        failure = nil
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
            if status == .inactive { ownsDrain = false }
        } catch {
            await reconcile(error)
        }
    }

    public func close() {
        closed = true
        selection = nil
        let previous = current
        current = nil
        Task { await previous?.close() }
    }

    private func connection() async throws -> MacSetupRecoveryChannel {
        if let current { return current }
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
        await disconnect()
        guard !closed, !Task.isCancelled else { return }
        do {
            // A lost Begin reply can still leave a durable drain. Check on a fresh lane without repeating Begin.
            status = try await connection().uninstallStatus()
        } catch {
            await disconnect()
        }
    }

    private static func problem(_ error: any Error) -> SetupUninstallReplyError {
        if let failure = error as? SetupUninstallReplyError { return failure }
        if error is SetupAdministratorAuthorizationError { return .authorizationDenied }
        return .unavailable
    }
}
