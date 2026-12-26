import AppKit
import Darwin
import Foundation
import Observation
import RemozioCore
import SwiftUI

/// Root supplies current state. UserDefaults never supplies a mode or a successful operation receipt.
@MainActor @Observable
final class PresenceControls {
    private(set) var status: AuthorityPresenceStatus?
    private(set) var changing = false
    private(set) var configured = false
    /// Until the first read ends, the other values say nothing about this Mac.
    private(set) var checked = false
    private(set) var notice: String?
    @ObservationIgnored private var channel: AuthorityPresenceChannel?
    @ObservationIgnored private var worker: Task<Void, Never>?
    @ObservationIgnored private var refreshing = false
    @ObservationIgnored private var incarnation: UUID?
    deinit { worker?.cancel(); channel?.abort() }

    var detail: String {
        guard let status else { return configured ? String(localized: "Remozio is not running on this Mac.") : String(localized: "Set up command approvals on this Mac first.") }
        if status.routing.detectionLimited { return String(localized: "Remozio cannot tell if you are at this Mac. You can choose where requests go.") }
        return status.routing.destination == .localMac ? String(localized: "New requests stay on this Mac.") : String(localized: "New requests go to your phones.")
    }
    func start() {
        guard worker == nil else { return }
        worker = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                do { try await Task.sleep(for: .seconds(2)) } catch { return }
            }
        }
    }
    func setMode(_ mode: RoutingMode) async {
        guard !changing, channel != nil, status != nil else { return }
        changing = true; notice = nil
        defer { changing = false }
        // Wait for the current refresh, then use its revision. Polling stops while this user action is pending.
        while refreshing {
            do { try await Task.sleep(for: .milliseconds(10)) } catch { return }
        }
        guard let channel, let status, let id = incarnation else { return }
        do {
            let result = try await channel.setMode(mode, expectedRevision: status.state.revision)
            guard incarnation == id else { return }
            self.status = result
            if result.conflict { notice = String(localized: "The mode changed elsewhere. Review the current mode and try again.") }
        } catch {
            guard incarnation == id else { return }
            notice = String(localized: "The reply was lost. Reconnecting will check whether the mode changed.")
            disconnect(id: id)
        }
    }
    private func refresh() async {
        guard !changing else { return }
        refreshing = true
        defer { refreshing = false; checked = true }
        if let channel, let id = incarnation {
            do {
                let current = try await channel.current()
                guard incarnation == id else { return }
                status = current
            } catch { disconnect(id: id) }
            return
        }
        let configuration: AuthorityPresenceClientConfiguration
        do {
            configuration = try .load(path: "/Library/Application Support/Remozio/presence-client-\(getuid()).cbor")
            configured = true
        } catch {
            status = nil
            // Missing metadata is setup state. Unsafe or unreadable metadata must not claim a working service.
            if case JournalLeaseError.system(let code) = error, code == ENOENT { configured = false }
            else { configured = true }
            return
        }
        let id = UUID()
        let next = AuthorityPresenceChannel(configuration: configuration, onClose: { [weak self] in
            Task { @MainActor in self?.disconnect(id: id) }
        })
        channel = next; incarnation = id
        do {
            let current = try await next.start()
            guard incarnation == id else { return }
            status = current
            notice = nil
        } catch { disconnect(id: id) }
    }
    private func disconnect(id: UUID) {
        guard incarnation == id else { return }
        let previous = channel
        channel = nil; incarnation = nil; status = nil
        previous?.abort()
    }
}

/// What the request delivery controls show. The real values come only from `PresenceControls`.
struct PresenceDisplay {
    /// Nil while the service does not answer.
    var mode: RoutingMode?
    var detail: String
    var changing = false
    var notice: String?
    var available: Bool { mode != nil }
}

extension PresenceControls {
    var display: PresenceDisplay { .init(mode: status?.state.mode, detail: detail, changing: changing, notice: notice) }
}

/// One choice, in Settings and in the menu bar.
struct RequestDeliveryPicker: View {
    let display: PresenceDisplay
    let setMode: @MainActor (RoutingMode) async -> Void
    var showsDetail = false

    var body: some View {
        Picker(selection: Binding(get: { display.mode }, set: { mode in
            guard let mode, mode != display.mode else { return }
            Task { await setMode(mode) }
        })) {
            if display.mode == nil { Text("Not available").tag(RoutingMode?.none) }
            Text("Automatic").tag(RoutingMode?.some(.automatic))
            Text("This Mac").tag(RoutingMode?.some(.present))
            Text("My phones").tag(RoutingMode?.some(.away))
        } label: {
            Text("Send new requests to")
            if showsDetail { Text(display.notice ?? display.detail) }
        }
        .disabled(!display.available || display.changing)
    }
}

struct PresenceSettingsSection: View {
    let display: PresenceDisplay
    let setMode: @MainActor (RoutingMode) async -> Void

    var body: some View { Section { RequestDeliveryPicker(display: display, setMode: setMode, showsDetail: true) } }
}

struct RemozioMenu: View {
    @Environment(\.openWindow) private var openWindow
    let display: PresenceDisplay
    let setMode: @MainActor (RoutingMode) async -> Void

    var body: some View {
        if display.available {
            RequestDeliveryPicker(display: display, setMode: setMode).pickerStyle(.inline)
        } else {
            Text(display.detail)
        }
        if let notice = display.notice { Text(notice) }
        Divider()
        Button("Open Remozio") {
            openWindow(id: "main")
            NSApplication.shared.activate()
        }
        SettingsLink()
        Divider()
        Button("Quit Remozio") { NSApplication.shared.terminate(nil) }
            .keyboardShortcut("q")
    }
}
