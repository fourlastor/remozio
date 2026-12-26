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

    var headline: String {
        guard let status else { return configured ? String(localized: "Mac service unavailable") : String(localized: "Not configured") }
        switch status.state.mode {
        case .automatic: return String(localized: "Automatic")
        case .present: return String(localized: "Present")
        case .away: return String(localized: "Away")
        }
    }
    var detail: String {
        guard let status else { return configured ? String(localized: "Reconnect to read this Mac’s current state.") : String(localized: "Set up this Mac to control request delivery.") }
        if status.routing.detectionLimited { return String(localized: "Presence detection is limited. You can set Present or Away here.") }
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
    var headline: String
    var detail: String
    var available: Bool
    var changing = false
    var notice: String?
}

extension PresenceControls {
    var display: PresenceDisplay {
        .init(headline: headline, detail: detail, available: status != nil, changing: changing, notice: notice)
    }
}

struct PresenceSettingsSection: View {
    let display: PresenceDisplay
    let setMode: @MainActor (RoutingMode) async -> Void

    init(controls: PresenceControls) { self.init(display: controls.display, setMode: controls.setMode) }
    init(display: PresenceDisplay, setMode: @escaping @MainActor (RoutingMode) async -> Void) {
        self.display = display
        self.setMode = setMode
    }

    var body: some View {
        Section("Request delivery") {
            Text(display.headline).font(.headline)
            Text(display.detail).foregroundStyle(.secondary)
            HStack {
                ForEach([RoutingMode.automatic, .present, .away], id: \.rawValue) { mode in
                    Button(title(mode)) { Task { await setMode(mode) } }
                        .disabled(!display.available || display.changing)
                }
            }
            if let notice = display.notice { Text(notice).foregroundStyle(.secondary) }
            if display.available {
                Text("Automatic and Present can only be set on this Mac.")
                    .foregroundStyle(.secondary)
            }
        }
    }
    private func title(_ mode: RoutingMode) -> String {
        switch mode { case .automatic: String(localized: "Automatic"); case .present: String(localized: "Present"); case .away: String(localized: "Away") }
    }
}

struct RemozioMenu: View {
    @Environment(\.openWindow) private var openWindow
    let display: PresenceDisplay
    let setMode: @MainActor (RoutingMode) async -> Void

    var body: some View {
        Text(display.headline)
        if display.available {
            Button("Automatic") { Task { await setMode(.automatic) } }
                .disabled(display.changing)
            Button("Present") { Task { await setMode(.present) } }
                .disabled(display.changing)
            Button("Away") { Task { await setMode(.away) } }
                .disabled(display.changing)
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
