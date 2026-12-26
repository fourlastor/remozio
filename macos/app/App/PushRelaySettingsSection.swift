import AppKit
import RemozioCore
import SwiftUI

/// What the app knows about the push relay. Root keeps the address and the relay key; the app only asks Root.
struct PushRelayDisplay {
    var reply: PushRelayControlReply?
    var failed = false
    var notSetUp = false
    var unanswered = false
    var working = false

    var endpoint: String? { reply?.endpoint }
    var needsAttention: Bool {
        guard !notSetUp else { return false }
        if failed || unanswered { return true }
        switch reply?.status { case nil, .notConfigured, .checking, .ready: return false; default: return true }
    }

    /// One line for the Settings window.
    var summary: String {
        if notSetUp { return String(localized: "Set up command approvals on this Mac first.") }
        if failed { return String(localized: "Remozio could not reach its background service.") }
        guard let reply else { return String(localized: "Checking…") }
        if reply.status == .ready { return endpoint.flatMap { URL(string: $0)?.host() } ?? String(localized: "On") }
        if reply.status == .notConfigured { return String(localized: "Off. Your phone gets requests only while it can reach this Mac directly.") }
        return status ?? ""
    }

    /// The sheet shows this under the address.
    var status: String? {
        if notSetUp { return String(localized: "Set up command approvals on this Mac first.") }
        if failed { return String(localized: "Remozio could not reach its background service. Try again in a moment.") }
        if unanswered { return String(localized: "The relay has not answered yet. Select Check to try again.") }
        guard let reply else { return nil }
        switch reply.status {
        case .notConfigured: return nil
        case .checking: return String(localized: "Checking the relay…")
        case .ready: return String(localized: "The relay is ready.")
        case .macNotAllowed: return String(localized: "The relay does not allow this Mac yet.")
        case .relayMisconfigured: return String(localized: "The relay is missing its Firebase settings. Check the relay’s setup.")
        case .clockRejected: return String(localized: "The relay refused this Mac’s clock. Check the date and time settings.")
        case .unreachable: return String(localized: "Remozio cannot reach the relay. Check the address and your network.")
        case .invalidURL: return String(localized: "Enter an https address without a path, for example https://relay.example.com.")
        case .requestRefused: return String(localized: "The push relay refused a request. Check the relay address.")
        }
    }

    /// The command that allows this Mac, while the relay does not allow it yet.
    var allowCommand: String? {
        guard !failed, !notSetUp, let reply, reply.status == .macNotAllowed || unanswered && reply.status == .checking else { return nil }
        return reply.allowance.command
    }
}

struct PushRelaySettingsSection: View {
    @State private var display = PushRelayDisplay()
    @State private var url = ""
    @State private var checks = 0
    @State private var showingSheet = false

    private struct Waiting: Equatable { let checking: Bool, checks: Int }

    var body: some View {
        PushRelaySettingsRow(display: display) { showingSheet = true }
            .task { send(.read) }
            .onAppActivation { if !showingSheet, !display.working, display.reply?.status != .checking { send(.read) } }
            .task(id: Waiting(checking: display.reply?.status == .checking, checks: checks)) { await waitForAnswer() }
            .sheet(isPresented: $showingSheet, onDismiss: { url = display.endpoint ?? "" }) {
                PushRelaySheet(display: display, url: $url, send: send) { showingSheet = false }
            }
    }

    /// Root answers a check before the relay does, so the view reads the status until it changes (#1306).
    private func waitForAnswer() async {
        guard display.reply?.status == .checking else { return }
        for _ in 0..<30 {
            do { try await Task.sleep(for: .seconds(1)) } catch { return }
            guard !display.working, let next = try? await PushRelaySettingsClient.forCurrentAccount().call(.read) else { continue }
            guard !Task.isCancelled, !display.working else { return }
            if next.status != .checking { display.reply = next; return }
        }
        display.unanswered = true
    }

    private func send(_ request: PushRelayControlRequest) {
        display.unanswered = false
        if request != .read { checks += 1 }
        display.working = true
        Task {
            defer { display.working = false }
            do {
                let next = try await PushRelaySettingsClient.forCurrentAccount().call(request)
                display.reply = next; display.failed = false; display.notSetUp = false
                // Reading the status must not replace an address that the user is typing.
                if next.status != .invalidURL, request != .read || !showingSheet || url.isEmpty { url = next.endpoint ?? "" }
            } catch PushRelaySettingsClientError.notSetUp {
                display.reply = nil; display.failed = false; display.notSetUp = true
            } catch { display.failed = true }
        }
    }
}

struct PushRelaySettingsRow: View {
    let display: PushRelayDisplay
    let open: () -> Void

    var body: some View {
        Section {
            LabeledContent {
                Button(display.endpoint == nil ? "Set Up…" : "Change…", action: open).disabled(display.notSetUp)
            } label: {
                Text("Push notifications")
                Text(display.summary).foregroundStyle(display.needsAttention ? Color.orange : Color.secondary)
            }
        }
    }
}

struct PushRelaySheet: View {
    let display: PushRelayDisplay
    @Binding var url: String
    let send: (PushRelayControlRequest) -> Void
    let close: () -> Void

    private var changed: Bool { !url.isEmpty && url != display.endpoint }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Push notifications").sheetTitle()
            Text("Remozio wakes your Android phone through your own push relay.")
            HStack {
                TextField("Relay address", text: $url, prompt: Text(verbatim: "https://relay.example.com"))
                    .textContentType(.URL).textFieldStyle(.roundedBorder).labelsHidden()
                    .disabled(display.working || display.notSetUp)
                    .onSubmit { if changed, !display.working { send(.set(url)) } }
                Button("Check") { send(.check) }
                    .disabled(display.working || display.endpoint == nil || changed)
            }
            if let status = display.status {
                Text(status).foregroundStyle(display.needsAttention ? Color.orange : Color.secondary)
            }
            if let command = display.allowCommand {
                VStack(alignment: .leading, spacing: 8) {
                    Text("To allow this Mac, run this command where the `cf` tool is signed in to the relay’s Cloudflare account, then select Check:")
                    Text(command).font(.callout.monospaced()).textSelection(.enabled)
                    Button("Copy Command") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(command, forType: .string)
                    }
                }
            }
            HStack {
                if display.endpoint != nil {
                    Button("Remove Relay") { send(.clear) }.disabled(display.working)
                }
                Spacer()
                Button("Close", action: close).keyboardShortcut(.cancelAction)
                Button("Save") { send(.set(url)) }
                    .keyboardShortcut(.defaultAction).mainAction()
                    .disabled(display.working || display.notSetUp || !changed)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(24)
        .frame(width: 460)
    }
}
