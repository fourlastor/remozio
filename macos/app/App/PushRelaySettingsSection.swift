import AppKit
import RemozioCore
import SwiftUI

/// The owner's push relay settings. Root keeps the URL and the relay key; this view only asks Root.
struct PushRelaySettingsSection: View {
    @State private var reply: PushRelayControlReply?
    @State private var url = ""
    @State private var failed = false
    @State private var notSetUp = false
    @State private var working = false

    var body: some View {
        Section("Push notifications") {
            Text("Remozio wakes your Android phone through your own push relay. Enter the relay's address, then allow this Mac on the relay.")
                .foregroundStyle(.secondary)
            TextField("Relay address", text: $url, prompt: Text("https://relay.example.com"))
                .textContentType(.URL)
                .disabled(working || notSetUp)
            HStack {
                Button("Save") { send(.set(url)) }
                    .disabled(working || notSetUp || url.isEmpty || url == reply?.endpoint)
                Button("Check") { send(.check) }
                    .disabled(working || reply?.endpoint == nil)
                Button("Remove") { send(.clear) }
                    .disabled(working || reply?.endpoint == nil)
            }
            if notSetUp {
                Text("Set up command approvals on this Mac before you add a push relay.")
                    .foregroundStyle(.secondary)
            } else if failed {
                Text("Remozio could not reach its background service. Try again in a moment.")
                    .foregroundStyle(.red)
            } else if let reply {
                Text(Self.describe(reply)).foregroundStyle(reply.status == .ready ? Color.secondary : Color.orange)
                if reply.status == .macNotAllowed || reply.status == .checking || reply.status == .notConfigured {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("To allow this Mac, run this command where the `cf` tool is signed in to the relay's Cloudflare account, then select Check:")
                            .foregroundStyle(.secondary)
                        Text(reply.allowance.command)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                        Button("Copy command") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(reply.allowance.command, forType: .string)
                        }
                    }
                }
            }
        }
        .task { send(.read) }
    }

    private func send(_ request: PushRelayControlRequest) {
        working = true
        Task {
            defer { working = false }
            do {
                let next = try await PushRelaySettingsClient.forCurrentAccount().call(request)
                reply = next; failed = false; notSetUp = false
                if next.status != .invalidURL { url = next.endpoint ?? "" }
            } catch PushRelaySettingsClientError.notSetUp {
                reply = nil; failed = false; notSetUp = true
            } catch { failed = true }
        }
    }

    static func describe(_ reply: PushRelayControlReply) -> String {
        switch reply.status {
        case .notConfigured: "No relay is set. Your phone gets approvals only while it can reach this Mac directly."
        case .checking: "Checking the relay."
        case .ready: "The relay is ready. It uses Firebase project \(reply.projectID ?? "") for the app \(reply.packageName ?? "")."
        case .macNotAllowed: "The relay does not allow this Mac yet."
        case .relayMisconfigured: "The relay is missing its Firebase settings. Check the relay's setup."
        case .clockRejected: "The relay refused this Mac's clock. Check the date and time settings."
        case .unreachable: "Remozio cannot reach the relay. Check the address and your network."
        case .invalidURL: "Enter an https address without a path, for example https://relay.example.com."
        case .requestRefused: "The push relay refused a request. Check the relay address."
        }
    }
}
