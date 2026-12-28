import Accessibility
import AppKit
import CoreImage.CIFilterBuiltins
import Darwin
import Foundation
import Observation
import RemozioCore
import SwiftUI

struct PairingPhoneRow: Identifiable {
    let id: Data
    let title: String
}

/// The phone's name. The end of the phone ID follows when another listed phone has the same name, or replaces a missing name.
private func phoneTitle(_ phoneID: Data, among rows: [Data], names: [Data: String]) -> String {
    let suffix = phoneID.suffix(4)
    let matching = rows.filter { $0.suffix(4) == suffix }
    var identifier = suffix.map { String(format: "%02X", $0) }.joined()
    if matching.count > 1, let position = matching.firstIndex(of: phoneID) {
        identifier = String(localized: "\(identifier), \(position + 1) of \(matching.count)")
    }
    guard let name = names[phoneID] else { return String(localized: "Phone \(identifier)") }
    return rows.count { names[$0] == name } > 1 ? String(localized: "\(name) (\(identifier))") : name
}

struct PairingPresentation {
    /// The first approval connection from the phone after this Mac saved the pairing.
    enum FirstConnection { case waiting, late, connected }
    var phase: MacPairingSessionPhase = .idle
    var invitationText: String?
    var invitationIsCredential = false
    var phones: [PairingPhoneRow] = []
    var comparisonCodePrefix: String?
    var comparisonMismatch = false
    var remainingSeconds: UInt64?
    var notice: String?
    var phoneName: String?
    var firstConnection = FirstConnection.waiting
    init() {}
    init(_ snapshot: MacPairingSessionSnapshot) {
        phase = snapshot.phase
        if snapshot.usesLoopbackOnlyV2 {
            notice = String(localized: "Pairing is available only on this Mac while the local setup is being verified.")
        } else if let invitation = snapshot.invitationV2 {
            invitationText = try? invitation.exportText()
            invitationIsCredential = true
        } else {
            invitationText = try? (snapshot.rePairInvitation?.exportText() ?? snapshot.invitation?.exportText())
        }
        let proposed = snapshot.candidates.filter { $0.phase == .proposed }
        let phoneIDs = proposed.map(\.proposal.phone.scope.phoneID)
        let names = Dictionary(proposed.compactMap { candidate in
            candidate.proposal.phoneName.map { (candidate.proposal.phone.scope.phoneID, $0) }
        }, uniquingKeysWith: { first, _ in first })
        phones = proposed.map {
            .init(id: $0.id, title: phoneTitle($0.proposal.phone.scope.phoneID, among: phoneIDs, names: names))
        }
        comparisonCodePrefix = snapshot.comparisonCodePrefix
        phoneName = snapshot.phoneName
        remainingSeconds = snapshot.remainingMilliseconds.map { ($0 + 999) / 1000 }
    }
}

extension PairingPresentation {
    var firstConnectionText: String {
        switch (firstConnection, phoneName) {
        case (.waiting, let name?): String(localized: "Waiting for \(name) to connect…")
        case (.waiting, nil): String(localized: "Waiting for your phone to connect…")
        case (.late, let name?): String(localized: "Open Remozio on \(name) to finish connecting.")
        case (.late, nil): String(localized: "Open Remozio on your phone to finish connecting.")
        case (.connected, let name?): String(localized: "\(name) is paired and connected.")
        case (.connected, nil): String(localized: "Your phone is paired and connected.")
        }
    }
}

@MainActor @Observable
final class MacPairingControls {
    private(set) var presentation = PairingPresentation()
    private(set) var working = false
    private(set) var closing = false
    @ObservationIgnored private var session: MacPairingSession?
    @ObservationIgnored private var generation: UUID?
    @ObservationIgnored private var jobs: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored private var cleanup: Task<Void, Never>?
    @ObservationIgnored private var polling: Task<MacPairingSessionSnapshot, Error>?
    @ObservationIgnored private var rePairSheet: UUID?
    @ObservationIgnored private var predecessor: DeliveryRecipient?
    @ObservationIgnored private var unresolved = Set<DeliveryRecipient>()
    @ObservationIgnored private var connectionWait: Task<Void, Never>?
    deinit { polling?.cancel(); connectionWait?.cancel(); for job in jobs.values { job.cancel() }; session?.abort() }

    func startRePair(_ selection: PairedPhoneSelection, sheet: UUID) async {
        if session != nil { stop() }
        rePairSheet = sheet
        await cleanup?.value
        guard !Task.isCancelled, rePairSheet == sheet else { return }
        start(predecessor: selection)
    }

    func stopRePair(sheet: UUID) {
        guard rePairSheet == sheet else { return }
        stop()
    }

    func start(predecessor selection: PairedPhoneSelection? = nil) {
        guard session == nil, !closing else { return }
        if let selection, unresolved.contains(selection.phone) {
            presentation = PairingPresentation()
            presentation.phase = .outcomeUnknown
            return
        }
        predecessor = selection?.phone
        presentation = PairingPresentation(); presentation.phase = .connecting
        let id = UUID(); generation = id
        do {
            let base = "/Library/Application Support/Remozio/"
            let root = try AuthorityPresenceClientConfiguration.load(path: base + "presence-client-\(getuid()).cbor")
            let transport = try TransportPairingControlConfiguration.load(path: base + "pairing-client-\(getuid()).cbor")
            let next = try MacPairingSession(rootConfiguration: root, transportConfiguration: transport,
                predecessor: selection)
            session = next
            launch { [weak self] in
                do {
                    let value = try await next.start(label: MacPairingName.current())
                    self?.accept(value, id: id)
                    while !Task.isCancelled, self?.generation == id {
                        if self?.working == true {
                            try await Task.sleep(for: .milliseconds(500))
                            continue
                        }
                        let refresh = Task { try await next.current() }
                        self?.polling = refresh
                        let current: MacPairingSessionSnapshot
                        do {
                            current = try await withTaskCancellationHandler(operation: { try await refresh.value },
                                onCancel: { refresh.cancel() })
                        } catch {
                            self?.polling = nil
                            throw error
                        }
                        self?.polling = nil
                        self?.accept(current, id: id)
                        if current.phase == .waitingForBiometric, current.phoneProofAvailable,
                           self?.generation == id, self?.working == false {
                            self?.working = true
                            do {
                                let saved = try await next.commit()
                                self?.accept(saved, id: id)
                                if let phone = saved.pairedPhone { self?.waitForFirstConnection(of: phone, id: id) }
                            }
                            catch { self?.accept(await next.snapshot(), id: id) }
                            self?.working = false
                            return
                        }
                        if [.receiptSent, .registeredOnMac, .expired, .comparisonFailed, .unavailable, .unavailableInterface,
                            .newPairingRequired, .outcomeUnknown, .closed].contains(current.phase) { return }
                        try await Task.sleep(for: .milliseconds(500))
                    }
                } catch {
                    self?.accept(await next.snapshot(), id: id)
                }
            }
        } catch {
            presentation.phase = .unavailable
            presentation.notice = String(localized: "Set up this Mac’s protected services before pairing a phone.")
        }
    }
    /// The phone connects by itself after pairing. The wait lasts until it connects or the sheet closes.
    private func waitForFirstConnection(of phone: DeliveryRecipient, id: UUID) {
        guard generation == id else { return }
        connectionWait = Task { [weak self] in
            var channel: AuthorityPairingChannel?
            defer { channel?.abort() }
            do {
                try await FirstPhoneConnection.wait(for: phone, onLate: { self?.show(.late, id: id) }, read: {
                    do {
                        let current: AuthorityPairingChannel
                        if let channel { current = channel } else {
                            current = try AuthorityPairingChannel.forCurrentAccount()
                            channel = current
                            _ = try await current.start()
                        }
                        return try await current.pairedPhonesForManagement()
                    } catch {
                        channel?.abort(); channel = nil
                        throw error
                    }
                })
                self?.show(.connected, id: id)
            } catch { /* Only closing the sheet ends the wait early. */ }
        }
    }
    private func show(_ connection: PairingPresentation.FirstConnection, id: UUID) {
        guard generation == id else { return }
        presentation.firstConnection = connection
        if connection == .connected || presentation.phase == .receiptSent {
            AccessibilityNotification.Announcement(presentation.firstConnectionText).post()
        }
    }
    func select(_ candidate: Data) {
        guard let session, let id = generation, !working else { return }; working = true
        let refresh = polling
        launch { [weak self] in
            _ = try? await refresh?.value
            guard !Task.isCancelled, self?.generation == id else { return }
            self?.presentation.phase = .authorizing
            do { self?.accept(try await session.select(candidateID: candidate), id: id) }
            catch {
                self?.accept(await session.snapshot(), id: id)
                if case SetupAdministratorAuthorizationError.cancelled = error {
                    self?.presentation.notice = String(localized: "Authorization was cancelled. You can choose the phone again.")
                }
            }
            self?.working = false
        }
    }
    func confirm(_ enteredGroup: String) {
        guard let session, let id = generation, !working else { return }; working = true
        presentation.comparisonMismatch = false
        let refresh = polling
        launch { [weak self] in
            _ = try? await refresh?.value
            guard !Task.isCancelled, self?.generation == id else { return }
            do { self?.accept(try await session.confirmComparison(enteredGroup: enteredGroup), id: id) }
            catch MacPairingSessionError.comparisonMismatch {
                self?.accept(await session.snapshot(), id: id)
                if self?.generation == id, self?.presentation.phase == .comparing {
                    self?.presentation.comparisonMismatch = true
                    AccessibilityNotification.Announcement(
                        String(localized: "Those characters do not match. Check your phone and try again.")
                    ).post()
                }
            }
            catch { self?.accept(await session.snapshot(), id: id) }
            self?.working = false
        }
    }
    func stop() {
        rePairSheet = nil
        connectionWait?.cancel(); connectionWait = nil
        guard !closing else { return }
        generation = nil; closing = true
        presentation = PairingPresentation()
        let owned = Array(jobs.values), session = session, refresh = polling, predecessor = predecessor
        if predecessor == nil {
            session?.abort()
            refresh?.cancel()
            for job in owned { job.cancel() }
        }
        cleanup = Task { [weak self] in
            if let predecessor, let session {
                if !(await session.closeForRePair()) { self?.unresolved.insert(predecessor) }
            } else {
                await session?.close()
            }
            _ = try? await refresh?.value
            for job in owned { await job.value }
            guard let self else { return }
            self.session = nil; self.predecessor = nil; self.polling = nil; self.jobs.removeAll()
            self.working = false; self.closing = false; self.cleanup = nil
        }
    }
    private func accept(_ snapshot: MacPairingSessionSnapshot, id: UUID) {
        guard generation == id else { return }
        var updated = PairingPresentation(snapshot)
        updated.comparisonMismatch = snapshot.phase == .comparing && updated.comparisonCodePrefix != nil && presentation.comparisonMismatch
        presentation = updated
    }
    private func launch(_ operation: @escaping @MainActor @Sendable () async -> Void) {
        let id = UUID(), job = Task { await operation() }; jobs[id] = job
        Task { [weak self] in await job.value; self?.jobs[id] = nil }
    }
}

struct PairingSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var controls = MacPairingControls()
    var body: some View {
        PairingSheetContent(state: controls.presentation, working: controls.working,
            onSelect: controls.select, onConfirm: controls.confirm, onClose: { controls.stop(); dismiss() })
            .task { controls.start() }
            .onDisappear { controls.stop() }
    }
}
struct RePairSheet: View {
    @Environment(\.dismiss) private var dismiss
    let controls: MacPairingControls
    let requestID: UUID
    let selection: PairedPhoneSelection
    let phoneTitle: String

    var body: some View {
        PairingSheetContent(state: controls.presentation, working: controls.working,
            onSelect: controls.select, onConfirm: controls.confirm,
            onClose: { controls.stopRePair(sheet: requestID); dismiss() }, rePairTitle: phoneTitle)
            .task { await controls.startRePair(selection, sheet: requestID) }
            .onDisappear { controls.stopRePair(sheet: requestID) }
    }
}

@MainActor
private struct PairingPasteboardEntry {
    let text: String
    let changeCount: Int

    static func copy(_ text: String) -> Self? {
        let item = NSPasteboardItem()
        guard item.setString(text, forType: .string),
              item.setData(Data(), forType: .init("org.nspasteboard.ConcealedType")),
              item.setData(Data(), forType: .init("org.nspasteboard.TransientType")) else { return nil }
        let pasteboard = NSPasteboard.general
        let count = pasteboard.prepareForNewContents(with: .currentHostOnly)
        guard pasteboard.writeObjects([item]), pasteboard.changeCount == count else { return nil }
        return Self(text: text, changeCount: count)
    }

    func clearIfOwned() {
        let pasteboard = NSPasteboard.general
        guard pasteboard.string(forType: .string) == text, pasteboard.changeCount == changeCount else { return }
        pasteboard.prepareForNewContents(with: .currentHostOnly)
    }
}

private struct NewPhonePairingInstructions: View {
    var body: some View {
        Text("On your phone, open Your Macs and choose Remove from this phone for this Mac. Then use Pair a Mac to pair as a new phone.")
    }
}

struct PairingSheetContent: View {
    let state: PairingPresentation
    let working: Bool
    let onSelect: (Data) -> Void
    let onConfirm: (String) -> Void
    let onClose: () -> Void
    var rePairTitle: String? = nil
    @State private var copiedCredential: PairingPasteboardEntry? = nil
    @State private var enteredGroup = ""
    @FocusState private var titleFocused: Bool
    @FocusState private var codeFocused: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Group {
                if let rePairTitle { Text("Re-pair \(rePairTitle)") }
                else { Text("Pair a phone") }
            }.sheetTitle()
                // The title takes the first focus, so a stray Space or Return does not press Cancel. Tab still reaches Cancel.
                .focusable().focused($titleFocused).focusEffectDisabled()
            // Without a scroll view, the sheet takes the height of each step, so nothing is hidden.
            VStack(alignment: .leading, spacing: 16) {
                content
                if let notice = state.notice { Text(notice).foregroundStyle(.primary) }
            }.frame(maxWidth: .infinity, alignment: .leading)
            .progressViewStyle(InlineProgressStyle())
            Spacer(minLength: 0)
            HStack {
                Spacer()
                Button(isFinished ? String(localized: "Close") : String(localized: "Cancel")) {
                    enteredGroup = ""
                    onClose()
                }.keyboardShortcut(.cancelAction)
                if state.phase == .comparing {
                    Button("Confirm pairing code", action: submitComparison).mainAction().disabled(!canConfirmComparison)
                }
            }
        }
        .padding(24).frame(width: 520).frame(minHeight: 240).fixedSize(horizontal: false, vertical: true)
        .onAppear { titleFocused = true }
        // A focused control that is disabled or removed can pass its focus to Cancel.
        .onChange(of: working) { _, working in if working { titleFocused = true } }
        // The user types the characters at once, also after a wrong code.
        .onChange(of: canEnterCode) { _, ready in if ready { codeFocused = true } }
        .onChange(of: state.invitationText) { _, _ in clearCopiedCredential() }
        .onChange(of: state.phase) { _, phase in
            if !canEnterCode { titleFocused = true }
            if phase != .waitingForPhone { clearCopiedCredential() }
            if phase != .comparing { enteredGroup = "" }
            if phase == .comparisonFailed {
                AccessibilityNotification.Announcement(
                    String(localized: "The codes do not match. Someone might be intercepting pairing. Close this sheet and start again.")
                ).post()
            }
        }
        .onChange(of: state.comparisonCodePrefix) { _, _ in enteredGroup = "" }
        .onDisappear {
            enteredGroup = ""
            clearCopiedCredential()
        }
    }

    private var canEnterCode: Bool { state.phase == .comparing && state.comparisonCodePrefix != nil && !working }
    private var canConfirmComparison: Bool { canEnterCode && enteredGroup.utf8.count == 5 }

    private func submitComparison() {
        guard canConfirmComparison else { return }
        let group = enteredGroup
        enteredGroup = ""
        onConfirm(group)
    }

    private func clearCopiedCredential() {
        copiedCredential?.clearIfOwned()
        copiedCredential = nil
    }
    private var isFinished: Bool {
        [.receiptSent, .registeredOnMac, .outcomeUnknown, .expired, .comparisonFailed, .unavailable,
         .unavailableInterface, .newPairingRequired, .closed].contains(state.phase)
    }
    @ViewBuilder private var content: some View {
        switch state.phase {
        case .idle, .connecting:
            ProgressView("Connecting to this Mac’s services…")
        case .waitingForPhone:
            if let text = state.invitationText {
                Group {
                    if rePairTitle != nil { Text("Open Remozio on your phone. Go to Macs, choose Pair a Mac, then scan this code.") }
                    else { Text("Open Remozio on your phone and choose Pair a Mac.") }
                }.font(.headline)
                Text("Keep the phone and Mac on the same network for this setup.").foregroundStyle(.primary)
                if let image = qr(text) {
                    HStack { Spacer(); Image(nsImage: image).interpolation(.none).resizable().scaledToFit().frame(width: 200, height: 200).padding(12).background(.white, in: RoundedRectangle(cornerRadius: 8))
                        .accessibilityLabel(Text("Pairing invitation for this Mac")); Spacer() }
                }
                Button("Copy pairing text") {
                    if state.invitationIsCredential {
                        copiedCredential = PairingPasteboardEntry.copy(text)
                    } else {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(text, forType: .string)
                    }
                }
                Text("Use the copied text if you cannot scan this screen.").font(.callout).foregroundStyle(.primary)
            }
            ForEach(state.phones) { phone in
                Button { onSelect(phone.id) } label: {
                    HStack {
                        Image(systemName: "iphone")
                        if let rePairTitle { Text("Re-pair \(rePairTitle)") }
                        else { Text("Pair \(phone.title)") }
                        Spacer()
                        Image(systemName: "chevron.right")
                    }
                }
                    .disabled(working)
            }
            if state.phones.isEmpty { Text("Waiting for your phone…").foregroundStyle(.primary) }
            if let seconds = state.remainingSeconds { Text("Expires in \(seconds) seconds").font(.callout).foregroundStyle(.primary) }
        case .authorizing:
            ProgressView("Waiting for macOS authorization…")
            Text("An administrator must allow a new phone.").foregroundStyle(.primary)
        case .comparing:
            Text("Type the last five characters").font(.headline)
            Text("Your phone shows this code and five more characters. The code must be the same on both.")
            if let code = state.comparisonCodePrefix {
                Divider()
                Text(verbatim: code).font(Look.code(22)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    // VoiceOver reads each character, because the user compares them one by one.
                    .speechSpellsOutCharacters()
                Divider()
                SecureField("Last five characters from your phone", text: $enteredGroup)
                    .focused($codeFocused)
                    .disabled(working)
                    .onSubmit(submitComparison)
                if state.comparisonMismatch {
                    Text("Those characters do not match. Check your phone and try again.").foregroundStyle(.primary)
                }
            }
            if let seconds = state.remainingSeconds { Text("Expires in \(seconds) seconds").font(.callout).foregroundStyle(.primary) }
        case .waitingForBiometric:
            ProgressView("Confirm with biometrics on your phone…")
            if let seconds = state.remainingSeconds { Text("Expires in \(seconds) seconds").font(.callout).foregroundStyle(.primary) }
        case .committing:
            ProgressView("Saving the phone on this Mac…")
        case .receiptSent, .registeredOnMac where state.firstConnection == .connected:
            switch state.firstConnection {
            case .waiting: ProgressView(state.firstConnectionText)
            case .late: Text(state.firstConnectionText).font(.headline)
            case .connected: Label(state.firstConnectionText, systemImage: "checkmark.circle").font(.headline)
            }
        case .registeredOnMac:
            Label("The phone is saved on this Mac", systemImage: "checkmark.circle").font(.headline)
            Text("The reply to your phone was lost. On the phone, open Macs and choose Check pairing.")
        case .outcomeUnknown:
            Label("Check your phone first", systemImage: "exclamationmark.triangle").font(.headline)
            Text("The reply was lost, so the phone may already be paired. On the phone, open Macs and choose Check pairing.")
        case .comparisonFailed:
            Text("The codes do not match.").font(.headline).accessibilityAddTraits(.isHeader)
            Text("Someone might be intercepting pairing. Close this sheet and start again.")
        case .expired:
            Text("Pairing took too long").font(.headline)
            Text("Close this sheet and start again. No new phone was confirmed here.")
        case .unavailableInterface:
            Text("Pairing has no network").font(.headline)
            Text("Connect this Mac to Wi-Fi or Ethernet, then close this sheet and try again.")
        case .newPairingRequired:
            Text("This phone needs a new pairing.").font(.headline)
            NewPhonePairingInstructions()
        case .unavailable, .closed:
            Text("Pairing is unavailable.").font(.headline)
            Text("Check this Mac’s service setup, then close this sheet and try again.")
        }
    }
    private func qr(_ text: String) -> NSImage? {
        let filter = CIFilter.qrCodeGenerator(); filter.message = Data(text.utf8); filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 6, y: 6)),
              let image = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return NSImage(cgImage: image, size: NSSize(width: image.width, height: image.height))
    }
}

/// The part of the pairing channel that the paired phones sheet uses.
protocol PairedPhonesChannel: Sendable {
    func open() async throws
    func pairedPhonesForManagement() async throws -> PairedPhoneSnapshot
    func revokePhone(_ selection: PairedPhoneSelection) async throws -> PhoneRevocationStatus
    func revocationStatus(_ selection: PairedPhoneSelection) async throws -> PhoneRevocationStatus
    func abort()
}

extension AuthorityPairingChannel: PairedPhonesChannel {
    func open() async throws { _ = try await start() }
}

extension AuthorityPairingChannel {
    static func forCurrentAccount() throws -> AuthorityPairingChannel {
        let path = "/Library/Application Support/Remozio/presence-client-\(getuid()).cbor"
        return try AuthorityPairingChannel(configuration: .load(path: path))
    }
}

struct GatewayRevocationWarning: View {
    let status: GatewayRevocationStatus

    var body: some View {
        if status.health != .clear {
            Label {
                message.fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
            }
        }
    }

    private var message: Text {
        switch status.health {
        case .clear: return Text("")
        case .pending: return Text("Gateway changes are pending. Push delivery may pause.")
        case .blocked: return Text("Revocation delivery blocked. Push delivery may pause.")
        case .gatewayUpdateNeeded: return Text("Gateway update needed to finish the pending changes.")
        case .grantAbandonmentInconclusive:
            if let since = status.inconclusiveSinceUnixMillis {
                let started = min(Date(), Date(timeIntervalSince1970: Double(since) / 1000))
                return Text("Revocation delivery inconclusive for \(started, style: .timer).")
            } else {
                return Text("Revocation delivery inconclusive. The gateway has not confirmed the retired phone registration.")
            }
        case .pushDisabled: return Text("Push is disabled. The gateway revocation is pending.")
        case .registrationChanged: return Text("The gateway registration changed before it confirmed revocation.")
        case .waitingForGrantExpiry: return Text("The gateway is waiting for an earlier phone registration to expire.")
        }
    }
}

struct PairedPhonesSheet: View {
    private struct Confirmation {
        let selection: PairedPhoneSelection
        let title: String
    }

    private struct RePairRequest: Identifiable {
        let id = UUID()
        let selection: PairedPhoneSelection
        let title: String
    }

    private struct DiscardConfirmation {
        let record: ExpiredRePairRecord
        let title: String
    }

    private let rePairSheet: (UUID, PairedPhoneSelection, String) -> AnyView
    private let openChannel: @MainActor () throws -> any PairedPhonesChannel
    @Environment(\.dismiss) private var dismiss
    @State private var rePairRequest: RePairRequest?
    @State private var channel: (any PairedPhonesChannel)?
    @State private var snapshot: PairedPhoneSnapshot?
    @State private var confirmation: Confirmation?
    @State private var expiredRePairs: MacExpiredRePairControls
    @State private var discardConfirmation: DiscardConfirmation?
    @State private var showingDiscardConfirmation = false
    @State private var unconfirmed: PairedPhoneSelection?
    @State private var showingConfirmation = false
    @State private var busy = false
    @State private var notice: String?
    @State private var refreshError: String?

    init(rePairControls: MacPairingControls) {
        self.init(openChannel: AuthorityPairingChannel.forCurrentAccount,
            expiredRePairs: MacExpiredRePairControls(openChannel: AuthorityPairingChannel.forCurrentAccount),
            rePairSheet: { id, selection, title in
                AnyView(RePairSheet(controls: rePairControls, requestID: id, selection: selection, phoneTitle: title))
            })
    }

    init(openChannel: @escaping @MainActor () throws -> any PairedPhonesChannel, expiredRePairs: MacExpiredRePairControls,
         rePairSheet: @escaping (UUID, PairedPhoneSelection, String) -> AnyView) {
        self.openChannel = openChannel
        self.rePairSheet = rePairSheet
        _expiredRePairs = State(initialValue: expiredRePairs)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Paired phones").sheetTitle()
            if let snapshot {
                switch snapshot.revocationAvailability {
                case .available: EmptyView()
                case .gatewayUnsupported: Text("You can revoke a phone on this Mac. The gateway may need an update to receive the revocation.")
                case .gatewayUnavailable: Text("You can revoke a phone on this Mac. Gateway delivery may be delayed.")
                }
                GatewayRevocationWarning(status: snapshot.gatewayRevocationStatus)
                if snapshot.phones.isEmpty && snapshot.rePairablePhones.isEmpty && snapshot.phonesRequiringNewPairing.isEmpty {
                    Text("No phones are paired with this Mac.")
                }
                else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(snapshot.phones, id: \.self) { phone in
                                let title = title(phone.phoneID, among: snapshot.phones.map(\.phoneID))
                                HStack {
                                    VStack(alignment: .leading) {
                                        Text(verbatim: title)
                                        switch snapshot.repairNotices[phone] {
                                        case .legacyPolicy:
                                            Text("Pair again from your phone to update its approval key.").font(.caption)
                                        case .biometricChanged:
                                            Text("Your phone’s fingerprints or faces changed. Pair again from your phone to restore approvals.").font(.caption)
                                        case nil:
                                            EmptyView()
                                        }
                                    }
                                    Spacer()
                                    Button("Revoke…") {
                                        guard let selection = snapshot.selection(for: phone) else { return }
                                        confirmation = Confirmation(selection: selection, title: title)
                                        showingConfirmation = true
                                    }
                                    .accessibilityLabel(Text("Revoke \(title)"))
                                    .disabled(busy)
                                }
                            }
                            if !snapshot.phonesRequiringNewPairing.isEmpty {
                                Text("Phones that need a new pairing").font(.headline)
                                NewPhonePairingInstructions().font(.caption)
                                ForEach(snapshot.phonesRequiringNewPairing, id: \.self) { phone in
                                    Text(verbatim: title(phone, among: snapshot.phonesRequiringNewPairing))
                                }
                            }
                            if !snapshot.rePairablePhones.isEmpty { Text("Revoked phones").font(.headline) }
                            ForEach(snapshot.rePairablePhones, id: \.self) { phone in
                                let title = title(phone.phoneID, among: snapshot.rePairablePhones.map(\.phoneID))
                                HStack {
                                    Text(verbatim: title)
                                    Spacer()
                                    Button("Re-pair…") {
                                        guard let selection = snapshot.rePairSelection(for: phone) else { return }
                                        rePairRequest = RePairRequest(selection: selection, title: title)
                                    }
                                    .accessibilityLabel(Text("Re-pair \(title)"))
                                    .disabled(busy)
                                }
                            }
                        }
                    }
                    .frame(maxHeight: 260)
                }
            }
            expiredRePairSection
            if busy { ProgressView().controlSize(.small).accessibilityLabel("Checking paired phones") }
            if let notice { Text(notice).fixedSize(horizontal: false, vertical: true) }
            if let refreshError { Text(refreshError).fixedSize(horizontal: false, vertical: true) }
            HStack {
                if let unconfirmed {
                    Button("Check revocation status") { run { await reconcile(unconfirmed) } }
                        .disabled(busy)
                }
                Button("Refresh") { run { await refresh() } }
                    .disabled(busy)
                Spacer()
                Button("Done") { dismiss() }.disabled(busy)
            }
        }
        .frame(width: 420, alignment: .leading)
        .padding(24)
        .fixedSize(horizontal: false, vertical: true)
        .task {
            guard !busy else { return }
            busy = true
            await refresh()
            busy = false
        }
        .onDisappear {
            channel?.abort()
            expiredRePairs.cancel()
        }
        .sheet(item: $rePairRequest, onDismiss: { run { await refresh() } }) { request in
            rePairSheet(request.id, request.selection, request.title)
        }
        .alert("Revoke this phone?", isPresented: $showingConfirmation, presenting: confirmation) { item in
            Button("Cancel", role: .cancel) {}
            Button("Revoke", role: .destructive) { run { await revoke(item.selection) } }
        } message: { item in
            Text("\(item.title) will lose access to this Mac. Pair it again to restore access.")
        }
        .confirmationDialog("Discard this expired re-pair attempt?", isPresented: $showingDiscardConfirmation,
                            titleVisibility: .visible, presenting: discardConfirmation) { item in
            Button("Discard", role: .destructive) {
                run { await expiredRePairs.discardConfirmed(item.record) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { item in
            Text("This Mac will no longer tell \(item.title) that the attempt expired. The phone keeps its setup until you pair it again or remove the setup on the phone.")
        }
        .onChange(of: showingDiscardConfirmation) { _, showing in
            if !showing { discardConfirmation = nil }
        }
        .onChange(of: expiredRePairs.notice) { _, notice in
            if let notice { AccessibilityNotification.Announcement(discardMessage(notice)).post() }
        }
    }

    @ViewBuilder
    private var expiredRePairSection: some View {
        if let records = expiredRePairs.records, !records.isEmpty {
            Text("Expired re-pair attempts").font(.headline).accessibilityAddTraits(.isHeader)
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(records, id: \.phoneID) { record in
                        let title = title(record.phoneID, among: records.map(\.phoneID))
                        let expiry = Date(timeIntervalSince1970: Double(record.originalExpiryUnixMilliseconds) / 1000)
                        HStack {
                            VStack(alignment: .leading) {
                                Text(verbatim: title)
                                switch record.reason {
                                case .deadlineElapsed:
                                    Text("Pairing time expired").font(.caption)
                                    Text("Original expiry \(expiry, format: .dateTime.year().month().day().hour().minute())")
                                        .font(.caption)
                                case .retiredIncarnation:
                                    Text("Remozio restarted before the attempt finished.").font(.caption)
                                }
                            }
                            Spacer()
                            Button("Discard…") {
                                discardConfirmation = DiscardConfirmation(record: record, title: title)
                                showingDiscardConfirmation = true
                            }
                            .accessibilityLabel(Text("Discard expired re-pair attempt for \(title)"))
                            .disabled(busy)
                        }
                    }
                }
            }
            .frame(maxHeight: 200)
        } else {
            switch expiredRePairs.availability {
            case .unread, .available: EmptyView()
            case .updateRequired:
                Text("Update Remozio on this Mac to show expired re-pair attempts.")
                    .fixedSize(horizontal: false, vertical: true)
            case .unavailable:
                Text("Expired re-pair attempts are unavailable. Try again.").fixedSize(horizontal: false, vertical: true)
            }
        }
        if let notice = expiredRePairs.notice {
            Text(discardMessage(notice)).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func discardMessage(_ notice: MacExpiredRePairControls.Notice) -> String {
        switch notice {
        case .discarded: String(localized: "Expired re-pair attempt discarded.")
        case .authorizationCancelled: String(localized: "Authorization was cancelled.")
        case .notSubmitted: String(localized: "The discard request was not sent. No change was made.")
        case .noLongerListed: String(localized: "The expired re-pair attempt is no longer listed.")
        case .unconfirmed: String(localized: "Could not confirm that the expired re-pair attempt was discarded.")
        }
    }

    private func title(_ phoneID: Data, among rows: [Data]) -> String {
        phoneTitle(phoneID, among: rows, names: snapshot?.phoneNames ?? [:])
    }

    private func run(_ work: @escaping @MainActor () async -> Void) {
        guard !busy else { return }
        busy = true
        Task {
            await work()
            busy = false
        }
    }

    private func connect() async throws -> any PairedPhonesChannel {
        channel?.abort()
        let next = try openChannel()
        channel = next
        try await next.open()
        return next
    }

    private func refresh() async {
        do {
            let active = try await connect()
            snapshot = try await active.pairedPhonesForManagement()
            refreshError = nil
        } catch is CancellationError {
            return
        } catch {
            snapshot = nil
            let message = String(localized: "Paired phones are unavailable.")
            refreshError = message
            AccessibilityNotification.Announcement(message).post()
        }
        await expiredRePairs.refresh()
    }

    private func revoke(_ selection: PairedPhoneSelection) async {
        guard let channel else { return }
        do { await apply(try await channel.revokePhone(selection), selection: selection) }
        catch SetupAdministratorAuthorizationError.cancelled {
            announce(String(localized: "Authorization was cancelled."))
        } catch {
            snapshot = nil
            await reconcile(selection)
        }
    }

    private func reconcile(_ selection: PairedPhoneSelection) async {
        do {
            let active = try await connect()
            await apply(try await active.revocationStatus(selection), selection: selection)
        } catch {
            await apply(.unknown, selection: selection)
        }
    }

    private func apply(_ result: PhoneRevocationStatus, selection: PairedPhoneSelection) async {
        unconfirmed = nil
        switch result {
        case .revokedOnMac:
            announce(String(localized: "Phone revoked on this Mac."))
        case .gatewayPending:
            unconfirmed = selection
            announce(String(localized: "Phone revoked on this Mac. Push delivery to other phones may pause until the gateway receives the revocation."))
        case .gatewayApplied:
            announce(String(localized: "Phone revoked on this Mac and at the gateway."))
        case .gatewayBlocked:
            unconfirmed = selection
            announce(String(localized: "Phone revoked on this Mac. The gateway could not apply the revocation."))
        case .gatewayUnsupported:
            unconfirmed = selection
            announce(String(localized: "Phone revoked on this Mac. The gateway may need an update to receive the revocation."))
        case .gatewayUnavailable:
            unconfirmed = selection
            announce(String(localized: "Phone revoked on this Mac. Gateway delivery is unavailable."))
        case .gatewayNotRequired:
            announce(String(localized: "Phone revoked on this Mac. Gateway delivery is unnecessary."))
        case .gatewayInconclusive:
            unconfirmed = selection
            announce(String(localized: "Phone revoked on this Mac. The gateway has not confirmed delivery."))
        case .staleSelection:
            announce(String(localized: "The list changed. Select the phone again."))
        case .active:
            announce(String(localized: "This phone is still paired. Select it again to revoke it."))
        case .unknown:
            snapshot = nil
            unconfirmed = selection
            announce(String(localized: "Could not confirm whether the phone was revoked. Check its status before trying again."))
            await expiredRePairs.refresh()
            return
        }
        await refresh()
    }

    private func announce(_ value: String) {
        notice = value
        AccessibilityNotification.Announcement(value).post()
    }
}
