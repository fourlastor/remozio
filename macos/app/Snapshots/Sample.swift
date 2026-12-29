#if DEBUG
import AppKit
import CryptoKit
import Foundation
import Observation
@testable import RemozioCore
import SwiftUI

/// The sample shows the real views with invented state. It exists only in this development package, which the
/// Xcode project does not build, and it never opens an XPC connection, a keychain, a login item or a network.
enum SampleMode {
    static let bundleIdentifier = "dev.sebastiano.remozio.macos.sample"
    static func isRequested(bundleIdentifier: String?) -> Bool { bundleIdentifier == self.bundleIdentifier }
}

enum SampleSituation: String, CaseIterable, Identifiable {
    case fresh, ready, waiting
    case installation = "fail-installation", approval = "fail-approval", setupStart = "fail-setup-start"
    case setup = "fail-setup", password = "fail-password", progress = "fail-progress", service = "fail-service"
    case network = "fail-network", comparison = "fail-comparison", expired = "fail-expired", reply = "fail-reply"
    case connection = "fail-connection", fingerprint = "fail-fingerprint", phones = "fail-phones"

    var id: Self { self }
    var title: String {
        switch self {
        case .fresh: "Just installed"
        case .ready: "Ready and paired"
        case .waiting: "A command is waiting"
        case .installation: "Problem: part of the installation is missing"
        case .approval: "Problem: macOS permission is not given yet"
        case .setupStart: "Problem: setup does not start"
        case .setup: "Problem: setup stopped halfway"
        case .password: "Problem: the password prompt was cancelled"
        case .progress: "Problem: setup progress cannot be read"
        case .service: "Problem: Remozio stopped running"
        case .network: "Problem: pairing has no network"
        case .comparison: "Problem: the pairing codes differ"
        case .expired: "Problem: pairing took too long"
        case .reply: "Problem: the pairing reply was lost"
        case .connection: "Problem: the phone connects late"
        case .fingerprint: "Problem: the phone’s fingerprints changed"
        case .phones: "Problem: phones cannot be read"
        }
    }

    static func selected(in arguments: [String]) -> Self {
        guard let index = arguments.firstIndex(of: "--scenario"), arguments.indices.contains(index + 1) else { return .fresh }
        guard let value = Self(rawValue: arguments[index + 1]) else {
            fatalError("Unknown scenario. Use one of: " + allCases.map(\.rawValue).joined(separator: ", "))
        }
        return value
    }
}

/// Everything that the sample invents: this Mac, its administrator, the phone and the Terminal.
@MainActor @Observable
final class SampleModel {
    enum Prompt: Identifiable {
        case administrator, systemSettings
        var id: Self { self }
    }
    enum Command: Equatable { case none, waiting, approved, denied, expired }
    nonisolated static let phoneName = "Pixel 11 Pro"
    static let codePrefix = "37MRQ S9XSE 3EMYL", codeSuffix = "7QA8F"
    /// Not an invitation. The phone sample does not scan it, and the real app refuses it.
    static let invitation = "remozio-sample:" + String(repeating: "not-a-real-invitation-", count: 14)

    private(set) var situation: SampleSituation
    private(set) var main = MainWindowState.checking
    var setupNotice: MacOrdinarySetupControls.Notice?
    var phases: [MacOrdinarySetupControls.State] = Array(repeating: .pending, count: 4)
    private(set) var elapsed: UInt64 = 0
    private(set) var setupWorking = false
    private(set) var setupStarted = false
    var targets = "0"
    var policyAccepted = false
    var custodyAccepted = false
    private(set) var pairing = PairingPresentation()
    private(set) var pairingWorking = false
    private(set) var phoneShowsCode = false
    var prompt: Prompt?
    private(set) var phones: SamplePhones
    private(set) var command = Command.none
    private(set) var presence = PresenceDisplay(detail: "Set up command approvals on this Mac first.")
    var menuBar = true
    private(set) var login = LoginItemDisplay(state: .notRegistered)
    private(set) var relay = PushRelayDisplay(notSetUp: true)
    var relayAddress = ""
    @ObservationIgnored private var jobs: [Task<Void, Never>] = []
    @ObservationIgnored private var promptAnswer: ((Bool) -> Void)?
    @ObservationIgnored private let pace: Double

    init(_ situation: SampleSituation, pace: Double = 1) {
        self.situation = situation
        self.pace = pace
        phones = SamplePhones()
        reset(to: situation)
    }

    var connected: Bool { presence.available }
    var setupEnabled: Bool {
        switch main { case .needsInstallation, .needsReinstallation, .checking, .needsSystemApproval, .setupFailed: false
        case .needsSetup: situation != .fresh || approved
        default: true }
    }
    private var approved = false
    var setupCompleted: Bool { phases.allSatisfy { $0 == .done } }
    var rows: [MacOrdinarySetupControls.Row] {
        zip(MacOrdinarySetupControls.Phase.allCases, phases).map {
            .init(phase: $0, state: $1, elapsedMilliseconds: $1 == .running ? elapsed : nil)
        }
    }
    var startBlockedReason: LocalizedStringKey? {
        guard !setupCompleted, !setupWorking else { return nil }
        if setupNotice == .unavailable { return "Setup progress is unavailable. Refresh to try again." }
        switch (policyAccepted, custodyAccepted) {
        case (false, false): return "Accept the command policy and allow private-file storage for the transport TLS key to start setup."
        case (false, true): return "Accept the command policy to continue."
        case (true, false): return "Allow private-file storage for the transport TLS key to continue."
        case (true, true): return SetupTargetUIDs.parse(targets) == nil ? "Enter valid target UIDs to continue." : nil
        }
    }

    func reset(to next: SampleSituation) {
        for job in jobs { job.cancel() }
        jobs = []; prompt = nil; promptAnswer = nil
        situation = next
        phases = Array(repeating: .pending, count: 4)
        setupNotice = nil; setupWorking = false; setupStarted = false; elapsed = 0; approved = false
        targets = "0"; policyAccepted = false; custodyAccepted = false
        pairing = PairingPresentation(); pairingWorking = false; phoneShowsCode = false
        command = .none
        phones = SamplePhones()
        presence = .init(detail: "Set up command approvals on this Mac first.")
        login = .init(state: .notRegistered); relay = .init(notSetUp: true); relayAddress = ""
        switch next {
        case .fresh, .password: main = .needsSetup
        case .installation: main = .needsReinstallation
        case .approval: main = .needsSystemApproval
        case .setupStart: main = .setupFailed
        case .setup:
            approved = true; setupStarted = true
            phases = [.done, .done, .interrupted, .pending]; setupNotice = .interrupted
            main = .notRunning
        case .progress:
            approved = true; setupNotice = .unavailable; main = .needsSetup
            phases = Array(repeating: .unknown, count: 4)
        case .service:
            finishSetup(); main = .services(.notLoaded(startFailed: false))
            presence = .init(detail: "Remozio is not running on this Mac.")
            relay = .init(failed: true)
        case .network, .comparison, .expired, .reply, .connection: finishSetup()
        case .ready, .waiting:
            finishSetup(); phones.state.phones = [SamplePhones.first]; showPhones()
            if next == .waiting {
                runCommand()
                presence.waiting = .init(shown: [
                    .init(id: Data(repeating: 1, count: 16), program: "Terminal", ageMilliseconds: 130_000),
                    .init(id: Data(repeating: 2, count: 16), program: "backup-tool", ageMilliseconds: 8_000),
                ], notShown: 0)
            }
        case .fingerprint:
            finishSetup(); phones.state.phones = [SamplePhones.first]; phones.state.fingerprintChanged = true; showPhones()
        case .phones:
            finishSetup(); phones.state.unreadable = true; main = .phonesUnavailable
        }
    }

    func refreshMain() {
        guard connected else { return }
        phones.state.unreadable ? (main = .phonesUnavailable) : showPhones()
    }

    private func showPhones() {
        let usable = phones.state.phones.count
        if phones.state.fingerprintChanged { main = .needsNewPairing }
        else if usable == 0 { main = .noPhone }
        else if presence.mode == .present { main = .readyOnThisMac }
        else { main = .ready(phones: usable, name: usable == 1 ? Self.phoneName : nil) }
    }

    private func finishSetup() {
        approved = true; setupStarted = true
        phases = Array(repeating: .done, count: 4); setupNotice = nil
        presence = .init(mode: .automatic, detail: "New requests go to your phones.")
        relay = .init(reply: Self.relayReply(.notConfigured))
        main = .noPhone
    }

    func setMode(_ mode: RoutingMode) async {
        presence.mode = mode
        presence.detail = mode == .present ? "New requests stay on this Mac." : "New requests go to your phones."
        showPhones()
    }

    func cancelRequest(_ id: Data) async -> String? {
        presence.waiting = .init(shown: presence.waiting.shown.filter { $0.id != id }, notShown: 0)
        return nil
    }

    func setLogin(_ enabled: Bool) async { login.state = enabled ? .requiresApproval : .notRegistered }
    func allowLogin() { login.state = .enabled }

    static func relayReply(_ status: PushRelayControlReply.Status, endpoint: String? = nil, token: Bool = false,
                           allowsPhones: Bool = false) -> PushRelayControlReply {
        .init(status: status, endpoint: endpoint, projectID: nil, packageName: nil, hasAccessToken: token, allowsPhones: allowsPhones,
            allowance: try! .init(publicKey: P256.Signing.PrivateKey().publicKey.x963Representation))
    }

    /// The first save shows the command that allows this Mac. The next check is ready.
    func sendRelay(_ request: PushRelayControlRequest) {
        switch request {
        case .set(let address): relay.reply = Self.relayReply(.macNotAllowed, endpoint: address)
        case .check: relay.reply = Self.relayReply(.ready, endpoint: relay.endpoint, token: relay.hasAccessToken, allowsPhones: relay.hasAccessToken)
        case .setAccess: relay.reply = Self.relayReply(.ready, endpoint: relay.endpoint, token: true)
        case .removeAccess: relay.reply = Self.relayReply(.ready, endpoint: relay.endpoint)
        case .clear: relay.reply = Self.relayReply(.notConfigured); relayAddress = ""
        case .read: break
        }
    }

    // MARK: Setup

    /// Returns true when the setup sheet can open.
    func enableSetupService() async -> Bool {
        if approved { return true }
        main = .settingUp
        await wait(1)
        main = .needsSystemApproval
        return false
    }

    func openSystemSettings() { prompt = .systemSettings }

    func answerSystemSettings(allow: Bool) {
        prompt = nil
        guard allow else { return }
        launch { [self] in
            await wait(1)
            approved = true
            main = .needsSetup
        }
    }

    func refreshSetup() {
        guard setupNotice == .unavailable, !setupWorking else { return }
        setupWorking = true
        launch { [self] in
            await wait(1); setupWorking = false; setupNotice = nil
            phases = Array(repeating: .pending, count: 4)
        }
    }

    func startSetup() {
        guard !setupWorking else { return }
        setupWorking = true; setupStarted = true; setupNotice = .authorizing
        prompt = .administrator
        promptAnswer = { [self] allowed in
            guard allowed else { setupWorking = false; setupNotice = .cancelled; return }
            setupNotice = .running
            launch { [self] in
                for index in phases.indices where phases[index] != .done {
                    phases[index] = .running; elapsed = 0
                    for second in 1...2 { await wait(1); elapsed = UInt64(second) * 1000 }
                    guard !Task.isCancelled else { return }
                    phases[index] = .done
                }
                setupWorking = false
                finishSetup()
            }
        }
    }

    func cancelSetup() {
        for job in jobs { job.cancel() }
        jobs = []; setupWorking = false; setupNotice = .interrupted
        if let index = phases.firstIndex(of: .running) { phases[index] = .interrupted }
    }

    func answerAdministrator(_ allowed: Bool) {
        prompt = nil
        let answer = promptAnswer; promptAnswer = nil
        answer?(allowed)
    }

    /// The installed app asks for the administrator password first.
    func startServices() {
        main = .services(.starting)
        launch { [self] in await wait(3); if !Task.isCancelled { finishSetup() } }
    }

    // MARK: Pairing

    func startPairing() {
        pairing = PairingPresentation(); pairing.phase = .connecting
        phoneShowsCode = false; pairingWorking = false
        launch { [self] in
            await wait(1)
            if situation == .network { pairing.phase = .unavailableInterface; return }
            pairing.phase = .waitingForPhone
            pairing.invitationText = Self.invitation
            await wait(4)
            guard !Task.isCancelled, pairing.phase == .waitingForPhone else { return }
            pairing.phones = [.init(id: SamplePhones.first.phoneID, title: Self.phoneName)]
            pairing.phoneName = Self.phoneName
        }
    }

    func selectPhone(_: Data) {
        guard !pairingWorking else { return }
        pairingWorking = true; pairing.phase = .authorizing
        prompt = .administrator
        promptAnswer = { [self] allowed in
            pairingWorking = false
            guard allowed else {
                pairing.phase = .waitingForPhone
                pairing.notice = "Authorization was cancelled. You can choose the phone again."
                return
            }
            pairing.notice = nil
            if situation == .expired { pairing.phase = .expired; return }
            pairing.phase = .comparing; pairing.comparisonCodePrefix = Self.codePrefix
            pairing.remainingSeconds = 110; phoneShowsCode = true
        }
    }

    func confirmPairing(_ group: String) {
        guard pairing.phase == .comparing else { return }
        if situation == .comparison { pairing.phase = .comparisonFailed; phoneShowsCode = false; return }
        guard group.uppercased() == Self.codeSuffix else { pairing.comparisonMismatch = true; return }
        phoneShowsCode = false; pairing.phase = .waitingForBiometric; pairing.remainingSeconds = 96
        launch { [self] in
            await wait(2)
            pairing.phase = .committing
            await wait(1)
            guard !Task.isCancelled else { return }
            if situation == .reply { pairing.phase = .outcomeUnknown; return }
            phones.state.phones = [SamplePhones.first]; phones.state.revoked = []; phones.state.fingerprintChanged = false
            pairing.phase = .receiptSent
            await wait(2)
            if situation == .connection { pairing.firstConnection = .late; await wait(5) }
            guard !Task.isCancelled else { return }
            pairing.firstConnection = .connected
        }
    }

    func stopPairing() {
        for job in jobs { job.cancel() }
        jobs = []; phoneShowsCode = false; pairingWorking = false
        refreshMain()
    }

    // MARK: Command

    func runCommand() {
        guard command != .waiting else { return }
        command = .waiting
        guard situation != .waiting else { return }
        launch { [self] in await wait(4); if !Task.isCancelled, command == .waiting { command = .approved } }
    }
    func finishCommand(_ result: Command) { if command == .waiting { command = result } }

    private func launch(_ work: @escaping @MainActor () async -> Void) { jobs.append(Task { await work() }) }
    private func wait(_ seconds: Double) async { try? await Task.sleep(for: .seconds(seconds * pace)) }
}

/// Stands in for the phone list of the approval service.
final class SamplePhones: PairedPhonesChannel, @unchecked Sendable {
    struct State { var phones: [DeliveryRecipient] = [], revoked: [DeliveryRecipient] = [], fingerprintChanged = false, unreadable = false }
    struct Unreadable: Error {}
    static let first = DeliveryRecipient(phoneID: Data(repeating: 0xA4, count: 16), enrollmentEpoch: Data(repeating: 1, count: 16))
    /// Only the main actor changes this. The sheet and the model both run there.
    @MainActor var state = State()

    func open() async throws { if await state.unreadable { throw Unreadable() } }
    func pairedPhonesForManagement() async throws -> PairedPhoneSnapshot {
        let state = await state
        return PairedPhoneSnapshot(macID: Data(repeating: 1, count: 16), accountID: Data(repeating: 2, count: 16), revision: UUID(),
            phones: state.phones, rePairablePhones: state.revoked, revocationAvailability: .available, gatewayRevocationHealth: .clear,
            gatewayInconclusiveSinceUnixMillis: nil,
            repairNotices: state.fingerprintChanged ? Dictionary(uniqueKeysWithValues: state.phones.map { ($0, .biometricChanged) }) : [:],
            phoneNames: [Self.first.phoneID: SampleModel.phoneName], connectedPhones: Set(state.phones))
    }
    @MainActor func revokePhone(_ selection: PairedPhoneSelection) async throws -> PhoneRevocationStatus {
        state.phones.removeAll { $0 == selection.phone }
        state.fingerprintChanged = false
        state.revoked = [selection.phone]
        return .revokedOnMac
    }
    func revocationStatus(_: PairedPhoneSelection) async throws -> PhoneRevocationStatus { .revokedOnMac }
    func abort() {}
}
#endif
