/// The state of the main window, and the one action that moves the user on.
public enum MainWindowState: Equatable, Sendable {
    case checking
    case needsInstallation, needsReinstallation
    case needsSetup, settingUp, setupFailed, needsSystemApproval, setupUnavailable
    case notRunning
    case checkingPhones, phonesUnavailable, noPhone, needsNewPairing
    case ready(phones: Int), readyOnThisMac

    public enum Action: Equatable, Sendable { case setUp, openSystemSettings, tryAgain, checkSetup, pairPhone, showPhones }

    /// What the app knows about the paired phones. `usable` leaves out phones that must be paired again.
    public struct Phones: Equatable, Sendable {
        let usable: Int
        let needNewPairing: Int

        public init(_ snapshot: PairedPhoneSnapshot) {
            let blocked = snapshot.phones.count { snapshot.repairNotices[$0] != nil }
            self.init(usable: snapshot.phones.count - blocked, needNewPairing: blocked + snapshot.phonesRequiringNewPairing.count)
        }

        init(usable: Int, needNewPairing: Int) {
            self.usable = usable
            self.needNewPairing = needNewPairing
        }
    }

    /// A nil `service` or `configured` means that the app did not read it yet.
    public init(service: MacSetupServiceState?, operation: MacSetupServiceOperation?, notice: MacSetupServiceNotice?,
         configured: Bool?, destination: RequestDestination?, phones: Phones?, phonesUnavailable: Bool) {
        // A running approval service is the result that counts. The setup service is only the way to get there.
        if let destination {
            if let phones {
                if phones.usable > 0 { self = destination == .localMac ? .readyOnThisMac : .ready(phones: phones.usable) }
                else { self = phones.needNewPairing > 0 ? .needsNewPairing : .noPhone }
            } else { self = phonesUnavailable ? .phonesUnavailable : .checkingPhones }
            return
        }
        guard let service, let configured else { self = .checking; return }
        if operation == .registering { self = .settingUp; return }
        self = switch service {
        case .requiresInstallation: .needsInstallation
        case .notFound: .needsReinstallation
        case .notRegistered: notice == .registrationFailed ? .setupFailed : .needsSetup
        case .requiresApproval: .needsSystemApproval
        case .enabled: configured ? .notRunning : .needsSetup
        case .unavailable: .setupUnavailable
        }
    }

    public var action: Action? {
        switch self {
        case .needsSetup, .setupFailed: .setUp
        case .needsSystemApproval: .openSystemSettings
        case .setupUnavailable: .tryAgain
        case .notRunning: .checkSetup
        case .noPhone: .pairPhone
        case .needsNewPairing: .showPhones
        case .checking, .needsInstallation, .needsReinstallation, .settingUp, .checkingPhones, .phonesUnavailable,
             .ready, .readyOnThisMac: nil
        }
    }

    public var working: Bool { self == .checking || self == .settingUp || self == .checkingPhones }
}
