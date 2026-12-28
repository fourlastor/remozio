/// The state of the main window, and the one action that moves the user on.
public enum MainWindowState: Equatable, Sendable {
    case checking
    case needsInstallation, needsReinstallation
    case needsSetup, settingUp, setupFailed, setupUnfinished, needsSystemApproval, setupUnavailable
    case notRunning, services(MacServiceProblem)
    case checkingPhones, phonesUnavailable, noPhone, needsNewPairing
    /// `name` is the name of the only phone, when it has one.
    case ready(phones: Int, name: String? = nil), readyOnThisMac

    public enum Action: Equatable, Sendable { case setUp, finishSetup, openSystemSettings, tryAgain, checkSetup, startServices, pairPhone, showPhones }

    /// What the app knows about the paired phones. `usable` leaves out phones that must be paired again.
    public struct Phones: Equatable, Sendable {
        let usable: Int
        let needNewPairing: Int
        let name: String?

        public init(_ snapshot: PairedPhoneSnapshot) {
            let usable = snapshot.phones.filter { snapshot.repairNotices[$0] == nil }
            self.init(usable: usable.count,
                needNewPairing: snapshot.phones.count - usable.count + snapshot.phonesRequiringNewPairing.count,
                name: usable.count == 1 ? snapshot.phoneNames[usable[0].phoneID] : nil)
        }

        init(usable: Int, needNewPairing: Int, name: String? = nil) {
            self.usable = usable
            self.needNewPairing = needNewPairing
            self.name = name
        }
    }

    /// A nil `service` or `configured` means that the app did not read it yet.
    public init(service: MacSetupServiceState?, operation: MacSetupServiceOperation?, notice: MacSetupServiceNotice?,
         configured: Bool?, unfinishedSetup: Bool = false, problem: MacServiceProblem? = nil, destination: RequestDestination?, phones: Phones?, phonesUnavailable: Bool) {
        // A running approval service is the result that counts. The setup service is only the way to get there.
        if let destination {
            // The approval service can answer while the service that reaches the phones is down.
            if let problem { self = .services(problem) }
            else if let phones {
                if phones.usable > 0 { self = destination == .localMac ? .readyOnThisMac : .ready(phones: phones.usable, name: phones.name) }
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
        case .enabled where unfinishedSetup: .setupUnfinished
        case .enabled: !configured ? .needsSetup : problem.map { .services($0) } ?? .notRunning
        case .unavailable: .setupUnavailable
        }
    }

    public var action: Action? {
        switch self {
        case .needsSetup, .setupFailed: .setUp
        case .setupUnfinished: .finishSetup
        case .needsSystemApproval: .openSystemSettings
        case .setupUnavailable: .tryAgain
        case .services(.notLoaded): .startServices
        case .services(.turnedOff): .openSystemSettings
        case .notRunning, .services(.keepsStopping), .services(.notAnswering): .checkSetup
        case .noPhone: .pairPhone
        case .needsNewPairing: .showPhones
        case .checking, .needsInstallation, .needsReinstallation, .settingUp, .checkingPhones, .phonesUnavailable,
             .services(.starting), .services(.conflicting),
             .ready, .readyOnThisMac: nil
        }
    }

    public var working: Bool { self == .checking || self == .settingUp || self == .checkingPhones || self == .services(.starting) }
}
