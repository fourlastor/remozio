import Foundation
import Observation
import ServiceManagement

public enum MacServiceExit: Equatable, Sendable {
    case code(UInt64)
    case signal(UInt64)
}

/// Why commands cannot be approved now, although setup is complete.
public enum MacServiceProblem: Equatable, Sendable {
    /// Another job uses the name of a Remozio service. Remozio never replaces it.
    case conflicting
    /// The user turned the services off in System Settings.
    case turnedOff
    /// macOS does not hold a service. This is the only problem that a start can fix.
    case notLoaded(startFailed: Bool)
    /// macOS starts a service again and again, and it ends each time.
    case keepsStopping(MacServiceExit?)
    case notAnswering
    case starting

    fileprivate var urgency: Int {
        switch self {
        case .conflicting: 5
        case .turnedOff: 4
        case .notLoaded: 3
        case .keepsStopping: 2
        case .notAnswering: 1
        case .starting: 0
        }
    }
}

protocol MacServiceDriver: Sendable {
    func services() async throws -> [SetupServiceStatus.Observation]?
    func turnedOff(_ service: SetupServiceStatus.Service) async -> Bool
    /// Asks for an administrator, then loads only the services that are missing.
    func start() async throws
}

private struct NativeMacServiceDriver: MacServiceDriver {
    func services() async throws -> [SetupServiceStatus.Observation]? {
        try await MacAccountSetupConnection.openRecoveryClient(lane: .status).readServiceStatus()
    }
    func turnedOff(_ service: SetupServiceStatus.Service) async -> Bool {
        let configuration = "/Library/Application Support/Remozio/presence-client-\(getuid()).cbor"
        guard let account = try? AuthorityPresenceClientConfiguration.load(path: configuration).accountID,
              let path = try? InstalledAccountJobManifest.path(accountID: account, role: service.role) else { return false }
        return SMAppService.statusForLegacyPlist(at: URL(fileURLWithPath: path)) == .requiresApproval
    }
    func start() async throws {
        let setup = NativeMacAccountSetupDriver()
        guard let progress = try await setup.activationProgress(), progress.jobsRegistered else {
            throw AdministrativeSetupError.staleProgress
        }
        try await setup.activateRuntime(progress).validateCompletion(of: progress)
    }
}

/// Finds out why the services do not work. Only `start()` changes something, and only after an administrator allows it.
@MainActor @Observable
public final class MacServiceControls {
    /// A service that needs less time than this to answer is not reported as broken.
    static let startLimit = Duration.seconds(60)
    /// The window reads at least every 30 seconds while it is active. After a longer gap, nobody saw what happened.
    private static let longestGap = Duration.seconds(45)

    public private(set) var problem: MacServiceProblem?
    @ObservationIgnored private let driver: any MacServiceDriver
    @ObservationIgnored private let now: () -> ContinuousClock.Instant
    /// When each service was first seen in a state that a start also passes through.
    @ObservationIgnored private var unsettled: [SetupServiceStatus.Service: ContinuousClock.Instant] = [:]
    @ObservationIgnored private var lastReading: ContinuousClock.Instant?
    @ObservationIgnored private var startFailed = false
    /// After a start, a transport that is not up yet counts, although the authority already answers.
    @ObservationIgnored private var confirmingStart = false
    @ObservationIgnored private var startRequested = false
    @ObservationIgnored private var refreshing: Task<Void, Never>?

    public convenience init() { self.init(driver: NativeMacServiceDriver()) }
    init(driver: any MacServiceDriver, now: @escaping () -> ContinuousClock.Instant = { .now }) {
        self.driver = driver
        self.now = now
    }

    /// `authorityAnswers` is the proof that launchd cannot give.
    /// A reading waits for the one before it. A cancelled reading changes nothing.
    public func refresh(authorityAnswers: Bool) async {
        let previous = refreshing
        let reading = Task {
            await previous?.value
            await read(authorityAnswers: authorityAnswers)
        }
        refreshing = reading
        await withTaskCancellationHandler { await reading.value } onCancel: { reading.cancel() }
    }

    private func read(authorityAnswers: Bool) async {
        guard !Task.isCancelled, !startRequested else { return }
        let services: [SetupServiceStatus.Observation]
        do {
            guard let current = try await driver.services() else {
                // Setup is busy. The last answer stays, unless the authority proves it wrong.
                if authorityAnswers, !startRequested, !Task.isCancelled { problem = nil }
                return
            }
            services = current
        } catch {
            if !startRequested, !Task.isCancelled { problem = nil }
            return
        }
        guard !Task.isCancelled else { return }
        if let lastReading, lastReading.duration(to: now()) > Self.longestGap { unsettled = [:] }
        lastReading = now()
        var found: [MacServiceProblem] = []
        for service in services where service.service != .gateway {
            if let value = await problem(service, answers: service.service == .authority && authorityAnswers) { found.append(value) }
        }
        guard !startRequested, !Task.isCancelled else { return }
        if !found.contains(where: { if case .notLoaded = $0 { true } else { false } }) { startFailed = false }
        let worst = found.max { $0.urgency < $1.urgency }
        if worst == nil { confirmingStart = false }
        problem = worst == .starting && authorityAnswers && !confirmingStart ? nil : worst
    }

    public func start() async {
        guard case .notLoaded = problem, !startRequested else { return }
        let previous = problem
        startRequested = true
        problem = .starting
        defer { startRequested = false }
        do {
            try await driver.start()
            unsettled = [:]
            startFailed = false
            confirmingStart = true
        } catch SetupAdministratorAuthorizationError.cancelled {
            problem = previous
        } catch {
            // The reply can be lost after a start that worked. The next refresh corrects this.
            startFailed = true
            problem = .notLoaded(startFailed: true)
        }
    }

    private func problem(_ observation: SetupServiceStatus.Observation, answers: Bool) async -> MacServiceProblem? {
        let service = observation.service
        guard !answers else { unsettled[service] = nil; return nil }
        switch observation.state {
        case .conflicting: unsettled[service] = nil; return .conflicting
        case .notLoaded:
            unsettled[service] = nil
            return await driver.turnedOff(service) ? .turnedOff : .notLoaded(startFailed: startFailed)
        case .unknown: return nil
        case .starting: return lasts(service) ? .notAnswering : .starting
        case .stopped(let exit): return lasts(service) ? .keepsStopping(exit) : .starting
        case .running(let milliseconds, let exit):
            let young = Duration.milliseconds(Int64(clamping: milliseconds)) < Self.startLimit
            // Only the authority can prove that it answers. A transport that keeps running counts as working.
            if service != .authority, !young || exit == nil { unsettled[service] = nil; return nil }
            guard lasts(service) else { return .starting }
            if !young { return .notAnswering }
            return exit == nil ? .starting : .keepsStopping(exit)
        }
    }

    /// One reading cannot tell a service that starts from one that keeps failing. Only time can.
    private func lasts(_ service: SetupServiceStatus.Service) -> Bool {
        let first = unsettled[service] ?? now()
        unsettled[service] = first
        return first.duration(to: now()) >= Self.startLimit
    }
}
