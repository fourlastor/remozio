import Darwin
import Foundation
import RemozioProtocol

/// Reports what launchd holds for one account's registered services. It grants no authority to start or stop them.
enum SetupServiceStatus {
    enum Service: UInt64, CaseIterable, Sendable {
        case authority = 1, transport, gateway

        var role: AuthorityCodeRole {
            switch self {
            case .authority: .authority
            case .transport: .transport
            case .gateway: .notificationGateway
            }
        }
    }

    typealias Exit = MacServiceExit

    enum State: Equatable, Sendable {
        case notLoaded
        /// Loaded, with no process yet and no earlier exit.
        case starting
        /// A process exists. This does not prove that the service answers.
        case running(milliseconds: UInt64, lastExit: Exit?)
        /// Loaded, but its process has ended. launchd does not always report how.
        case stopped(lastExit: Exit?)
        /// The label is loaded with a program, account or settings that differ from the registered job.
        case conflicting
        /// launchd or the process could not be read, for example because the process ended during the read.
        case unknown
    }

    struct Observation: Equatable, Sendable {
        let service: Service
        let state: State
    }

    /// Asks launchd once and never changes the job. Only root can read the system jobs' full records.
    static func inspect(_ job: InstalledAccountJobManifest) throws -> State {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        // Three services must fit in one status reply, so each read gets less time than a setup step.
        let result = try BoundedNativeCommand.run(executable: "/bin/launchctl",
            arguments: ["print", "system/" + job.declaration.label], timeoutMilliseconds: 5_000)
        return try classify(result, job: job, processAge: processAge)
    }

    static func classify(_ result: BoundedNativeCommand.Result, job: InstalledAccountJobManifest,
        processAge: (pid_t) throws -> UInt64) throws -> State {
        switch try RuntimeJobStopSession.classify(result, job: job) {
        case .absent: return .notLoaded
        case .conflicting: return .conflicting
        case .matching(let processID?):
            return .running(milliseconds: try processAge(processID), lastExit: lastExit(result.output).exit)
        case .matching(nil):
            let last = lastExit(result.output)
            return last.neverExited ? .starting : .stopped(lastExit: last.exit)
        }
    }

    /// Reads launchd's top-level exit fields, such as `78`, `78: EX_CONFIG` or `Killed: 9`. Other text stays unknown.
    private static func lastExit(_ output: Data) -> (exit: Exit?, neverExited: Bool) {
        let lines = String(decoding: output, as: UTF8.self).split(separator: "\n")
        func value(_ key: String) -> Substring? {
            let prefix = "\t" + key + " = "
            return lines.first { $0.hasPrefix(prefix) }?.dropFirst(prefix.count)
        }
        if let signal = value("last terminating signal")?.split(separator: " ").last.flatMap({ UInt64($0) }) {
            return (.signal(signal), false)
        }
        guard let code = value("last exit code") else { return (nil, false) }
        if code == "(never exited)" { return (nil, true) }
        return (code.split(separator: ":").first.flatMap { UInt64($0) }.map(Exit.code), false)
    }

    static func processAge(_ processID: pid_t) throws -> UInt64 {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(processID, PROC_PIDTBSDINFO, 0, &info, size) == size else { throw RuntimeActivationError.unavailable }
        let started = Double(info.pbi_start_tvsec) + Double(info.pbi_start_tvusec) / 1_000_000
        return UInt64(max(0, Date().timeIntervalSince1970 - started) * 1000)
    }
}

/// Uses the status-only selector, with its own signed format declaration.
enum SetupServiceStatusWire {
    static let formatName = "setup.service-status"
    static let version: UInt64 = 1
    private static let requestName = formatName + ".request"
    private static let replyName = formatName + ".reply"
    private static let invalid = AdministrativeSetupChannelError.invalidMessage
    private static let limits = try! CBORLimits(maxBytes: 1024, maxDepth: 3, maxItems: 48)

    static func supports(_ release: SignedReleaseEvidence) -> Bool {
        [AuthorityCodeRole.app, .setupController].allSatisfy { role in
            release.manifest.components.first { $0.role == role }?.formats.contains {
                $0.name == formatName && $0.readers.contains(version) && $0.writers.contains(version)
            } == true
        }
    }

    struct Request {
        let requestID: Data
        init(requestID: Data) throws {
            guard requestID.count == 16 else { throw invalid }
            self.requestID = requestID
        }
        var bytes: Data { get throws {
            try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text(requestName), 2: .bytes(requestID)]), limits: limits)
        } }
        static func decode(_ bytes: Data) throws -> Self {
            guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
                  case .bytes(let id) = fields[2] else { throw invalid }
            let request = try Self(requestID: id)
            guard try request.bytes == bytes else { throw invalid }
            return request
        }
    }

    static func reply(_ request: Request, _ services: [SetupServiceStatus.Observation]?) throws -> Data {
        let value: CBORValue = services.map { .array($0.map(encode)) } ?? .null
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text(replyName),
            2: .bytes(request.requestID), 3: value]), limits: limits)
    }

    static func decodeReply(_ bytes: Data, matching request: Request) throws -> [SetupServiceStatus.Observation]? {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits) else { throw invalid }
        var services: [SetupServiceStatus.Observation]?
        if case .array(let values) = fields[3] {
            services = try values.map(decode)
            // The fixed order also refuses a service that appears twice.
            let order = services?.map(\.service.rawValue) ?? []
            guard zip(order, order.dropFirst()).allSatisfy({ $0 < $1 }) else { throw invalid }
        }
        // Encoding again refuses another request, version or name, and values that a state does not use.
        guard try reply(request, services) == bytes else { throw invalid }
        return services
    }

    /// `[service, state, running milliseconds, exit kind, exit value]`, with zero for what a state does not use.
    private static func encode(_ value: SetupServiceStatus.Observation) -> CBORValue {
        func fields(_ state: UInt64, milliseconds: UInt64 = 0, _ exit: SetupServiceStatus.Exit? = nil) -> CBORValue {
            let last: (UInt64, UInt64) = switch exit {
            case nil: (0, 0)
            case .code(let code): (1, code)
            case .signal(let signal): (2, signal)
            }
            return .array([value.service.rawValue, state, milliseconds, last.0, last.1].map { .unsigned($0) })
        }
        return switch value.state {
        case .notLoaded: fields(1)
        case .starting: fields(2)
        case .running(let milliseconds, let exit): fields(3, milliseconds: milliseconds, exit)
        case .stopped(let exit): fields(4, exit)
        case .conflicting: fields(5)
        case .unknown: fields(6)
        }
    }

    private static func decode(_ value: CBORValue) throws -> SetupServiceStatus.Observation {
        guard case .array(let items) = value, items.count == 5 else { throw invalid }
        let numbers = try items.map { item -> UInt64 in
            guard case .unsigned(let number) = item else { throw invalid }
            return number
        }
        guard let service = SetupServiceStatus.Service(rawValue: numbers[0]) else { throw invalid }
        let exit: SetupServiceStatus.Exit?
        switch numbers[3] {
        case 0: exit = nil
        case 1: exit = .code(numbers[4])
        case 2: exit = .signal(numbers[4])
        default: throw invalid
        }
        let state: SetupServiceStatus.State
        switch numbers[1] {
        case 1: state = .notLoaded
        case 2: state = .starting
        case 3: state = .running(milliseconds: numbers[2], lastExit: exit)
        case 4: state = .stopped(lastExit: exit)
        case 5: state = .conflicting
        case 6: state = .unknown
        default: throw invalid
        }
        return .init(service: service, state: state)
    }
}
