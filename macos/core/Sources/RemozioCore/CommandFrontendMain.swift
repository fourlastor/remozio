import Darwin
import Foundation
import RemozioMach
import RemozioProtocol

public enum CommandFrontendExit {
    case status(Int32), signal(Int32)

    /// Run only in the CLI after its owners have completed cleanup.
    public func finish() -> Never {
        switch self {
        case .status(let status): exit(status)
        case .signal(let number):
            var action = sigaction(); action.__sigaction_u.__sa_handler = SIG_DFL
            sigemptyset(&action.sa_mask)
            var mask = sigset_t(); sigemptyset(&mask); sigaddset(&mask, number)
            guard number > 0, number < NSIG, sigaction(number, &action, nil) == 0,
                  pthread_sigmask(SIG_UNBLOCK, &mask, nil) == 0 else { exit(EX_OSERR) }
            raise(number)
            exit(128 + number)
        }
    }
}

private enum CommandFrontendLocalError: Error { case signal(Int32), noCallingTerminal }

/// Entry point for the bundled CLI. It never executes the requested command locally.
public enum CommandFrontendMain {
    public static let configurationPath = "/Library/Application Support/Remozio/frontend.cbor"
    private static let usage = "Usage: remozio run|sudo [options] -- executable [arguments...]"

    static let controlRetryMilliseconds: UInt32 = 50
    static let foregroundRetryMilliseconds: UInt32 = 250

    /// Borrows the actual process argv.
    public static func run(count: Int32, vector: UnsafePointer<UnsafeMutablePointer<CChar>?>) -> CommandFrontendExit {
        guard remozio_frontend_fill_closed_streams() == 0 else { return .status(EX_OSERR) }
        do {
            let ceiling = try CBORLimits(maxBytes: Int(UInt32.max) - 1024, maxDepth: 64, maxItems: Int(Int32.max))
            let arguments = try CommandFrontendInvocation.copyArguments(count: count, vector: vector, limits: ceiling)
            if arguments.count == 2, arguments[1] == Data("--help".utf8) {
                log(usage); return .status(EX_OK)
            }
            // Validate syntax before reading setup or touching any stream. Actual defaults are applied below.
            _ = try CommandFrontendInvocation(arguments: arguments, defaultIOMode: .pty, limits: ceiling)
            let selected = try CommandFrontendConfigurationSelection.load(ownerUID: getuid())
            let configuration = selected.configuration
            let invocation = try CommandFrontendInvocation(arguments: arguments, defaultIOMode: automaticIOMode(),
                limits: configuration.submissionLimits)
            return try execute(invocation, configuration: configuration, configurationPath: selected.path)
        } catch CommandFrontendLocalError.signal(let number) { return .signal(number) }
        catch let error as CommandFrontendInvocationError {
            if error == .oversized { log("The command exceeds the configured submission size."); return .status(EX_DATAERR) }
            if error == .executableNotFound { log("Executable not found in the supplied PATH."); return .status(127) }
            log(usage); return .status(EX_USAGE)
        } catch CommandFrontendLocalError.noCallingTerminal {
            log("--pty needs a terminal, and this command has none. Use --pipes instead."); return .status(EX_CONFIG)
        } catch let error as CommandCallerReadinessError {
            return readinessExit(error, report: log)
        } catch is CommandFrontendConfigurationError {
            log("Protected Remozio installation metadata is unavailable or invalid."); return .status(EX_CONFIG)
        } catch {
            log("The request connection failed. Its execution outcome may be unknown. The command was not retried.")
            return .status(EX_PROTOCOL)
        }
    }

    /// `--pty` and `--pipes` win over this choice. It happens once, before the request is sent.
    private static func automaticIOMode() -> CommandIOMode {
        remozio_frontend_uses_calling_terminal(STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO) ? .pty : .pipes
    }

    private static func execute(_ invocation: CommandFrontendInvocation, configuration: CommandFrontendConfiguration,
                                configurationPath: String) throws -> CommandFrontendExit {
        var cleanupFailed = false
        let report: (Int32) -> Void = { _ in
            cleanupFailed = true; log("Command caller cleanup failed. Terminal settings may require recovery.")
        }
        let runtime = CommandFrontendRuntime(reportCleanupFailure: report)
        defer { do { try runtime.close() } catch { report(EIO) } }
        try runtime.checkReady()
        let terminalDescriptor = Darwin.open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY)
        guard terminalDescriptor >= 0 || [ENXIO, ENODEV, ENOENT, ENOTTY].contains(errno) else {
            throw CommandFrontendTerminalError.native(errno)
        }
        defer { if terminalDescriptor >= 0 { _ = Darwin.close(terminalDescriptor) } }
        let terminal: CommandFrontendTerminal?
        if invocation.ioMode == .pty {
            guard terminalDescriptor >= 0 else { throw CommandFrontendLocalError.noCallingTerminal }
            terminal = try CommandFrontendTerminal(descriptor: terminalDescriptor, reportRestorationFailure: report)
        } else { terminal = nil }
        defer { do { try terminal?.close() } catch { report(EIO) } }
        let directory = try CommandFrontendInvocation.currentDirectory()
        let path = getenv("PATH").map { Data(bytes: $0, count: strlen($0)) } ?? Data()
        let template = try invocation.submission(directory: directory, executablePath: invocation.executablePath(directory: directory, searchPath: path),
            binding: .init(id: Data(repeating: 0, count: 16), nonce: Data(repeating: 0, count: 32),
                           callerBinding: Data(repeating: 0, count: 16)), schemaVersion: 1, limits: configuration.submissionLimits)
        let endpoint = try CommandFrontendEndpoint(serviceName: configuration.serviceName)
        defer { endpoint.close() }
        let response = try CommandCallerReadiness.submitMappedIO(template, inputDescriptor: STDIN_FILENO,
            outputDescriptor: STDOUT_FILENO, errorDescriptor: STDERR_FILENO,
            controlTerminalDescriptor: invocation.submissionControlTerminal(terminalDescriptor),
            authorityPort: endpoint.lookup, authorityPolicy: configuration.authorityPolicy,
            macID: configuration.macID, accountID: configuration.accountID, submissionLimits: configuration.submissionLimits,
            configuration: configuration.readiness, checkCancellation: {
                let signals = try runtime.takeSignals()
                if let number = terminatingSignal(signals) { throw CommandFrontendLocalError.signal(number) }
                if signals.contains(.suspend) {
                    try terminal?.restore()
                    try runtime.suspend(waitMilliseconds: foregroundRetryMilliseconds)
                }
            }, onStatus: { log(readinessStatusMessage($0)) },
            refreshAuthorityPolicy: { try configuration.reloadAuthorityPolicy(path: configurationPath) }, currentJobQueries: true)
        switch response {
        case .result(let result): return admissionExit(result.outcome, report: log)
        case .admitted(let session):
            defer { session.close() }
            let relay = try terminal.map { try CommandFrontendRelay(session: session, terminal: $0) }
                ?? CommandFrontendRelay(pipeSession: session)
            defer { do { try relay.close() } catch { report(EIO) } }
            try runtime.attach(session: session, terminal: terminal)
            let outcome = try runLoop(relay: relay, runtime: runtime, disconnect: invocation.disconnectBehavior,
                controlTimeoutMilliseconds: configuration.readiness.controlTimeoutMilliseconds)
            // Restore while returning signal routes are still installed, before publishing the native result.
            try relay.close(); try runtime.close()
            return cleanupFailed ? .status(EX_OSERR) : outcome
        }
    }

    static func runLoop(relay: CommandFrontendRelay, runtime: CommandFrontendRuntime, disconnect: StartedCommandDisconnect,
                        controlTimeoutMilliseconds: UInt32, report: (String) -> Void = log) throws -> CommandFrontendExit {
        do {
            return try driveLoop(relay: relay, runtime: runtime, disconnect: disconnect,
                controlTimeoutMilliseconds: controlTimeoutMilliseconds, report: report)
        }
        catch {
            let original = error
            do { try restoreAfterFailure(relay: relay, runtime: runtime) }
            catch { log("Command caller cleanup failed. Terminal settings may require recovery.") }
            throw original
        }
    }

    private static func restoreAfterFailure(relay: CommandFrontendRelay, runtime: CommandFrontendRuntime) throws {
        while true {
            do { try relay.close(); return }
            catch CommandFrontendTerminalError.native(let number) where number == EINTR || number == EAGAIN {
                // Preserve the original error and saved settings. Cleanup does not resume command controls.
                _ = try runtime.takeSignals()
                try runtime.wait(milliseconds: Int64(foregroundRetryMilliseconds))
            }
        }
    }

    private static func driveLoop(relay: CommandFrontendRelay, runtime: CommandFrontendRuntime, disconnect: StartedCommandDisconnect,
                                  controlTimeoutMilliseconds: UInt32, report: (String) -> Void) throws -> CommandFrontendExit {
        var pending: CommandFrontendSignals = []
        let clock = try AuthorityClock()
        // The CLI cannot read the protected lifetime. Every installation uses this default.
        var text = CommandRouteText(lifetimeMilliseconds: AuthorityCommandStartupConfiguration.defaultApprovalLifetimeMilliseconds)
        let firstRouteDeadline = try clock.now().milliseconds
            + CommandRouteText.firstRouteMilliseconds
        if !relay.supportsRequestRoute, let line = text.withoutRoute() { report(line) }
        var candidateRevision: UInt64?, mirroredRevision: UInt64 = 0
        var query: (ticket: UInt64, deadline: UInt64)?
        var confirmation: (revision: UInt64, ticket: UInt64, deadline: UInt64)?
        var retryAfter: UInt64 = 0
        while true {
            let signals = try runtime.takeSignals()
            pending.formUnion(signals)
            if !signals.isEmpty { relay.invalidateCurrentJobQuery(); confirmation = nil }
            if relay.terminalResult != nil {
                // Keep the verified native result while cleanup retries. Closed channels accept no further controls.
                pending = []
                candidateRevision = nil; query = nil; confirmation = nil
            } else {
                if signals.contains(.continued) {
                    pending.remove(.suspend); candidateRevision = nil; relay.resume()
                }
                if signals.contains(.suspend) || terminatingSignal(signals) != nil { candidateRevision = nil }
                if signals.contains(.suspend) { pending.remove(.continued) }
                if !relay.acceptsControls, let number = terminatingSignal(pending) {
                    throw CommandFrontendLocalError.signal(number)
                }
                if relay.acceptsControls {
                    // A closed terminal ends only the command line. Root then treats it as any other lost caller.
                    // A stop that the user already asked for goes first.
                    if disconnect == .continueRunning, pending.contains(.hangup),
                       pending.isDisjoint(with: [.interrupt, .terminate, .quit]) {
                        throw CommandFrontendLocalError.signal(SIGHUP)
                    }
                    for (flag, number): (CommandFrontendSignals, Int32) in [(.interrupt, SIGINT), (.terminate, SIGTERM),
                        (.hangup, SIGHUP), (.quit, SIGQUIT), (.brokenPipe, SIGPIPE), (.continued, SIGCONT)] {
                        if flag == .hangup && disconnect == .continueRunning { continue }
                        if pending.contains(flag), try relay.forwardSignal(UInt32(number)) { pending.remove(flag) }
                    }
                }
                if pending.contains(.suspend) {
                    do { try relay.prepareForSuspension() }
                    catch CommandFrontendTerminalError.native(let number) where number == EINTR || number == EAGAIN {
                        // Retry restoration before stopping, without closing the admitted channel or activating over raw settings.
                        try runtime.wait(milliseconds: Int64(foregroundRetryMilliseconds))
                        continue
                    }
                    if try !relay.acceptsControls || relay.forwardSignal(UInt32(SIGTSTP)) {
                        pending.remove(.suspend)
                        try runtime.suspend(waitMilliseconds: foregroundRetryMilliseconds)
                        relay.resume()
                    }
                }
            }
            if let value = confirmation {
                let now = try clock.now().milliseconds, ticket = try runtime.jobTicket()
                if now >= value.deadline || ticket != value.ticket {
                    confirmation = nil; relay.resume()
                } else {
                    do {
                        if try relay.prepareForConfirmedSuspension() {
                            let queued = try runtime.suspendConfirmed(ticket: value.ticket, deadlineMilliseconds: value.deadline,
                                waitMilliseconds: foregroundRetryMilliseconds)
                            if queued { mirroredRevision = value.revision; candidateRevision = nil }
                            relay.resume()
                        }
                        confirmation = nil
                        retryAfter = try clock.now().milliseconds + UInt64(foregroundRetryMilliseconds)
                    } catch CommandFrontendTerminalError.native(let number) where number == EINTR || number == EAGAIN {
                        try runtime.wait(milliseconds: Int64(foregroundRetryMilliseconds))
                        continue
                    }
                }
            }
            if candidateRevision != nil, confirmation == nil, query == nil, relay.supportsCurrentJobQueries,
               relay.acceptsControls, try clock.now().milliseconds >= retryAfter {
                let ticket = try runtime.jobTicket(), started = try clock.now().milliseconds
                if try relay.requestCurrentJob(timeoutMilliseconds: controlTimeoutMilliseconds) {
                    query = (ticket, started + UInt64(controlTimeoutMilliseconds))
                } else { retryAfter = started + UInt64(controlRetryMilliseconds) }
            }
            switch try relay.advance(timeoutMilliseconds: controlTimeoutMilliseconds, nonblocking: true) {
            case .terminal(let result): return terminalExit(result)
            case .progress, .interrupted: continue
            case .route(let route):
                if let line = text.update(route) { report(line) }
                continue
            case .jobState(let value):
                if relay.supportsCurrentJobQueries {
                    switch value.state {
                    case .continued: candidateRevision = nil; confirmation = nil
                    case .stopped:
                        if value.revision > mirroredRevision { candidateRevision = value.revision }
                    }
                }
                continue
            case .currentJob(let value):
                let issued = query; query = nil
                switch value.state {
                case .running: candidateRevision = nil; confirmation = nil
                case .unknown:
                    retryAfter = try clock.now().milliseconds + UInt64(foregroundRetryMilliseconds)
                case .stopped(_, let revision):
                    if let issued, revision > mirroredRevision, try clock.now().milliseconds < issued.deadline {
                        candidateRevision = revision
                        confirmation = (revision, issued.ticket, issued.deadline)
                    } else { retryAfter = try clock.now().milliseconds + UInt64(foregroundRetryMilliseconds) }
                }
                continue
            case .waiting, .foregroundRequired, .suspended: break
            }
            var firstRouteWait: Int64?
            if text.isWaitingForFirstRoute, !relay.acceptsControls {
                let now = try clock.now().milliseconds
                if now < firstRouteDeadline { firstRouteWait = Int64(firstRouteDeadline - now) }
                else if let line = text.withoutRoute() { report(line) }
            }
            let interests = relay.waitInterests
            let retry = interests.controlRetry || !pending.intersection([.interrupt, .terminate, .hangup, .quit, .brokenPipe, .continued, .suspend]).isEmpty
            let milliseconds: Int64
            if retry && interests.foregroundRetry { milliseconds = Int64(min(controlRetryMilliseconds, foregroundRetryMilliseconds)) }
            else if retry { milliseconds = Int64(controlRetryMilliseconds) }
            else if interests.foregroundRetry || candidateRevision != nil { milliseconds = Int64(foregroundRetryMilliseconds) }
            else { milliseconds = -1 }
            try runtime.wait(interests: interests,
                milliseconds: firstRouteWait.map { milliseconds < 0 ? $0 : min($0, milliseconds) } ?? milliseconds)
        }
    }
    private static func terminatingSignal(_ signals: CommandFrontendSignals) -> Int32? {
        for (flag, number): (CommandFrontendSignals, Int32) in [(.hangup, SIGHUP), (.terminate, SIGTERM),
            (.interrupt, SIGINT), (.quit, SIGQUIT), (.brokenPipe, SIGPIPE)] {
            if signals.contains(flag) { return number }
        }
        return nil
    }
    static func terminalExit(_ result: VerifiedCommandTerminalResult) -> CommandFrontendExit {
        switch result.outcome {
        case .exited(let status): return .status(Int32(status))
        case .signalled(let signal): return .signal(Int32(signal))
        case .denied: return .status(EX_NOPERM)
        case .expired, .cancelledBeforeStart, .requesterExitedBeforeStart: return .status(EX_TEMPFAIL)
        case .failedBeforeStart: return .status(EX_OSERR)
        case .unknown: return .status(EX_SOFTWARE)
        }
    }
    static func admissionExit(_ outcome: CommandAdmissionOutcome, report: (String) -> Void) -> CommandFrontendExit {
        switch outcome {
        case .uncertain: report("Admission is uncertain. The command was not retried."); return .status(EX_PROTOCOL)
        case .notAdmitted(let reason, _):
            switch reason {
            case .policyRejected: return .status(EX_NOPERM)
            case .invalidRequest: return .status(EX_DATAERR)
            case .unsupported: return .status(EX_PROTOCOL)
            case .capacityExceeded:
                report("Approval capacity reached. See Remozio diagnostics.")
                return .status(EX_TEMPFAIL)
            default: return .status(EX_TEMPFAIL)
            }
        case .admitted: return .status(EX_SOFTWARE)
        }
    }
    static func readinessStatusMessage(_ status: CommandCallerReadinessStatus) -> String {
        switch status {
        case .connecting: return "Waiting for the command authority."
        case .waiting(let reason):
            guard let busy = readinessBusyStatus(reason) else {
                return "The authority is busy. Waiting before a fresh submission."
            }
            return busy.label + ". Waiting before a fresh submission."
        }
    }

    static func readinessExit(_ error: CommandCallerReadinessError,
                              report: (String) -> Void) -> CommandFrontendExit {
        switch error {
        case .deadlineExceeded(let reason):
            if let reason, let busy = readinessBusyStatus(reason) {
                report("Last state: " + busy.label + ". The configured wait ended before admission.")
                return .status(busy.status)
            }
            report("The authority did not become ready within the configured wait.")
            return .status(EX_TEMPFAIL)
        case .invalidConfiguration:
            report("Invalid command readiness settings."); return .status(EX_CONFIG)
        case .clockMovedBackwards:
            report("The command caller clock failed."); return .status(EX_OSERR)
        }
    }

    private static func readinessBusyStatus(_ reason: CommandAdmissionRejectionReason) -> (label: String, status: Int32)? {
        switch reason {
        case .updateInstalling: return ("Update installing", 80)
        case .authorityStarting: return ("Mac authority starting", 81)
        case .updateWaiting: return ("Update waiting", 82)
        case .storageUnavailable: return ("Storage unavailable", 83)
        default: return nil
        }
    }

    private static func log(_ value: String) { write(value, to: STDERR_FILENO) }

    /// A message must not change what happens to the command. The runtime routes signals, so a write to a closed
    /// pipe would cancel the command, and a write from a background job could repeat without an end.
    static func write(_ value: String, to descriptor: Int32) {
        var state = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
        if poll(&state, 1, 0) > 0, Int32(state.revents) & (POLLHUP | POLLERR) != 0 { return }
        var blocked = sigset_t(), previous = sigset_t()
        sigemptyset(&blocked); sigaddset(&blocked, SIGTTOU)
        guard pthread_sigmask(SIG_BLOCK, &blocked, &previous) == 0 else { return }
        defer { pthread_sigmask(SIG_SETMASK, &previous, nil) }
        let bytes = Data((value + "\n").utf8)
        bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let count = Darwin.write(descriptor, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if count > 0 { offset += count }
                else if count < 0, errno == EINTR { continue }
                else { break }
            }
        }
    }
}
