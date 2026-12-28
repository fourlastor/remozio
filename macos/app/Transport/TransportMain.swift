import Darwin
import Foundation
import RemozioCore

@main
struct TransportMain {
    private static let serviceLog = ServiceLog(.transport)
    static func main() async {
        guard CommandLine.arguments.count == 3, ["--configuration", "--remote-configuration", "--pairing-configuration", "--host"].contains(CommandLine.arguments[1]) else {
            fail("Usage: RemozioTransport --configuration PATH or --remote-configuration PATH or --pairing-configuration PATH or --host PATH", code: EX_USAGE)
        }
        let termination: DaemonTermination
        do { termination = try DaemonTermination() }
        catch { fail("Transport could not install its termination handler.", code: EX_OSERR) }
        if CommandLine.arguments[1] == "--host" {
            await host(path: CommandLine.arguments[2], termination: termination); return
        }
        let configuration: ApprovalTransportConfiguration
        let relayPort: UInt16?
        let pairing: TransportPairingControlConfiguration?
        do {
            try termination.checkCancellation()
            if CommandLine.arguments[1] == "--pairing-configuration" {
                let value = try TransportPairingStartupConfiguration.load(path: CommandLine.arguments[2])
                configuration = value.transport; relayPort = value.relayPort; pairing = value.control
            } else if CommandLine.arguments[1] == "--remote-configuration" {
                let value = try TransportRemoteStartupConfiguration.load(path: CommandLine.arguments[2])
                configuration = value.transport; relayPort = value.relayPort; pairing = nil
            } else {
                configuration = try ApprovalTransportConfiguration.load(path: CommandLine.arguments[2]); relayPort = nil; pairing = nil
            }
        }
        catch is CancellationError { exit(EX_OK) }
        catch { fail("Transport startup requires protected configuration and the configured service account.", code: EX_CONFIG) }
        do {
            try await termination.run {
                try await run(configuration, relayPort: relayPort, pairing: pairing, termination: termination)
            }
        } catch is CancellationError {
            exit(EX_OK)
        } catch ApprovalTransportStartupError.invalidIdentity {
            fail("Transport identity does not match its configured custody and installation pin.", code: EX_CONFIG)
        } catch {
            fail("Transport is unavailable (\(cause(error))). Restart requires fresh configuration and authority authentication.", code: EX_TEMPFAIL)
        }
    }

    private enum HostFailure: Error { case configuration }

    private static func host(path: String, termination: DaemonTermination) async {
        do {
            try await termination.run {
                let selected: TransportHost?
                do {
                    selected = try await .openForStartup(path: path, reportDirect: report, reportRelay: reportRelay, reportForwarding: reportForwarding)
                } catch is CancellationError { throw CancellationError() }
                catch { throw HostFailure.configuration }
                guard let host = selected else { return }
                do {
                    try await host.start()
                    while !host.shouldRetire {
                        try termination.checkCancellation()
                        try await host.poll()
                        try await Task.sleep(for: .milliseconds(250))
                    }
                } catch {
                    try await host.close()
                    throw error
                }
                try await host.close()
            }
        } catch is CancellationError {} catch HostFailure.configuration {
            fail("Transport requires protected configuration, the dedicated account and the signed release.", code: EX_CONFIG)
        } catch {
            fail("Transport is unavailable (\(cause(error))). Restart requires fresh protected configuration and authority authentication.", code: EX_TEMPFAIL)
        }
        exit(EX_OK)
    }

    private static func run(_ configuration: ApprovalTransportConfiguration, relayPort: UInt16?, pairing: TransportPairingControlConfiguration?, termination: DaemonTermination) async throws {
        try termination.checkCancellation()
        let relay = try relayPort.map { port in
            try ApprovalRelayCoordinator(listenPort: port, maximumConnections: configuration.maximumConnections,
                timeoutMilliseconds: configuration.timeoutMilliseconds, report: reportRelay)
        }
        let identity = try ApprovalTransportIdentity.load(configuration: configuration)
        let pairingListener = try pairing.map {
            try TransportPairingXPCListener(configuration: $0, identity: identity, installedAuthority: configuration)
        }
        let phoneRelayPort = PhoneRelayPort()
        let service = try DirectApprovalTransportService(macID: configuration.macID, accountID: configuration.accountID,
            identity: identity, authorityServiceName: configuration.authorityServiceName, authorityPolicy: configuration.authorityPolicy,
            maximumConnections: configuration.maximumConnections, timeoutMilliseconds: configuration.timeoutMilliseconds,
            refreshMilliseconds: configuration.refreshMilliseconds, requestDeliveryTimeoutMilliseconds: configuration.timeoutMilliseconds,
            requestRefreshMilliseconds: configuration.refreshMilliseconds, phoneRelayPort: phoneRelayPort)
        try pairingListener?.holdReceipts(until: service)
        var pushRelay: Task<Void, Never>?
        do {
            try termination.checkCancellation()
            try await service.start()
            try termination.checkCancellation()
            try pairingListener?.start()
            try termination.checkCancellation()
            pushRelay = Task { await forwardPushRelay(configuration, phoneRelayPort: phoneRelayPort) }
            var previous: DirectHostState?
            while true {
                try termination.checkCancellation()
                let state = await service.state
                try termination.checkCancellation()
                if previous != state { report(state); previous = state }
                try await relay?.update(state)
                switch state {
                case .stopped, .authorityUnavailable, .failed: throw await service.stop
                case .noEligiblePhones, .starting, .ready: break
                }
                try await Task.sleep(for: .milliseconds(250))
            }
        } catch {
            await pairingListener?.closeAndWait()
            await relay?.close()
            pushRelay?.cancel(); await pushRelay?.value
            await service.closeAndWait()
            if Task.isCancelled { throw CancellationError() }
            throw error
        }
    }
    /// Sends the push relay requests that Root signed. It has its own Root connection, so a failure here
    /// never stops direct approvals. A Root without the relay calls stops this loop for good.
    private static func forwardPushRelay(_ configuration: ApprovalTransportConfiguration, phoneRelayPort: PhoneRelayPort) async {
        var reported = false
        while !Task.isCancelled {
            do {
                let forwarder = try PushRelayForwarder(serviceName: configuration.authorityServiceName,
                    transportUID: configuration.serviceUID, authorityPolicy: configuration.authorityPolicy, phoneRelayPort: phoneRelayPort)
                try await forwarder.run(intervalMilliseconds: 1000)
            } catch is CancellationError { return }
            catch PushRelayForwarderError.unsupportedVersion {
                log("Push relay delivery is unavailable. Direct approvals remain available."); return
            } catch PushRelayForwarderError.invalidConfiguration {
                log("Push relay delivery is unavailable. Direct approvals remain available."); return
            } catch {
                if !reported { log("Push relay delivery stopped. Retrying while direct approvals remain available.") }
                reported = true
            }
            do { try await Task.sleep(for: .seconds(5)) } catch { return }
        }
    }
    private static func reportRelay(_ status: ApprovalRelayCoordinator.Status) {
        switch status {
        case .ready: log("Local approval relay is ready.")
        case .failed: log("Local approval relay is unavailable. Retrying while direct approvals remain available.")
        default: break
        }
    }
    private static func reportForwarding(_ status: PushRelayForwardingStatus) {
        switch status {
        case .waiting(let milliseconds):
            log("Push relay delivery is unavailable. Retrying in \(milliseconds) milliseconds. Direct approvals remain available.")
        case .failed:
            log("Push relay delivery stopped. Direct approvals remain available.")
        default: break
        }
    }
    private static func report(_ state: DirectHostState) {
        switch state {
        case .noEligiblePhones: log("Transport is waiting for an eligible enrolled phone.")
        case .starting: log("Transport is starting.")
        case .ready: log("Transport is ready.")
        case .stopped, .authorityUnavailable, .failed: break
        }
    }
    /// Only fixed names reach the log. Any other error could carry a path or an address.
    private static func cause(_ error: any Error) -> String {
        switch error {
        case let stop as DirectTransportStop: "\(stop)"
        case let authority as AuthorityXPCError: "authority(\(authority))"
        case let host as DirectHostError: "\(host)"
        default: "\(type(of: error))"
        }
    }
    private static func log(_ message: String) { serviceLog.notice(message) }
    private static func fail(_ message: String, code: Int32) -> Never { serviceLog.exit(message, code: code) }
}
