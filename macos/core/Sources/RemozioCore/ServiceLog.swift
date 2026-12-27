import Foundation
import OSLog

/// Messages of the background services. launchd discards their standard error, so the system log is the only place that keeps them.
/// Pass fixed text and numbers only. Paths, addresses, identifiers and request content must never reach a message.
public struct ServiceLog: Sendable {
    public enum Service: String, CaseIterable, Sendable { case authority, gateway, setup, transport }
    static let subsystem = "dev.sebastiano.remozio"

    private let logger: Logger
    public init(_ service: Service) { logger = Logger(subsystem: Self.subsystem, category: "service-" + service.rawValue) }

    public func notice(_ message: String) {
        logger.notice("\(message, privacy: .public)")
        writeStandardError(message)
    }
    public func failure(_ message: String) {
        logger.error("\(message, privacy: .public)")
        writeStandardError(message)
    }
    /// The exit code lets a reader match the line with the last exit code that launchd shows.
    public func exit(_ message: String, code: Int32) -> Never {
        logger.error("\(message, privacy: .public) exit_code=\(code, privacy: .public)")
        writeStandardError(message)
        Darwin.exit(code)
    }
    private func writeStandardError(_ message: String) { FileHandle.standardError.write(Data((message + "\n").utf8)) }
}
