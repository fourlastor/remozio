import Foundation
import RemozioProtocol

/// The user and login session that the kernel reports for a process. No message supplies them.
struct LocalRequester: Equatable, Sendable {
    let userID: uid_t
    let auditSessionID: au_asid_t
}

/// A request of this login session that still waits for an answer. It never holds the command.
public struct WaitingRequest: Equatable, Identifiable, Sendable {
    public let id: Data
    /// A hint from the path of a parent process, not a verified name.
    public let program: String?
    public let ageMilliseconds: UInt64
    public init(id: Data, program: String?, ageMilliseconds: UInt64) {
        self.id = id; self.program = program; self.ageMilliseconds = ageMilliseconds
    }
}

public struct WaitingRequests: Equatable, Sendable {
    public static let maximumShown = 20
    public static let maximumProgramBytes = 64
    public static let none = WaitingRequests(shown: [], notShown: 0)
    /// The oldest request comes first.
    public let shown: [WaitingRequest]
    public let notShown: UInt64
    public init(shown: [WaitingRequest], notShown: UInt64) { self.shown = shown; self.notShown = notShown }
}

public enum WaitingRequestCancellation: UInt64, Sendable {
    /// Nothing started.
    case cancelled = 0
    /// An approval came first. The command may be running, or it may have run.
    case approved = 1
    /// The request had already ended without an approval, or this login session has no such request.
    case ended = 2
}

/// The name that the phone shows for the same request (`ApprovalRequester.kt`): the nearest app, or else the nearest program.
enum RequestingProgram {
    static func name(_ ancestry: CapturedAncestry) -> String? {
        // The nearest parent comes first.
        let paths = ancestry.entries.compactMap { $0.executablePath.flatMap { String(data: $0, encoding: .utf8) } }.filter { !$0.isEmpty }
        let path: Substring?
        if let app = paths.lazy.compactMap({ path in path.range(of: ".app/").map { path[..<$0.lowerBound] } }).first { path = app }
        else { path = paths.first?[...] }
        guard let last = path?.split(separator: "/", omittingEmptySubsequences: false).last,
              last.contains(where: { !$0.isWhitespace }) else { return nil }
        return shortened(last.unicodeScalars.map(visible))
    }

    /// Hidden characters can make one name look like another, so they stay visible as escapes.
    private static func visible(_ scalar: Unicode.Scalar) -> String {
        switch scalar {
        case " ": return " "
        case "\"", "\\": return "\\\(scalar)"
        case "\n": return "\\n"
        case "\r": return "\\r"
        case "\t": return "\\t"
        default: break
        }
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .spaceSeparator, .unassigned:
            return "\\u{\(String(scalar.value, radix: 16))}"
        default: return String(scalar)
        }
    }

    private static func shortened(_ parts: [String]) -> String {
        let whole = parts.joined()
        guard whole.utf8.count > WaitingRequests.maximumProgramBytes else { return whole }
        var result = ""
        for part in parts {
            guard result.utf8.count + part.utf8.count + "…".utf8.count <= WaitingRequests.maximumProgramBytes else { break }
            result += part
        }
        return result + "…"
    }
}
