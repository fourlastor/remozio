import Foundation
import RemozioProtocol

/// The owner's Cloudflare Access service token for one relay. Every request to that relay carries it, also the
/// connections of phones. It is a password: descriptions, dumps and errors never show its two values.
public struct PushRelayAccessToken: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    static let maximumBytes = 256
    let clientID: String
    let clientSecret: String

    /// Refuses everything that is not one visible ASCII word, so a value can never end or add a header line.
    public init(clientID: String, clientSecret: String) throws {
        let values = [clientID, clientSecret].map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard values.allSatisfy({ (1...Self.maximumBytes).contains($0.utf8.count) && $0.utf8.allSatisfy { (0x21...0x7e).contains($0) } }) else {
            throw PushRelayError.invalidField
        }
        self.clientID = values[0]; self.clientSecret = values[1]
    }

    public var description: String { "PushRelayAccessToken(redacted)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: []) }

    private var fields: [(name: String, value: String)] {
        [("CF-Access-Client-Id", clientID), ("CF-Access-Client-Secret", clientSecret)]
    }
    func apply(to request: inout URLRequest) {
        for field in fields { request.setValue(field.value, forHTTPHeaderField: field.name) }
    }
    /// The same headers for a phone, which reaches the same relay.
    func headers() throws -> [PhoneRelayHeader] { try fields.map { try .init(name: $0.name, value: $0.value) } }

    /// Both values or none, as Root sends them to Transport.
    static func decode(_ clientID: CBORValue?, _ clientSecret: CBORValue?) throws -> PushRelayAccessToken? {
        switch (clientID, clientSecret) {
        case (nil, nil): return nil
        case (.text(let id)?, .text(let secret)?): return try .init(clientID: id, clientSecret: secret)
        default: throw PushRelayError.invalidReply
        }
    }
}
