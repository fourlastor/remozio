import Foundation

public enum PhoneRelayFrameError: Error { case invalidFrame }

/// A header that a request to the relay needs, for example for a service in front of the relay.
/// The value is a password: descriptions and dumps never show it.
public struct PhoneRelayHeader: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public static let maximumNameBytes = 64
    public static let maximumValueBytes = 1024
    /// These belong to the connection itself or to the relay protocol, so no message may set them.
    private static let reservedNames: Set = ["host", "connection", "upgrade", "content-length", "transfer-encoding"]
    private static let reservedPrefixes = ["sec-websocket-", "remozio-"]
    public let name: String
    public let value: String
    /// The value is visible ASCII, with spaces only inside, so it can never end or add a header line.
    public init(name: String, value: String) throws {
        let lowercase = name.lowercased(), bytes = Array(value.utf8)
        guard (1...Self.maximumNameBytes).contains(name.utf8.count),
              name.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) || $0 == 0x2d }),
              !Self.reservedNames.contains(lowercase), !Self.reservedPrefixes.contains(where: lowercase.hasPrefix),
              (1...Self.maximumValueBytes).contains(bytes.count), bytes.allSatisfy({ (0x20...0x7e).contains($0) }),
              bytes.first != 0x20, bytes.last != 0x20 else { throw PhoneRelayFrameError.invalidFrame }
        self.name = name; self.value = value
    }
    public var description: String { "PhoneRelayHeader(redacted)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: []) }
}

/// What a phone needs to reach its Mac through the relay. The headers go only to this address.
public struct PhoneRelayRoute: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public enum State: UInt64, Sendable {
        /// The relay does not accept the phone's secret yet.
        case waiting = 0
        /// The relay accepted the secret with the hash in the request.
        case ready = 1
        /// The relay has no place for another phone of this Mac.
        case full = 2
    }
    public static let maximumHeaders = 4
    /// `https://`, a lowercase host name, and the port only when it is not 443.
    public let address: String
    /// SHA-256 of the Mac's relay key.
    public let mac: Data
    /// The relay's name for this phone and enrollment.
    public let phone: Data
    public let headers: [PhoneRelayHeader]
    public let state: State
    public init(address: String, mac: Data, phone: Data, headers: [PhoneRelayHeader], state: State) throws {
        guard Self.isAddress(address), mac.count == 32, phone.count == 32, headers.count <= Self.maximumHeaders,
              Set(headers.map { $0.name.lowercased() }).count == headers.count else { throw PhoneRelayFrameError.invalidFrame }
        self.address = address; self.mac = mac; self.phone = phone; self.headers = headers; self.state = state
    }
    private static func isAddress(_ address: String) -> Bool {
        let scheme = "https://"
        guard address.utf8.count <= 264, address.hasPrefix(scheme) else { return false }
        let parts = address.dropFirst(scheme.count).split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
        let labels = parts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, labels.allSatisfy({ label in
            (1...63).contains(label.utf8.count) && label.utf8.first != 0x2d && label.utf8.last != 0x2d
                && label.utf8.allSatisfy { (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d }
        }) else { return false }
        guard parts.count == 2 else { return true }
        guard let port = UInt16(parts[1]) else { return false }
        return port != 0 && port != 443 && String(port) == parts[1]
    }
    public var description: String { "PhoneRelayRoute(redacted)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: []) }

    var value: CBORValue {
        .array([.text(address), .bytes(mac), .bytes(phone), .array(headers.map { .array([.text($0.name), .text($0.value)]) }), .unsigned(state.rawValue)])
    }
    static func decode(_ value: CBORValue) throws -> Self {
        guard case .array(let fields) = value, fields.count == 5, case .text(let address) = fields[0], case .bytes(let mac) = fields[1],
              case .bytes(let phone) = fields[2], case .array(let headers) = fields[3], case .unsigned(let tag) = fields[4],
              let state = State(rawValue: tag) else { throw PhoneRelayFrameError.invalidFrame }
        return try .init(address: address, mac: mac, phone: phone, headers: headers.map {
            guard case .array(let pair) = $0, pair.count == 2, case .text(let name) = pair[0], case .text(let value) = pair[1] else {
                throw PhoneRelayFrameError.invalidFrame
            }
            return try PhoneRelayHeader(name: name, value: value)
        }, state: state)
    }
}

public enum PhoneRelayFailure: UInt64, Sendable { case unavailable = 0, incompatible = 1 }

/// Only the dedicated mutually authenticated enrolled channel may carry these frames.
/// The phone keeps its secret. The Mac gets only the SHA-256 of it.
public enum PhoneRelayFrame: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    case allow(correlationID: Data, secretHash: Data)
    case route(correlationID: Data, route: PhoneRelayRoute)
    /// The Mac has no relay that phones can use.
    case off(correlationID: Data)
    case failure(correlationID: Data, failure: PhoneRelayFailure)
    public static let applicationProtocol = "remozio-relay/1"
    public static let maximumBytes = 8192
    private static let domain = "dev.remozio.phone.relay"
    private static var limits: CBORLimits { get throws { try .init(maxBytes: maximumBytes, maxDepth: 5, maxItems: 64) } }
    public var correlationID: Data {
        switch self { case .allow(let id, _), .route(let id, _), .off(let id), .failure(let id, _): id }
    }
    public var description: String { "PhoneRelayFrame(redacted)" }
    public var debugDescription: String { description }
    public func encode() throws -> Data {
        let kind: UInt64, payload: CBORValue
        switch self {
        case .allow(_, let hash):
            guard hash.count == 32 else { throw PhoneRelayFrameError.invalidFrame }
            kind = 0; payload = .bytes(hash)
        case .route(_, let route): kind = 1; payload = route.value
        case .off: kind = 2; payload = .null
        case .failure(_, let failure): kind = 3; payload = .unsigned(failure.rawValue)
        }
        guard correlationID.count == 16 else { throw PhoneRelayFrameError.invalidFrame }
        return try DeterministicCBOR.encode(.map([0: .text(Self.domain), 1: .unsigned(1), 2: .unsigned(kind),
            3: .bytes(correlationID), 4: payload]), limits: Self.limits)
    }
    public static func decode(_ bytes: Data) throws -> Self {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits), Set(fields.keys) == Set(UInt64(0)...4),
              fields[0] == .text(domain), fields[1] == .unsigned(1), case .unsigned(let kind) = fields[2],
              case .bytes(let id) = fields[3], let payload = fields[4] else { throw PhoneRelayFrameError.invalidFrame }
        let frame: Self
        switch (kind, payload) {
        case (0, .bytes(let hash)): frame = .allow(correlationID: id, secretHash: hash)
        case (1, _): frame = .route(correlationID: id, route: try .decode(payload))
        case (2, .null): frame = .off(correlationID: id)
        case (3, .unsigned(let tag)):
            guard let failure = PhoneRelayFailure(rawValue: tag) else { throw PhoneRelayFrameError.invalidFrame }
            frame = .failure(correlationID: id, failure: failure)
        default: throw PhoneRelayFrameError.invalidFrame
        }
        guard try frame.encode() == bytes else { throw PhoneRelayFrameError.invalidFrame }
        return frame
    }
}
