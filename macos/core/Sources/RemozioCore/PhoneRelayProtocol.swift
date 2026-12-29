import Foundation
import RemozioProtocol

/// The Mac's side of `push-relay/RELAY-PROTOCOL.md`, version 1. It depends on no particular host.
enum PhoneRelayProtocol {
    static let controlSubprotocol = "remozio.relay-control.v1"
    static let dataSubprotocol = "remozio.ciphertext.v1"
    static let maximumMessageBytes = 32_768
    /// A side must confirm at the latest after this much data that it read.
    static let confirmationBytes = 262_144
    /// A sender waits when this much data is not confirmed.
    static let maximumUnconfirmedBytes = 1_048_576
    static let maximumConnections = 16

    /// The connection that a phone waits for, or nil when the text is not an `open` message.
    static func openedConnection(_ text: String) -> Data? {
        guard text.utf8.count <= 512, let object = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any],
              object["type"] as? String == "open",
              let connection = (object["connection"] as? String).flatMap(PushRelayBase64URL.decode), connection.count == 16,
              let phone = (object["phone"] as? String).flatMap(PushRelayBase64URL.decode), phone.count == 32 else { return nil }
        return connection
    }

    static func confirmation(of bytes: Int) -> String { "{\"type\":\"read\",\"bytes\":\(bytes)}" }

    /// How much the other side read, or nil when the text is not a confirmation.
    static func confirmedBytes(_ text: String) -> Int? {
        guard text.utf8.count <= 128, let object = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any],
              object["type"] as? String == "read", let bytes = object["bytes"] as? Int, bytes > 0 else { return nil }
        return bytes
    }
}

/// One WebSocket upgrade that Root signed. Transport only opens it; it cannot change any signed byte.
public struct PhoneRelayUpgrade: Sendable, Equatable {
    public enum Kind: UInt64, Sendable { case control = 0, connection = 1 }
    public let endpoint: PushRelayEndpoint
    public let kind: Kind
    let request: Data
    let publicKey: Data
    let signature: Data
    let access: PushRelayAccessToken?

    var path: String { Self.path(kind) }
    var subprotocol: String { kind == .control ? PhoneRelayProtocol.controlSubprotocol : PhoneRelayProtocol.dataSubprotocol }
    private static func path(_ kind: Kind) -> String { kind == .control ? "/v1/relay/mac" : "/v1/relay/mac-connection" }

    /// Root signs the control connection, or the Mac's side of one phone connection that the relay named.
    static func signed(endpoint: PushRelayEndpoint, access: PushRelayAccessToken? = nil, connection: Data?, timestamp: Int64, id: Data, publicKey: Data,
                       sign: (Data) throws -> Data) throws -> PhoneRelayUpgrade {
        guard id.count == 16, connection.map({ $0.count == 16 }) ?? true, timestamp >= 0 else { throw PushRelayError.invalidField }
        let kind = connection == nil ? Kind.control : .connection
        let name = connection.map { ",\"connection\":\"\(PushRelayBase64URL.encode($0))\"" } ?? ""
        let request = Data("{\"ts\":\(timestamp),\"id\":\"\(PushRelayBase64URL.encode(id))\"\(name)}".utf8)
        let signature = try sign(Data("\(PushRelayRequest.signatureContext)\n\(endpoint.host)\n\(path(kind))\n".utf8) + request)
        return try .init(endpoint: endpoint, kind: kind, request: request, publicKey: publicKey, signature: signature, access: access)
    }

    private init(endpoint: PushRelayEndpoint, kind: Kind, request: Data, publicKey: Data, signature: Data, access: PushRelayAccessToken?) throws {
        guard publicKey.count == 65, publicKey.first == 4, signature.count == 64, (1...256).contains(request.count) else {
            throw PushRelayError.invalidField
        }
        self.endpoint = endpoint; self.kind = kind; self.request = request
        self.publicKey = publicKey; self.signature = signature; self.access = access
    }

    func encode() throws -> Data {
        var fields: [UInt64: CBORValue] = [0: .unsigned(1), 1: .text(endpoint.origin), 2: .unsigned(kind.rawValue), 3: .bytes(request),
            4: .bytes(publicKey), 5: .bytes(signature)]
        if let access { fields[6] = .text(access.clientID); fields[7] = .text(access.clientSecret) }
        return try DeterministicCBOR.encode(.map(fields), limits: Self.limits)
    }

    static func decode(_ bytes: Data) throws -> PhoneRelayUpgrade {
        guard case .map(let f) = try DeterministicCBOR.decode(bytes, limits: limits), Set(f.keys).subtracting([6, 7]) == Set(UInt64(0)...5),
              f[0] == .unsigned(1), case .text(let origin) = f[1], case .unsigned(let value) = f[2], let kind = Kind(rawValue: value),
              case .bytes(let request) = f[3], case .bytes(let key) = f[4], case .bytes(let signature) = f[5] else {
            throw PushRelayError.invalidReply
        }
        let endpoint = try PushRelayEndpoint(origin)
        guard endpoint.origin == origin else { throw PushRelayError.invalidReply }
        return try .init(endpoint: endpoint, kind: kind, request: request, publicKey: key, signature: signature,
            access: .decode(f[6], f[7]))
    }

    var urlRequest: URLRequest {
        var value = URLRequest(url: URL(string: "wss://\(endpoint.host)\(path)")!, cachePolicy: .reloadIgnoringLocalCacheData)
        value.httpShouldHandleCookies = false
        value.setValue(subprotocol, forHTTPHeaderField: "Sec-WebSocket-Protocol")
        value.setValue(PushRelayBase64URL.encode(publicKey), forHTTPHeaderField: "Remozio-Key")
        value.setValue(PushRelayBase64URL.encode(request), forHTTPHeaderField: "Remozio-Request")
        value.setValue(PushRelayBase64URL.encode(signature), forHTTPHeaderField: "Remozio-Signature")
        access?.apply(to: &value)
        return value
    }

    private static var limits: CBORLimits { get throws { try CBORLimits(maxBytes: 2048, maxDepth: 1, maxItems: 32) } }
}
