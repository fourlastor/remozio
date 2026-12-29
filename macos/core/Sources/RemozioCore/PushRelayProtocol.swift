import CryptoKit
import Foundation

public enum PushRelayError: Error, Equatable {
    case invalidEndpoint, invalidField, invalidReply
}

/// The owner's relay. Only an `https` origin is accepted: no user, path, query or fragment.
public struct PushRelayEndpoint: Sendable, Equatable, CustomStringConvertible {
    /// The host as the relay sees it in `URL.host`: lowercase, with the port only when it is not 443.
    public let host: String
    public init(_ text: String) throws {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard trimmed.utf8.count <= 256, let components = URLComponents(string: trimmed),
              components.scheme?.lowercased() == "https", components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil, components.path.isEmpty || components.path == "/",
              let rawHost = components.host, !rawHost.isEmpty else { throw PushRelayError.invalidEndpoint }
        let name = rawHost.lowercased()
        let label = name.split(separator: ".", omittingEmptySubsequences: false)
        guard label.count >= 2, label.allSatisfy({ part in
            (1...63).contains(part.utf8.count) && part.first != "-" && part.last != "-"
                && part.utf8.allSatisfy { ($0 >= 0x61 && $0 <= 0x7a) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2d }
        }) else { throw PushRelayError.invalidEndpoint }
        if let port = components.port {
            guard (1...65535).contains(port) else { throw PushRelayError.invalidEndpoint }
            host = port == 443 ? name : "\(name):\(port)"
        } else { host = name }
    }
    public var origin: String { "https://" + host }
    public var description: String { origin }
    func url(for operation: PushRelayOperation) -> URL { URL(string: origin + operation.path)! }
}

public enum PushRelayOperation: String, Sendable, CaseIterable {
    case info, register, challenge, wake, revoke
    case relayAllow = "relay-allow"
    public var path: String { "/v1/" + rawValue }
}

/// The fields of one request besides `ts` and `id`. Lengths match the relay's fixed formats.
public enum PushRelayFields: Sendable, Equatable {
    case info
    case register(phone: Data, token: String)
    case challenge(phone: Data, candidate: Data, challenge: Data, enrollment: Data)
    case wake(phone: Data, wake: Data, enrollment: Data, ttlSeconds: Int)
    case revoke(phone: Data)
    /// Lets the phone with this secret connect through the relay.
    case relayAllow(phone: Data, secretHash: Data)

    public static let maximumTokenBytes = 1024
    public static let maximumWakeTTLSeconds = 300

    public var operation: PushRelayOperation {
        switch self {
        case .info: .info
        case .register: .register
        case .challenge: .challenge
        case .wake: .wake
        case .revoke: .revoke
        case .relayAllow: .relayAllow
        }
    }

    /// Ordered JSON members. Every value is either a safe integer or a string that needs no JSON escape.
    fileprivate func members() throws -> [(String, String)] {
        func bytes(_ value: Data, _ count: Int) throws -> String {
            guard value.count == count else { throw PushRelayError.invalidField }
            return "\"" + PushRelayBase64URL.encode(value) + "\""
        }
        switch self {
        case .info: return []
        case .register(let phone, let token):
            // FCM registration tokens are printable ASCII without spaces. Quote and backslash never occur in them.
            guard (1...Self.maximumTokenBytes).contains(token.utf8.count),
                  token.utf8.allSatisfy({ $0 >= 33 && $0 <= 126 && $0 != 0x22 && $0 != 0x5c }) else { throw PushRelayError.invalidField }
            return [("phone", try bytes(phone, 32)), ("token", "\"" + token + "\"")]
        case .challenge(let phone, let candidate, let challenge, let enrollment):
            return [("phone", try bytes(phone, 32)), ("candidate", try bytes(candidate, 16)),
                    ("challenge", try bytes(challenge, 32)), ("enrollment", try bytes(enrollment, 32))]
        case .wake(let phone, let wake, let enrollment, let ttl):
            guard (1...Self.maximumWakeTTLSeconds).contains(ttl) else { throw PushRelayError.invalidField }
            return [("phone", try bytes(phone, 32)), ("wake", try bytes(wake, 32)),
                    ("enrollment", try bytes(enrollment, 32)), ("ttl", String(ttl))]
        case .revoke(let phone): return [("phone", try bytes(phone, 32))]
        case .relayAllow(let phone, let hash): return [("phone", try bytes(phone, 32)), ("secret_hash", try bytes(hash, 32))]
        }
    }
}

/// One unsigned request. Root makes a new one for each attempt, with a fresh `ts`, but keeps the queued item's `id`,
/// so the relay's dedupe answers a retry whose reply was lost with the first reply instead of acting twice.
public struct PushRelayRequest: Sendable, Equatable {
    public static let signatureContext = "remozio-push-relay-v1"
    public static let maximumBodyBytes = 2048
    public let operation: PushRelayOperation
    public let id: Data
    public let body: Data

    public init(_ fields: PushRelayFields, timestamp: Int64, id: Data) throws {
        guard id.count == 16, timestamp >= 0, timestamp <= 9_007_199_254_740_991 else { throw PushRelayError.invalidField }
        let members = [("ts", String(timestamp)), ("id", "\"" + PushRelayBase64URL.encode(id) + "\"")] + (try fields.members())
        let json = "{" + members.map { "\"\($0.0)\":\($0.1)" }.joined(separator: ",") + "}"
        guard json.utf8.count <= Self.maximumBodyBytes else { throw PushRelayError.invalidField }
        operation = fields.operation; self.id = id; body = Data(json.utf8)
    }

    /// The bytes the Mac signs: the context, the relay host, the path and the exact body, separated by newlines.
    public func signedBytes(for endpoint: PushRelayEndpoint) -> Data {
        Data("\(Self.signatureContext)\n\(endpoint.host)\n\(operation.path)\n".utf8) + body
    }
}

/// A request that Root has signed. Transport only sends it; it cannot change any byte without breaking the signature.
public struct PushRelaySignedRequest: Sendable, Equatable {
    public let endpoint: PushRelayEndpoint
    public let operation: PushRelayOperation
    public let body: Data
    public let publicKey: Data
    public let signature: Data
    /// Not part of the signed bytes. Root adds it only for the relay that the owner saved it for.
    let access: PushRelayAccessToken?

    public init(endpoint: PushRelayEndpoint, operation: PushRelayOperation, body: Data, publicKey: Data, signature: Data,
                access: PushRelayAccessToken? = nil) throws {
        guard publicKey.count == 65, publicKey.first == 4, signature.count == 64,
              (1...PushRelayRequest.maximumBodyBytes).contains(body.count) else { throw PushRelayError.invalidField }
        self.endpoint = endpoint; self.operation = operation; self.body = body
        self.publicKey = publicKey; self.signature = signature; self.access = access
    }

    public func urlRequest(timeoutSeconds: TimeInterval) -> URLRequest {
        var request = URLRequest(url: endpoint.url(for: operation), cachePolicy: .reloadIgnoringLocalCacheData,
            timeoutInterval: timeoutSeconds)
        request.httpMethod = "POST"
        request.httpBody = body
        request.httpShouldHandleCookies = false
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(PushRelayBase64URL.encode(publicKey), forHTTPHeaderField: "Remozio-Key")
        request.setValue(PushRelayBase64URL.encode(signature), forHTTPHeaderField: "Remozio-Signature")
        access?.apply(to: &request)
        return request
    }
}

/// What the relay answered. Bodies that do not match the protocol become `.unexpected` with the status only.
public enum PushRelayReply: Sendable, Equatable {
    case ok
    /// `phoneRelay` is true when the host also relays connections of phones and lets this Mac use that.
    case info(projectID: String, package: String, phoneRelay: Bool = false)
    case sent, unknownPhone, unregistered, wrongProject, phoneLimit
    case retry(afterSeconds: Int?)
    case macNotAllowed, badSignature, badTime, badRequest, relayMisconfigured
    /// Something in front of the relay refused the request, as Cloudflare Access does without a valid token.
    case accessRefused
    /// The relay itself needs Cloudflare Access for this request, and Access is not in front of it. Push still works.
    case accessRequired
    case unexpected(status: Int)

    public static func parse(operation: PushRelayOperation, status: Int, retryAfter: String?, body: Data) -> PushRelayReply {
        let object = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
        let result = object?["result"] as? String, error = object?["error"] as? String
        let wait = retryAfter.flatMap { Int($0) }.flatMap { (0...86_400).contains($0) ? $0 : nil }
        switch (status, operation) {
        case (200, .info):
            guard result == "ok", let project = object?["project_id"] as? String, let package = object?["package"] as? String,
                  (1...128).contains(project.utf8.count), (1...256).contains(package.utf8.count) else { return .unexpected(status: status) }
            return .info(projectID: project, package: package, phoneRelay: object?["relay"] as? String == "ready")
        case (200, .register), (200, .revoke), (200, .relayAllow):
            return result == "ok" ? .ok : .unexpected(status: status)
        case (200, .challenge), (200, .wake):
            switch result {
            case "sent": return .sent
            case "unknown_phone": return .unknownPhone
            case "unregistered": return .unregistered
            case "wrong_project": return .wrongProject
            default: return .unexpected(status: status)
            }
        case (409, .register), (409, .relayAllow): return result == "phone_limit" ? .phoneLimit : .unexpected(status: status)
        case (400, _): return .badRequest
        // The relay itself never redirects, and it names every refusal.
        case (300...399, _): return .accessRefused
        case (401, _) where error == nil, (403, _) where error == nil: return .accessRefused
        case (401, _): return error == "bad_time" ? .badTime : .badSignature
        case (403, .relayAllow) where error == "access_required": return .accessRequired
        case (403, _): return .macNotAllowed
        case (500, _) where error == "relay_misconfigured": return .relayMisconfigured
        // Any 5xx is a server or proxy failure (Cloudflare answers 520-524 itself), so it is retried like a 429.
        case (429, _), (500...599, _): return .retry(afterSeconds: wait)
        default: return .unexpected(status: status)
        }
    }
}

/// How the owner allows this Mac: one Worker secret per Mac, so allowing a Mac never rewrites another Mac's secret.
public struct PushRelayMacAllowance: Sendable, Equatable {
    public static let workerName = "remozio-push-relay"
    public let secretName: String
    public let secretValue: String
    public let publicKey: Data

    public init(publicKey: Data) throws {
        guard publicKey.count == 65, publicKey.first == 4 else { throw PushRelayError.invalidField }
        self.publicKey = publicKey
        let digest = SHA256.hash(data: publicKey).prefix(8).map { String(format: "%02x", $0) }.joined()
        secretName = "MAC_KEY_" + digest
        secretValue = PushRelayBase64URL.encode(publicKey)
    }

    /// The command the owner runs where `cf` is signed in. The value is a public key, so it is safe to show.
    public var command: String {
        "cf workers secrets update \(secretName) --worker \(Self.workerName) --type secret_text --text \(secretValue)"
    }
}

enum PushRelayBase64URL {
    static func encode(_ data: Data) -> String {
        var text = data.base64EncodedString()
        text = text.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        while text.hasSuffix("=") { text.removeLast() }
        return text
    }
    /// Accepts only the unpadded form that `encode` makes.
    static func decode(_ text: String) -> Data? {
        let padded = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            + String(repeating: "=", count: (4 - text.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: padded), encode(data) == text else { return nil }
        return data
    }
}
