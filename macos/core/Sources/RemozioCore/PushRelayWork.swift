import Foundation
import RemozioProtocol

/// One request that Root signed, with the ID that Transport returns with its result.
public struct PushRelayWorkItem: Sendable, Equatable {
    public let workID: UUID
    public let request: PushRelaySignedRequest
}

/// Root's answer to Transport's work call. Encoded as deterministic CBOR on the Root-Transport XPC connection.
public struct PushRelayWorkBatch: Sendable, Equatable {
    public let items: [PushRelayWorkItem]
    /// The relay where phones may connect to this Mac, or nil while this is off.
    public let phoneRelay: PushRelayEndpoint?

    public init(items: [PushRelayWorkItem], phoneRelay: PushRelayEndpoint? = nil) { self.items = items; self.phoneRelay = phoneRelay }

    public func encode() throws -> Data {
        try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .array(items.map { item in
            var fields: [UInt64: CBORValue] = [0: .bytes(item.workID.data), 1: .text(item.request.operation.rawValue),
                2: .text(item.request.endpoint.origin), 3: .bytes(item.request.body), 4: .bytes(item.request.publicKey),
                5: .bytes(item.request.signature)]
            if let access = item.request.access { fields[6] = .text(access.clientID); fields[7] = .text(access.clientSecret) }
            return .map(fields)
        }), 2: phoneRelay.map { .text($0.origin) } ?? .null]), limits: Self.limits)
    }

    public static func decode(_ bytes: Data) throws -> PushRelayWorkBatch {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits), Set(fields.keys) == [0, 1, 2],
              fields[0] == .unsigned(1), case .array(let values) = fields[1], values.count <= PushRelayRoot.maximumBatch else {
            throw PushRelayError.invalidReply
        }
        let phoneRelay: PushRelayEndpoint?
        switch fields[2] {
        case .text(let origin):
            phoneRelay = try PushRelayEndpoint(origin)
            guard phoneRelay?.origin == origin else { throw PushRelayError.invalidReply }
        case .null: phoneRelay = nil
        default: throw PushRelayError.invalidReply
        }
        return PushRelayWorkBatch(items: try values.map { value in
            guard case .map(let f) = value, Set(f.keys).subtracting([6, 7]) == Set(UInt64(0)...5), case .bytes(let id) = f[0], let workID = UUID(data: id),
                  case .text(let op) = f[1], let operation = PushRelayOperation(rawValue: op), case .text(let origin) = f[2],
                  case .bytes(let body) = f[3], case .bytes(let key) = f[4], case .bytes(let signature) = f[5] else {
                throw PushRelayError.invalidReply
            }
            let endpoint = try PushRelayEndpoint(origin)
            guard endpoint.origin == origin else { throw PushRelayError.invalidReply }
            return PushRelayWorkItem(workID: workID, request: try PushRelaySignedRequest(endpoint: endpoint, operation: operation,
                body: body, publicKey: key, signature: signature, access: .decode(f[6], f[7])))
        }, phoneRelay: phoneRelay)
    }

    private static var limits: CBORLimits { get throws { try CBORLimits(maxBytes: 32_768, maxDepth: 3, maxItems: 256) } }
}

/// Transport's report of one HTTP exchange. Status 0 means that no HTTP reply arrived.
public struct PushRelayWorkResult: Sendable, Equatable {
    public static let maximumBodyBytes = 4096
    public let workID: UUID
    public let status: Int
    public let retryAfter: String?
    public let body: Data

    public init(workID: UUID, status: Int, retryAfter: String?, body: Data) throws {
        guard status == 0 || (100...599).contains(status), body.count <= Self.maximumBodyBytes,
              retryAfter.map({ (1...32).contains($0.utf8.count) && $0.utf8.allSatisfy { (0x30...0x39).contains($0) } }) ?? true else {
            throw PushRelayError.invalidReply
        }
        self.workID = workID; self.status = status; self.retryAfter = retryAfter; self.body = body
    }

    public func encode() throws -> Data {
        var fields: [UInt64: CBORValue] = [0: .unsigned(1), 1: .bytes(workID.data), 2: .unsigned(UInt64(status)), 4: .bytes(body)]
        if let retryAfter { fields[3] = .text(retryAfter) }
        return try DeterministicCBOR.encode(.map(fields), limits: Self.limits)
    }

    public static func decode(_ bytes: Data) throws -> PushRelayWorkResult {
        guard case .map(let f) = try DeterministicCBOR.decode(bytes, limits: limits),
              Set(f.keys) == [0, 1, 2, 4] || Set(f.keys) == [0, 1, 2, 3, 4], f[0] == .unsigned(1),
              case .bytes(let id) = f[1], let workID = UUID(data: id), case .unsigned(let status) = f[2], status <= 599,
              case .bytes(let body) = f[4] else { throw PushRelayError.invalidReply }
        var retryAfter: String?
        if let value = f[3] { guard case .text(let text) = value else { throw PushRelayError.invalidReply }; retryAfter = text }
        return try PushRelayWorkResult(workID: workID, status: Int(status), retryAfter: retryAfter, body: body)
    }

    private static var limits: CBORLimits { get throws { try CBORLimits(maxBytes: 8192, maxDepth: 1, maxItems: 16) } }
}

private extension UUID {
    var data: Data { withUnsafeBytes(of: uuid) { Data($0) } }
    init?(data: Data) {
        guard data.count == 16 else { return nil }
        var value: uuid_t = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        withUnsafeMutableBytes(of: &value) { $0.copyBytes(from: data) }
        self.init(uuid: value)
    }
}
