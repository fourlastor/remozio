import Darwin
import Foundation
import RemozioProtocol

/// Protected Root startup inputs for phone wakes. Setup creates the binding values once; incoming requests never supply them.
public struct AuthorityWakeStartupConfiguration: Sendable, CustomStringConvertible {
    public let request: AuthorityRequestStartupConfiguration
    /// The fixed values of every phone token binding. The Mac and account come from the request service.
    public let relay: PushRelayBindingIdentity
    /// How often Root decides the push relay work from journal state.
    public let pollMilliseconds: UInt64
    public let canonicalBytes: Data
    public var description: String { "AuthorityWakeStartupConfiguration(redacted)" }
    /// Format 1 and 2 held the gateway configuration with other meanings for keys 2 to 5. They are not read.
    static let formatVersion: UInt64 = 3
    public var relaySenderID: Data { relay.relaySenderID }
    public init(request: AuthorityRequestStartupConfiguration, ownerID: Data, lifecycleEpoch: Data, relaySenderID: Data,
                pollMilliseconds: UInt64 = 1000) throws {
        guard (100...5000).contains(pollMilliseconds) else { throw AuthorityServiceConfigurationError.invalidConfiguration }
        relay = try PushRelayBindingIdentity(ownerID: ownerID, macID: request.service.macID, accountID: request.service.accountID,
            relaySenderID: relaySenderID, lifecycleEpoch: lifecycleEpoch)
        self.request = request; self.pollMilliseconds = pollMilliseconds
        canonicalBytes = try DeterministicCBOR.encode(.map([0: .unsigned(Self.formatVersion), 1: .bytes(request.canonicalBytes),
            2: .bytes(ownerID), 3: .bytes(lifecycleEpoch), 4: .bytes(relaySenderID), 5: .unsigned(pollMilliseconds)]), limits: Self.limits)
    }
    public static func load(path: String) throws -> Self { try decode(ProtectedServiceConfiguration.read(path: path)) }
    public static func decode(_ bytes: Data) throws -> Self {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits), fields[0] == .unsigned(formatVersion),
              Set(fields.keys) == Set(UInt64(0)...5), case .bytes(let request) = fields[1], case .bytes(let ownerID) = fields[2],
              case .bytes(let lifecycleEpoch) = fields[3], case .bytes(let relaySenderID) = fields[4],
              case .unsigned(let poll) = fields[5] else {
            throw AuthorityServiceConfigurationError.invalidConfiguration
        }
        let result = try Self(request: AuthorityRequestStartupConfiguration.decode(request), ownerID: ownerID,
            lifecycleEpoch: lifecycleEpoch, relaySenderID: relaySenderID, pollMilliseconds: poll)
        guard result.canonicalBytes == bytes else { throw AuthorityServiceConfigurationError.invalidConfiguration }
        return result
    }
    private static var limits: CBORLimits { get throws { try .init(maxBytes: ProtectedServiceConfiguration.maximumBytes, maxDepth: 2, maxItems: 16) } }
}
