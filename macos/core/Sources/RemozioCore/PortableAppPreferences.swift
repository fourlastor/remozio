import CoreFoundation
import Foundation
import RemozioProtocol

/// Explicit shared app preferences only. Unset values do not replace defaults on another Mac.
public struct PortableAppPreferences: Sendable, Equatable {
    public static let menuBarKey = "showMenuBarExtra"
    public let menuBarVisible: Bool?
    private static let purpose = "remozio-shared-app-preferences"
    private static let limits = try! CBORLimits(maxBytes: 2048, maxDepth: 2, maxItems: 32)

    /// Ignore local identity, current routing, login registration and all keys outside this allowlist.
    public init(preferences: [String: Any]) throws {
        if let value = preferences[Self.menuBarKey] {
            guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { throw PortableSetupError.rejected }
            menuBarVisible = number.boolValue
        } else { menuBarVisible = nil }
    }
    /// Read only the key that belongs in a shared export.
    public static func capture(read: (String) -> Any?) throws -> Self {
        try Self(preferences: read(menuBarKey).map { [menuBarKey: $0] } ?? [:])
    }
    /// Only these keys may be offered to the app's explicit import action.
    public var valuesToApply: [String: Any] { menuBarVisible.map { [Self.menuBarKey: $0] } ?? [:] }
    public var bytes: Data { get throws {
        var values: [UInt64: CBORValue] = [:]
        if let menuBarVisible { values[0] = .boolean(menuBarVisible) }
        return try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text(Self.purpose), 2: .map(values)]), limits: Self.limits)
    } }
    public static func decode(_ bytes: Data) throws -> Self {
        guard case .map(let root) = try DeterministicCBOR.decode(bytes, limits: limits), Set(root.keys) == Set(UInt64(0)...2),
              root[0] == .unsigned(1), root[1] == .text(purpose), case .map(let values) = root[2],
              Set(values.keys).isSubset(of: [0]) else { throw PortableSetupError.rejected }
        var preferences: [String: Any] = [:]
        if let value = values[0] {
            guard case .boolean(let visible) = value else { throw PortableSetupError.rejected }
            preferences[menuBarKey] = visible
        }
        let result = try Self(preferences: preferences)
        guard try result.bytes == bytes else { throw PortableSetupError.rejected }
        return result
    }
}
