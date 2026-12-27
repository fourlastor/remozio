import Foundation
import SystemConfiguration

/// Root chooses one local network interface when a pairing window opens. That window keeps the choice.
enum PairingLANChoice {
    struct Service {
        let interfaceName: String
        let type: String
    }

    /// The services come in the system's own order, so the first usable one wins.
    static func choose(_ services: [Service],
                       addresses: (PairingLANScope) -> PairingLANAddressSelection.Addresses?) -> PairingLANScope? {
        for service in services where isPhysical(service) {
            for family in [PairingLANScope.AddressFamily.ipv4, .ipv6] {
                guard let scope = try? PairingLANScope(interfaceName: service.interfaceName, family: family),
                      addresses(scope)?.select(family) != nil else { continue }
                return scope
            }
        }
        return nil
    }

    static func current() -> PairingLANScope? { choose(services(), addresses: PairingLANRoute.readAddresses) }

    /// macOS names real Wi-Fi and Ethernet ports en0, en1 and so on.
    /// The name also excludes a bridge or virtual machine adapter that reports the Ethernet type.
    private static func isPhysical(_ service: Service) -> Bool {
        let number = service.interfaceName.utf8.dropFirst(2)
        return service.interfaceName.hasPrefix("en") && !number.isEmpty && number.allSatisfy { (48...57).contains($0) } &&
            [kSCNetworkInterfaceTypeIEEE80211 as String, kSCNetworkInterfaceTypeEthernet as String].contains(service.type)
    }

    private static func services() -> [Service] {
        guard let preferences = SCPreferencesCreate(nil, "dev.sebastiano.remozio.pairing" as CFString, nil),
              let set = SCNetworkSetCopyCurrent(preferences),
              let order = SCNetworkSetGetServiceOrder(set) as? [String] else { return [] }
        return order.compactMap { id in
            guard let service = SCNetworkServiceCopy(preferences, id as CFString), SCNetworkServiceGetEnabled(service),
                  let interface = SCNetworkServiceGetInterface(service),
                  let name = SCNetworkInterfaceGetBSDName(interface),
                  let type = SCNetworkInterfaceGetInterfaceType(interface) else { return nil }
            return Service(interfaceName: name as String, type: type as String)
        }
    }
}
