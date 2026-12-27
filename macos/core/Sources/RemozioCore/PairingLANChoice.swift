import Foundation
import SystemConfiguration

/// Root chooses one local network interface when a pairing window opens. That window keeps the choice.
enum PairingLANChoice {
    struct Service {
        let interfaceName: String
        let type: String
        let hasRouter: Bool
    }

    /// The services come in the system's own order, so the first usable one wins. One with a router comes before
    /// one without: a cable to a single device must not win over the network that the phone uses.
    static func choose(_ services: [Service],
                       addresses: (PairingLANScope) -> PairingLANAddressSelection.Addresses?) -> PairingLANScope? {
        for service in services.filter(\.hasRouter) + services.filter({ !$0.hasRouter }) where isPhysical(service) {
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
        let name = "dev.sebastiano.remozio.pairing" as CFString
        guard let preferences = SCPreferencesCreate(nil, name, nil), let set = SCNetworkSetCopyCurrent(preferences),
              let all = SCNetworkSetCopyServices(set) as? [SCNetworkService] else { return [] }
        let store = SCDynamicStoreCreate(nil, name, nil, nil)
        // The order is missing until something defines it.
        let order = SCNetworkSetGetServiceOrder(set) as? [String] ?? []
        let ranked = all.map { service in
            (service, order.firstIndex { $0 == SCNetworkServiceGetServiceID(service) as String? } ?? order.count)
        }.sorted { $0.1 < $1.1 }
        return ranked.compactMap { service, _ in
            guard SCNetworkServiceGetEnabled(service), let id = SCNetworkServiceGetServiceID(service),
                  let interface = SCNetworkServiceGetInterface(service),
                  let name = SCNetworkInterfaceGetBSDName(interface),
                  let type = SCNetworkInterfaceGetInterfaceType(interface) else { return nil }
            return Service(interfaceName: name as String, type: type as String, hasRouter: hasRouter(id, store))
        }
    }

    private static func hasRouter(_ service: CFString, _ store: SCDynamicStore?) -> Bool {
        [(kSCEntNetIPv4, kSCPropNetIPv4Router), (kSCEntNetIPv6, kSCPropNetIPv6Router)].contains { entity, router in
            let key = SCDynamicStoreKeyCreateNetworkServiceEntity(nil, kSCDynamicStoreDomainState, service, entity)
            return (SCDynamicStoreCopyValue(store, key) as? [String: Any])?[router as String] != nil
        }
    }
}
