import Foundation
import RemozioProtocol

/// The protected Setup owner selects the pairing policy before it reserves the account.
public enum SetupPairingPolicy: Equatable, Sendable {
    case disabled
    case v2WithDecisionProof(usesLAN: Bool)

    // An absent field preserves the original format. False explicitly selects enabled loopback.
    var enabledLAN: CBORValue? {
        switch self {
        case .disabled: nil
        case .v2WithDecisionProof(let usesLAN): .boolean(usesLAN)
        }
    }

    static func decodeEnabledLAN(_ value: CBORValue) throws -> Self {
        guard case .boolean(let usesLAN) = value else { throw AuthorityPairingSetupError.invalidConfiguration }
        return .v2WithDecisionProof(usesLAN: usesLAN)
    }

    func configuration(transportPublicKey: Data) throws -> AuthorityPairingSetupConfiguration {
        switch self {
        case .disabled:
            try .init(transportPublicKey: transportPublicKey)
        case .v2WithDecisionProof(let usesLAN):
            try .init(transportPublicKey: transportPublicKey, v2ActivationEnabled: true, usesLAN: usesLAN,
                      decisionProofRequired: true)
        }
    }
}
