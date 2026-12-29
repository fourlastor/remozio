import Foundation
import RemozioProtocol

/// Checks the shape of one request for relay access and its answer. The authenticated connection says which phone asks.
enum AuthorityPhoneRelayExchange {
    static func request(_ request: PhoneRelayFrame) throws {
        guard case .allow = request else { throw AuthorityXPCError.invalidMessage }
        _ = try request.encode()
    }
    static func response(_ response: PhoneRelayFrame, to request: PhoneRelayFrame, binding: AuthorityPeerBinding) throws {
        guard response.correlationID == request.correlationID else { throw AuthorityXPCError.invalidMessage }
        switch response {
        case .route(_, let route):
            guard route.phone == PushRelayJournal.handle(phoneID: binding.scope.phoneID, enrollmentEpoch: binding.scope.enrollmentEpoch) else {
                throw AuthorityXPCError.invalidMessage
            }
        case .off, .failure: break
        case .allow: throw AuthorityXPCError.invalidMessage
        }
        _ = try response.encode()
    }
}
