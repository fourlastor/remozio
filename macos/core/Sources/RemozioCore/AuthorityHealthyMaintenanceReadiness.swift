import Foundation

/// The facts that a healthy maintenance open and reopen require from the running Authority.
/// They come only from protected installed state that is read again for each check. A request never supplies them.
struct AuthorityHealthyMaintenanceReadiness: Equatable, Sendable {
    /// The maintenance account. The running Authority must serve this account.
    let accountID: Data

    init(accountID: Data) throws {
        guard accountID.count == 16 else { throw RuntimePreparationError.changedScope }
        self.accountID = accountID
    }
}
