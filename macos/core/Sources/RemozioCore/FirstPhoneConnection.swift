/// Waits for the first approval connection from a phone that was just paired.
public enum FirstPhoneConnection {
    /// Returns when the phone connected. A failed read is tried again. `onLate` runs once, and the wait then continues.
    @MainActor
    public static func wait(for phone: DeliveryRecipient, lateAfter: Duration = .seconds(30), interval: Duration = .seconds(1),
                            onLate: () -> Void, read: () async throws -> PairedPhoneSnapshot) async throws {
        let start = ContinuousClock.now
        var late = false
        while true {
            if let snapshot = try? await read(), snapshot.connectedPhones.contains(phone) { return }
            try Task.checkCancellation()
            if !late, ContinuousClock.now - start >= lateAfter { late = true; onLate() }
            try await Task.sleep(for: interval)
        }
    }
}
