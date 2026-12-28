@testable import RemozioCore

/// Valid gateway settings for tests that need a complete selection.
struct GatewaySetupForm {
    func settingsSelection() throws -> GatewayRuntimeSettingsSelection {
        try .init(service: .init(
            delivery: .init(maximumFlights: 2, minimumSendIntervalMillis: 100, retryBaseDelayMillis: 1000, maximumRetryBackoffMillis: 60_000),
            probe: .init(maximumAttempts: 2, minimumRetryDelayMillis: 1000, maximumTTLSeconds: 30),
            wake: .init(maximumEntries: 128, maximumAttempts: 2, minimumEnrollmentIntervalMillis: 1000,
                maximumLifetimeMillis: 300_000, maximumTTLSeconds: 60),
            maximumOperations: 8, handshakeTimeoutMillis: 5000, authorityLeaseMillis: 15_000, providerTimeoutSeconds: 30,
            schedulerRetryMillis: 1000, maximumStoredControls: 4096, maximumPendingPerEnrollment: 4,
            maximumCandidateLifetimeMillis: 300_000, databaseBusyMillis: 1000),
            activation: .init(wakePollMilliseconds: 1000, wakeTimeoutMilliseconds: 5000),
            maximumWakeConnections: 4, maximumWakeOperations: 8, wakeChallengeLifetimeMilliseconds: 5000)
    }
}
