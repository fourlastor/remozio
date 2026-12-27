package dev.sebastiano.remozio.android.enrollment

import dev.remozio.protocol.CborValue
import java.io.IOException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PairingConnectionFailureTest {
    private val connecting = PairingScreenState(PairingPhase.CONNECTING)
    private val refusal = IOException("Missing pairing transcript")

    @Test fun failedRePairWithSuccessfulCleanupOffersConditionalGuidance() {
        val state = connecting.connectionFailed(refusal, isRePair = true, cleanupSucceeded = true)
        assertEquals(PairingPhase.RE_PAIR_FAILED, state.phase)
        assertFalse(state.mayHaveSavedSetup)
    }

    @Test fun ordinaryFailureAndUncertainCleanupKeepTheirExistingMessages() {
        val ordinary = connecting.connectionFailed(refusal, isRePair = false, cleanupSucceeded = true)
        assertEquals(PairingPhase.FAILED, ordinary.phase)
        assertFalse(ordinary.mayHaveSavedSetup)

        val incomplete = connecting.connectionFailed(refusal, isRePair = true, cleanupSucceeded = false)
        assertEquals(PairingPhase.FAILED, incomplete.phase)
        assertTrue(incomplete.mayHaveSavedSetup)
    }

    @Test fun missingBiometricReplacesTheNetworkMessageOnlyForFailedAttempts() {
        val ordinary = connecting.connectionFailed(refusal, isRePair = false, cleanupSucceeded = true, biometricNotEnrolled = true)
        assertEquals(PairingPhase.FAILED, ordinary.phase)
        assertTrue(ordinary.biometricNotEnrolled)

        val rePair = connecting.connectionFailed(refusal, isRePair = true, cleanupSucceeded = true, biometricNotEnrolled = true)
        assertEquals(PairingPhase.RE_PAIR_FAILED, rePair.phase)
        assertTrue(rePair.biometricNotEnrolled)

        val expired = connecting.connectionFailed(PairingDeadlineExpired(), isRePair = false, cleanupSucceeded = true, biometricNotEnrolled = true)
        assertEquals(PairingPhase.EXPIRED, expired.phase)
        assertFalse(expired.biometricNotEnrolled)

        assertFalse(connecting.connectionFailed(refusal, isRePair = false, cleanupSucceeded = true).biometricNotEnrolled)
    }

    @Test fun biometricReadinessDistinguishesMissingEnrollment() {
        assertEquals(PairingBiometricReadiness.READY, pairingBiometricReadiness(android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS))
        assertEquals(PairingBiometricReadiness.NOT_ENROLLED,
            pairingBiometricReadiness(android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED))
        assertEquals(PairingBiometricReadiness.UNAVAILABLE,
            pairingBiometricReadiness(android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE))
    }

    @Test fun routeDeadlineUsesOrdinaryConnectionFailure() = runTest {
        val failure = assertFailsWith<IOException> {
            awaitPairingRoute { withTimeout(1) { awaitCancellation() } }
        }
        val state = connecting.connectionFailed(failure, isRePair = false, cleanupSucceeded = true)
        assertEquals(PairingPhase.FAILED, state.phase)
        assertFalse(state.mayHaveSavedSetup)
    }

    @Test fun callerDeadlineStillCancelsTheAttempt() = runTest {
        assertFailsWith<TimeoutCancellationException> {
            withTimeout(1) { awaitPairingRoute { awaitCancellation() } }
        }
    }

    @Test fun anActivePairingIsNotReportedAsANetworkProblem() {
        val state = connecting.connectionFailed(MacAlreadyPaired(), isRePair = false, cleanupSucceeded = true)
        assertEquals(PairingPhase.ALREADY_PAIRED, state.phase)
        assertFalse(state.mayHaveSavedSetup)
        val incomplete = connecting.connectionFailed(MacAlreadyPaired(), isRePair = false, cleanupSucceeded = false)
        assertEquals(PairingPhase.FAILED, incomplete.phase)
        assertTrue(incomplete.mayHaveSavedSetup)
    }

    @Test fun onlyAnAttemptThatLeftNothingOnTheMacCanStartAgain() {
        val clean = listOf(PairingPhase.FAILED, PairingPhase.RE_PAIR_FAILED, PairingPhase.EXPIRED)
        assertEquals(clean, PairingPhase.entries.filter { PairingScreenState(it).canStartAgain })
        // The deadline ends an attempt only before it sends its proof.
        assertEquals(listOf(PairingPhase.EXPIRED), PairingPhase.entries.filter { PairingScreenState(it, mayHaveSavedSetup = true).canStartAgain })
    }

    @Test fun aCheckBelievesWhatThePhoneStored() {
        val id = CborValue.Bytes(ByteArray(16) { 1 })
        fun stored(incomplete: Boolean) = StoredMac(id, "Studio Mac", incomplete, 1u, rePair = false)
        assertEquals(PairingPhase.COMPLETE, checkedPairing(id, PairingReceiptOutcome.RESOLVED, stored(incomplete = false)).phase)
        assertEquals(PairingPhase.COMPLETE, checkedPairing(id, null, stored(incomplete = false)).phase)
        // The Mac signed that a re-pair expired.
        assertEquals(PairingPhase.EXPIRED, checkedPairing(id, PairingReceiptOutcome.RESOLVED, null).phase)
        for (outcome in listOf(PairingReceiptOutcome.INCONCLUSIVE, PairingReceiptOutcome.IN_PROGRESS, null)) {
            val state = checkedPairing(id, outcome, stored(incomplete = true))
            assertEquals(PairingPhase.FAILED, state.phase)
            assertEquals(id, state.unconfirmedRecordID)
            assertTrue(state.mayHaveSavedSetup)
            assertFalse(state.canStartAgain)
        }
    }

    @Test fun pendingAndExpiredRePairKeepTheirOwnStates() {
        val pending = connecting.connectionFailed(RePairAlreadyPending(), isRePair = true, cleanupSucceeded = true)
        assertEquals(PairingPhase.RECOVERY_PENDING, pending.phase)
        val expired = connecting.connectionFailed(PairingDeadlineExpired(), isRePair = true, cleanupSucceeded = true)
        assertEquals(PairingPhase.EXPIRED, expired.phase)
    }
}
