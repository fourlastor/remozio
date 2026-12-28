package dev.sebastiano.remozio.android.enrollment

import android.content.pm.ApplicationInfo
import android.os.SystemClock
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.biometrics.AndroidPairingBiometrics
import dev.sebastiano.remozio.android.biometrics.PairingBiometricResult
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.PairingInvitation
import dev.remozio.protocol.PairingInvitationV2
import dev.remozio.protocol.PairingTranscript
import dev.remozio.protocol.RePairInvitation
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

internal enum class RePairAvailability { ELIGIBLE, PENDING, UNAVAILABLE }
internal enum class PairingPhase { CLOSED, INPUT, CONNECTING, COMPARING, PREPARING, BIOMETRIC, SUBMITTING, CHECKING, COMPLETE, RECOVERY_PENDING, ALREADY_PAIRED, FAILED, RE_PAIR_FAILED, EXPIRED, CLOSING }
internal data class PairingScreenState(
    val phase: PairingPhase = PairingPhase.CLOSED,
    val phoneSuffix: String = "",
    val transcript: PairingTranscript? = null,
    val comparisonCode: String? = null,
    val expiresElapsedMillis: Long? = null,
    val clockSkewAdvisory: Boolean = false,
    val signer: AndroidPairingBiometrics? = null,
    val mayHaveSavedSetup: Boolean = false,
    val recoveryRecordID: CborValue.Bytes? = null,
    /** The attempt failed because the phone has no strong biometric enrolled. */
    val biometricNotEnrolled: Boolean = false,
    /** The phone reached the Mac, but the connection ended before the Mac confirmed this phone. */
    val macDidNotConfirm: Boolean = false,
    /** The saved pairing that the Mac can still confirm. */
    val unconfirmedRecordID: CborValue.Bytes? = null,
)

/**
 * What the sheet says after it asked the Mac about a saved pairing. [macs]: null when the phone cannot read them.
 * Only what the phone stored decides, because a check can fail after it saved the answer of the Mac.
 */
internal fun checkedPairing(recordID: CborValue.Bytes, macs: List<StoredMac>?): PairingScreenState {
    val stored = macs?.find { it.recordID == recordID }
    return when {
        stored?.setupIncomplete == false -> PairingScreenState(PairingPhase.COMPLETE)
        // The phone removed this pairing, so another check cannot find it.
        macs != null && stored == null -> PairingScreenState(PairingPhase.EXPIRED)
        else -> PairingScreenState(PairingPhase.FAILED, mayHaveSavedSetup = true, unconfirmedRecordID = recordID)
    }
}

/** The step that the user hid. Every change of the step ends this, so a later attempt does not start hidden. */
internal class HiddenPairing(private val state: StateFlow<PairingScreenState>, scope: CoroutineScope) {
    private val mutable = MutableStateFlow(false)
    val value = mutable.asStateFlow()

    init { scope.launch { state.map { it.phase }.distinctUntilChanged().collect { mutable.value = false } } }

    fun hide() { if (state.value.phase.canWaitHidden) mutable.value = true }
    fun show() { mutable.value = false }
}

/** A new attempt can follow at once. When the Mac may already have saved this phone, that pairing comes first. */
internal val PairingScreenState.canStartAgain: Boolean
    get() = phase == PairingPhase.EXPIRED ||
        ((phase == PairingPhase.FAILED || phase == PairingPhase.RE_PAIR_FAILED) && !mayHaveSavedSetup)

internal fun PairingScreenState.connectionFailed(
    failure: Exception,
    isRePair: Boolean,
    cleanupSucceeded: Boolean,
    biometricNotEnrolled: Boolean = false,
    waitedForMac: Boolean = false,
): PairingScreenState {
    val phase = when (failure) {
        is RePairAlreadyPending -> PairingPhase.RECOVERY_PENDING
        is PairingDeadlineExpired -> PairingPhase.EXPIRED
        is MacAlreadyPaired -> if (cleanupSucceeded) PairingPhase.ALREADY_PAIRED else PairingPhase.FAILED
        else -> if (isRePair && cleanupSucceeded) PairingPhase.RE_PAIR_FAILED else PairingPhase.FAILED
    }
    val failed = phase == PairingPhase.FAILED || phase == PairingPhase.RE_PAIR_FAILED
    return copy(phase = phase, mayHaveSavedSetup = !cleanupSucceeded, biometricNotEnrolled = biometricNotEnrolled && failed,
        macDidNotConfirm = waitedForMac && failed && cleanupSucceeded)
}

/** Retains one setup owner across rotation. Activity and biometric prompts are never retained here. */
internal class PairingViewModel(private val app: RemozioApplication) : ViewModel() {
    private val job = SupervisorJob()
    private val scope = CoroutineScope(job + Dispatchers.Main.immediate)
    private val mutable = MutableStateFlow(PairingScreenState())
    val state = mutable.asStateFlow()
    private val visibility = HiddenPairing(state, scope)
    /** The user hid the sheet, and the attempt goes on. The next step shows the sheet again, because it asks or tells something. */
    val hidden = visibility.value
    private var attempt: AndroidPairingAttempt? = null
    private var operation: Job? = null
    private var foreground = false
    private var foregroundRevision = 0L
    /** What follows [PairingPhase.CLOSING]. */
    private var afterClosing = PairingScreenState()

    fun hide() = visibility.hide()

    /** Also shows a hidden attempt again. */
    fun open() {
        visibility.show()
        if (mutable.value.phase == PairingPhase.CLOSED) mutable.value = PairingScreenState(PairingPhase.INPUT)
    }
    fun openRecovery(recordID: CborValue.Bytes) {
        visibility.show()
        if (mutable.value.phase == PairingPhase.CLOSED) {
            mutable.value = PairingScreenState(PairingPhase.INPUT, recoveryRecordID = recordID)
        }
    }

    fun foreground(value: Boolean) {
        foreground = value
        if (!value) foregroundRevision++
    }
    /** When the phone cannot tell, the same check in the attempt still decides. */
    suspend fun isAlreadyPaired(invitation: PairingInvitation): Boolean = try {
        app.pairing.isAlreadyPaired(invitation)
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        false
    }

    suspend fun inspectRePair(input: String): RePairAvailability =
        inspectRePair { RePairInvitation.importText(input.trim()) }

    suspend fun inspectRePairV2(input: PairingInvitationV2): RePairAvailability =
        inspectRePair { RePairInvitation(input.invitation, checkNotNull(input.replacement)) }

    private suspend fun inspectRePair(invitation: () -> RePairInvitation): RePairAvailability {
        return try {
            app.pairing.inspectRePair(invitation(), mutable.value.recoveryRecordID)
            RePairAvailability.ELIGIBLE
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: RePairAlreadyPending) {
            RePairAvailability.PENDING
        } catch (_: Exception) {
            RePairAvailability.UNAVAILABLE
        }
    }

    fun connect(text: String): Boolean {
        val rePairSuffix = if (text.trim().startsWith("remozio-repair:")) runCatching {
            RePairInvitation.importText(text.trim()).predecessor.phoneID.copyBytes().suffix()
        }.getOrDefault("") else null
        val target = mutable.value.recoveryRecordID
        if (target != null && rePairSuffix == null) return false
        return connect(rePairSuffix) { it.connect(text, target) }
    }

    fun connectV2(invitation: PairingInvitationV2, offerDecisionProof: Boolean): Boolean {
        val target = mutable.value.recoveryRecordID
        if (target != null && invitation.replacement == null) return false
        return connect(invitation.replacement?.phoneID?.copyBytes()?.suffix()) {
            it.connectV2(invitation, offerDecisionProof, recoveryRecordID = target)
        }
    }

    private fun ByteArray.suffix() = takeLast(4).joinToString("") { "%02X".format(it.toInt() and 255) }

    private fun connect(rePairSuffix: String?, open: suspend (AndroidPairingAttempt) -> PairingTranscript): Boolean {
        if (mutable.value.phase != PairingPhase.INPUT || operation?.isActive == true) return false
        val owner = AndroidPairingAttempt(app, scope, app.pairing)
        attempt = owner
        val suffix = rePairSuffix ?: owner.phoneSuffix
        mutable.value = PairingScreenState(PairingPhase.CONNECTING, suffix, recoveryRecordID = mutable.value.recoveryRecordID)
        operation = scope.launch {
            try {
                val transcript = open(owner)
                if (attempt === owner) {
                    val deadline = owner.deadline
                    mutable.value = mutable.value.copy(phase = PairingPhase.COMPARING, transcript = transcript, comparisonCode = transcript.verificationCode(),
                        expiresElapsedMillis = deadline.expiresElapsedMillis, clockSkewAdvisory = deadline.clockSkewAdvisory)
                    expireAt(owner, deadline.expiresElapsedMillis)
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) {
                if ((app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                    Log.w("RemozioPairing", "Connection failed at ${owner.connectStage.name}")
                }
                val missingBiometric = owner.connectStage == PairingConnectStage.BIOMETRIC_KEY &&
                    app.pairingBiometricReadiness() == PairingBiometricReadiness.NOT_ENROLLED
                val result = app.retirePairing(owner).await()
                if (attempt === owner) {
                    if (result.isSuccess) attempt = null
                    mutable.value = mutable.value.connectionFailed(
                        failure, isRePair = rePairSuffix != null, cleanupSucceeded = result.isSuccess,
                        biometricNotEnrolled = missingBiometric,
                        waitedForMac = owner.connectStage == PairingConnectStage.TRANSCRIPT,
                    )
                }
            }
        }
        return true
    }
    fun confirmComparison() {
        if (!foreground || mutable.value.phase != PairingPhase.COMPARING || operation?.isActive == true) return
        if (mutable.value.expiresElapsedMillis?.let { SystemClock.elapsedRealtime() >= it } == true) {
            expire()
            return
        }
        val owner = checkNotNull(attempt)
        val revision = foregroundRevision
        mutable.value = mutable.value.copy(phase = PairingPhase.PREPARING, mayHaveSavedSetup = true)
        operation = scope.launch {
            try {
                val signer = owner.confirmComparison()
                if (attempt !== owner || !foreground || foregroundRevision != revision) {
                    signer.close()
                    if (attempt === owner) mutable.value = mutable.value.copy(phase = PairingPhase.COMPARING, signer = null)
                } else mutable.value = mutable.value.copy(phase = PairingPhase.BIOMETRIC, signer = signer)
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) {
                if (attempt === owner) {
                    val phase = if (failure is PairingDeadlineExpired) PairingPhase.EXPIRED else PairingPhase.FAILED
                    mutable.value = mutable.value.copy(phase = phase, signer = null)
                }
            }
        }
    }
    fun biometricResult(signer: AndroidPairingBiometrics, result: PairingBiometricResult) {
        if (mutable.value.phase != PairingPhase.BIOMETRIC || mutable.value.signer !== signer) return
        signer.close()
        if (result !is PairingBiometricResult.Signed || !foreground) {
            mutable.value = mutable.value.copy(phase = PairingPhase.COMPARING, signer = null)
            return
        }
        val owner = checkNotNull(attempt)
        mutable.value = mutable.value.copy(phase = PairingPhase.SUBMITTING, signer = null)
        operation = scope.launch {
            try {
                owner.submit(result.proof)
                if (attempt === owner) mutable.value = mutable.value.copy(phase = PairingPhase.COMPLETE)
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) {
                if (attempt !== owner) return@launch
                if (failure is PairingDeadlineExpired) mutable.value = mutable.value.copy(phase = PairingPhase.EXPIRED)
                else checkLostReply(owner)
            }
        }
    }

    /** The Mac can have saved this phone although its reply never came. The attempt must end first, because it holds the saved pairing. */
    private suspend fun checkLostReply(owner: AndroidPairingAttempt) {
        mutable.value = PairingScreenState(PairingPhase.CHECKING, mayHaveSavedSetup = true)
        val ended = app.retirePairing(owner).await().isSuccess
        if (attempt !== owner) return
        if (ended) attempt = null
        val recordID = owner.submittedRecordID
        if (ended && recordID != null) check(recordID)
        else mutable.value = PairingScreenState(PairingPhase.FAILED, mayHaveSavedSetup = !ended)
    }

    /** Asks the Mac whether it saved this pairing. It never sends a proof again. */
    fun checkAgain(recordID: CborValue.Bytes) {
        visibility.show()
        val current = mutable.value
        if (current.phase != PairingPhase.CLOSED && !(current.phase == PairingPhase.FAILED && current.unconfirmedRecordID == recordID)) return
        if (operation?.isActive == true) return
        operation = scope.launch { check(recordID) }
    }

    private suspend fun check(recordID: CborValue.Bytes) {
        mutable.value = PairingScreenState(PairingPhase.CHECKING, mayHaveSavedSetup = true, unconfirmedRecordID = recordID)
        try {
            app.pairingReceipts.recover(recordID)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // The stored list below tells how the check ended.
        }
        mutable.value = checkedPairing(recordID, (app.macs.read() as? MacInventoryState.Ready)?.macs)
    }
    /** A hidden sheet does not count the time. */
    private fun expireAt(owner: AndroidPairingAttempt, elapsedMillis: Long) = scope.launch {
        while (attempt === owner) {
            val remaining = elapsedMillis - SystemClock.elapsedRealtime()
            if (remaining <= 0) { expire(); return@launch }
            delay(remaining)
        }
    }
    fun expire() {
        if (mutable.value.phase == PairingPhase.COMPARING) {
            mutable.value = mutable.value.copy(phase = PairingPhase.EXPIRED, signer = null)
            attempt?.close()
        }
    }
    fun close() {
        if (mutable.value.phase == PairingPhase.CLOSED) return
        afterClosing = PairingScreenState()
        end()
    }

    /** Ends the failed attempt with the same cleanup as [close], then asks for an invitation again. */
    fun startAgain() {
        if (!mutable.value.canStartAgain) return
        afterClosing = PairingScreenState(PairingPhase.INPUT, recoveryRecordID = mutable.value.recoveryRecordID)
        end()
    }

    private fun end() {
        if (mutable.value.phase == PairingPhase.CLOSING) return
        val owner = attempt
        attempt = null
        mutable.value.signer?.close()
        mutable.value = mutable.value.copy(phase = PairingPhase.CLOSING, signer = null)
        operation?.cancel()
        val retiring = owner?.let(app::retirePairing)
        scope.launch {
            val result = retiring?.await()
            operation?.join()
            if (result?.isFailure == true) attempt = owner
            mutable.value = if (result?.isFailure == true) mutable.value.copy(phase = PairingPhase.FAILED)
                else afterClosing
        }
    }
    override fun onCleared() {
        mutable.value.signer?.close()
        attempt?.let(app::retirePairing)
        attempt = null
        job.cancel()
    }
    class Factory(private val app: RemozioApplication) : ViewModelProvider.Factory {
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            require(modelClass == PairingViewModel::class.java)
            @Suppress("UNCHECKED_CAST")
            return PairingViewModel(app) as T
        }
    }
}
