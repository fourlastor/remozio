package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.enrollment.EncryptedEnrollmentStore
import dev.remozio.phone.enrollment.EnrollmentPhase
import dev.remozio.protocol.CborValue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Durable checks at a request's deadline. Calls return at once and run in order. */
internal interface MissedRequestJobs {
    /** Replaces a waiting check. A check that finished or was cancelled never starts again. */
    fun schedule(target: CommandNotificationTarget, deadline: ULong)
    fun cancel(target: CommandNotificationTarget)
    fun cancelRecord(recordID: CborValue.Bytes)
}

/** The notification, and a durable note that it was posted. */
internal interface MissedRequestNotices {
    fun post(target: CommandNotificationTarget, mac: String, expired: Boolean): Boolean
    /** True when it was posted earlier and is gone now, so the user dismissed it. */
    fun wasDismissed(target: CommandNotificationTarget): Boolean
    fun remove(target: CommandNotificationTarget)
    /** The check is over. Keeps the notification. */
    fun finished(target: CommandNotificationTarget)
    fun forgetRecord(recordID: CborValue.Bytes)
}

internal enum class MissedRequestCheck { DONE, RETRY }

/**
 * Leaves a notification for a request that expired before the user saw it.
 * A phone in the background does not learn that a request was cancelled or answered elsewhere, so it asks the Mac
 * before it says that the command did not run.
 */
internal class MissedRequests(
    private val open: () -> EncryptedEnrollmentStore?,
    private val enrollmentAccess: Mutex,
    /** Throws when the Mac does not answer. */
    private val ask: suspend (CommandNotificationTarget) -> RequestAnswer,
    private val jobs: MissedRequestJobs,
    private val notices: MissedRequestNotices,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    /** The user handled these, or the Mac reported a result. The jobs keep the same fact across processes. */
    private val settled = LinkedHashSet<String>()

    fun expect(target: CommandNotificationTarget, deadline: ULong) = synchronized(settled) {
        if (target.encode() !in settled) jobs.schedule(target, deadline)
    }

    /** The user opened or decided the request, or it ended in another way. It was not missed. */
    fun settle(target: CommandNotificationTarget): Unit = synchronized(settled) {
        if (!settled.add(target.encode())) return
        if (settled.size > MAXIMUM_SETTLED) settled.remove(settled.first())
        jobs.cancel(target)
        notices.remove(target)
    }

    /** Pairing changes call this under the enrollment mutex. The caller removes the notifications of the pairing. */
    fun forgetRecord(recordID: CborValue.Bytes) {
        try { jobs.cancelRecord(recordID) } finally { notices.forgetRecord(recordID) }
    }

    suspend fun check(target: CommandNotificationTarget, lastAttempt: Boolean): MissedRequestCheck = withContext(dispatcher) {
        if (isSettled(target) || notices.wasDismissed(target)) return@withContext finish(target)
        // Null means that the Mac did not answer.
        val answer = try { ask(target) } catch (cancelled: CancellationException) {
            // The attempt can time out by itself. Only this job's own cancellation ends the check.
            coroutineContext.ensureActive(); null
        } catch (_: Exception) { null }
        val retry = when (answer) {
            RequestAnswer.EXPIRED -> { if (!publish(target, expired = true)) return@withContext again(target, lastAttempt); false }
            RequestAnswer.UNKNOWN -> { if (!publish(target, expired = false)) return@withContext again(target, lastAttempt); false }
            RequestAnswer.ENDED -> { notices.remove(target); false }
            // The app is connected and learns the result by itself soon.
            RequestAnswer.PENDING -> true
            RequestAnswer.BUSY -> { if (lastAttempt) publish(target, expired = false); true }
            null -> { publish(target, expired = false); true }
        }
        if (retry) again(target, lastAttempt) else finish(target)
    }

    private fun again(target: CommandNotificationTarget, lastAttempt: Boolean) =
        if (lastAttempt) finish(target) else MissedRequestCheck.RETRY

    private fun finish(target: CommandNotificationTarget): MissedRequestCheck {
        notices.finished(target)
        return MissedRequestCheck.DONE
    }

    /** Pairing removal holds the same mutex, so a notification cannot appear after it. False: the pairing was not readable. */
    private suspend fun publish(target: CommandNotificationTarget, expired: Boolean): Boolean = enrollmentAccess.withLock {
        val record = try {
            open()?.use { store -> store.snapshot().entries.singleOrNull {
                it.phase == EnrollmentPhase.ACTIVE && it.enrollment.recordID == target.recordID
            } }?.enrollment
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: Exception) { return@withLock false }
        if (record == null || record.epoch != target.epoch) return@withLock true
        synchronized(settled) {
            if (target.encode() !in settled && !notices.wasDismissed(target)) notices.post(target, record.label, expired)
        }
        true
    }

    private fun isSettled(target: CommandNotificationTarget) = synchronized(settled) { target.encode() in settled }

    private companion object { const val MAXIMUM_SETTLED = 1_024 }
}
