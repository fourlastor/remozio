package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.push.WakeNotificationResult
import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.ElapsedInstant
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.RequestPhase
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf

/** The approval time limit of the Mac. The phone uses it only when it does not know the signed time that is left. */
internal const val APPROVAL_TIME_LIMIT_MILLIS = 300_000L

/** One notification to publish. An [update] must not bring back a dismissed notification. */
internal class CommandRequestNotice(
    val target: CommandNotificationTarget,
    val text: CommandNotificationText,
    val lifetimeMillis: Long,
    /** False when the signed status or the clock gives no reliable time left. */
    val countdown: Boolean,
    val update: Boolean,
    /** True until this request alerted once. */
    val alert: Boolean,
)

/** Observes signed request state only. It owns no transport, key, enrollment or decision action. */
internal class CommandRequestNotifications(
    private val clock: () -> ElapsedInstant,
    private val post: (CommandRequestNotice) -> WakeNotificationResult,
    /** Returns false when the notification was no longer there. */
    private val cancel: (CommandNotificationTarget) -> Boolean,
    /** A request was shown, or its deadline moved. The deadline uses [clock]. */
    private val expect: (CommandNotificationTarget, ULong) -> Unit = { _, _ -> },
    /** The Mac signed a result that is not an expiry. */
    private val ended: (CommandNotificationTarget) -> Unit = {},
    /** The user already denied it here, so the notification must not offer the choice again. */
    private val denied: (CommandNotificationTarget) -> Boolean = { false },
    /** A live connection reported the end of a shown request that this phone did not decide. The Mac also sends a wake for it. */
    private val endedElsewhere: (CborValue.Bytes) -> Unit = {},
    /** The requests of one pairing that Android shows. */
    private val shown: (CborValue.Bytes) -> List<CommandNotificationTarget> = { emptyList() },
) {
    private class Pending(val target: CommandNotificationTarget, val text: CommandNotificationText,
                          val now: ULong, val deadline: ULong?, val certain: Boolean)
    /** What this process knows about one request. It outlives the connection, so a new connection does not alert again. */
    private class Attempt(val target: CommandNotificationTarget) {
        /** The connection that shows it, or null after its notification was removed. */
        var owner: CommandConnection? = null
        var deadline: ULong? = null
        var alerted = false
        var dismissed = false
        var posted = false
        var postedAt = 0uL
        var postedUntil = 0uL
        var postedDeadline: ULong? = null
        var countdown = false
    }
    private val attempts = LinkedHashMap<String, Attempt>()

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observe(scope: CoroutineScope, connection: CommandConnection): Job = scope.launch {
        val owner = currentCoroutineContext().job
        val retirement = launch(start = CoroutineStart.UNDISPATCHED) {
            connection.connectionState.first { it == CommandConnectionState.CLOSED }
            owner.cancel()
        }
        try {
            connection.requests.flatMapLatest { sessions ->
                if (sessions.isEmpty()) flowOf(emptyList()) else combine(sessions.map { session ->
                    combine(session.revisions, session.closed) { _, _ -> session }
                }) { it.toList() }
            }.collectLatest { sessions ->
                while (true) {
                    // Without a new status, the only possible change is that a request runs out of time.
                    val wait = publish(currentCoroutineContext().job, connection, sessions) ?: break
                    delay(wait)
                }
            }
        } finally {
            retirement.cancel()
            synchronized(attempts) { withdraw(connection) { true } }
        }
    }

    /**
     * After a complete snapshot. An earlier process of the app can leave a request on the screen that has ended since.
     * This process never showed it, and the snapshot names every request that is still open. It ended, so nobody missed it.
     */
    fun removeLeftovers(connection: CommandConnection): Unit = synchronized(attempts) {
        if (connection.capacityLimited.value) return@synchronized
        val named = connection.requests.value.filterNot(::hasEnded).map { CommandNotificationTarget.from(connection.record, it).encode() }.toSet()
        shown(connection.record.enrollment.recordID).filter { it.encode() !in named && it.encode() !in attempts }
            .forEach { try { ended(it) } finally { cancel(it) } }
    }

    /** Returns the time until the next request expires. */
    private fun publish(job: Job, connection: CommandConnection, sessions: List<CommandRequestSession>): Long? = synchronized(attempts) {
        job.ensureActive()
        val record = connection.record.enrollment
        val retained = StoredCommandOwner(record.recordID, record.macID, record.accountID, record.label, connection)
        val desired = sessions.mapNotNull { pending(retained, it) }.associateBy { it.target.encode() }.filter { (key, request) ->
            // A deadline can only move earlier, also on another connection.
            val known = attempts[key]?.deadline
            known == null || known > request.now
        }
        val over = sessions.filter { hasEnded(it) }.map { it to CommandNotificationTarget.from(ScopedCommandRequest(retained, it)) }
            .filter { (_, target) -> target.encode() in attempts }
        // The snapshot after a wake answers that wake itself, so only a live connection counts here.
        if (connection.connectionState.value == CommandConnectionState.CONNECTED && over.any { (session, target) ->
                attempts[target.encode()]?.owner === connection &&
                    session.snapshot(clock).status?.status?.decisionPhoneID?.contentEquals(record.phoneID.copyBytes()) != true
            }) endedElsewhere(record.recordID)
        over.forEach { (_, target) -> ended(target) }
        withdraw(connection) { it !in desired }
        forget()
        desired.mapNotNull { (key, request) ->
            // Retain before publication, including uncertain publication failures, for eventual cancellation.
            val attempt = attempts.getOrPut(key) { Attempt(request.target) }
            attempt.owner = connection
            val known = attempt.deadline
            val deadline = if (known != null && request.deadline != null) minOf(known, request.deadline) else known ?: request.deadline
            attempt.deadline = deadline
            show(job, attempt, request, deadline)
            deadline?.let { (it - request.now).coerceIn(1uL, MAXIMUM_WAIT_MILLIS).toLong() }
        }.minOrNull()
    }

    private fun show(job: Job, attempt: Attempt, request: Pending, deadline: ULong?) {
        if (attempt.dismissed) return
        val countdown = deadline != null && request.certain
        val shown = attempt.postedDeadline
        val earlier = shown != null && deadline != null && shown - deadline >= DEADLINE_TOLERANCE_MILLIS
        if (attempt.posted && countdown == attempt.countdown && !earlier && (shown == null) == (deadline == null)) return
        val lifetime = if (deadline == null) APPROVAL_TIME_LIMIT_MILLIS
            else (deadline - request.now).coerceIn(1uL, Long.MAX_VALUE.toULong()).toLong()
        job.ensureActive()
        try {
            val notice = CommandRequestNotice(request.target, request.text, lifetime, countdown,
                update = attempt.posted, alert = !attempt.alerted)
            if (post(notice) != WakeNotificationResult.POSTED) return
            if (!attempt.posted) attempt.postedAt = request.now
            attempt.postedUntil = request.now + lifetime.toULong()
            attempt.posted = true; attempt.alerted = true
            attempt.postedDeadline = deadline; attempt.countdown = countdown
            deadline?.let { expect(request.target, it) }
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: Exception) { /* Other signed updates remain observable after a local publication failure. */ }
    }

    /** Another connection may already show the same request, so each one removes only its own notifications. */
    private fun withdraw(connection: CommandConnection, selected: (String) -> Boolean) {
        attempts.filter { (key, attempt) -> attempt.owner === connection && selected(key) }.values.forEach { attempt ->
            try {
                val visible = cancel(attempt.target)
                val now = clock().milliseconds
                // Android lists a new notification with a short delay, and removes it by itself when its time ends.
                if (!visible && attempt.posted && now in attempt.postedAt + SETTLED_MILLIS..<attempt.postedUntil) attempt.dismissed = true
                attempt.owner = null; attempt.posted = false
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { /* Keep the owner for later cancellation or retirement. */ }
        }
    }

    /** Keeps a request until its signed time is over. The size limit covers requests without a known time. */
    private fun forget() {
        val now = clock().milliseconds
        attempts.values.removeAll { attempt -> attempt.owner == null && attempt.deadline?.let { now > it && now - it > RETENTION_MILLIS } == true }
        val excess = attempts.size - MAXIMUM_ATTEMPTS
        if (excess > 0) attempts.filterValues { it.owner == null }.keys.take(excess).forEach(attempts::remove)
    }

    private fun hasEnded(session: CommandRequestSession) = session.snapshot(clock).status?.status?.phase
        ?.let { it !in setOf(RequestPhase.QUEUED, RequestPhase.PRESENTED, RequestPhase.EXPIRED) } == true

    private fun pending(owner: StoredCommandOwner, session: CommandRequestSession): Pending? {
        // The sample precedes the tracker's own sample, so this deadline is never later than the signed one.
        val now = clock().milliseconds
        val snapshot = session.snapshot(clock)
        val status = snapshot.status ?: return null
        val capture = snapshot.capture ?: return null
        if (snapshot.closed || status.status.phase !in setOf(RequestPhase.QUEUED, RequestPhase.PRESENTED)) return null
        val remaining = status.timing.authorizationRemainingUpperBoundMs
        if (remaining == 0uL) return null
        val deadline = remaining?.let { if (ULong.MAX_VALUE - now < it) ULong.MAX_VALUE else now + it }
        val target = CommandNotificationTarget.from(ScopedCommandRequest(owner, session))
        if (denied(target)) return null
        return Pending(target,
            CommandNotificationText.create(capture, owner.label), now, deadline, !status.timing.clockUncertain)
    }

    private companion object {
        /** Smaller corrections do not justify another post. */
        const val DEADLINE_TOLERANCE_MILLIS = 1_000uL
        const val MAXIMUM_WAIT_MILLIS = 3_600_000uL
        const val SETTLED_MILLIS = 2_000uL
        /** A later status can claim slightly more time than an earlier one. */
        const val RETENTION_MILLIS = 60_000uL
        const val MAXIMUM_ATTEMPTS = 1_024
    }
}
