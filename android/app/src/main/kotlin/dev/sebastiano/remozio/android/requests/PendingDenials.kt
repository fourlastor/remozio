package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.ElapsedInstant
import dev.remozio.protocol.ApprovalMessage
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.DecisionRefusalFrame
import dev.remozio.protocol.RequestPhase
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/** What the approval sheet needs. A denial is only the user's intent until the Mac signs a result. */
internal interface DenialQueue {
    /** Encoded targets that the user denied on this phone. This phone must never approve them, also after the delivery ended. */
    val denied: StateFlow<Set<String>>
    /** Encoded targets whose denial is still on its way. */
    val pending: StateFlow<Set<String>>
    /** Returns at once. A second call for the same request changes nothing. */
    fun deny(target: CommandNotificationTarget)
}

/** Holds identities and times only: no command, and no signature. [deadline] is elapsed realtime of the boot number [boot]. */
internal class DenialRecord(
    val target: CommandNotificationTarget,
    val deadline: ULong,
    val boot: Int,
    val deniedAtMillis: Long,
    val finished: Boolean,
) {
    fun finish() = DenialRecord(target, deadline, boot, deniedAtMillis, finished = true)
    fun encode() = listOf(VERSION, deadline, boot, deniedAtMillis, if (finished) DONE else OPEN).joinToString(":")
    override fun toString() = "DenialRecord(redacted)"

    companion object {
        private const val VERSION = "v1"
        private const val OPEN = "open"
        private const val DONE = "done"
        fun decode(target: String, value: String): DenialRecord? {
            val fields = value.split(':')
            if (fields.size != 5 || fields[0] != VERSION || fields[4] !in setOf(OPEN, DONE)) return null
            return DenialRecord(CommandNotificationTarget.decode(target) ?: return null, fields[1].toULongOrNull() ?: return null,
                fields[2].toIntOrNull() ?: return null, fields[3].toLongOrNull() ?: return null, fields[4] == DONE)
        }
    }
}

/** Survives the process. */
internal interface DenialStore {
    fun load(): List<DenialRecord>
    fun save(record: DenialRecord)
    fun remove(target: CommandNotificationTarget)
}

internal enum class DenialResult {
    /** The Mac signed a result without an approval. */
    CONFIRMED,
    /** The pairing is gone, so nobody waits for this answer. */
    OBSOLETE,
    /** The request expired, or this phone could not reach the Mac at all. */
    NOT_DELIVERED,
    /** The Mac had accepted an approval first. */
    TOO_LATE,
    /** The denial may have reached the Mac, but the Mac did not confirm it. */
    UNCONFIRMED,
}

/** Null while the Mac still waits for a decision. */
internal fun denialResult(phase: RequestPhase): DenialResult? = when (phase) {
    RequestPhase.QUEUED, RequestPhase.PRESENTED -> null
    RequestPhase.DECLINED, RequestPhase.CANCELLED -> DenialResult.CONFIRMED
    RequestPhase.EXPIRED -> DenialResult.NOT_DELIVERED
    RequestPhase.AUTHORIZED, RequestPhase.EXECUTING, RequestPhase.SUCCEEDED, RequestPhase.FAILED -> DenialResult.TOO_LATE
    RequestPhase.UNKNOWN -> DenialResult.UNCONFIRMED
}

/**
 * The application owns each denial from the tap until the Mac signs a result or the request runs out of time.
 * A denial needs no biometrics, and a request without an approval never runs, so it can be sent without the user.
 * Approvals never pass through here.
 */
internal class PendingDenials(
    private val scope: CoroutineScope,
    private val store: DenialStore,
    /** Asks Android to keep the process working, and to start it again when it ends early. */
    private val schedule: (CommandNotificationTarget) -> Unit,
    private val connect: suspend (recordID: CborValue.Bytes) -> CommandConnection,
    private val reconnect: (CommandConnection) -> Unit,
    /** Signs only for a live session that holds the request. */
    private val sign: (CommandConnection, CommandRequestSession) -> ApprovalMessage,
    /** The Mac name is null when the phone could not read its pairing. */
    private val notifyFailure: (CommandNotificationTarget, macName: String?, DenialResult) -> Unit,
    private val onDenied: (CommandNotificationTarget) -> Unit = {},
    private val askTimeoutMillis: () -> Long = { 30_000L },
    private val clock: () -> ElapsedInstant,
    private val boot: () -> Int,
    private val wallClock: () -> Long = System::currentTimeMillis,
) : DenialQueue {
    /** What one delivery knows. The signed message is reused, so the Mac sees one decision. */
    private class Progress {
        var message: ApprovalMessage? = null
        @Volatile var mayHaveReachedMac = false
    }

    private val monitor = Any()
    private val records = mutableMapOf<String, DenialRecord>()
    private val running = mutableMapOf<String, Deferred<Unit>>()
    private var loaded = false
    private val writing = Mutex()
    private val mutableDenied = MutableStateFlow<Set<String>>(emptySet())
    override val denied = mutableDenied.asStateFlow()
    private val mutablePending = MutableStateFlow<Set<String>>(emptySet())
    override val pending = mutablePending.asStateFlow()

    /** The last check before an approval is written. It also knows the denials of an earlier process. */
    fun isDenied(target: CommandNotificationTarget): Boolean = synchronized(monitor) {
        load()
        target.encode() in records
    }

    override fun deny(target: CommandNotificationTarget) {
        synchronized(monitor) {
            load()
            if (target.encode() in records) return
            add(target)
        }
        start(target, fresh = true)
        scope.launch {
            persist(target)
            try { schedule(target) } catch (_: Exception) { /* This process still delivers it. */ }
            try { onDenied(target) } catch (_: Exception) { /* A local notification must not stop a denial. */ }
        }
    }

    /** Continues the denials of an earlier process. Reads storage. */
    suspend fun resume() {
        val open = synchronized(monitor) {
            load()
            val now = wallClock()
            val old = records.values.filter { it.finished && now - it.deniedAtMillis !in 0..RETENTION_MILLIS }
            old.forEach { records.remove(it.target.encode()) }
            mutableDenied.value = records.keys.toSet()
            old.map { it.target } to records.values.filter { !it.finished }
        }
        open.second.forEach { start(it.target, fresh = false) }
        writing.withLock { open.first.forEach(store::remove) }
    }

    /** The durable job waits here. The job itself proves that the user denied, also when the record was lost. */
    suspend fun deliver(target: CommandNotificationTarget) {
        var restored = false
        synchronized(monitor) {
            load()
            if (target.encode() !in records) { add(target); restored = true }
        }
        if (restored) persist(target)
        start(target, fresh = false).await()
    }

    /** Call under [monitor]. */
    private fun load() {
        if (loaded) return
        store.load().forEach { records[it.target.encode()] = it }
        loaded = true
        mutableDenied.value = records.keys.toSet()
    }

    /** Call under [monitor]. */
    private fun add(target: CommandNotificationTarget) {
        val record = DenialRecord(target, clock().milliseconds + APPROVAL_TIME_LIMIT_MILLIS.toULong(), boot(), wallClock(), finished = false)
        records[target.encode()] = record
        mutableDenied.value = records.keys.toSet()
    }

    /** Writes the newest state, so a late write cannot bring back an older one. */
    private suspend fun persist(target: CommandNotificationTarget) = writing.withLock {
        val record = synchronized(monitor) { records[target.encode()] } ?: return@withLock
        try { store.save(record) } catch (_: Exception) { /* The durable job still names the request. */ }
    }

    /** [fresh]: this process saw the tap, so it knows about every send. */
    private fun start(target: CommandNotificationTarget, fresh: Boolean): Deferred<Unit> = synchronized(monitor) {
        val key = target.encode()
        running[key]?.let { return it }
        val record = records[key]
        if (record == null || record.finished) return CompletableDeferred(Unit)
        mutablePending.update { it + key }
        scope.async { run(record, fresh) }.also { job ->
            running[key] = job
            job.invokeOnCompletion { synchronized(monitor) { running.remove(key, job) } }
        }
    }

    private suspend fun run(record: DenialRecord, fresh: Boolean) {
        val target = record.target
        val progress = Progress()
        val limit = remainingMillis(record)
        val answer = try {
            if (limit == 0L) null else withTimeoutOrNull(limit + ANSWER_GRACE_MILLIS) { send(target, progress) }
        } finally { mutablePending.update { it - target.encode() } }
        val result = answer ?: ask(target, sent = !fresh || progress.mayHaveReachedMac)
        if (result != DenialResult.CONFIRMED && result != DenialResult.OBSOLETE) report(target, result)
        synchronized(monitor) { records.computeIfPresent(target.encode()) { _, current -> current.finish() } }
        persist(target)
    }

    /** After a restart of the phone, the old clock says nothing. The Mac's limit is then the only known one. */
    private fun remainingMillis(record: DenialRecord): Long {
        val now = clock().milliseconds
        if (record.boot != boot()) return APPROVAL_TIME_LIMIT_MILLIS
        return if (record.deadline <= now) 0L else (record.deadline - now).coerceAtMost(APPROVAL_TIME_LIMIT_MILLIS.toULong()).toLong()
    }

    /** Returns null when the time to answer ended without a signed result. */
    private suspend fun send(target: CommandNotificationTarget, progress: Progress): DenialResult? {
        while (true) {
            val connection = try { connect(target.recordID) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (_: CommandEnrollmentUnavailable) { return DenialResult.OBSOLETE }
                catch (_: Exception) { delay(RETRY_MILLIS); continue }
            if (connection.record.enrollment.epoch != target.epoch) return DenialResult.OBSOLETE
            val (session, known) = find(connection, target)
            if (known != null) return known
            if (session != null) {
                val left = session.snapshot(clock).status?.timing?.authorizationRemainingUpperBoundMs
                    ?.coerceAtMost(APPROVAL_TIME_LIMIT_MILLIS.toULong())?.toLong() ?: APPROVAL_TIME_LIMIT_MILLIS
                val answer = withTimeoutOrNull(left + ANSWER_GRACE_MILLIS) { exchange(connection, session, progress) } ?: return null
                answer.result?.let { return it }
            }
            // The connection was replaced. Its successor receives the request again.
            delay(RETRY_MILLIS)
        }
    }

    /** Both are null when the connection was replaced. */
    private data class Found(val session: CommandRequestSession?, val result: DenialResult?)

    /**
     * Waits until the Mac offers the request, or signs that it needs no answer any more. A Mac offers only open requests,
     * so a request that ended before this process started appears only when the phone asks for it.
     */
    private suspend fun find(connection: CommandConnection, target: CommandNotificationTarget): Found = coroutineScope {
        val found = CompletableDeferred<Found>()
        val offered = launch {
            val session = combine(connection.requests, connection.connectionState) { requests, state ->
                requests.firstOrNull { it.identity.requestID == target.requestID && it.issuedRequestDigest == target.digest } to state
            }.first { (session, state) -> session != null || state == CommandConnectionState.CLOSED }.first
            found.complete(Found(session, null))
        }
        val asked = launch {
            connection.watchPhase(target.requestID, target.digest, OFFER_WAIT_MILLIS) { phase ->
                denialResult(phase)?.let { found.complete(Found(null, it)) }
            }
        }
        try { found.await() } finally { offered.cancel(); asked.cancel() }
    }

    /** A null [result] means that the session ended without one. */
    private class Answer(val result: DenialResult?)

    private suspend fun exchange(connection: CommandConnection, session: CommandRequestSession, progress: Progress): Answer = coroutineScope {
        val answer = CompletableDeferred<Answer>()
        val watching = launch {
            combine(session.revisions, session.closed) { _, _ -> session.snapshot(clock) }.first { snapshot ->
                val result = snapshot.status?.status?.phase?.let(::denialResult)
                if (result != null || snapshot.closed) answer.complete(Answer(result))
                answer.isCompleted
            }
        }
        val sending = launch { sendUntilAnswered(connection, session, progress, answer) }
        try { answer.await() } finally { watching.cancel(); sending.cancel() }
    }

    private suspend fun sendUntilAnswered(connection: CommandConnection, session: CommandRequestSession, progress: Progress,
                                          answer: CompletableDeferred<Answer>) {
        var wait = FIRST_ANSWER_WAIT_MILLIS
        while (true) {
            connection.connectionState.first { it == CommandConnectionState.CONNECTED }
            val before = progress.mayHaveReachedMac
            try {
                val message = progress.message ?: sign(connection, session).also { progress.message = it }
                val refused: (DecisionRefusalFrame.Reason, () -> Boolean) -> Unit = { _, isCurrent ->
                    if (isCurrent()) answer.complete(Answer(DenialResult.UNCONFIRMED))
                }
                progress.mayHaveReachedMac = true
                if (before) connection.sendAgain(session, message, { reconnect(connection) }, onRefusal = refused)
                else connection.send(session, message, refused)
                // The Mac answers every copy with its signed status. Silence means that the connection is lost.
                delay(wait)
                wait = (wait * 2).coerceAtMost(MAXIMUM_ANSWER_WAIT_MILLIS)
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: CommandDecisionNotSent) { progress.mayHaveReachedMac = before; delay(RETRY_MILLIS) }
            catch (_: Exception) {
                // Without a message, the signing failed and nothing was written.
                if (progress.message == null) progress.mayHaveReachedMac = before
                delay(RETRY_MILLIS)
            }
        }
    }

    /** The time is over. The Mac may still know what happened. [sent]: a denial may have reached it. */
    private suspend fun ask(target: CommandNotificationTarget, sent: Boolean): DenialResult {
        repeat(ASK_ATTEMPTS) { attempt ->
            // The live connection may still be closing.
            if (attempt > 0) delay(RETRY_MILLIS)
            try {
                val connection = connect(target.recordID)
                if (connection.record.enrollment.epoch != target.epoch) return DenialResult.OBSOLETE
                return connection.askPhase(target.requestID, target.digest, askTimeoutMillis())?.let(::denialResult)
                    ?: DenialResult.UNCONFIRMED
            } catch (_: CancellationException) {
                // The question can time out by itself, and a new live connection can replace it.
                currentCoroutineContext().ensureActive()
            } catch (_: CommandEnrollmentUnavailable) { return DenialResult.OBSOLETE }
            catch (_: Exception) { /* The Mac was not reachable. */ }
        }
        return if (sent) DenialResult.UNCONFIRMED else DenialResult.NOT_DELIVERED
    }

    private suspend fun report(target: CommandNotificationTarget, result: DenialResult) {
        val name = try { connect(target.recordID).record.enrollment.label }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (_: CommandEnrollmentUnavailable) { return }
            catch (_: Exception) { null }
        try { notifyFailure(target, name, result) } catch (_: Exception) { }
    }

    private companion object {
        /** The Mac's last status can arrive just after the deadline. */
        const val ANSWER_GRACE_MILLIS = 5_000L
        const val RETRY_MILLIS = 1_000L
        /** A new connection offers its open requests first. */
        const val OFFER_WAIT_MILLIS = 2_000L
        const val FIRST_ANSWER_WAIT_MILLIS = 5_000L
        const val MAXIMUM_ANSWER_WAIT_MILLIS = 30_000L
        const val ASK_ATTEMPTS = 3
        /** Longer than any request lives. */
        const val RETENTION_MILLIS = 86_400_000L
    }
}
