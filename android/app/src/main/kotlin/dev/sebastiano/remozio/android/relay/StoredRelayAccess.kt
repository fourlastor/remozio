package dev.sebastiano.remozio.android.relay

import dev.remozio.phone.enrollment.EncryptedEnrollmentStore
import dev.remozio.phone.enrollment.EnrollmentPhase
import dev.remozio.phone.enrollment.StoredPhoneEnrollment
import dev.remozio.phone.relay.PhoneRelayGrant
import dev.remozio.phone.transport.PhoneRelayAccess
import dev.remozio.phone.transport.PhoneRelayRefusal
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.PhoneRelayFailure
import dev.remozio.protocol.PhoneRelayFrame
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit

/** Every call holds the enrollment lock. A damaged file reads as null, and the next write replaces it. */
internal interface RelayGrantFiles {
    fun records(): Set<CborValue.Bytes>
    fun read(recordID: CborValue.Bytes): PhoneRelayGrant?
    fun write(recordID: CborValue.Bytes, grant: PhoneRelayGrant)
    fun delete(recordID: CborValue.Bytes)
}

internal enum class RelayAccessOutcome(
    /** Asking again soon can change the answer. */
    val repeat: Boolean,
) {
    READY(false),
    /** The relay has not accepted the secret yet, or the Mac cannot answer now. */
    WAITING(true),
    /** The Mac did not answer. It is not on this network, or its Remozio is too old for the question. */
    UNREACHABLE(true),
    /** The Mac has no relay. */
    OFF(false),
    INCOMPATIBLE(false),
    /** The pairing is gone. */
    OBSOLETE(false),
}

/** Gets relay access for each pairing and keeps it. Network operations never hold the enrollment lock. */
internal class StoredRelayAccess(
    private val open: () -> EncryptedEnrollmentStore?,
    private val enrollmentAccess: Mutex,
    private val files: RelayGrantFiles,
    private val ask: suspend (StoredPhoneEnrollment, ByteArray) -> PhoneRelayFrame,
    private val nowMillis: () -> Long,
    private val newSecret: () -> ByteArray,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private class Entry {
        val operation = Mutex()
        /** When the Mac last said that the relay is ready. */
        @Volatile var readyAt: Long? = null
    }
    private val entries = ConcurrentHashMap<CborValue.Bytes, Entry>()
    private val jobs = ConcurrentHashMap<CborValue.Bytes, Job>()

    /** Forgets removed pairings and asks every Mac. True when asking again soon cannot change anything. */
    suspend fun refreshAll(): Boolean = withContext(dispatcher) {
        val active = enrollmentAccess.withLock {
            val ids = active().map { it.enrollment.recordID }.toSet()
            (files.records() - ids).forEach(files::delete)
            entries.keys.retainAll(ids)
            ids
        }
        val slots = Semaphore(MAXIMUM_CONCURRENT)
        // A failure of one Mac must not stop the others.
        val results = active.map { async { runCatching { slots.withPermit { refresh(it) } } } }.awaitAll()
        currentCoroutineContext().ensureActive()
        results.none { it.getOrThrow().repeat }
    }

    /** Asks one Mac, unless it said a short time ago that the relay is ready. */
    suspend fun refresh(recordID: CborValue.Bytes): RelayAccessOutcome = withContext(dispatcher) {
        val entry = entries.getOrPut(recordID) { Entry() }
        entry.operation.withLock {
            try {
                coroutineScope {
                    val job = coroutineContext.job
                    try {
                        // A new address needs a new secret, so its first answer leads to a second question.
                        repeat(2) { exchange(recordID, entry, job)?.let { return@coroutineScope it } }
                        RelayAccessOutcome.WAITING
                    } finally { jobs.remove(recordID, job) }
                }
            } catch (_: CancellationException) {
                currentCoroutineContext().ensureActive()
                RelayAccessOutcome.OBSOLETE
            }
        }
    }

    /** Null means that the phone must ask again at once, with a new secret. */
    private suspend fun exchange(recordID: CborValue.Bytes, entry: Entry, job: Job): RelayAccessOutcome? {
        val (record, hash) = enrollmentAccess.withLock {
            val record = active().singleOrNull { it.enrollment.recordID == recordID } ?: return RelayAccessOutcome.OBSOLETE
            jobs[recordID] = job
            val stored = files.read(recordID)
            val readyAt = entry.readyAt
            if (stored?.ready == true && readyAt != null && nowMillis() - readyAt in 0 until READY_MILLIS) return RelayAccessOutcome.READY
            val grant = stored ?: PhoneRelayGrant.create(newSecret()).also { files.write(recordID, it) }
            record to grant.secretHash
        }
        val answer = try { ask(record, hash) }
        catch (failure: Exception) {
            if (failure is CancellationException) currentCoroutineContext().ensureActive()
            else if (failure !is IOException) throw failure
            return RelayAccessOutcome.UNREACHABLE
        }
        return enrollmentAccess.withLock {
            if (active().none { it.enrollment.recordID == recordID && it.sameConnectionAs(record) }) return RelayAccessOutcome.OBSOLETE
            when (answer) {
                is PhoneRelayFrame.Route -> {
                    val current = files.read(recordID) ?: return null
                    val next = current.answered(hash, answer.route, newSecret)
                    if (next !== current) files.write(recordID, next)
                    entry.readyAt = if (next.ready) nowMillis() else null
                    when {
                        next.ready -> RelayAccessOutcome.READY
                        next.secretHash.contentEquals(hash) -> RelayAccessOutcome.WAITING
                        else -> null
                    }
                }
                is PhoneRelayFrame.Off -> { files.delete(recordID); entry.readyAt = null; RelayAccessOutcome.OFF }
                is PhoneRelayFrame.Failure -> when (answer.failure) {
                    PhoneRelayFailure.UNAVAILABLE -> RelayAccessOutcome.WAITING
                    PhoneRelayFailure.INCOMPATIBLE -> RelayAccessOutcome.INCOMPATIBLE
                }
                is PhoneRelayFrame.Allow -> RelayAccessOutcome.INCOMPATIBLE
            }
        }
    }

    /** What the phone has for this pairing now, without a question to the Mac. */
    suspend fun current(recordID: CborValue.Bytes): PhoneRelayGrant? =
        withContext(dispatcher) { enrollmentAccess.withLock { files.read(recordID) } }

    /** The relay refused [used]. The phone can get new access only from the Mac, over the local network. */
    suspend fun refused(recordID: CborValue.Bytes, used: PhoneRelayAccess, reason: PhoneRelayRefusal.Reason): Unit = withContext(dispatcher) {
        enrollmentAccess.withLock {
            if (active().none { it.enrollment.recordID == recordID }) return@withLock
            val current = files.read(recordID) ?: return@withLock
            val next = current.refused(used, reason, newSecret)
            if (next !== current) files.write(recordID, next)
        }
    }

    /** Pairing invokes this before it changes the pairings, under the enrollment lock. [refreshAll] deletes the files after the change. */
    fun invalidateRecordsLocked(ids: Set<CborValue.Bytes>) { ids.forEach { jobs.remove(it)?.cancel() } }

    private fun active(): List<StoredPhoneEnrollment> =
        open()?.use { it.snapshot().entries.filter { row -> row.phase == EnrollmentPhase.ACTIVE } } ?: emptyList()

    override fun toString() = "StoredRelayAccess(redacted)"

    private companion object {
        /** The owner can replace a token or the address at any time, so the phone also asks when everything works. */
        const val READY_MILLIS = 3_600_000L
        const val MAXIMUM_CONCURRENT = 4
    }
}
