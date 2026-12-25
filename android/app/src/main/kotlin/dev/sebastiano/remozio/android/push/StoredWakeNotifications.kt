package dev.sebastiano.remozio.android.push

import dev.remozio.phone.enrollment.EncryptedEnrollmentStore
import dev.remozio.phone.enrollment.EnrollmentPhase
import dev.remozio.phone.enrollment.StoredPhoneEnrollment
import dev.remozio.phone.push.*
import dev.remozio.phone.requests.ElapsedInstant
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.PushData
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

internal enum class WakeDemandAdmission { NONE, CHECK_JOURNAL, FAILED }
/** [recordID] is present for a known wake, also when a stopped worker repeats it, because its fetch may need a generic alert. */
internal class StoredWakeReceipt(val receipt: WakeReceipt, val demand: WakeDemandAdmission, val recordID: CborValue.Bytes? = null)

/** Reads the trusted archive before each hint. A provider can select a saved tag, never supply a route or identity. */
internal class StoredWakeNotifications(
    private val open: () -> EncryptedEnrollmentStore?,
    private val enrollmentAccess: Mutex,
    private val provider: PushClientOwner,
    private val clock: () -> ElapsedInstant,
    private val post: (CborValue.Bytes, Boolean) -> WakeNotificationResult,
    /** Removes only the generic hints of one record. */
    private val clearHints: (CborValue.Bytes) -> Unit,
    /** Removes every notification of a retired pairing. */
    private val cancel: (CborValue.Bytes) -> Unit,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val admit: ((UUID, StoredPhoneEnrollment, List<StoredPhoneEnrollment>) -> Unit)? = null,
) {
    private class Entry(val record: StoredPhoneEnrollment, val wake: WakeEnrollment)
    private val entries = mutableMapOf<CborValue.Bytes, Entry>()
    private var router = router()

    suspend fun receive(generation: UUID, data: Map<String, String>): WakeReceipt? =
        receiveInternal(generation, data, markDemand = false)?.receipt

    /** Notification publication precedes durable marking. Failure never withdraws a posted alert. */
    suspend fun receiveAndAdmit(generation: UUID, data: Map<String, String>): StoredWakeReceipt? =
        receiveInternal(generation, data, markDemand = true)

    private suspend fun receiveInternal(generation: UUID, data: Map<String, String>, markDemand: Boolean): StoredWakeReceipt? = withContext(dispatcher) {
        val decoded = try { PushData.decode(data) } catch (_: IllegalArgumentException) { null }
        val retained = decoded?.encode() ?: emptyMap()
        enrollmentAccess.withLock {
            try {
                val active = open()?.use { it.snapshot().entries.filter { row -> row.phase == EnrollmentPhase.ACTIVE } } ?: emptyList()
                val current = active.associateBy { it.enrollment.recordID }
                forgetLocked(entries.filter { (id, entry) -> current[id]?.sameConnectionAs(entry.record) != true }.keys.toSet())
                active.forEach { record ->
                    val e = record.enrollment
                    if (e.recordID !in entries) entries[e.recordID] = Entry(record,
                        router.add(e.macID.copyBytes(), e.accountID.copyBytes(), e.epoch.copyBytes(), e.enrollmentTag.copyBytes()))
                }
                provider.withCurrent(generation) {
                    val receipt = router.receive(retained, clock) { wake, alert ->
                        val entry = entries.values.single { it.wake === wake }
                        post(entry.record.enrollment.recordID, alert)
                    }
                    var demand = WakeDemandAdmission.NONE
                    if (markDemand && receipt.reception == WakeReception.ACCEPTED) {
                        val wake = checkNotNull(receipt.enrollment)
                        val entry = entries.values.single { it.wake === wake }
                        try {
                            checkNotNull(admit).invoke(generation, entry.record, active)
                            demand = WakeDemandAdmission.CHECK_JOURNAL
                        } catch (failure: Exception) {
                            router.retryWake(wake, (decoded as PushData.Wake).identifier)
                            if (failure is CancellationException) throw failure
                            demand = WakeDemandAdmission.FAILED
                        }
                    } else if (markDemand && receipt.reception == WakeReception.DUPLICATE) {
                        demand = WakeDemandAdmission.CHECK_JOURNAL
                    }
                    val known = receipt.enrollment?.takeIf {
                        receipt.reception == WakeReception.ACCEPTED || receipt.reception == WakeReception.DUPLICATE
                    }
                    StoredWakeReceipt(receipt, demand, known?.let { wake ->
                        entries.values.single { it.wake === wake }.record.enrollment.recordID
                    })
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { forgetAllLocked(); null }
        }
    }

    /** Pairing changes call this before durable publication, while holding the shared enrollment mutex. */
    fun invalidateRecordsLocked(recordIDs: Set<CborValue.Bytes>) {
        forgetLocked(recordIDs)
        recordIDs.forEach { id -> try { cancel(id) } catch (_: Exception) { } }
    }
    /**
     * A failed read or a changed record says nothing about a pending request. Its connection can still be open,
     * and that connection removes its own request notifications when it closes.
     */
    private fun forgetLocked(recordIDs: Set<CborValue.Bytes>) {
        recordIDs.forEach { id ->
            entries.remove(id)?.let { router.remove(it.wake) }
            try { clearHints(id) } catch (_: Exception) { }
        }
    }
    private fun forgetAllLocked() {
        forgetLocked(entries.keys.toSet())
        router.close(); router = router()
    }
    private fun router() = PushWakeRouter(1024, 4096, 4096, 86_400_000uL, 30_000uL)
}
