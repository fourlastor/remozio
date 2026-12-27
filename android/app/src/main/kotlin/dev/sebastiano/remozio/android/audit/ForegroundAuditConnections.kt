package dev.sebastiano.remozio.android.audit

import dev.remozio.phone.audit.AuditSyncFailure
import dev.remozio.phone.audit.AuditSyncPhase
import dev.remozio.phone.audit.PhoneAuditSyncConnection
import dev.remozio.phone.enrollment.StoredPhoneEnrollment
import dev.remozio.protocol.CborValue
import java.util.Collections
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

internal sealed interface ForegroundAuditPeerState {
    data object Loading : ForegroundAuditPeerState
    data object Unavailable : ForegroundAuditPeerState
    class Ready(val connection: PhoneAuditSyncConnection) : ForegroundAuditPeerState
}

/** Local loading and sync state only. Neither a cache nor a completed round proves current Mac presence. */
internal class ForegroundAuditPeer(val record: StoredPhoneEnrollment) {
    private val mutableState = MutableStateFlow<ForegroundAuditPeerState>(ForegroundAuditPeerState.Loading)
    val state = mutableState.asStateFlow()
    private val monitor = Any()
    private val requests = Channel<Boolean>(1)
    private var accepting = false
    private var paused = false
    // The Mac recorded a request change that no round has read yet. Any number of changes needs one round.
    private var changed = false
    private val mutableWorking = MutableStateFlow(true)
    val working = mutableWorking.asStateFlow()
    /** One explicit round at a time. Busy clicks never queue behind an active round. */
    fun request(resume: Boolean): Boolean = synchronized(monitor) {
        if (!accepting || mutableWorking.value) return@synchronized false
        mutableWorking.value = true
        // A fresh round reads every change so far. A resumed one ends at the head that it saw before the pause.
        if (!resume) changed = false
        if (!requests.trySend(resume).isSuccess) {
            mutableWorking.value = false
            return@synchronized false
        }
        true
    }
    /** Starts a round now, or after the current one. A paused round first waits for the user to continue it. */
    internal fun requestChanged() = synchronized(monitor) { changed = true; readChanges() }
    private fun readChanges() { if (changed && !paused) request(resume = false) }
    /** The first round starts here. It reads every change that arrived while the cache was loading. */
    internal fun firstRound() = synchronized(monitor) { changed = false }
    internal fun enableRequests(paused: Boolean = false) = synchronized(monitor) { accepting = true; roundFinished(paused) }
    internal fun roundFinished(paused: Boolean = false) = synchronized(monitor) {
        this.paused = paused
        mutableWorking.value = false
        readChanges()
    }
    internal suspend fun nextRequest(): Boolean? = requests.receiveCatching().getOrNull()
    internal fun retire() = synchronized(monitor) { accepting = false; requests.close() }
    internal fun publish(value: ForegroundAuditPeerState) { mutableState.value = value }
    override fun toString() = "ForegroundAuditPeer(redacted)"
}

internal sealed interface ForegroundAuditState {
    data object Stopped : ForegroundAuditState
    data object Loading : ForegroundAuditState
    data object Unavailable : ForegroundAuditState
    class Ready(peers: List<ForegroundAuditPeer>) : ForegroundAuditState {
        val peers: List<ForegroundAuditPeer> = Collections.unmodifiableList(peers.toList())
    }
}

/**
 * One bounded round per active enrollment when history enters the foreground, and one more for a Mac whose requests change
 * while it stays there. No polling or automatic resume. Leaving history drops a round that waits.
 */
internal class ForegroundAuditConnections(
    private val activeRecords: suspend () -> List<StoredPhoneEnrollment>,
    private val acquire: suspend (CborValue.Bytes) -> PhoneAuditSyncConnection,
    private val requestChanges: Flow<CborValue.Bytes> = emptyFlow(),
) {
    private class Running(val peer: ForegroundAuditPeer, val job: Job)
    private val running = Mutex()
    private val changes = Channel<Unit>(Channel.CONFLATED)
    private val mutableState = MutableStateFlow<ForegroundAuditState>(ForegroundAuditState.Stopped)
    val state = mutableState.asStateFlow()

    /** Reconcile enrollment changes; retain healthy peers and their bounded round. */
    fun enrollmentsChanged() { changes.trySend(Unit) }

    /** A journal that fell during the round, for example on a restored Mac, needs a fresh one. It gets one, never a loop. */
    private suspend fun round(owner: PhoneAuditSyncConnection, resume: Boolean) {
        if (resume) owner.resume() else owner.refresh()
        if (owner.state.value.failure == AuditSyncFailure.HISTORY_CHANGED) owner.refresh()
    }

    /** The history host owns this call. A replacement waits for the previous host's joined stream cleanup. */
    suspend fun runForeground() = running.withLock {
        supervisorScope {
            val peers = mutableMapOf<CborValue.Bytes, Running>()
            suspend fun retire(selected: Collection<Running>) {
                selected.forEach { it.peer.retire(); it.job.cancel() }
                selected.map { it.job }.joinAll()
            }
            mutableState.value = ForegroundAuditState.Loading
            val requests = launch(start = CoroutineStart.UNDISPATCHED) {
                requestChanges.collect { id ->
                    (state.value as? ForegroundAuditState.Ready)?.peers?.firstOrNull { it.record.enrollment.recordID == id }?.requestChanged()
                }
            }
            changes.trySend(Unit)
            try {
                for (signal in changes) {
                    val rows = try { activeRecords() }
                    catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) {
                        retire(peers.values.toList()); peers.clear()
                        mutableState.value = ForegroundAuditState.Unavailable
                        continue
                    }
                    currentCoroutineContext().ensureActive()
                    val active = rows.associateBy { it.enrollment.recordID }
                    check(active.size == rows.size)
                    val stale = peers.filter { (id, peer) -> active[id]?.sameConnectionAs(peer.peer.record) != true }
                    retire(stale.values)
                    stale.keys.forEach(peers::remove)
                    rows.forEach { record ->
                        val id = record.enrollment.recordID
                        if (peers[id]?.job?.isCompleted == false) return@forEach
                        val peer = ForegroundAuditPeer(record)
                        peers[id] = Running(peer, launch {
                            try {
                                val owner = acquire(id)
                                check(owner.record.sameConnectionAs(record))
                                currentCoroutineContext().ensureActive()
                                peer.publish(ForegroundAuditPeerState.Ready(owner))
                                // A response-budget pause requires an explicit user continuation.
                                if (owner.state.value.phase != AuditSyncPhase.PAUSED) { peer.firstRound(); round(owner, resume = false) }
                                check(owner.state.value.phase != AuditSyncPhase.CLOSED &&
                                    owner.state.value.failure != AuditSyncFailure.STORAGE)
                                peer.enableRequests(owner.state.value.phase == AuditSyncPhase.PAUSED)
                                while (true) {
                                    val resume = peer.nextRequest() ?: break
                                    currentCoroutineContext().ensureActive()
                                    try { round(owner, resume) }
                                    finally { peer.roundFinished(owner.state.value.phase == AuditSyncPhase.PAUSED) }
                                    check(owner.state.value.phase != AuditSyncPhase.CLOSED &&
                                        owner.state.value.failure != AuditSyncFailure.STORAGE)
                                }
                            } catch (cancelled: CancellationException) { throw cancelled }
                            catch (_: Exception) { peer.publish(ForegroundAuditPeerState.Unavailable) }
                            finally { peer.retire(); peer.roundFinished() }
                        })
                    }
                    currentCoroutineContext().ensureActive()
                    mutableState.value = ForegroundAuditState.Ready(rows.map { peers.getValue(it.enrollment.recordID).peer })
                }
            } finally {
                requests.cancel()
                withContext(NonCancellable) { retire(peers.values.toList()) }
                mutableState.value = ForegroundAuditState.Stopped
            }
        }
    }
}
