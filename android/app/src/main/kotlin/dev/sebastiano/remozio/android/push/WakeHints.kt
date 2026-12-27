package dev.sebastiano.remozio.android.push

import dev.remozio.phone.push.WakeNotificationResult
import dev.remozio.protocol.CborValue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Decides when a wake becomes a generic alert. A wake first shows a silent note. The alert follows unless the
 * authenticated fetch finishes or a request alerts. A connection that looks live proves nothing, because its
 * network can already be gone. Callbacks are synchronous and must not reenter this owner.
 */
internal class WakeHints(
    /** Elapsed realtime, so that a saved arrival time stays valid after the process stops. */
    private val clock: () -> Long,
    private val showChecking: (CborValue.Bytes) -> WakeNotificationResult,
    private val showGeneric: (CborValue.Bytes, Boolean) -> WakeNotificationResult,
    private val clear: (CborValue.Bytes) -> Unit,
    /** Whether a request of this Mac is on the screen. The wake can then mean that this request has ended. */
    private val showsRequest: (CborValue.Bytes) -> Boolean = { false },
    /** Whether the open app still has its connection to this Mac. */
    private val connected: (CborValue.Bytes) -> Boolean = { false },
    private val waitMillis: Long = 5_000,
    /** The user already has something to look at, so the fetch gets more time before an alert that may be wrong. */
    private val shownRequestWaitMillis: Long = 20_000,
    private val alertIntervalMillis: Long = 30_000,
    private val requestCoversWakeMillis: Long = 10_000,
) {
    private val waiting = MutableStateFlow<Set<CborValue.Bytes>>(emptySet())
    private val quiet = mutableSetOf<CborValue.Bytes>()
    private val alerted = mutableMapOf<CborValue.Bytes, Long>()
    private val requests = mutableMapOf<CborValue.Bytes, Long>()
    private val ends = mutableMapOf<CborValue.Bytes, Long>()
    private val explained = mutableSetOf<CborValue.Bytes>()

    init { require(waitMillis > 0 && shownRequestWaitMillis >= waitMillis && alertIntervalMillis > 0 && requestCoversWakeMillis > 0) }

    @Synchronized
    fun received(recordID: CborValue.Bytes): WakeNotificationResult {
        // The Mac also wakes a connected phone, often just after the request itself. One request covers one wake.
        val request = requests.remove(recordID)
        if (request != null && clock() - request < requestCoversWakeMillis) return WakeNotificationResult.POSTED
        waiting.value += recordID
        val end = ends.remove(recordID)
        val ended = end != null && clock() - end < requestCoversWakeMillis
        if (ended) explained += recordID else explained -= recordID
        if (ended || showsRequest(recordID)) {
            quiet += recordID
            return WakeNotificationResult.POSTED
        }
        quiet -= recordID
        return showChecking(recordID)
    }

    /**
     * A live connection reported that a request ended without this phone. The Mac usually sends a wake for that. The
     * next wake can also belong to a new request, so it still alerts when this connection is gone after the long wait.
     */
    @Synchronized
    fun requestEnded(recordID: CborValue.Bytes) { ends[recordID] = clock() }

    /** A request alerted the user. It answers the wake that waits, or else the next one. */
    @Synchronized
    fun requestAlerted(recordID: CborValue.Bytes) {
        if (recordID in waiting.value || recordID in alerted) finished(recordID) else requests[recordID] = clock()
    }

    /** The complete pending set arrived, or the pairing is gone. */
    @Synchronized
    fun finished(recordID: CborValue.Bytes) {
        waiting.value -= recordID
        quiet -= recordID
        explained -= recordID
        alerted.remove(recordID)
        clear(recordID)
    }

    /**
     * Runs [schedule] and returns only after the alert is decided, so the caller's durable work also covers the alert.
     * When that work starts late or again, the time since [receivedAt] has already passed and the alert comes first.
     */
    suspend fun alongside(recordID: CborValue.Bytes?, receivedAt: Long, schedule: suspend () -> Boolean): Boolean = coroutineScope {
        if (recordID != null) launch(start = CoroutineStart.UNDISPATCHED) { alertUnlessFinished(recordID, receivedAt) }
        // A failure here must not cancel the alert.
        try { schedule() } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { false }
    }

    private suspend fun alertUnlessFinished(recordID: CborValue.Bytes, receivedAt: Long) {
        val elapsed = clock() - receivedAt
        // A negative value means that the phone restarted.
        val wait = if (elapsed < 0) 0 else (waitFor(recordID) - elapsed).coerceAtLeast(0)
        withTimeoutOrNull(wait) { waiting.first { recordID !in it } }
        alertIfWaiting(recordID)
    }

    @Synchronized
    private fun waitFor(recordID: CborValue.Bytes) = if (recordID in quiet) shownRequestWaitMillis else waitMillis

    @Synchronized
    private fun alertIfWaiting(recordID: CborValue.Bytes) {
        if (recordID !in waiting.value) return
        waiting.value -= recordID
        quiet -= recordID
        // A connection that is still open brings every new request itself.
        if (explained.remove(recordID) && connected(recordID)) return
        val now = clock()
        val alert = alerted[recordID]?.let { now - it >= alertIntervalMillis } ?: true
        if (showGeneric(recordID, alert) == WakeNotificationResult.POSTED && alert) alerted[recordID] = now
    }
}
