package dev.sebastiano.remozio.android.requests

import dev.remozio.protocol.CborValue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

internal sealed interface ForegroundCommandState {
    data object Stopped : ForegroundCommandState
    data object Loading : ForegroundCommandState
    data object Unavailable : ForegroundCommandState
    class Ready(val owners: List<StoredCommandOwner>) : ForegroundCommandState
}

/** Delay before automatic attempt [failures] + 1 for one peer. Doubles from 1 s up to 15 s. */
internal fun commandReconnectDelayMillis(failures: Int): Long = (1000L shl (failures - 1).coerceIn(0, 4)).coerceAtMost(15_000L)

/**
 * A Mac counts as out of reach only after automatic attempts failed for this long. A phone that wakes up, or that changes
 * its network, often needs several attempts.
 */
internal const val COMMAND_MANUAL_RETRY_AFTER_MILLIS = 20_000L

/** Keeps one [run] while the app is visible or a denial is on its way. A change between the two does not restart it. */
internal suspend fun runWhileNeeded(visible: Flow<Boolean>, denying: Flow<Boolean>, run: suspend () -> Unit) =
    combine(visible, denying) { seen, sending -> seen || sending }.distinctUntilChanged().collectLatest { if (it) run() }

/**
 * Navigation shares these jobs. A replacement foreground host waits for the previous host's cleanup.
 * While foreground, a peer whose transport fails or closes reconnects by itself with a short backoff.
 * Reconnecting never resends a decision. The user's tap sends an approval, and [PendingDenials] sends a denial.
 */
internal class ForegroundCommandConnections(
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
    private val reconnectDelayMillis: (Int) -> Long = ::commandReconnectDelayMillis,
    private val wallClock: () -> Long = System::currentTimeMillis,
    private val acquireActive: suspend () -> List<StoredCommandOwner>,
) {
    private class Running(val connection: CommandConnection, val job: Job)
    private val running = Mutex()
    private val changes = Channel<Unit>(Channel.CONFLATED)
    private val reconnects = mutableSetOf<CommandConnection>()
    private val mutableState = MutableStateFlow<ForegroundCommandState>(ForegroundCommandState.Stopped)
    val state = mutableState.asStateFlow()
    private val mutableManualRetry = MutableStateFlow<Map<CborValue.Bytes, Long>>(emptyMap())
    /** Peers whose automatic attempts have failed for [COMMAND_MANUAL_RETRY_AFTER_MILLIS] or more, with the time of the last failure. */
    val manualRetry = mutableManualRetry.asStateFlow()
    private fun manualRetry(recordID: CborValue.Bytes, failedAt: Long?) {
        synchronized(mutableManualRetry) {
            val current = mutableManualRetry.value
            mutableManualRetry.value = if (failedAt != null) current + (recordID to failedAt) else current - recordID
        }
    }

    private val mutableReached = MutableStateFlow<Set<CborValue.Bytes>>(emptySet())
    /** Peers that answered in this foreground run and did not fail for [COMMAND_MANUAL_RETRY_AFTER_MILLIS] since then. */
    val reached = mutableReached.asStateFlow()

    private val networks = MutableStateFlow(0)

    /** Ends the current wait of every failing peer. A connection that works keeps its transport. */
    fun networkAvailable() { networks.update { it + 1 } }

    /** Also retries completed connections. Healthy peers keep their current transport and requests. */
    fun refresh() { changes.trySend(Unit) }

    /** Reconnects this exact incarnation after its old transport closes. Other peers keep their jobs. */
    fun reconnect(connection: CommandConnection) {
        synchronized(reconnects) { reconnects += connection }
        refresh()
    }


    /** The application owns this call for its foreground lifetime. */
    suspend fun runForeground() = running.withLock {
        supervisorScope {
            val peers = mutableMapOf<CborValue.Bytes, Running>()
            suspend fun retire(selected: Collection<Running>) {
                selected.forEach { it.job.cancel() }
                selected.map { it.job }.joinAll()
            }
            mutableState.value = ForegroundCommandState.Loading
            changes.trySend(Unit)
            try {
                for (signal in changes) {
                    val requested = synchronized(reconnects) { reconnects.toSet().also { reconnects.clear() } }
                    val owners = try { acquireActive() }
                    catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) {
                        retire(peers.values.toList())
                        peers.clear()
                        mutableState.value = ForegroundCommandState.Unavailable
                        continue
                    }
                    currentCoroutineContext().ensureActive()
                    val active = owners.associateBy { it.recordID }
                    val stale = peers.filter { (id, peer) ->
                        active[id]?.connection !== peer.connection || peer.connection in requested
                    }
                    // Join old incarnations before any replacement can open a transport.
                    retire(stale.values)
                    stale.keys.forEach(peers::remove)
                    owners.forEach { owner ->
                        val connection = owner.connection ?: return@forEach
                        val retained = peers[owner.recordID]
                        if (retained?.job?.isCompleted == false) return@forEach
                        peers[owner.recordID] = Running(connection, launch {
                            try { runWithReconnects(owner.recordID, connection) }
                            finally { manualRetry(owner.recordID, null); mutableReached.update { it - owner.recordID } }
                        })
                    }
                    currentCoroutineContext().ensureActive()
                    mutableState.value = ForegroundCommandState.Ready(owners)
                }
            } finally {
                withContext(NonCancellable) { retire(peers.values.toList()) }
                mutableManualRetry.value = emptyMap()
                mutableReached.value = emptySet()
                mutableState.value = ForegroundCommandState.Stopped
            }
        }
    }

    /** Runs one peer until its incarnation closes or needs recovery. Connection state exposes each failure. */
    private suspend fun runWithReconnects(recordID: CborValue.Bytes, connection: CommandConnection) {
        var failures = 0
        var failingSince: Long? = null
        while (true) {
            var connected = false
            // Open for long enough to count. A connection that opens and ends at once is one more failure.
            var answered = false
            // Read before the attempt: a network that arrives during it can be the one that works.
            val network = networks.value
            supervisorScope {
                val watcher = launch {
                    connection.connectionState.collect {
                        if (it == CommandConnectionState.CONNECTED) connected = true
                    }
                }
                val answer = launch {
                    connection.settled.first { it }
                    answered = true
                    mutableReached.update { it + recordID }
                    manualRetry(recordID, null)
                }
                try { connection.run() }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { }
                finally { watcher.cancel(); answer.cancel() }
            }
            when (connection.connectionState.value) {
                CommandConnectionState.CLOSED, CommandConnectionState.RECOVERY_REQUIRED -> return
                else -> Unit
            }
            // The phone knows that requests are missing, so the last state of this Mac is no answer.
            if (connection.capacityLimited.value || connection.unreadableRequests.value.isNotEmpty()) mutableReached.update { it - recordID }
            if (connected) failures = 0
            if (answered) failingSince = null
            val now = clock()
            val since = failingSince ?: now.also { failingSince = it }
            val left = COMMAND_MANUAL_RETRY_AFTER_MILLIS - (now - since)
            if (left <= 0) {
                mutableReached.update { it - recordID }
                manualRetry(recordID, wallClock())
            }
            failures++
            // The last attempt of the window starts at its end, so a failure does not show later than that.
            val wait = reconnectDelayMillis(failures).let { if (left > 0) it.coerceAtMost(left) else it }
            val arrived = withTimeoutOrNull(wait) { networks.first { it != network } }
            if (arrived != null) failures = 0
        }
    }
}
