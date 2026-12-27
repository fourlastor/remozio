package dev.sebastiano.remozio.android.updates

import dev.remozio.phone.transport.PhoneUpdateSchedulingStatus
import dev.remozio.protocol.UpdateSchedulingAction
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Reads the update status of one Mac again and again while its page is open. A single reading becomes old, and then no action is possible.
 * A choice waits for a read in flight, so the actions stay enabled during a read.
 */
internal class MacUpdateWatch(
    private val progress: MacUpdateProgressConnection,
    private val scheduling: MacUpdateSchedulingConnection,
    private val readProgress: suspend () -> Unit,
    private val readScheduling: suspend () -> Unit,
    private val send: suspend (PhoneUpdateSchedulingStatus, UpdateSchedulingAction) -> Boolean,
) {
    private val turn = Mutex()
    private val now = Channel<Unit>(Channel.CONFLATED)

    /** Runs until it is cancelled. */
    suspend fun run(intervalMillis: () -> Long): Nothing {
        while (true) {
            turn.withLock { attempt(readProgress); attempt(readScheduling) }
            withTimeoutOrNull(intervalMillis()) { now.receive() }
        }
    }

    /** Sends [action] only when the newest reading still shows the update that the user saw in [shown]. */
    suspend fun choose(shown: PhoneUpdateSchedulingStatus, action: UpdateSchedulingAction): Boolean {
        // A newer reading closes the shown one, so its content is read first.
        val seen = shown.response
        return try {
            turn.withLock {
                val status = scheduling.snapshot().observation ?: return@withLock false
                val reading = progress.snapshot().observation ?: return@withLock false
                val latest = status.response
                latest.scope == seen.scope && latest.updateID == seen.updateID && latest.generation == seen.generation &&
                    latest.revision == seen.revision && latest.requestedAction == seen.requestedAction &&
                    scheduling.canSchedule(status) && progress.canOffer(reading, status, action) && send(status, action)
            }
        } finally { now.trySend(Unit) }
    }

    /** Each connection keeps its last verified reading, and the next round tries again. */
    private suspend fun attempt(read: suspend () -> Unit) {
        try { read() }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (_: Exception) {}
    }
}
