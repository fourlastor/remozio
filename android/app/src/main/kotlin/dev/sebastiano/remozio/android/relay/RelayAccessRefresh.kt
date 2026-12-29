package dev.sebastiano.remozio.android.relay

import android.util.Log
import dev.remozio.phone.transport.failureTypes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull

/** Asks after each [request]. While an answer is missing, it repeats with growing pauses and then waits for the next [request]. */
internal class RelayAccessRefresh(private val refresh: suspend () -> Boolean, private val onFailure: (Exception) -> Unit) {
    private val requests = Channel<Unit>(Channel.CONFLATED)

    fun request() { requests.trySend(Unit) }

    suspend fun run() {
        var pause = LAST_PAUSE_MILLIS * 2
        while (true) {
            val requested = if (pause > LAST_PAUSE_MILLIS) { requests.receive(); true }
                else withTimeoutOrNull(pause) { requests.receive() } != null
            pause = if (requested) FIRST_PAUSE_MILLIS else pause * 2
            val complete = try { refresh() }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) { onFailure(failure); false }
            if (complete) pause = LAST_PAUSE_MILLIS * 2
        }
    }

    private companion object {
        const val FIRST_PAUSE_MILLIS = 5_000L
        const val LAST_PAUSE_MILLIS = 320_000L
    }
}

internal const val RELAY_ACCESS_TIMEOUT_MILLIS = 5_000L
/** Type names only, because a message can contain an address. */
internal fun logRelayAccessFailure(failure: Exception) { Log.w("RemozioRelay", "Relay access failed: ${failureTypes(failure)}") }
