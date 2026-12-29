package dev.remozio.phone.transport

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.websocket.DefaultWebSocketSession
import io.ktor.websocket.Frame
import io.ktor.websocket.RawWebSocket
import io.ktor.websocket.WebSocketChannelsConfig
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Binary record framing over an already authenticated and upgraded HTTPS connection.
 * The host owns endpoint authentication, upgrade validation, deadlines, and enrollment checks.
 * Closing or cancelling an operation aborts this incarnation; it proves no request outcome.
 * With [confirmsData], both sides confirm what they read, as `push-relay/RELAY-PROTOCOL.md` says. Without it, all text is refused.
 */
@OptIn(InternalAPI::class)
class WebSocketRecordTransport(
    parent: CoroutineScope,
    private val input: ByteReadChannel,
    private val output: ByteWriteChannel,
    override val maximumMessageBytes: Int,
    queueCapacity: Int,
    private val confirmsData: Boolean = false,
    private val closeUnderlying: () -> Unit,
) : EncryptedRecordTransport {
    private val queues = WebSocketChannelsConfig().apply {
        require(maximumMessageBytes in 1..32_768)
        require(queueCapacity in 1..64)
        incoming = bounded(queueCapacity)
        outgoing = bounded(queueCapacity)
    }
    private val parentJob = requireNotNull(parent.coroutineContext[Job])
    private val owner = SupervisorJob(parentJob)
    private val closed = AtomicBoolean(false)
    private val released = AtomicBoolean(false)
    private val sendMutex = Mutex()
    private val receiveMutex = Mutex()
    /** Bytes that the peer did not confirm yet. A close does not change it, because a confirmation from before the close can still wait. */
    private val unconfirmed = MutableStateFlow(0)
    /** Wakes a send that waits for a confirmation. */
    private val ended = MutableStateFlow(false)
    /** Bytes that this side did not confirm yet. Only [receive] uses it, under its mutex. */
    private var read = 0
    // Set the limit at construction, before the raw reader can consume its first header.
    private val raw = RawWebSocket(input, output, maximumMessageBytes.toLong(), true, parent.coroutineContext + owner, queues)
    private val session = DefaultWebSocketSession(raw, channelsConfig = queues)
    private val sessionJob = requireNotNull(session.coroutineContext[Job])

    init {
        owner.invokeOnCompletion { release() }
        session.closeReason.invokeOnCompletion { release() }
        sessionJob.invokeOnCompletion { owner.complete() }
        CoroutineScope(parent.coroutineContext + owner).launch(start = CoroutineStart.UNDISPATCHED) {
            try { sessionJob.join() } finally {
                sessionJob.cancel()
                release()
                withContext(NonCancellable) { sessionJob.join() }
            }
        }
        session.start()
    }

    /** Acceptance into the bounded output queue is not delivery or execution acknowledgement. */
    override suspend fun send(ciphertext: ByteArray) {
        require(ciphertext.size <= maximumMessageBytes) { "Split ciphertext into bounded messages" }
        try {
            sendMutex.withLock {
                if (closed.get() || parentJob.isCancelled || !owner.isActive) throw IOException("WebSocket transport closed")
                if (confirmsData) awaitRoom(ciphertext.size)
                session.send(Frame.Binary(true, ciphertext.copyOf()))
            }
        } catch (cancelled: CancellationException) { close(); throw cancelled }
        catch (_: Exception) { close(); throw IOException("WebSocket transport rejected") }
    }

    /** Drains messages that precede a peer close. Null is carrier EOF, not authenticated TLS closure. */
    override suspend fun receive(): ByteArray? = try {
        receiveMutex.withLock {
            // The caller asks for more, so it used what it got before. Each confirmation costs the phone's budget: send few.
            if (confirmsData && read > PhoneRelayConfirmation.INTERVAL_BYTES - maximumMessageBytes) {
                // After a close, the messages that arrived before it still count, and nobody needs the confirmation.
                try { session.send(Frame.Text(true, PhoneRelayConfirmation.text(read))) }
                catch (_: Exception) { currentCoroutineContext().ensureActive() }
                read = 0
            }
            var bytes: ByteArray? = null
            var ended = false
            while (bytes == null && !ended) {
                val frame = nextFrame()
                when {
                    frame == null -> ended = true
                    frame.rsv1 || frame.rsv2 || frame.rsv3 || frame.data.size > maximumMessageBytes -> throw IOException("WebSocket frame rejected")
                    frame is Frame.Binary -> bytes = frame.data.copyOf().also { if (confirmsData) read += it.size }
                    confirmsData && frame is Frame.Text -> confirmed(frame.data)
                    else -> throw IOException("WebSocket binary records required")
                }
            }
            bytes
        }
    } catch (cancelled: CancellationException) { close(); throw cancelled }
    catch (_: Exception) { close(); throw IOException("WebSocket transport rejected") }

    private suspend fun nextFrame(): Frame? {
        checkNotAborted()
        val result = select {
            session.incoming.onReceiveCatching { it }
            owner.onJoin { session.incoming.tryReceive() }
        }
        checkNotAborted()
        if (result.isFailure && !result.isClosed) throw IOException("WebSocket transport stopped")
        if (!result.isClosed) return result.getOrThrow()
        close()
        if (result.exceptionOrNull() != null) throw IOException("WebSocket input rejected")
        return null
    }

    /**
     * Counts [size] as sent when the peer confirmed enough. The confirmations arrive in [receive], so a caller that sends this
     * much must also read. The time limit ends a connection where nobody does.
     */
    private suspend fun awaitRoom(size: Int) {
        val room = PhoneRelayConfirmation.MAXIMUM_UNCONFIRMED_BYTES - size
        withTimeoutOrNull(CONFIRMATION_WAIT_MILLIS) { combine(unconfirmed, ended) { open, over -> over || open <= room }.first { it } } ?: throw IOException("Relay data not confirmed")
        checkNotAborted()
        unconfirmed.update { it + size }
    }

    private fun confirmed(text: ByteArray) {
        val bytes = PhoneRelayConfirmation.bytes(text)
        if (bytes == null || bytes > unconfirmed.value) throw IOException("Relay confirmation rejected")
        unconfirmed.update { it - bytes }
    }

    /** Abort immediately. The underlying close callback must be nonblocking and release the host connection. */
    override fun close() {
        if (closed.compareAndSet(false, true)) {
            sessionJob.cancel()
            owner.cancel()
            release()
        }
    }

    suspend fun closeAndJoin() { close(); awaitClosed() }

    override suspend fun awaitClosed() { sessionJob.join(); owner.join() }

    private fun checkNotAborted() {
        if (closed.get() || parentJob.isCancelled || owner.isCancelled) throw IOException("WebSocket transport closed")
    }

    private fun release() {
        if (released.compareAndSet(false, true)) {
            val cause = IOException("WebSocket transport released")
            runCatching { input.cancel(cause) }
            runCatching { output.cancel(cause) }
            runCatching { closeUnderlying() }
            ended.value = true
        }
    }

    private companion object { const val CONFIRMATION_WAIT_MILLIS = 30_000L }
}
