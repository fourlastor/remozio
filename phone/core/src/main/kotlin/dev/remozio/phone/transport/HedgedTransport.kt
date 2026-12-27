package dev.remozio.phone.transport

import java.io.IOException
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Opens a connection that survives a silent peer socket. On some Macs a new connection opens, the Mac's kernel receives
 * the TLS ClientHello, and the listener never sees it (issue #1315). A second connection usually works.
 *
 * If the first bytes get no reply within [hedgeAfterMillis], this sends the same bytes on one more connection. The first
 * connection that replies carries the rest of the session, and the other one closes at once.
 * There is one TLS engine above this, so at most one session can authenticate, and only it can carry a proposal or request.
 * This class checks nothing itself: the engine still verifies the pin, the certificate and the protocol of the reply.
 * The caller's deadline covers both connections.
 */
suspend fun openHedgedTransport(
    parent: CoroutineScope, hedgeAfterMillis: Long = 700, dispatcher: CoroutineDispatcher = Dispatchers.IO,
    open: suspend (CoroutineScope) -> EncryptedRecordTransport,
): EncryptedRecordTransport {
    require(hedgeAfterMillis in 1..10_000)
    val first = open(parent)
    return try { HedgedTransport(parent, first, hedgeAfterMillis, dispatcher, open) }
    catch (failure: Throwable) { first.close(); throw failure }
}

private class HedgedTransport(
    parent: CoroutineScope, private val first: EncryptedRecordTransport, private val hedgeAfterMillis: Long,
    dispatcher: CoroutineDispatcher, private val open: suspend (CoroutineScope) -> EncryptedRecordTransport,
) : EncryptedRecordTransport {
    private class Selected(val carrier: EncryptedRecordTransport, var reply: ByteArray?)

    override val maximumMessageBytes = first.maximumMessageBytes
    private val owner = SupervisorJob(requireNotNull(parent.coroutineContext[Job]))
    private val scope = CoroutineScope(owner + dispatcher)
    private val selection = CompletableDeferred<Selected>()
    private val sendMutex = Mutex()
    private val receiveMutex = Mutex()

    // The lock guards everything below. No suspending call or I/O runs under it.
    private val lock = Any()
    private val opened = mutableListOf(first)
    private val live = mutableSetOf(first)
    private val unanswered = mutableListOf<ByteArray>()
    private var hedge: Job? = null
    /** The hedge took its copy of [unanswered]. Later bytes go to the selected connection only. */
    private var copied = false
    private var hedgePending = false
    private var decided = false

    init {
        owner.invokeOnCompletion { close() }
        awaitReply(first)
    }

    override suspend fun send(ciphertext: ByteArray): Unit = closingOnFailure {
        sendMutex.withLock {
            val beforeReply = synchronized(lock) {
                (!decided && !copied).also { if (it) unanswered += ciphertext.copyOf() }
            }
            if (!beforeReply) return@withLock selection.await().carrier.send(ciphertext)
            first.send(ciphertext)
            synchronized(lock) {
                if (!decided && hedge == null) { hedge = scope.launch { openSecond() } }
            }
        }
    }

    override suspend fun receive(): ByteArray? = closingOnFailure {
        receiveMutex.withLock {
            val selected = selection.await()
            selected.reply?.also { selected.reply = null } ?: selected.carrier.receive()
        }
    }

    private suspend fun openSecond() {
        delay(hedgeAfterMillis)
        val bytes = synchronized(lock) {
            if (decided) return
            copied = true
            hedgePending = true
            unanswered.toList()
        }
        var second: EncryptedRecordTransport? = null
        try {
            val carrier = open(scope)
            second = carrier
            val wanted = synchronized(lock) {
                opened += carrier
                (!decided && carrier.maximumMessageBytes >= maximumMessageBytes).also { if (it) live += carrier }
            }
            if (!wanted) throw IOException("Second connection not needed")
            bytes.forEach { carrier.send(it) }
            synchronized(lock) { hedgePending = false }
            awaitReply(carrier)
        } catch (_: Exception) {
            second?.close()
            synchronized(lock) { hedgePending = false }
            ended(second)
        }
    }

    private fun awaitReply(carrier: EncryptedRecordTransport) {
        scope.launch {
            val reply = try { carrier.receive() } catch (_: Exception) { null }
            if (reply == null) ended(carrier) else select(carrier, reply)
        }
    }

    private fun select(carrier: EncryptedRecordTransport, reply: ByteArray) {
        val losers = synchronized(lock) {
            if (decided) return
            decided = true
            unanswered.clear()
            hedge?.cancel()
            opened.filter { it !== carrier }
        }
        losers.forEach { it.close() }
        selection.complete(Selected(carrier, reply))
    }

    /** A connection that ends before any reply fails the attempt, unless the other one can still reply. */
    private fun ended(carrier: EncryptedRecordTransport?) {
        val failed = synchronized(lock) {
            if (carrier != null) live.remove(carrier)
            !decided && live.isEmpty() && !hedgePending
        }
        if (failed) close()
    }

    override fun close() {
        val all = synchronized(lock) { decided = true; unanswered.clear(); opened.toList() }
        all.forEach { it.close() }
        selection.completeExceptionally(closedError())
        owner.cancel()
    }

    override suspend fun awaitClosed() {
        owner.join()
        synchronized(lock) { opened.toList() }.forEach { it.awaitClosed() }
    }

    private suspend fun <T> closingOnFailure(block: suspend () -> T): T = try { block() }
        catch (cancelled: CancellationException) { close(); throw cancelled }
        catch (_: Exception) { close(); throw closedError() }

    private fun closedError() = IOException("Direct connection closed")
}
