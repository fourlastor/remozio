package dev.remozio.phone.transport

import java.io.IOException
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.test.*
import org.junit.Test
import kotlin.test.*

@OptIn(ExperimentalCoroutinesApi::class)
class HedgedTransportTest {
    private class Fake : EncryptedRecordTransport {
        override val maximumMessageBytes = 32_768
        val sent = mutableListOf<Byte>()
        val inbound = Channel<ByteArray>(8)
        var closed = false
        override suspend fun send(ciphertext: ByteArray) {
            if (closed) throw IOException("synthetic closed connection")
            sent += ciphertext.toList()
        }
        override suspend fun receive(): ByteArray? = inbound.receiveCatching().getOrNull()
        override fun close() { closed = true; inbound.close() }
    }
    private val hello = byteArrayOf(1, 2, 3)

    private class Fixture(val fakes: List<Fake>, val transport: EncryptedRecordTransport, val opened: () -> Int)
    private suspend fun TestScope.fixture(openSecond: suspend () -> Unit = {}): Fixture {
        val fakes = listOf(Fake(), Fake())
        var opened = 0
        val transport = openHedgedTransport(backgroundScope, 700, StandardTestDispatcher(testScheduler)) {
            if (opened++ == 1) openSecond()
            fakes[opened - 1]
        }
        return Fixture(fakes, transport) { opened }
    }

    @Test fun aSilentFirstConnectionIsReplacedWithoutANewHandshake(): Unit = runTest {
        val f = fixture()
        val reply = async { f.transport.receive() }
        f.transport.send(hello)
        advanceTimeBy(700); assertEquals(1, f.opened())
        runCurrent(); assertEquals(2, f.opened())
        assertFalse(f.fakes[0].closed, "the first connection may still reply")
        assertEquals(hello.toList(), f.fakes[1].sent)
        f.fakes[1].inbound.send(byteArrayOf(9))
        assertContentEquals(byteArrayOf(9), reply.await())
        assertTrue(f.fakes[0].closed)
        f.transport.send(byteArrayOf(4))
        assertEquals(hello.toList(), f.fakes[0].sent, "the silent connection must get nothing after the hello")
        assertEquals(hello.toList() + 4.toByte(), f.fakes[1].sent)
        f.fakes[1].inbound.send(byteArrayOf(8))
        assertContentEquals(byteArrayOf(8), f.transport.receive())
        f.transport.close(); f.transport.awaitClosed()
    }

    @Test fun aPromptReplyNeverOpensASecondConnection(): Unit = runTest {
        val f = fixture()
        f.transport.send(hello)
        advanceTimeBy(300)
        f.fakes[0].inbound.send(byteArrayOf(9))
        assertContentEquals(byteArrayOf(9), f.transport.receive())
        advanceTimeBy(10_000)
        assertEquals(1, f.opened())
        assertFalse(f.fakes[0].closed)
        f.transport.close(); f.transport.awaitClosed()
    }

    @Test fun aLateFirstReplyWinsAndClosesTheSecondConnection(): Unit = runTest {
        val f = fixture()
        f.transport.send(hello)
        advanceTimeBy(701); assertEquals(2, f.opened())
        f.fakes[0].inbound.send(byteArrayOf(9))
        assertContentEquals(byteArrayOf(9), f.transport.receive())
        assertTrue(f.fakes[1].closed)
        f.transport.send(byteArrayOf(4))
        assertEquals(hello.toList(), f.fakes[1].sent)
        assertEquals(hello.toList() + 4.toByte(), f.fakes[0].sent)
        f.transport.close(); f.transport.awaitClosed()
    }

    /** The Mac refuses the second connection when its limit is reached. The first one must stay usable. */
    @Test fun aRefusedSecondConnectionDoesNotEndTheFirst(): Unit = runTest {
        for (failOpen in listOf(false, true)) {
            val f = fixture { if (failOpen) throw IOException("synthetic refusal") }
            f.transport.send(hello)
            advanceTimeBy(701)
            if (!failOpen) f.fakes[1].inbound.close()
            runCurrent()
            f.fakes[0].inbound.send(byteArrayOf(9))
            assertContentEquals(byteArrayOf(9), f.transport.receive())
            f.transport.close(); f.transport.awaitClosed()
        }
    }

    /** Mac pairing v2 drops a phone's first connection when it accepts the second. */
    @Test fun anEvictedFirstConnectionDoesNotEndTheSecond(): Unit = runTest {
        val opening = CompletableDeferred<Unit>()
        val f = fixture { opening.await() }
        f.transport.send(hello)
        advanceTimeBy(701)
        f.fakes[0].inbound.close(); runCurrent()
        opening.complete(Unit); runCurrent()
        f.fakes[1].inbound.send(byteArrayOf(9))
        assertContentEquals(byteArrayOf(9), f.transport.receive())
        f.transport.close(); f.transport.awaitClosed()
    }

    @Test fun anEarlyRefusalFailsAtOnceAndIsNotRetried(): Unit = runTest {
        val f = fixture()
        f.transport.send(hello)
        f.fakes[0].inbound.close()
        assertFailsWith<IOException> { f.transport.receive() }
        advanceTimeBy(10_000)
        assertEquals(1, f.opened())
        f.transport.awaitClosed()
    }

    @Test fun twoSilentConnectionsStayInsideTheCallersDeadline(): Unit = runTest {
        val f = fixture()
        f.transport.send(hello)
        assertNull(withTimeoutOrNull(3_000) { f.transport.receive() })
        assertEquals(3_000L, currentTime)
        assertEquals(2, f.opened())
        f.transport.awaitClosed()
        assertTrue(f.fakes.all { it.closed })
    }

    @Test fun closingOrCancellingDuringTheSecondOpenReleasesEverything(): Unit = runTest {
        for (cancelParent in listOf(false, true)) {
            val fakes = listOf(Fake(), Fake())
            var opened = 0
            var released = false
            val parent = Job()
            val transport = openHedgedTransport(CoroutineScope(parent), 700, StandardTestDispatcher(testScheduler)) {
                if (opened++ == 1) try { awaitCancellation() } finally { released = true }
                fakes[opened - 1]
            }
            transport.send(hello)
            advanceTimeBy(701); assertEquals(2, opened)
            if (cancelParent) parent.cancel() else transport.close()
            runCurrent()
            transport.awaitClosed()
            assertTrue(released); assertTrue(fakes[0].closed)
            assertFailsWith<IOException> { transport.receive() }
            assertFailsWith<IOException> { transport.send(hello) }
            parent.cancel(); parent.join()
        }
    }
}
