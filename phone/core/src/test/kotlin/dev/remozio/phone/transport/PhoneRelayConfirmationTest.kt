package dev.remozio.phone.transport

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.readByte
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class)
class PhoneRelayConfirmationTest {
    private val message = ByteArray(32_768) { it.toByte() }

    @Test fun readsOnlyTheConfirmationOfTheProtocol() {
        assertEquals("""{"type":"read","bytes":262144}""", PhoneRelayConfirmation.text(262_144).decodeToString())
        for (text in listOf("""{"type":"read","bytes":7}""", """{"bytes":7,"type":"read"}""", """{ "type": "read", "bytes": 7 }""")) {
            assertEquals(7, PhoneRelayConfirmation.bytes(text.toByteArray()), text)
        }
        for (text in listOf("", "read", """{"type":"read"}""", """{"type":"read","bytes":0}""", """{"type":"read","bytes":-1}""",
            """{"type":"read","bytes":1.5}""", """{"type":"read","bytes":"7"}""", """{"type":"read","bytes":9999999999}""",
            """{"type":"open","bytes":7}""", """{"type":"read","bytes":7,"more":1}""", """{"type":"read","bytes":7}""" + " ".repeat(200))) {
            assertNull(PhoneRelayConfirmation.bytes(text.toByteArray()), text)
        }
    }

    @Test fun confirmsAt256KiBWhenTheCallerAsksForMore() = runTest {
        Fixture(this).use { f ->
            val sender = async { repeat(9) { f.input.writeFully(frame(0x82, message)) } }
            val confirmation = async { clientFrame(f.output) }
            repeat(8) { assertContentEquals(message, f.transport.receive()) }
            runCurrent()
            assertFalse(confirmation.isCompleted, "The caller did not use the last message yet")
            assertContentEquals(message, f.transport.receive())
            assertEquals(0x81 to """{"type":"read","bytes":262144}""", confirmation.await().let { it.first to it.second.decodeToString() })
            sender.await()
        }
    }

    @Test fun messagesBeforeACloseAreReadAlsoWhenAConfirmationIsDue() = runTest {
        Fixture(this, queue = 16).use { f ->
            repeat(9) { f.input.writeFully(frame(0x82, message)) }
            f.input.writeFully(frame(0x88, byteArrayOf(3, 0xe8.toByte())))
            runCurrent()
            repeat(9) { assertContentEquals(message, f.transport.receive()) }
            assertNull(f.transport.receive())
        }
    }

    @Test fun aConfirmationBeforeACloseLosesNoData() = runTest {
        for (queue in listOf(1, 16)) for (messages in 0..1) Fixture(this, queue).use { f ->
            f.transport.send(ByteArray(100))
            runCurrent()
            f.input.writeFully(frame(0x81, """{"type":"read","bytes":100}""".toByteArray()))
            repeat(messages) { f.input.writeFully(frame(0x82, byteArrayOf(9))) }
            f.input.writeFully(frame(0x88, byteArrayOf(3, 0xe8.toByte())))
            runCurrent()
            repeat(messages) { assertContentEquals(byteArrayOf(9), f.transport.receive()) }
            assertNull(f.transport.receive())
        }
    }

    @Test fun aFalseConfirmationBeforeACloseIsStillRefused() = runTest {
        Fixture(this).use { f ->
            f.transport.send(ByteArray(100))
            f.input.writeFully(frame(0x81, """{"type":"read","bytes":101}""".toByteArray()))
            f.input.writeFully(frame(0x88, byteArrayOf(3, 0xe8.toByte())))
            runCurrent()
            assertFailsWith<IOException> { f.transport.receive() }
        }
    }

    @Test fun stopsAt1MiBUntilThePeerConfirms() = runTest {
        Fixture(this, queue = 64).use { f ->
            repeat(32) { f.transport.send(message) }
            val next = async { f.transport.send(byteArrayOf(1)) }
            runCurrent()
            assertFalse(next.isCompleted)
            f.input.writeFully(frame(0x81, """{"type":"read","bytes":32768}""".toByteArray()))
            f.input.writeFully(frame(0x82, byteArrayOf(9)))
            // The confirmation is not data for the caller.
            assertContentEquals(byteArrayOf(9), f.transport.receive())
            next.await()
        }
    }

    @Test fun aSendWithoutAConfirmationEndsTheConnection() = runTest {
        Fixture(this, queue = 64).use { f ->
            repeat(32) { f.transport.send(message) }
            val next = async { runCatching { f.transport.send(byteArrayOf(1)) } }
            advanceTimeBy(30_001)
            assertTrue(next.await().exceptionOrNull() is IOException)
            assertFailsWith<IOException> { f.transport.receive() }
        }
    }

    @Test fun closingWakesASendThatWaits() = runTest {
        Fixture(this, queue = 64).use { f ->
            repeat(32) { f.transport.send(message) }
            val next = async { runCatching { f.transport.send(byteArrayOf(1)) } }
            runCurrent()
            f.transport.close()
            runCurrent()
            assertTrue(next.isCompleted && next.await().exceptionOrNull() is IOException)
        }
    }

    @Test fun refusesOtherTextAndConfirmationsOfDataThatWasNotSent() = runTest {
        for (text in listOf("ping", """{"type":"read","bytes":4}""")) Fixture(this).use { f ->
            f.transport.send(byteArrayOf(1, 2, 3))
            f.input.writeFully(frame(0x81, text.toByteArray()))
            assertFailsWith<IOException> { f.transport.receive() }
        }
    }

    private class Fixture(parent: CoroutineScope, queue: Int = 1) : AutoCloseable {
        val input = ByteChannel(autoFlush = true)
        val output = ByteChannel(autoFlush = true)
        val transport = WebSocketRecordTransport(parent, input, output, 32_768, queue, confirmsData = true) {}
        override fun close() = transport.close()
    }
    private fun frame(first: Int, payload: ByteArray): ByteArray = when {
        payload.size <= 125 -> byteArrayOf(first.toByte(), payload.size.toByte())
        else -> byteArrayOf(first.toByte(), 126, (payload.size shr 8).toByte(), payload.size.toByte())
    } + payload
    private suspend fun clientFrame(output: ByteChannel): Pair<Int, ByteArray> {
        val first = output.readByte().toInt() and 0xff
        val count = output.readByte().toInt() and 0x7f
        require(count <= 125)
        val mask = ByteArray(4).also { output.readFully(it) }
        val bytes = ByteArray(count).also { output.readFully(it) }
        bytes.indices.forEach { bytes[it] = (bytes[it].toInt() xor mask[it % 4].toInt()).toByte() }
        return first to bytes
    }
}
