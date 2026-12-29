package dev.remozio.phone.transport

import dev.remozio.phone.enrollment.*
import dev.remozio.protocol.*
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.*
import kotlinx.coroutines.test.runTest
import org.junit.Test
import kotlin.test.*

class PhoneRelayChannelTest {
    private fun id(n: Int) = ByteArray(16) { n.toByte() }
    private fun key() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair().public.encoded
    private fun record(phone: Int = 3, phase: EnrollmentPhase = EnrollmentPhase.ACTIVE): StoredPhoneEnrollment {
        fun local(role: EnrollmentKeyRole): EnrollmentKeyReference {
            val bytes = key()
            return EnrollmentKeyReference(role, id(role.ordinal + 10),
                "remozio.${role.aliasPart}.v1.${"%032x".format(role.ordinal + 10)}",
                if (role == EnrollmentKeyRole.TRANSPORT) bytes else bytes.takeLast(65).toByteArray())
        }
        return StoredPhoneEnrollment(PhoneEnrollment(id(1), id(20), id(21), id(phone), id(4), "Synthetic host", key().takeLast(65).toByteArray(),
            key(), local(EnrollmentKeyRole.TRANSPORT), local(EnrollmentKeyRole.DECISION), local(EnrollmentKeyRole.BIOMETRIC), ByteArray(32) { 5 }, null), phase)
    }
    private val hash = ByteArray(32) { 7 }
    private fun route() = PhoneRelayRoute("https://relay.example.org", ByteArray(32) { 1 }, ByteArray(32) { 2 },
        listOf(PhoneRelayHeader("CF-Access-Client-Secret", "synthetic-token")), PhoneRelayState.READY)
    private fun frame(bytes: ByteArray) = ByteBuffer.allocate(bytes.size + 4).putInt(bytes.size).put(bytes).array()
    private inner class Peer(record: StoredPhoneEnrollment,
                             private val reply: (PhoneRelayFrame) -> ByteArray?) : ApprovalByteStream {
        private val e = record.enrollment
        val scope = ChannelScope(e.macID.copyBytes(), e.accountID.copyBytes(), e.phoneID.copyBytes(), e.epoch.copyBytes())
        val owner = ChannelNegotiation(ChannelOffer(ChannelRole.MAC, scope, ByteArray(32) { 12 }, setOf(1u), emptyList(), emptySet()), 1u)
        private val offer = owner.offer()
        private val output = ByteArrayOutputStream()
        private val input = ArrayDeque<ByteArray>()
        val waiting = CompletableDeferred<Unit>()
        var phase = 0
        var queries = 0
        var closes = 0
        override suspend fun awaitOpen() = Unit
        override suspend fun send(bytes: ByteArray) {
            output.write(bytes); val all = output.toByteArray()
            if (all.size < 4) return
            val count = ByteBuffer.wrap(all).int
            if (all.size < count + 4) return
            check(all.size == count + 4); output.reset()
            val body = all.copyOfRange(4, all.size)
            when (phase++) {
                0 -> { owner.receiveOffer(body); input.add(frame(offer)) }
                1 -> { owner.receiveConfirmation(body); input.add(frame(owner.confirmation())) }
                else -> {
                    val envelope = SessionEnvelope.decode(body, PhoneRelayFrame.MAXIMUM_BYTES)
                    assertEquals(owner.confirmed().sessionID, envelope.sessionID); val sequence = queries.toULong(); assertEquals(sequence, envelope.sequence)
                    val request = PhoneRelayFrame.decode(envelope.payload.copyBytes()); queries++
                    reply(request)?.let { input.add(frame(SessionEnvelope(envelope.sessionID.copyBytes(), sequence, it).encode(PhoneRelayFrame.MAXIMUM_BYTES))) }
                }
            }
        }
        override suspend fun receive(): ByteArray {
            if (input.isNotEmpty()) return input.removeFirst()
            waiting.complete(Unit); awaitCancellation()
        }
        override fun close() { closes++; owner.close() }
        override suspend fun awaitClosed() = Unit
    }
    private suspend fun connect(peer: Peer, purpose: EnrolledChannelPurpose = EnrolledChannelPurpose.RELAY,
                                maximum: Int = PhoneRelayFrame.MAXIMUM_BYTES) =
        NegotiatedTLSChannel.connect(peer, peer.scope, emptyList(), emptySet(), maximum, purpose = purpose)
    private suspend fun ask(record: StoredPhoneEnrollment, peer: Peer) = PhoneRelayChannel.bind(record, connect(peer), 1000) { id(30) }.ask(hash)

    @Test fun sendsOnlyTheHashAndReturnsTheAnswerOfTheMac() = runTest {
        val record = record()
        for (answer in listOf(PhoneRelayFrame.Route(id(30), route()), PhoneRelayFrame.Off(id(30)),
            PhoneRelayFrame.Failure(id(30), PhoneRelayFailure.UNAVAILABLE))) {
            val peer = Peer(record) { request ->
                assertContentEquals(hash, assertIs<PhoneRelayFrame.Allow>(request).secretHash.copyBytes()); answer.encode()
            }
            assertContentEquals(answer.encode(), ask(record, peer).encode())
            assertEquals(1, peer.queries); assertEquals(1, peer.closes)
        }
    }

    @Test fun refusesOtherAnswersWithoutTheirContent() = runTest {
        val record = record()
        for (answer in listOf(PhoneRelayFrame.Route(id(31), route()).encode(), PhoneRelayFrame.Allow(id(30), hash).encode(),
            "synthetic-token".toByteArray())) {
            val peer = Peer(record) { answer }
            val failure = assertFailsWith<IOException> { ask(record, peer) }
            assertFalse("synthetic-token" in failure.stackTraceToString()); assertEquals(1, peer.closes)
        }
    }

    @Test fun asksOnceForEachConnection() = runTest {
        val record = record()
        val peer = Peer(record) { PhoneRelayFrame.Off(id(30)).encode() }
        val channel = PhoneRelayChannel.bind(record, connect(peer), 1000) { id(30) }
        channel.ask(hash)
        assertFailsWith<IOException> { channel.ask(hash) }
        assertEquals(1, peer.queries)
    }

    @Test fun refusesAnotherConnectionBeforeItSendsTheHash() = runTest {
        val record = record()
        for ((row, purpose, maximum) in listOf(
            Triple(record, EnrolledChannelPurpose.ROUTING, PhoneRelayFrame.MAXIMUM_BYTES), Triple(record, EnrolledChannelPurpose.RELAY, 8191),
            Triple(record(phone = 99), EnrolledChannelPurpose.RELAY, PhoneRelayFrame.MAXIMUM_BYTES),
            Triple(StoredPhoneEnrollment(record.enrollment, EnrollmentPhase.PREPARED), EnrolledChannelPurpose.RELAY, PhoneRelayFrame.MAXIMUM_BYTES))) {
            val peer = Peer(record) { fail() }
            val channel = connect(peer, purpose, maximum)
            assertFails { PhoneRelayChannel.bind(row, channel) }
            assertEquals(0, peer.queries); assertEquals(1, peer.closes)
        }
    }
}
