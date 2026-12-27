package dev.sebastiano.remozio.android.requests

import dev.sebastiano.remozio.android.decisions.decisionPublicPoint
import dev.remozio.phone.enrollment.*
import dev.remozio.phone.requests.*
import dev.remozio.protocol.*
import java.io.File
import java.io.IOException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Test
import kotlin.test.*

@OptIn(ExperimentalCoroutinesApi::class)
class PendingDenialsTest {
    private val bound = CborLimits(32768, 32, 4096)
    private val limits = RequestLimits(bound, bound, bound, bound)
    private fun id(n: Int, size: Int = 16) = ByteArray(size) { n.toByte() }
    private fun pair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private fun point(pair: KeyPair) = decisionPublicPoint(pair.public as ECPublicKey)
    private val authority = pair()
    private val decision = pair()
    private val biometric = pair()
    private fun reference(role: EnrollmentKeyRole, pair: KeyPair): EnrollmentKeyReference {
        val keyID = id(10 + role.ordinal)
        val alias = if (role == EnrollmentKeyRole.BIOMETRIC) EnrollmentKeyReference.biometricEnrollmentAlias(keyID)
            else "remozio.${role.aliasPart}.v1.${"%032x".format(10 + role.ordinal)}"
        return EnrollmentKeyReference(role, keyID, alias, if (role == EnrollmentKeyRole.TRANSPORT) pair.public.encoded else point(pair))
    }
    private val record = StoredPhoneEnrollment(PhoneEnrollment(id(1), id(2), id(3), id(4), id(5), "Synthetic Mac",
        point(authority), pair().public.encoded, reference(EnrollmentKeyRole.TRANSPORT, pair()),
        reference(EnrollmentKeyRole.DECISION, decision), reference(EnrollmentKeyRole.BIOMETRIC, biometric), id(6, 32), null), EnrollmentPhase.ACTIVE)
    private val decline = CapturedAction(ActionChoice.DECLINE, ActionScope.CurrentRequest)
    private val execute = CapturedAction(ActionChoice.EXECUTE, ActionScope.CurrentRequest)
    private val request = IssuedRequestPayload(RequestContract(RequestKind.COMMAND, 1u, 1u), id(2), id(3), id(7), id(8, 32), emptySet(),
        1u, 60001u, File(checkNotNull(System.getProperty("remozio.test.commandCapture"))).readBytes(), listOf(decline, execute), bound, bound)
    private val target = CommandNotificationTarget(record.enrollment.recordID, record.enrollment.macID, record.enrollment.accountID,
        record.enrollment.epoch, CborValue.Bytes(id(7)), CborValue.Bytes(request.requestDigest(bound, bound)))
    private fun sign(body: ByteArray, key: KeyPair, type: ApprovalMessageType, purpose: SigningPurpose) =
        P256SignatureEncoding.fromDer(Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private); update(SigningInput.make(1u, type, purpose, body, bound, bound)); sign()
        })

    /** Survives a process. */
    private class Store : DenialStore {
        val saved = linkedMapOf<String, String>()
        override fun load() = saved.map { (target, value) -> checkNotNull(DenialRecord.decode(target, value)) }
        override fun save(record: DenialRecord) { saved[record.target.encode()] = record.encode() }
        override fun remove(target: CommandNotificationTarget) { saved.remove(target.encode()) }
    }

    /** The signed state of the Mac. It gives the request again on every new connection. */
    private inner class Mac {
        var online = true
        var answers = true
        var phase = RequestPhase.PRESENTED
        /** False: a new connection does not get the request, like after another phone answered it. */
        var offers = true
        val received = mutableListOf<ByteArray>()
        var questions = 0
        var connections = 0
        fun result(session: CommandRequestSession, clock: () -> ElapsedInstant) {
            val (body, signature) = status()
            session.observe(body, signature, clock(), clock)
        }
        fun issued(): ByteArray {
            val body = request.encode(bound)
            return frame(body, sign(body, authority, ApprovalMessageType.REQUEST, SigningPurpose.ISSUED_REQUEST),
                ApprovalMessageType.REQUEST, SigningPurpose.ISSUED_REQUEST)
        }
        fun statusFrame(): ByteArray = status().let { (body, signature) ->
            frame(body, signature, ApprovalMessageType.STATUS, SigningPurpose.STATUS)
        }
        private fun frame(body: ByteArray, signature: ByteArray, type: ApprovalMessageType, purpose: SigningPurpose) =
            ApprovalMessage(1u, type, purpose, body, signature).encode(bound.maxBytes)
        private fun status(): Pair<ByteArray, ByteArray> {
            val terminal = phase.isTerminal
            val pending = phase == RequestPhase.PRESENTED
            val reason = when (phase) {
                RequestPhase.DECLINED -> RequestStatusReason.DECLINED
                RequestPhase.EXPIRED -> RequestStatusReason.AUTHORIZATION_EXPIRED
                else -> RequestStatusReason.NONE
            }
            val body = RequestStatusPayload(id(2), id(3), id(7), request.requestDigest(bound, bound), request.challenge,
                if (pending) 1u else 2u, phase, reason, id(20), 1000u, if (pending) 59_000u else null, null, false,
                if (terminal) 1000u else null, if (phase == RequestPhase.AUTHORIZED) id(30) else null).encode(bound)
            return body to sign(body, authority, ApprovalMessageType.STATUS, SigningPurpose.STATUS)
        }
    }

    private data class Notice(val target: String, val mac: String?, val result: DenialResult)

    private inner class Phone(private val test: TestScope, private val mac: Mac, store: Store, wall: () -> Long = { 1_000L }) {
        private val job = SupervisorJob(test.backgroundScope.coroutineContext[Job])
        private val scope = CoroutineScope(test.backgroundScope.coroutineContext + job)
        val clock = { ElapsedInstant(0, 100uL + test.currentTime.toULong()) }
        val notices = mutableListOf<Notice>()
        val scheduled = mutableListOf<String>()
        lateinit var session: CommandRequestSession
        private var wire: CommandConnectionWire? = null
        private val connection: CommandConnection = CommandConnection(record, limits, { _, enrollment ->
            if (!mac.online) throw IOException("Offline")
            mac.connections++
            if (!mac.offers) return@CommandConnection liveWire(enrollment).also { wire = it }
            val body = request.encode(bound)
            session = enrollment.accept(body, sign(body, authority, ApprovalMessageType.REQUEST, SigningPurpose.ISSUED_REQUEST))
            mac.result(session, clock)
            object : CommandConnectionWire {
                private val end = CompletableDeferred<Unit>()
                override suspend fun receive() { end.await() }
                override suspend fun send(bytes: ByteArray) {
                    mac.received += bytes.copyOf()
                    if (mac.answers) {
                        if (mac.phase == RequestPhase.PRESENTED) mac.phase = RequestPhase.DECLINED
                        mac.result(session, clock)
                    }
                }
                override fun close() { end.complete(Unit) }
            }.also { wire = it }
        }, clock, dispatcher = StandardTestDispatcher(test.testScheduler),
            openSnapshot = { _, _ -> throw IOException("Offline") }, isDenied = { isDenied() })
        val denials = PendingDenials(scope, store, { scheduled += it.encode() }, { connection }, { drop() },
            { _, session -> message(session) }, { target, name, result -> notices += Notice(target.encode(), name, result) },
            clock = clock, boot = { 1 }, wallClock = wall)
        private var frames = Channel<ByteArray>(Channel.UNLIMITED)
        /** The real receiver. The Mac answers questions and decisions, and it offers the request only when [offer] runs. */
        private fun liveWire(enrollment: CommandRequestEnrollment): CommandConnectionWire {
            val e = record.enrollment
            val queue = Channel<ByteArray>(Channel.UNLIMITED).also { frames = it }
            val receiver = syntheticCommandReceiver(enrollment,
                e.phoneID.copyBytes(), e.epoch.copyBytes(), clock,
                { queue.receiveCatching().getOrNull() }, { bytes ->
                    if (runCatching { RequestStatusQuery.decode(bytes) }.isSuccess) mac.questions++
                    else {
                        mac.received += bytes.copyOf()
                        if (mac.phase == RequestPhase.PRESENTED) mac.phase = RequestPhase.DECLINED
                    }
                    if (mac.answers) queue.send(mac.statusFrame())
                }, { queue.close() })
            return object : CommandConnectionWire {
                override suspend fun receive() = receiver.run()
                override suspend fun send(bytes: ByteArray) = receiver.sendDecision(bytes)
                override suspend fun queryStatus(query: CommandStatusQuery) = receiver.queryStatus(query)
                override fun close() = receiver.close()
            }
        }
        fun offer() { frames.trySend(mac.issued()); frames.trySend(mac.statusFrame()) }
        private fun isDenied() = denials.isDenied(target)
        init {
            scope.launch { while (true) { try { connection.run() } catch (_: IOException) { }; delay(500) } }
        }
        fun drop() { wire?.close() }
        /** Android ends the process. */
        fun kill() { job.cancel(); connection.close() }
        fun message(session: CommandRequestSession, approve: Boolean = false): ApprovalMessage {
            val e = record.enrollment
            val key = if (approve) e.biometricKey else e.decisionKey
            val body = session.withPendingDecision(clock, e.phoneID.copyBytes(), key.keyID.copyBytes(),
                if (approve) execute else decline) { it.encode(bound) }
            val purpose = if (approve) SigningPurpose.BIOMETRIC_AUTHORIZATION else SigningPurpose.CANCELLATION
            return ApprovalMessage(1u, ApprovalMessageType.DECISION, purpose, body,
                sign(body, if (approve) biometric else decision, ApprovalMessageType.DECISION, purpose))
        }
        suspend fun approve() = connection.send(session, message(session, approve = true))
        val busy get() = target.encode() in denials.pending.value
    }

    private fun TestScope.pass(millis: Long) { advanceTimeBy(millis); runCurrent() }
    /** The phone shows the request, and then it loses the Mac. */
    private fun TestScope.offlinePhone(mac: Mac, store: Store = Store()): Phone {
        val phone = Phone(this, mac, store)
        pass(1)
        mac.online = false; phone.drop(); pass(1)
        return phone
    }

    @Test fun aDenialWithoutAConnectionReachesTheMacLaterAndShowsNothing() = runTest {
        val mac = Mac(); val phone = offlinePhone(mac)
        phone.denials.deny(target)
        assertTrue(phone.busy)
        pass(10_000)
        assertTrue(mac.received.isEmpty()); assertTrue(phone.busy)
        assertEquals(listOf(target.encode()), phone.scheduled)
        mac.online = true
        pass(3_000)
        assertEquals(1, mac.received.size)
        assertEquals(RequestPhase.DECLINED, mac.phase)
        assertFalse(phone.busy)
        assertTrue(phone.notices.isEmpty())
        pass(120_000)
        assertEquals(1, mac.received.size)
    }

    @Test fun aDenialThatNeverReachedTheMacShowsOneNotice() = runTest {
        val phone = offlinePhone(Mac())
        phone.denials.deny(target)
        pass(50_000)
        assertTrue(phone.busy); assertTrue(phone.notices.isEmpty())
        pass(20_000)
        assertFalse(phone.busy)
        assertEquals(listOf(Notice(target.encode(), "Synthetic Mac", DenialResult.NOT_DELIVERED)), phone.notices)
        assertTrue(phone.denials.isDenied(target))
    }

    @Test fun theSignedResultOfTheMacDecidesWhenAnotherPhoneWasFirst() = runTest {
        for ((phase, notices) in listOf(RequestPhase.AUTHORIZED to listOf(DenialResult.TOO_LATE), RequestPhase.DECLINED to emptyList())) {
            val mac = Mac(); val phone = offlinePhone(mac)
            phone.denials.deny(target)
            mac.phase = phase; mac.online = true
            pass(3_000)
            assertFalse(phone.busy)
            assertEquals(notices, phone.notices.map { it.result })
            assertTrue(mac.received.isEmpty())
            phone.kill()
        }
    }

    @Test fun aRequestThatIsNotOfferedAnyMoreGetsItsSignedResultSoon() = runTest {
        for ((signed, notices) in listOf(RequestPhase.AUTHORIZED to listOf(DenialResult.TOO_LATE), RequestPhase.DECLINED to emptyList(),
            RequestPhase.EXPIRED to listOf(DenialResult.NOT_DELIVERED))) {
            // The app was not running, so this process never held the request.
            val mac = Mac().apply { offers = false; phase = signed }; val phone = Phone(this, mac, Store())
            phone.denials.deny(target)
            pass(1_000)
            assertTrue(phone.busy); assertEquals(0, mac.questions)
            pass(2_000)
            assertFalse(phone.busy)
            assertEquals(notices, phone.notices.map { it.result })
            assertTrue(mac.received.isEmpty()); assertTrue(phone.denials.isDenied(target))
            assertEquals(1, mac.questions); assertEquals(1, mac.connections)
            phone.kill()
        }
    }

    @Test fun anOpenRequestThatIsOfferedLaterGetsTheDenialOnTheSameConnection() = runTest {
        val mac = Mac().apply { offers = false }; val phone = Phone(this, mac, Store())
        phone.denials.deny(target)
        pass(60_000)
        assertTrue(phone.busy); assertTrue(mac.received.isEmpty())
        assertEquals(1, mac.questions)
        phone.offer()
        pass(1_000)
        assertEquals(1, mac.received.size); assertEquals(RequestPhase.DECLINED, mac.phase)
        assertFalse(phone.busy); assertTrue(phone.notices.isEmpty())
        assertEquals(1, mac.connections)
    }

    @Test fun anUnreachableMacGivesOneNoticeForARequestThatThisProcessNeverHeld() = runTest {
        val mac = Mac().apply { online = false }; val phone = Phone(this, mac, Store()); pass(1)
        phone.denials.deny(target)
        pass(300_000)
        assertTrue(phone.busy)
        pass(20_000)
        assertFalse(phone.busy)
        assertEquals(listOf(DenialResult.NOT_DELIVERED), phone.notices.map { it.result })
    }

    @Test fun aSilentMacIsNotReportedAsUnreachable() = runTest {
        val mac = Mac().apply { offers = false; answers = false }; val phone = Phone(this, mac, Store())
        phone.denials.deny(target)
        pass(350_000)
        assertEquals(listOf(DenialResult.UNCONFIRMED), phone.notices.map { it.result })
        assertEquals(2, mac.questions); assertEquals(1, mac.connections)
    }

    @Test fun aSilentMacGetsTheSameDenialAgainUntilTheTimeEnds() = runTest {
        val mac = Mac().apply { answers = false }
        val phone = Phone(this, mac, Store()); pass(1)
        phone.denials.deny(target)
        pass(120_000)
        assertTrue(mac.received.size > 1)
        assertTrue(mac.received.all { it.contentEquals(mac.received.first()) })
        assertEquals(listOf(DenialResult.UNCONFIRMED), phone.notices.map { it.result })
    }

    @Test fun aNewProcessDeliversTheDenialOfTheOldOne() = runTest {
        val mac = Mac(); val store = Store(); val old = offlinePhone(mac, store)
        old.denials.deny(target)
        pass(2_000)
        old.kill(); runCurrent()
        mac.online = true
        val new = Phone(this, mac, store)
        assertTrue(new.denials.isDenied(target))
        new.denials.resume()
        val job = launch { new.denials.deliver(target) }
        pass(3_000)
        assertEquals(1, mac.received.size); assertEquals(RequestPhase.DECLINED, mac.phase)
        assertTrue(job.isCompleted)
        assertTrue(new.notices.isEmpty())
        assertTrue(old.notices.isEmpty())
    }

    @Test fun theDurableJobDeliversADenialWhoseRecordWasLost() = runTest {
        val mac = Mac(); val phone = Phone(this, mac, Store()); pass(1)
        val job = launch { phone.denials.deliver(target) }
        pass(1_000)
        assertTrue(job.isCompleted)
        assertEquals(1, mac.received.size)
        assertTrue(phone.denials.isDenied(target))
    }

    @Test fun aSecondDenialOrJobChangesNothing() = runTest {
        val mac = Mac(); val phone = Phone(this, mac, Store()); pass(1)
        repeat(3) { phone.denials.deny(target) }
        pass(1_000)
        phone.denials.deny(target)
        phone.denials.deliver(target)
        pass(1_000)
        assertEquals(1, mac.received.size); assertEquals(1, phone.scheduled.size)
        assertTrue(phone.notices.isEmpty())
    }

    @Test fun thisPhoneCannotApproveWhatItDenied() = runTest {
        val mac = Mac().apply { answers = false }; val store = Store()
        val phone = Phone(this, mac, store); pass(1)
        phone.denials.deny(target)
        assertFailsWith<CommandDecisionNotSent> { phone.approve() }
        pass(1_000)
        phone.kill(); runCurrent()
        val sent = mac.received.size
        // The new process has not resumed the denial yet.
        val new = Phone(this, mac, store); pass(1)
        assertFailsWith<CommandDecisionNotSent> { new.approve() }
        assertEquals(sent, mac.received.size)
    }

    @Test fun aFinishedDenialStaysForADayAndAnOpenOneIsNeverDropped() = runTest {
        val store = Store()
        fun save(finished: Boolean) = store.save(DenialRecord(target, 100u, 1, 1_000L, finished))
        save(finished = true)
        val sameDay = Phone(this, Mac(), store, wall = { 1_000L + 86_400_000L })
        sameDay.denials.resume()
        assertTrue(sameDay.denials.isDenied(target))
        val nextDay = Phone(this, Mac(), store, wall = { 1_001L + 86_400_000L })
        nextDay.denials.resume()
        assertFalse(nextDay.denials.isDenied(target)); assertTrue(store.saved.isEmpty())
        save(finished = false)
        val open = Phone(this, Mac(), store, wall = { 1_001L + 86_400_000L })
        open.denials.resume()
        assertTrue(open.denials.isDenied(target))
    }
}
