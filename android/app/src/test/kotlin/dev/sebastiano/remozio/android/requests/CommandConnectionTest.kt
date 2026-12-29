package dev.sebastiano.remozio.android.requests

import dev.sebastiano.remozio.android.biometrics.BiometricRecoveryReason
import dev.sebastiano.remozio.android.decisions.AndroidDecisionIdentity
import dev.sebastiano.remozio.android.decisions.DecisionKeySecurity
import dev.sebastiano.remozio.android.decisions.decisionPublicPoint
import dev.remozio.phone.enrollment.*
import dev.remozio.phone.requests.*
import dev.remozio.protocol.*
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import org.junit.Test
import kotlin.test.*

class CommandConnectionTest {
    private val bound = CborLimits(32768, 32, 4096)
    private val limits = RequestLimits(bound, bound, bound, bound)
    private fun id(n: Int, size: Int = 16) = ByteArray(size) { n.toByte() }
    private fun pair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val authority = pair()
    private val decision = pair()
    private val biometric = pair()
    private fun point(pair: KeyPair) = decisionPublicPoint(pair.public as ECPublicKey)
    private fun reference(role: EnrollmentKeyRole, pair: KeyPair, legacy: Boolean = false): EnrollmentKeyReference {
        val keyID = id(10 + role.ordinal)
        val alias = if (role == EnrollmentKeyRole.BIOMETRIC && !legacy) EnrollmentKeyReference.biometricEnrollmentAlias(keyID)
        else "remozio.${role.aliasPart}.v1.${"%032x".format(10 + role.ordinal)}"
        return EnrollmentKeyReference(role, keyID, alias, if (role == EnrollmentKeyRole.TRANSPORT) pair.public.encoded else point(pair))
    }
    private fun enrollmentRecord(legacy: Boolean = false) = StoredPhoneEnrollment(PhoneEnrollment(id(1), id(2), id(3), id(4), id(5), "Synthetic Mac",
        point(authority), pair().public.encoded, reference(EnrollmentKeyRole.TRANSPORT, pair()),
        reference(EnrollmentKeyRole.DECISION, decision), reference(EnrollmentKeyRole.BIOMETRIC, biometric, legacy), id(6, 32), null), EnrollmentPhase.ACTIVE)
    private val record = enrollmentRecord()
    private val decline = CapturedAction(ActionChoice.DECLINE, ActionScope.CurrentRequest)
    private val execute = CapturedAction(ActionChoice.EXECUTE, ActionScope.CurrentRequest)
    private val capture = File(checkNotNull(System.getProperty("remozio.test.commandCapture"))).readBytes()
    private val request = request(capture)
    private fun request(capture: ByteArray) = IssuedRequestPayload(RequestContract(RequestKind.COMMAND, 1u, 1u),
        id(2), id(3), id(7), id(8, 32), emptySet(), 1u, 60001u, capture, listOf(decline, execute), bound, bound)
    private var time = ElapsedInstant(0, 100u)
    private fun sign(body: ByteArray, key: KeyPair, type: ApprovalMessageType, purpose: SigningPurpose) =
        P256SignatureEncoding.fromDer(Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private); update(SigningInput.make(1u, type, purpose, body, bound, bound)); sign()
        })
    private fun issued(enrollment: CommandRequestEnrollment): CommandRequestSession {
        val body = request.encode(bound)
        return enrollment.accept(body, sign(body, authority, ApprovalMessageType.REQUEST, SigningPurpose.ISSUED_REQUEST)).also {
            val status = RequestStatusPayload(id(2), id(3), id(7), request.requestDigest(bound, bound), request.challenge,
                1u, RequestPhase.PRESENTED, RequestStatusReason.NONE, id(20), 1000u, 59000u, null, false, null, null).encode(bound)
            it.observe(status, sign(status, authority, ApprovalMessageType.STATUS, SigningPurpose.STATUS), time) { time }
        }
    }
    private fun message(session: CommandRequestSession, execute: Boolean = false, signingKey: KeyPair = if (execute) biometric else decision): ApprovalMessage {
        val e = record.enrollment
        val key = if (execute) e.biometricKey else e.decisionKey
        val body = session.withPendingDecision({ time }, e.phoneID.copyBytes(), key.keyID.copyBytes(), if (execute) this.execute else decline) { it.encode(bound) }
        val purpose = if (execute) SigningPurpose.BIOMETRIC_AUTHORIZATION else SigningPurpose.CANCELLATION
        return ApprovalMessage(1u, ApprovalMessageType.DECISION, purpose, body, sign(body, signingKey, ApprovalMessageType.DECISION, purpose))
    }
    private class Wire(override val supportsPhoneRepairNotices: Boolean = false) : CommandConnectionWire {
        val end = CompletableDeferred<Unit>()
        val sent = mutableListOf<ByteArray>()
        val notices = mutableListOf<PhoneRepairNoticeFrame>()
        override suspend fun sendPhoneRepairNotice(notice: PhoneRepairNoticeFrame) {
            check(supportsPhoneRepairNotices && !closed)
            notices += notice
        }
        var closed = false
        var write: suspend () -> Unit = {}
        override suspend fun receive() { end.await() }
        override suspend fun send(bytes: ByteArray) { check(!closed); sent += bytes.copyOf(); write() }
        override fun close() { closed = true; end.complete(Unit) }
    }
    private fun owner(snapshot: (suspend (CoroutineScope, CommandRequestEnrollment) -> CommandConnectionWire)? = null,
                      onDecision: (CommandRequestSession) -> Unit = {},
                      open: suspend (CoroutineScope, CommandRequestEnrollment) -> CommandConnectionWire) =
        CommandConnection(record, limits, open, { time }, dispatcher = Dispatchers.Unconfined, openSnapshot = snapshot,
            onDecision = onDecision)

    @Test fun aConnectionSettlesOnlyAfterItWasOpenForAWhile() = runBlocking<Unit> {
        val wires = mutableListOf<Wire>()
        val owner = CommandConnection(record, limits, { _, _ -> Wire().also { wires += it } }, { time }, dispatcher = Dispatchers.Unconfined,
            settleMillis = 50)
        repeat(2) {
            val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
            assertEquals(CommandConnectionState.CONNECTED, owner.connectionState.value)
            assertFalse(owner.settled.value)
            withTimeout(5_000) { owner.settled.first { it } }
            wires.last().end.complete(Unit)
            running.await()
            assertFalse(owner.settled.value)
        }
        owner.close()
    }

    @Test fun aConnectionThatEndsEarlyNeverSettles() = runBlocking<Unit> {
        val wire = Wire()
        val owner = CommandConnection(record, limits, { _, _ -> wire }, { time }, dispatcher = Dispatchers.Unconfined, settleMillis = 60_000)
        val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        wire.end.complete(Unit)
        withTimeout(5_000) { running.await() }
        assertFalse(owner.settled.value)
        owner.close()
    }

    @Test fun biometricRecoveryReportsOnceOnTheNegotiatedForegroundWire() = runBlocking<Unit> {
        for (supported in listOf(false, true)) {
            val wire = Wire(supported)
            lateinit var session: CommandRequestSession
            var signs = 0
            val owner = CommandConnection(record, limits, { _, enrollment -> wire.also { session = issued(enrollment) } },
                { time }, dispatcher = Dispatchers.Unconfined, signRepairNotice = { reason ->
                    signs++
                    AndroidDecisionIdentity(record.enrollment, decision.private, DecisionKeySecurity.TRUSTED_ENVIRONMENT)
                        .use { it.phoneRepairNotice(reason) }
                })
            val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
            try {
                owner.approval(session).reportRepair(BiometricRecoveryReason.BIOMETRIC_CHANGED)
                owner.approval(session).reportRepair(BiometricRecoveryReason.LEGACY_POLICY)
                assertEquals(if (supported) 1 else 0, signs)
                assertEquals(signs, wire.notices.size)
                assertTrue(wire.sent.isEmpty())
                assertEquals(RequestPhase.PRESENTED, session.snapshot { time }.status!!.status.phase)
                if (supported) {
                    val notice = wire.notices.single()
                    assertEquals(PhoneRepairNoticeFrame.Reason.BIOMETRIC_CHANGED, notice.reason)
                    assertEquals(ChannelScope(id(2), id(3), id(4), id(5)), notice.scope)
                    assertTrue(notice.verify(point(decision)))
                }
            } finally { owner.close(); running.cancelAndJoin() }
        }
    }

    @Test fun phoneRepairNoticeCapabilityIsBoundedAndLimitedToLiveOffers() {
        val feature = PhoneRepairNoticeFrame.CAPABILITY
        assertTrue(liveCommandCapabilities(PhoneRepairNoticeFrame.MAXIMUM_BYTES).all { feature in it.features })
        assertTrue(liveCommandCapabilities(PhoneRepairNoticeFrame.MAXIMUM_BYTES - 1).none { feature in it.features })
        assertTrue(commandInspectionCapabilities().none { feature in it.features })
    }

    @Test fun anUnrecoverableCertificateOffersPairingButAnOfflinePeerDoesNot() = runBlocking<Unit> {
        val recovery = owner { _, _ ->
            throw dev.sebastiano.remozio.android.transport.TransportCertificateRecoveryRequired()
        }
        recovery.use {
            assertFailsWith<dev.sebastiano.remozio.android.transport.TransportCertificateRecoveryRequired> { recovery.run() }
            assertEquals(CommandConnectionState.RECOVERY_REQUIRED, recovery.connectionState.value)
        }
        val offline = owner { _, _ -> throw java.io.IOException("Offline") }
        offline.use {
            assertFailsWith<java.io.IOException> { offline.run() }
            assertEquals(CommandConnectionState.DISCONNECTED, offline.connectionState.value)
        }
    }

    @Test fun aFailureIsReportedButACancelledAttemptIsNot() = runBlocking<Unit> {
        val reports = mutableListOf<Pair<Boolean, String>>()
        var opener: suspend () -> CommandConnectionWire = { throw java.io.IOException("192.0.2.1") }
        CommandConnection(record, limits, { _, _ -> opener() }, { time }, dispatcher = Dispatchers.Unconfined,
            onFailure = { wasOpen, failure -> reports += wasOpen to failure.javaClass.simpleName }).use { connection ->
            assertFailsWith<java.io.IOException> { connection.run() }
            opener = { withTimeout(1) { awaitCancellation() } }
            assertFailsWith<java.io.IOException> { connection.run() }
            opener = { object : CommandConnectionWire {
                override suspend fun receive() { error("Synthetic loss") }
                override suspend fun send(bytes: ByteArray) = Unit
                override fun close() = Unit
            } }
            assertFailsWith<java.io.IOException> { connection.run() }
            val expected = listOf(false to "IOException", false to "TimeoutCancellationException", true to "IllegalStateException")
            assertEquals(expected, reports)
            opener = { Wire() }
            val running = launch { connection.run() }
            withTimeout(5000) { connection.connectionState.first { it == CommandConnectionState.CONNECTED } }
            running.cancelAndJoin()
            assertEquals(expected, reports)
        }
    }

    @Test fun ordinaryCaptureWithAnExtraArgumentFitsTheProductionBudget() {
        val fields = (DeterministicCbor.decode(capture, bound) as CborValue.Fields).values
        val arguments = fields.getValue(2uL) as CborValue.ArrayValue
        val extraArgument = CborValue.Bytes("fixture".encodeToByteArray())
        val longer = DeterministicCbor.encode(CborValue.Fields(
            fields + (2uL to CborValue.ArrayValue(arguments.values + extraArgument))), bound)
        val body = request(longer).encode(bound)
        val signature = sign(body, authority, ApprovalMessageType.REQUEST, SigningPurpose.ISSUED_REQUEST)
        CommandRequestInbox(1, 2).use { inbox ->
            val enrollment = inbox.add(id(2), id(3), point(authority), commandRequestLimits())
            val session = enrollment.accept(body, signature)
            assertEquals(extraArgument, assertNotNull(session.snapshot { time }.capture).arguments.last())
        }
    }

    @Test fun sendsExactEnrolledDecisionWithoutInventingAcceptance() = runBlocking<Unit> {
        val wire = Wire(); lateinit var session: CommandRequestSession
        val owner = owner { _, enrollment -> wire.also { session = issued(enrollment) } }
        val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        assertEquals(CommandConnectionState.CONNECTED, owner.connectionState.value)
        for (execute in listOf(false, true)) {
            val message = message(session, execute)
            owner.approval(session).send(message)
            assertContentEquals(message.encode(bound.maxBytes), wire.sent.last())
        }
        assertEquals(RequestPhase.PRESENTED, session.snapshot { time }.status!!.status.phase)
        owner.close(); running.cancelAndJoin()
        assertTrue(session.closed.value); assertTrue(wire.closed)
        assertEquals(CommandConnectionState.CLOSED, owner.connectionState.value)
    }

    @Test fun aDecisionIsReportedBeforeItsWriteAndAlsoWithoutAConnection() = runBlocking<Unit> {
        val wire = Wire(); lateinit var session: CommandRequestSession; val writesBefore = mutableListOf<Int>()
        val owner = owner(onDecision = { assertSame(session, it); writesBefore += wire.sent.size }) { _, enrollment -> wire.also { session = issued(enrollment) } }
        val running = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.run() } }
        owner.approval(session).send(message(session))
        assertEquals(listOf(0), writesBefore); assertEquals(1, wire.sent.size)
        wire.end.complete(Unit); running.await()
        assertFailsWith<CommandDecisionNotSent> { owner.approval(session).send(message(session)) }
        assertEquals(listOf(0, 1), writesBefore); owner.close()
    }

    @Test fun aFailedDecisionReportDoesNotStopTheDecision() = runBlocking<Unit> {
        val wire = Wire(); lateinit var session: CommandRequestSession
        val owner = owner(onDecision = { error("Notification service unavailable") }) { _, enrollment -> wire.also { session = issued(enrollment) } }
        val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        owner.approval(session).send(message(session))
        assertEquals(1, wire.sent.size)
        owner.close(); running.cancelAndJoin()
    }

    /** The connection still looks live in both cases. [stuck] false: the write ends, but the network drops it. */
    private suspend fun sendAgainAfterALostConnection(stuck: Boolean) = coroutineScope {
        val lost = Wire(); val fresh = Wire(); val wires = ArrayDeque(listOf(lost, fresh)); lateinit var session: CommandRequestSession
        if (stuck) lost.write = { lost.end.await(); throw java.io.IOException("Closed") }
        val owner = owner { _, enrollment -> wires.removeFirst().also { if (it === lost) session = issued(enrollment) } }
        val stored = StoredCommandOwner(record.enrollment.recordID, record.enrollment.macID, record.enrollment.accountID, "Synthetic Mac", owner)
        val runtime = ForegroundCommandConnections(reconnectDelayMillis = { 60_000L }) { listOf(stored) }
        val foreground = launch(Dispatchers.Default) { runtime.runForeground() }
        withTimeout(5_000) { owner.connectionState.first { it == CommandConnectionState.CONNECTED } }
        val message = message(session); val approval = owner.approval(session) { runtime.reconnect(owner) }
        val first = launch(Dispatchers.Default) { runCatching { approval.send(message) } }
        if (stuck) withTimeout(5_000) { while (lost.sent.isEmpty()) delay(1) } else first.join()
        assertEquals(CommandConnectionState.CONNECTED, owner.connectionState.value)
        withTimeout(5_000) { approval.sendWithRefusal(message, true, null) }
        assertTrue(lost.closed); assertEquals(1, lost.sent.size)
        assertContentEquals(message.encode(bound.maxBytes), fresh.sent.single())
        withTimeout(5_000) { first.join() }
        foreground.cancelAndJoin(); owner.close()
    }

    @Test fun sendAgainReplacesAConnectionWithAStuckSend() = runBlocking<Unit> { sendAgainAfterALostConnection(stuck = true) }
    @Test fun sendAgainReplacesAConnectionThatSilentlyDroppedTheSend() = runBlocking<Unit> { sendAgainAfterALostConnection(stuck = false) }

    @Test fun sendAgainKeepsAConnectionThatCarriedNoWrite() = runBlocking<Unit> {
        val wire = Wire(); lateinit var session: CommandRequestSession
        val owner = owner { _, enrollment -> wire.also { session = issued(enrollment) } }
        val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        owner.sendAgain(session, message(session), reconnect = { fail("Nothing was lost here") })
        assertEquals(1, wire.sent.size)
        owner.close(); running.cancelAndJoin()
    }

    @Test fun sendAgainWaitsForTheConnectionThatIsAlreadyOnItsWay() = runBlocking<Unit> {
        val old = Wire(); val fresh = Wire(); val wires = ArrayDeque(listOf(old, fresh)); lateinit var session: CommandRequestSession
        val owner = owner { _, enrollment -> wires.removeFirst().also { if (it === old) session = issued(enrollment) } }
        val first = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.run() } }
        val message = message(session)
        old.end.complete(Unit); first.await()
        val send = async(start = CoroutineStart.UNDISPATCHED) { owner.sendAgain(session, message, reconnect = { fail("A second reconnect") }) }
        assertFalse(send.isCompleted)
        val second = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        send.await()
        assertEquals(1, fresh.sent.size)
        owner.close(); second.cancelAndJoin()
    }

    @Test fun sendAgainEndsWhenTheMacDoesNotComeBack() = runBlocking<Unit> {
        val wire = Wire(); lateinit var session: CommandRequestSession; var reconnects = 0
        val owner = owner { _, enrollment -> wire.also { session = issued(enrollment) } }
        val running = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.run() } }
        val message = message(session)
        owner.approval(session).send(message)
        assertFailsWith<CommandDecisionNotSent> {
            owner.sendAgain(session, message, reconnect = { reconnects++; wire.end.complete(Unit) }, timeoutMillis = 50)
        }
        assertEquals(1, reconnects); assertEquals(1, wire.sent.size)
        running.await(); owner.close()
    }

    @Test fun legacyPairingCannotSendEvenAValidApproveButCanDecline() = runBlocking<Unit> {
        val wire = Wire()
        lateinit var session: CommandRequestSession
        val owner = CommandConnection(enrollmentRecord(legacy = true), limits,
            { _, enrollment -> wire.also { session = issued(enrollment) } }, { time }, dispatcher = Dispatchers.Unconfined)
        val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        try {
            assertFailsWith<CommandDecisionNotSent> { owner.approval(session).send(message(session, execute = true)) }
            assertTrue(wire.sent.isEmpty())
            val declined = message(session)
            owner.approval(session).send(declined)
            assertContentEquals(declined.encode(bound.maxBytes), wire.sent.single())
        } finally { owner.close(); running.cancelAndJoin() }
    }

    @Test fun rejectsWrongKeyUnownedSessionAndExpiredRequestBeforeWriting() = runBlocking<Unit> {
        val wire = Wire(); lateinit var session: CommandRequestSession
        val owner = owner { _, enrollment -> wire.also { session = issued(enrollment) } }
        val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        val otherInbox = CommandRequestInbox(1, 2)
        val other = issued(otherInbox.add(id(2), id(3), point(authority), limits))
        assertFailsWith<CommandDecisionNotSent> { owner.approval(other).send(message(other)) }
        assertFailsWith<CommandDecisionNotSent> { owner.approval(session).send(message(session, signingKey = biometric)) }
        val pending = message(session)
        time = ElapsedInstant(0, 60100u)
        assertFailsWith<CommandDecisionNotSent> { owner.approval(session).send(pending) }
        assertTrue(wire.sent.isEmpty())
        owner.close(); running.cancelAndJoin(); otherInbox.close()
    }

    @Test fun disconnectAndReconnectPreserveRequestAndRetryBytes() = runBlocking<Unit> {
        val wires = mutableListOf<Wire>(); lateinit var session: CommandRequestSession
        val owner = owner { _, enrollment -> Wire().also { wires += it; session = issued(enrollment) } }
        val firstRun = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        val retained = session; val message = message(session)
        wires.single().write = { throw java.io.IOException("Synthetic uncertain write") }
        val failure = assertFailsWith<java.io.IOException> { owner.approval(session).send(message) }
        assertFalse(failure is CommandDecisionNotSent)
        wires.single().end.complete(Unit); firstRun.await()
        assertEquals(CommandConnectionState.DISCONNECTED, owner.connectionState.value)
        assertFalse(retained.closed.value)
        assertFailsWith<CommandDecisionNotSent> { owner.approval(session).send(message) }
        val secondRun = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        assertSame(retained, session)
        assertTrue(wires.last().sent.isEmpty())
        owner.approval(session).send(message)
        assertContentEquals(wires.first().sent.single(), wires.last().sent.single())
        owner.close(); secondRun.cancelAndJoin()
    }

    @Test fun lateOpenAfterCloseIsReleasedWithoutPublishingConnected() = runBlocking<Unit> {
        val entered = CompletableDeferred<Unit>(); val release = CompletableDeferred<Unit>(); val wire = Wire()
        val owner = owner { _, _ -> withContext(NonCancellable) { entered.complete(Unit); release.await() }; wire }
        val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        entered.await(); owner.close(); release.complete(Unit); running.cancelAndJoin()
        assertTrue(wire.closed)
        assertEquals(CommandConnectionState.CLOSED, owner.connectionState.value)
        assertFails { owner.run() }
    }

    @Test fun reconnectWaitsForPreviousRunToReleaseItsWire() = runBlocking<Unit> {
        val wires = mutableListOf<Wire>()
        val owner = owner { _, _ -> Wire().also { wires += it } }
        val first = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        val second = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        assertEquals(1, wires.size)
        first.cancelAndJoin()
        yield()
        assertEquals(2, wires.size)
        assertTrue(wires.first().closed)
        assertEquals(CommandConnectionState.CONNECTED, owner.connectionState.value)
        owner.close(); second.cancelAndJoin()
    }

    @Test fun concurrentWritesSerializeAndClosureDoesNotReportSuccess() = runBlocking<Unit> {
        val wire = Wire(); lateinit var session: CommandRequestSession
        val owner = owner { _, enrollment -> wire.also { session = issued(enrollment) } }
        val running = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        val entered = CompletableDeferred<Unit>(); val release = CompletableDeferred<Unit>()
        wire.write = { entered.complete(Unit); release.await() }
        val first = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.approval(session).send(message(session)) } }
        entered.await()
        val second = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.approval(session).send(message(session)) } }
        assertEquals(1, wire.sent.size)
        owner.close(); release.complete(Unit)
        assertTrue(first.await().isFailure); assertTrue(second.await().isFailure)
        assertEquals(1, wire.sent.size); running.cancelAndJoin()
    }
    @Test fun snapshotDoesNotPublishADecisionWireAndForegroundKeepsItsRequests() = runBlocking<Unit> {
        val background = Wire(); val foreground = Wire()
        lateinit var captured: CommandRequestSession
        lateinit var retained: CommandRequestSession
        val owner = owner(snapshot = { _, enrollment -> background.also { captured = issued(enrollment) } }) { _, enrollment ->
            foreground.also { retained = issued(enrollment) }
        }
        val fetch = async(start = CoroutineStart.UNDISPATCHED) { owner.fetchSnapshot() }
        assertEquals(CommandConnectionState.DISCONNECTED, owner.connectionState.value)
        assertFailsWith<CommandDecisionNotSent> { owner.approval(captured).send(message(captured)) }
        assertTrue(background.sent.isEmpty())
        background.end.complete(Unit)
        assertTrue(fetch.await()); assertTrue(background.closed)
        assertFalse(captured.closed.value)
        val run = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        assertSame(captured, retained)
        owner.approval(retained).send(message(retained))
        assertEquals(1, foreground.sent.size)
        owner.close(); run.cancelAndJoin()
    }

    @Test fun aStatusQuestionTellsAForgottenRequestFromABusyOrUnreachableMac() = runBlocking<Unit> {
        val request = CborValue.Bytes(id(5)); val digest = CborValue.Bytes(id(9, 32))
        val silent = owner(snapshot = { _, _ -> Wire().apply { end.complete(Unit) } }) { _, _ -> Wire() }
        assertEquals(RequestAnswer.UNKNOWN, silent.askStatus(request, digest, 1000))
        // The question does not stay behind.
        assertEquals(RequestAnswer.UNKNOWN, silent.askStatus(request, digest, 1000)); silent.close()
        val offline = owner(snapshot = { _, _ -> throw java.io.IOException("offline") }) { _, _ -> Wire() }
        assertFails { offline.askStatus(request, digest, 1000) }; assertFails { offline.askStatus(request, digest, 1000) }; offline.close()
        val busy = owner(snapshot = { _, _ -> error("No snapshot next to the open app") }) { _, _ -> Wire() }
        val run = launch(start = CoroutineStart.UNDISPATCHED) { runCatching { busy.run() } }
        withTimeout(5000) { while (busy.connectionState.value != CommandConnectionState.CONNECTED) yield() }
        assertEquals(RequestAnswer.BUSY, busy.askStatus(request, digest, 1000)); busy.close(); run.cancelAndJoin()
    }

    @Test fun snapshotRefusesAnActiveOrQueuedForegroundOwnerWithoutOpening() = runBlocking<Unit> {
        var snapshotOpens = 0
        val wires = mutableListOf<Wire>()
        val owner = owner(snapshot = { _, _ -> snapshotOpens++; Wire() }) { _, _ -> Wire().also { wires += it } }
        val first = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        val queued = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        assertFalse(owner.fetchSnapshot()); assertEquals(0, snapshotOpens)
        wires.first().end.complete(Unit); first.await()
        assertEquals(2, wires.size)
        assertFalse(owner.fetchSnapshot()); assertEquals(0, snapshotOpens)
        owner.close(); queued.cancelAndJoin()
    }

    @Test fun foregroundPreemptsSnapshotReceiveAndKeepsTheRequestOwner() = runBlocking<Unit> {
        val background = Wire(); val foreground = Wire()
        lateinit var captured: CommandRequestSession
        lateinit var retained: CommandRequestSession
        val owner = owner(snapshot = { _, enrollment -> background.also { captured = issued(enrollment) } }) { _, enrollment ->
            foreground.also { retained = issued(enrollment) }
        }
        val fetch = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.fetchSnapshot() } }
        val run = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        assertTrue(fetch.await().exceptionOrNull() is CancellationException)
        assertTrue(background.closed); assertFalse(foreground.closed)
        assertSame(captured, retained); assertFalse(retained.closed.value)
        assertEquals(CommandConnectionState.CONNECTED, owner.connectionState.value)
        assertFalse(owner.fetchSnapshot())
        owner.close(); run.cancelAndJoin()
    }

    @Test fun foregroundIntentBeforeSnapshotDispatchPreventsTheBackgroundOpen() = kotlinx.coroutines.test.runTest {
        val dispatcher = kotlinx.coroutines.test.StandardTestDispatcher(testScheduler)
        var snapshotOpens = 0; var foregroundOpens = 0
        val wire = Wire()
        val owner = CommandConnection(record, limits, open = { _, _ -> foregroundOpens++; wire }, clock = { time },
            dispatcher = dispatcher, openSnapshot = { _, _ -> snapshotOpens++; Wire() })
        val fetch = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.fetchSnapshot() } }
        val foreground = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        testScheduler.runCurrent()
        assertTrue(fetch.await().isFailure); assertEquals(0, snapshotOpens); assertEquals(1, foregroundOpens)
        assertEquals(CommandConnectionState.CONNECTED, owner.connectionState.value)
        owner.close(); foreground.cancelAndJoin()
    }

    @Test fun foregroundWaitsForCancelledSnapshotOpenToReleaseItsLateWire() = runBlocking<Unit> {
        val entered = CompletableDeferred<Unit>(); val release = CompletableDeferred<Unit>()
        val late = Wire(); val foreground = Wire(); var foregroundOpens = 0
        val owner = owner(snapshot = { _, _ ->
            withContext(NonCancellable) { entered.complete(Unit); release.await() }; late
        }) { _, _ -> foregroundOpens++; assertTrue(late.closed); foreground }
        val fetch = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.fetchSnapshot() } }
        entered.await()
        val run = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        assertEquals(0, foregroundOpens); assertFalse(late.closed)
        assertFalse(owner.fetchSnapshot())
        release.complete(Unit)
        assertTrue(fetch.await().exceptionOrNull() is CancellationException)
        yield()
        assertTrue(late.closed); assertEquals(1, foregroundOpens)
        assertEquals(CommandConnectionState.CONNECTED, owner.connectionState.value)
        owner.close(); run.cancelAndJoin()
    }

    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test fun snapshotTimeoutClosesItsWireAndLeavesForegroundAvailable() = kotlinx.coroutines.test.runTest {
        val background = Wire(); val foreground = Wire()
        val owner = CommandConnection(record, limits, { _, _ -> foreground }, { time },
            dispatcher = kotlinx.coroutines.test.StandardTestDispatcher(testScheduler), openSnapshot = { _, _ -> background })
        val fetch = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.fetchSnapshot(100) } }
        testScheduler.runCurrent(); testScheduler.advanceTimeBy(101); testScheduler.runCurrent()
        assertTrue(fetch.await().exceptionOrNull() is TimeoutCancellationException)
        assertTrue(background.closed); assertEquals(CommandConnectionState.DISCONNECTED, owner.connectionState.value)
        val run = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        testScheduler.runCurrent(); assertEquals(CommandConnectionState.CONNECTED, owner.connectionState.value)
        owner.close(); run.cancelAndJoin()
    }

    @Test fun closedOwnerCannotCompleteAnActiveSnapshotOrOpenAnotherConnection() = runBlocking<Unit> {
        val wire = Wire()
        val owner = owner(snapshot = { _, _ -> wire }) { _, _ -> error("No foreground open expected") }
        val fetch = async(start = CoroutineStart.UNDISPATCHED) { runCatching { owner.fetchSnapshot() } }
        owner.close()
        assertTrue(fetch.await().isFailure); assertTrue(wire.closed)
        assertEquals(CommandConnectionState.CLOSED, owner.connectionState.value)
        assertFails { owner.fetchSnapshot() }; assertFails { owner.run() }
    }

    @Test fun cancellingAQueuedForegroundAttemptReleasesItsPriorityReservation() = runBlocking<Unit> {
        val foreground = Wire(); val background = Wire().also { it.end.complete(Unit) }
        val owner = owner(snapshot = { _, _ -> background }) { _, _ -> foreground }
        val first = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        val queued = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        queued.cancelAndJoin(); foreground.end.complete(Unit); first.await()
        assertTrue(owner.fetchSnapshot()); assertTrue(background.closed)
        owner.close()
    }

    /** The Mac sends the same request on every route, so a slow local search neither renews nor doubles it. */
    @Test fun aRequestKeepsItsIdentityAndItsEndWhileTheRouteChanges() = runBlocking<Unit> {
        var search: CompletableDeferred<Unit>? = null
        val wires = mutableListOf<Wire>()
        val owner = owner { _, enrollment -> search?.await(); issued(enrollment); Wire().also { wires += it } }
        val local = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        val request = owner.requests.value.single()
        val left = { checkNotNull(request.snapshot { time }.status).timing.authorizationRemainingUpperBoundMs }
        assertEquals(59_000uL, left())
        wires.single().end.complete(Unit); local.await()
        search = CompletableDeferred()
        val relay = async(start = CoroutineStart.UNDISPATCHED) { owner.run() }
        time = ElapsedInstant(0, 3_100u)
        assertSame(request, owner.requests.value.single()); assertEquals(56_000uL, left())
        search.complete(Unit)
        assertEquals(CommandConnectionState.CONNECTED, owner.connectionState.value)
        assertSame(request, owner.requests.value.single()); assertEquals(56_000uL, left())
        owner.close(); relay.cancelAndJoin()
    }
}
