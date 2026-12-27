package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.enrollment.*
import dev.remozio.phone.push.WakeNotificationResult
import dev.remozio.phone.requests.*
import dev.remozio.protocol.*
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import org.junit.Test
import kotlin.test.*

class CombinedCommandInboxTest {
    private val bounds = CborLimits(32768, 32, 4096)
    private val limits = RequestLimits(bounds, bounds, bounds, bounds)
    private fun id(n: Int, size: Int = 16) = ByteArray(size) { n.toByte() }
    private fun pair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private inner class Peer(recordID: Int, macID: Int, accountID: Int, private val authority: java.security.KeyPair = pair()) : AutoCloseable {
        /** The same pairing after its connection was replaced. */
        fun reconnected() = Peer(record.enrollment.recordID.copyBytes()[0].toInt(), mac[0].toInt(), account[0].toInt(), authority)
        private val mac = id(macID); private val account = id(accountID)
        var opens = 0
        private lateinit var enrollment: CommandRequestEnrollment
        private fun reference(role: EnrollmentKeyRole): EnrollmentKeyReference {
            val key = pair()
            return EnrollmentKeyReference(role, id(10 + role.ordinal),
                "remozio.${role.aliasPart}.v1.${"%032x".format(10 + role.ordinal)}",
                if (role == EnrollmentKeyRole.TRANSPORT) key.public.encoded else key.public.encoded.takeLast(65).toByteArray())
        }
        private val record = StoredPhoneEnrollment(PhoneEnrollment(id(recordID), mac, account, id(101), id(102),
            "Synthetic Mac", authority.public.encoded.takeLast(65).toByteArray(), pair().public.encoded,
            reference(EnrollmentKeyRole.TRANSPORT), reference(EnrollmentKeyRole.DECISION), reference(EnrollmentKeyRole.BIOMETRIC), id(6, 32), null), EnrollmentPhase.ACTIVE)
        val connection = CommandConnection(record, limits, { _, e ->
            opens++; enrollment = e
            object : CommandConnectionWire {
                override suspend fun receive() { awaitCancellation() }
                override suspend fun send(bytes: ByteArray) = Unit
                override fun close() = Unit
            }
        }, { ElapsedInstant(0, 100u) }, dispatcher = Dispatchers.Unconfined)
        val owner = StoredCommandOwner(record.enrollment.recordID, record.enrollment.macID, record.enrollment.accountID, record.enrollment.label, connection)
        fun issue(requestID: Int = 7): CommandRequestSession {
            val request = IssuedRequestPayload(RequestContract(RequestKind.COMMAND, 1u, 1u), mac, account, id(requestID), id(8, 32),
                emptySet(), 1u, 60001u, File(checkNotNull(System.getProperty("remozio.test.commandCapture"))).readBytes(),
                listOf(CapturedAction(ActionChoice.DECLINE, ActionScope.CurrentRequest), CapturedAction(ActionChoice.EXECUTE, ActionScope.CurrentRequest)), bounds, bounds)
            val body = request.encode(bounds)
            val signature = P256SignatureEncoding.fromDer(Signature.getInstance("SHA256withECDSA").run {
                initSign(authority.private)
                update(SigningInput.make(1u, ApprovalMessageType.REQUEST, SigningPurpose.ISSUED_REQUEST, body, bounds, bounds)); sign()
            })
            return enrollment.accept(body, signature)
        }
        fun status(session: CommandRequestSession, revision: ULong = 1u, remaining: ULong? = 59_000u, decidedBy: ByteArray? = null) {
            val terminal = remaining == null
            val body = RequestStatusPayload(mac, account, session.identity.requestID.copyBytes(), session.issuedRequestDigest.copyBytes(), id(8, 32), revision,
                if (terminal) RequestPhase.CANCELLED else RequestPhase.PRESENTED,
                if (terminal) RequestStatusReason.USER_CANCELLED else RequestStatusReason.NONE,
                id(20), 1000u, remaining, null, false, if (terminal) 1000u else null, decidedBy).encode(bounds)
            val signature = P256SignatureEncoding.fromDer(Signature.getInstance("SHA256withECDSA").run {
                initSign(authority.private); update(SigningInput.make(1u, ApprovalMessageType.STATUS, SigningPurpose.STATUS, body, bounds, bounds)); sign()
            })
            session.observe(body, signature, ElapsedInstant(0, 100u)) { ElapsedInstant(0, 100u) }
        }
        override fun close() = connection.close()
    }

    @Test fun approvalRetainsItsFirstSessionAndReviewIsScopedToIt() = runBlocking<Unit> {
        val peer = Peer(1, 20, 100)
        val job = launch(start = CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        try {
            val one = ScopedCommandRequest(peer.owner, peer.issue(7))
            val two = ScopedCommandRequest(peer.owner, peer.issue(9))
            val target = CommandNotificationTarget.from(one)
            val other = CommandNotificationTarget.from(two)
            val opened = mutableListOf<CommandNotificationTarget>()
            val model = ApprovalActivityModel(opened::add)
            val now = { ElapsedInstant(0, 100u) }
            assertTrue(model.open(target, clock = now))
            assertTrue(model.open(other, clock = now))
            assertTrue(model.open(target, clock = now))
            model.bind(target, two)
            assertNull(model.request)
            assertEquals(emptyList(), opened)
            model.bind(target, one)
            assertEquals(listOf(target), opened)
            peer.status(one.session)
            model.commandShown()
            assertNull(model.waiting)
            assertFalse(model.open(other, clock = now))
            assertSame(other, model.waiting)
            assertEquals(listOf(target), opened)
            assertSame(target, model.target)
            assertFalse(model.open(target, clock = now))
            assertNull(model.waiting)
            assertFalse(model.open(other, clock = now))
            for (stage in listOf(CommandActionStage.PREPARING, CommandActionStage.BIOMETRIC, CommandActionStage.SENDING)) {
                model.actions.stage = stage
                assertFalse(model.open(other, clock = { ElapsedInstant(0, 60_100u) }))
            }
            model.actions.retained = ApprovalMessage(1u, ApprovalMessageType.DECISION,
                SigningPurpose.BIOMETRIC_AUTHORIZATION, byteArrayOf(1), ByteArray(64))
            model.actions.stage = CommandActionStage.UNCERTAIN
            assertFalse(model.open(other, clock = { ElapsedInstant(0, 60_100u) }))
            model.reload()
            assertSame(one, model.request)
            assertTrue(model.commandWasShown)

            peer.status(one.session, revision = 2u, remaining = null)
            val snapshot = one.session.snapshot(now)
            val outcome = approvalResult(checkNotNull(snapshot.status), id(101))
            assertEquals(ApprovalResult.CANCELLED, outcome)
            assertNull(approvalCapture(snapshot, outcome))
            assertTrue(model.open(other, clock = now))
            assertFalse(model.commandWasShown)
            assertNull(model.actions.retained)
            assertEquals(CommandActionStage.IDLE, model.actions.stage)
            model.bind(target, one)
            assertNull(model.request)
            model.bind(other, two)
            assertSame(two, model.request)

            // The user chooses the first request, then leaves the second one without an answer.
            peer.status(two.session)
            model.commandShown()
            assertFalse(model.open(target, clock = now))
            assertTrue(model.openWaiting())
            assertSame(target, model.target)
            assertNull(model.request)
            assertNull(model.waiting)
            assertFalse(model.commandWasShown)
            assertFalse(model.openWaiting())
            model.bind(target, two)
            assertNull(model.request)

            // A retry drops a session that cannot recover, and the full review with it.
            model.bind(target, one)
            model.commandShown()
            model.reload()
            assertNull(model.request)
            assertFalse(model.commandWasShown)

            model.bind(target, one)
            model.endReview()
            assertFalse(model.open(other, clock = now))
            assertNull(model.waiting)
        } finally { peer.close(); job.cancelAndJoin() }
    }

    @Test fun aNotificationChoiceBelongsToItsRequestAndRunsOnce() = runBlocking<Unit> {
        val peer = Peer(1, 20, 100)
        val job = launch(start = CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        try {
            val one = ScopedCommandRequest(peer.owner, peer.issue(7))
            val target = CommandNotificationTarget.from(one)
            val other = CommandNotificationTarget.from(ScopedCommandRequest(peer.owner, peer.issue(9)))
            val now = { ElapsedInstant(0, 100u) }
            val model = ApprovalActivityModel {}
            assertTrue(model.open(target, NotificationChoice.APPROVE, now))
            assertTrue(model.takeChoice(NotificationChoice.APPROVE))
            assertNull(model.choice)
            assertFalse(model.takeChoice(NotificationChoice.APPROVE))

            // A tap on the notification body does not remove a choice. A new choice replaces the old one.
            assertFalse(model.open(target, NotificationChoice.APPROVE, now))
            assertFalse(model.open(target, clock = now))
            assertEquals(NotificationChoice.APPROVE, model.choice)
            assertFalse(model.open(target, NotificationChoice.DENY, now))
            // The step for the old Approve neither runs nor removes the newer Deny.
            assertFalse(model.takeChoice(NotificationChoice.APPROVE))
            assertEquals(NotificationChoice.DENY, model.choice)
            assertTrue(model.takeChoice(NotificationChoice.DENY))
            assertNull(model.choice)

            // A choice for a waiting request never acts on the open one.
            model.bind(target, one)
            peer.status(one.session)
            assertFalse(model.open(other, NotificationChoice.DENY, now))
            assertFalse(model.open(other, clock = now))
            assertNull(model.choice)
            assertTrue(model.openWaiting())
            assertSame(other, model.target)
            assertEquals(NotificationChoice.DENY, model.choice)

            // Another request does not inherit the choice.
            assertTrue(model.open(target, clock = now))
            assertNull(model.choice)

            // After the user leaves, neither choice acts later.
            model.bind(target, one)
            assertFalse(model.open(target, NotificationChoice.APPROVE, now))
            assertFalse(model.open(other, NotificationChoice.DENY, now))
            model.dropChoice()
            assertNull(model.choice)
            assertTrue(model.openWaiting())
            assertNull(model.choice)

            assertFalse(model.open(other, NotificationChoice.DENY, now))
            model.endReview()
            assertNull(model.choice)
            assertFalse(model.open(other, NotificationChoice.DENY, now))
            assertNull(model.choice)
        } finally { peer.close(); job.cancelAndJoin() }
    }

    @Test fun equalRequestIDsAndLabelsRemainDistinctAcrossMacsAndAccounts() = runBlocking<Unit> {
        val peers = listOf(Peer(1, 20, 100), Peer(2, 21, 100), Peer(3, 20, 101))
        val jobs = peers.map { launch(start = CoroutineStart.UNDISPATCHED) { it.connection.run() } }
        try {
            peers.forEach { it.issue() }
            val rows = withTimeout(5000) { observeCommandInbox(peers.map { it.owner }).first { it.size == 3 } }
            assertEquals(1, rows.map { it.session.identity.requestID }.toSet().size)
            assertEquals(3, rows.map { it.key }.toSet().size)
            rows.forEach { assertTrue(it.isCurrent(peers.map { p -> p.owner })) }
            assertEquals(2, peers.map { commandMacLabel(it.owner, peers.map { p -> p.owner }) }.toSet().size)
            val owners = peers.map { it.owner }
            assertEquals(commandAccountSuffix(peers[0].owner, owners), commandReviewAccountSuffix(peers[0].owner, owners))
            assertNull(commandReviewAccountSuffix(peers[1].owner, owners))
            assertEquals(commandAccountSuffix(peers[2].owner, owners), commandReviewAccountSuffix(peers[2].owner, owners))
            assertNotEquals(commandAccountSuffix(peers[0].owner, peers.map { it.owner }), commandAccountSuffix(peers[2].owner, peers.map { it.owner }))
        } finally { peers.forEach { it.close() }; jobs.forEach { it.cancelAndJoin() } }
    }

    @Test fun observingAndFilteringNeverOpenAnotherTransportOrReplaceSelection() = runBlocking<Unit> {
        val a = Peer(1, 20, 100); val b = Peer(2, 21, 100); val owners = listOf(a.owner, b.owner)
        val jobs = listOf(a, b).map { launch(start = CoroutineStart.UNDISPATCHED) { it.connection.run() } }
        try {
            val original = a.issue(); b.issue()
            val selected = observeCommandInbox(owners).first().single { it.session === original }
            repeat(3) {
                val filtered = observeCommandInbox(owners).first().filter { it.owner.recordID == b.owner.recordID }
                assertEquals(1, filtered.size); assertTrue(selected.isCurrent(owners))
            }
            a.issue(9)
            val arrived = observeCommandInbox(owners).first { it.size == 3 }
            assertSame(original, arrived.single { it.key == selected.key }.session)
            assertTrue(selected.isCurrent(owners)); assertEquals(1, a.opens); assertEquals(1, b.opens)
            assertEquals("ScopedCommandRequest(redacted)", selected.toString())
        } finally { a.close(); b.close(); jobs.forEach { it.cancelAndJoin() } }
    }

    @Test fun onlyNewRequestsAndRecordedStatesReportTheirMacToTheHistory() = runBlocking<Unit> {
        val a = Peer(1, 20, 100); val b = Peer(2, 21, 100)
        val jobs = listOf(a, b).map { launch(start = CoroutineStart.UNDISPATCHED) { it.connection.run() } }
        val changed = Channel<CborValue.Bytes>(Channel.UNLIMITED)
        val known = a.issue(7)
        val collecting = launch(Dispatchers.Unconfined) {
            recordedRequestChanges(flowOf(listOf(a.owner, b.owner))) { ElapsedInstant(0, 100u) }.collect { changed.send(it) }
        }
        try {
            suspend fun settled(): List<CborValue.Bytes> { delay(100); return generateSequence { changed.tryReceive().getOrNull() }.toList() }
            assertEquals(emptyList(), settled())
            b.issue(8); assertEquals(listOf(b.owner.recordID), settled())
            a.status(known, revision = 1u); a.status(known, revision = 2u); assertEquals(emptyList(), settled())
            a.status(known, revision = 3u, remaining = null); assertEquals(listOf(a.owner.recordID), settled())
        } finally { collecting.cancelAndJoin(); a.close(); b.close(); jobs.joinAll() }
    }

    @Test fun selectionCannotCrossEnrollmentReplacementOrSurviveRemoval() = runBlocking<Unit> {
        val old = Peer(1, 20, 100); val replacement = Peer(2, 20, 100)
        val job = launch(start = CoroutineStart.UNDISPATCHED) { old.connection.run() }
        try {
            old.issue(); val selected = observeCommandInbox(listOf(old.owner)).first().single()
            assertFalse(selected.isCurrent(emptyList()))
            assertFalse(selected.isCurrent(listOf(replacement.owner)))
            val sameIDReplacement = StoredCommandOwner(old.owner.recordID, old.owner.macID, old.owner.accountID, old.owner.label, replacement.connection)
            assertFalse(selected.isCurrent(listOf(sameIDReplacement)))
            assertFailsWith<IllegalArgumentException> { ScopedCommandRequest(replacement.owner, selected.session) }
            old.close(); assertFalse(selected.isCurrent(listOf(old.owner)))
        } finally { old.close(); replacement.close(); job.cancelAndJoin() }
    }

    @Test fun labelsExpandCollidingPrefixesWithoutMergingIdentities() {
        fun bytes(last: Int) = CborValue.Bytes(ByteArray(16).also { it[15] = last.toByte() })
        val a = StoredCommandOwner(bytes(10), bytes(1), bytes(3), "Equal label", null)
        val b = StoredCommandOwner(bytes(11), bytes(2), bytes(3), "Equal label", null)
        val account = StoredCommandOwner(bytes(12), bytes(1), bytes(4), "Equal label", null)
        val owners = listOf(a, b, account)
        assertNotEquals(commandMacLabel(a, owners), commandMacLabel(b, owners))
        assertEquals(commandMacLabel(a, owners), commandMacLabel(account, owners))
        assertNotEquals(commandAccountSuffix(a, owners), commandAccountSuffix(account, owners))
        assertTrue(commandMacLabel(a, owners).endsWith(commandIdentityText(a.macID)))
    }

    @Test fun emptyAndUnavailableOwnersProduceAnEmptyProjection() = runBlocking<Unit> {
        assertTrue(observeCommandInbox(emptyList()).first().isEmpty())
        val peer = Peer(1, 20, 100)
        try {
            val absent = StoredCommandOwner(peer.owner.recordID, peer.owner.macID, peer.owner.accountID, peer.owner.label, null)
            assertTrue(observeCommandInbox(listOf(absent)).first().isEmpty()); assertEquals(0, peer.opens)
        } finally { peer.close() }
    }

    @Test fun notificationTargetsRoundTripStrictlyAndDoNotMatchAnotherScopeOrDigest() = runBlocking<Unit> {
        val a = Peer(1, 20, 100); val b = Peer(2, 21, 100)
        val jobs = listOf(a,b).map { launch(start = CoroutineStart.UNDISPATCHED) { it.connection.run() } }
        try {
            a.issue(); b.issue()
            val rows = observeCommandInbox(listOf(a.owner,b.owner)).first()
            val first = rows.single { it.owner === a.owner }; val second = rows.single { it.owner === b.owner }
            val target = CommandNotificationTarget.from(first)
            assertTrue(assertNotNull(CommandNotificationTarget.decode(target.encode())).matches(first))
            assertFalse(target.matches(second)); assertNotEquals(target.encode(), CommandNotificationTarget.from(second).encode())
            assertEquals("CommandNotificationTarget(redacted)", target.toString())
            listOf(null, "", target.encode()+":00", target.encode().uppercase(), target.encode().replace(":v1:",":v2:"),
                "https://example.test/"+target.encode(), target.encode().dropLast(1), target.encode().replaceFirst("request", "inbox")).forEach {
                assertNull(CommandNotificationTarget.decode(it))
            }
            val wrongDigest = CommandNotificationTarget(target.recordID,target.macID,target.accountID,target.epoch,target.requestID,CborValue.Bytes(ByteArray(32)))
            assertFalse(wrongDigest.matches(first))
            val wrongEpoch = CommandNotificationTarget(target.recordID,target.macID,target.accountID,CborValue.Bytes(id(9)),target.requestID,target.digest)
            assertFalse(wrongEpoch.matches(first))
            val copied = first.session.issuedRequestDigest.copyBytes(); copied.fill(0)
            assertTrue(target.matches(first))
        } finally { a.close();b.close();jobs.forEach { it.cancelAndJoin() } }
    }

    @Test fun aNotificationQueuesBehindAnOpenReviewAndResolvesAfterDismissal() = runBlocking<Unit> {
        val a=Peer(1,20,100);val b=Peer(2,21,100);val owners=listOf(a.owner,b.owner)
        val jobs=listOf(a,b).map { launch(start=CoroutineStart.UNDISPATCHED) { it.connection.run() } }
        try {
            val aSession=a.issue();val bSession=b.issue();a.status(aSession);b.status(bSession)
            val rows=observeCommandInbox(owners).first()
            val first=rows.single { it.owner===a.owner };val second=rows.single { it.owner===b.owner }
            val nav=CommandInboxNavigation { ElapsedInstant(0, 100u) };nav.show(first);nav.request(CommandNotificationTarget.from(second))
            val pending=assertNotNull(nav.state.value.pending)
            nav.synchronize(owners,rows,true);nav.expire(pending.serial)
            assertSame(first,nav.state.value.selected);assertNotNull(nav.state.value.pending)
            nav.show(second);assertSame(first,nav.state.value.selected)
            nav.dismiss();nav.synchronize(owners,rows,true)
            assertSame(second,nav.state.value.selected);assertNull(nav.state.value.pending)
            b.close();nav.synchronize(emptyList(),emptyList(),false);assertNull(nav.state.value.selected)
        } finally { a.close();b.close();jobs.forEach { it.cancelAndJoin() } }
    }

    @Test fun navigationWaitsForAuthenticatedArrivalAndOldTimeoutCannotOverrideANewerTap() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        try {
            val session=peer.issue();peer.status(session)
            val row=observeCommandInbox(listOf(peer.owner)).first().single();val target=CommandNotificationTarget.from(row)
            val nav=CommandInboxNavigation { ElapsedInstant(0, 100u) };nav.request(target);val old=assertNotNull(nav.state.value.pending).serial
            nav.synchronize(listOf(peer.owner),emptyList(),true);assertNull(nav.state.value.selected);assertNotNull(nav.state.value.pending)
            nav.request(target);nav.expire(old);assertNotNull(nav.state.value.pending)
            nav.synchronize(listOf(peer.owner),listOf(row),false);assertNull(nav.state.value.selected)
            nav.synchronize(listOf(peer.owner),listOf(row),true,canOpen=false);assertNull(nav.state.value.selected)
            nav.synchronize(listOf(peer.owner),listOf(row),true);assertSame(row,nav.state.value.selected)
            nav.dismiss();nav.request(target);nav.expire(assertNotNull(nav.state.value.pending).serial)
            assertTrue(nav.state.value.unavailable);assertNull(nav.state.value.selected)
            nav.request(null);assertFalse(nav.state.value.unavailable);assertTrue(nav.state.value.inboxRequested)
            nav.inboxShown();assertFalse(nav.state.value.inboxRequested)
        } finally { peer.close();job.cancelAndJoin() }
    }

    @Test fun changedDigestEpochOrEnrollmentCannotFallBackToARequestWithTheSameID() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        try {
            peer.issue();val row=observeCommandInbox(listOf(peer.owner)).first().single();val target=CommandNotificationTarget.from(row)
            val wrong=CommandNotificationTarget(target.recordID,target.macID,target.accountID,target.epoch,target.requestID,CborValue.Bytes(ByteArray(32)))
            val nav=CommandInboxNavigation { ElapsedInstant(0, 100u) };nav.request(wrong);nav.synchronize(listOf(peer.owner),listOf(row),true)
            assertNull(nav.state.value.selected);nav.expire(assertNotNull(nav.state.value.pending).serial);assertTrue(nav.state.value.unavailable)
            nav.request(target);nav.synchronize(emptyList(),listOf(row),true)
            assertNull(nav.state.value.selected);assertTrue(nav.state.value.unavailable)
            nav.request(target);nav.cancelPending();nav.synchronize(listOf(peer.owner),listOf(row),true)
            assertNull(nav.state.value.selected);assertNull(nav.state.value.pending)
        } finally { peer.close();job.cancelAndJoin() }
    }

    @Test fun notificationNavigationWaitsForSignedStatusAndRejectsRetainedTerminalOrExpiredRequests() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val owners=listOf(peer.owner)
        val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        var now=ElapsedInstant(0,100u)
        val nav=CommandInboxNavigation { now }
        try {
            val session=peer.issue();val rows=observeCommandInbox(owners).first();val target=CommandNotificationTarget.from(rows.single())
            nav.request(target);nav.synchronize(owners,rows,true)
            assertNull(nav.state.value.selected);assertNotNull(nav.state.value.pending)
            val updates=async(start=CoroutineStart.UNDISPATCHED) {
                observeCommandInbox(owners).first { it.single().session.snapshot { now }.status != null }
            }
            peer.status(session);val authenticated=withTimeout(5000) { updates.await() }
            nav.synchronize(owners,authenticated,true);assertSame(session,assertNotNull(nav.state.value.selected).session)
            nav.dismiss();peer.status(session,2u,null)
            assertFalse(session.closed.value);assertTrue(rows.single().isCurrent(owners))
            nav.request(target);nav.synchronize(owners,rows,true)
            assertNull(nav.state.value.selected);assertNull(nav.state.value.pending);assertTrue(nav.state.value.unavailable)
            val pending=peer.issue(9);peer.status(pending,remaining=0u)
            val expired=observeCommandInbox(owners).first().single { it.session===pending }
            nav.request(CommandNotificationTarget.from(expired));nav.synchronize(owners,listOf(expired),true)
            assertNull(nav.state.value.selected);assertNull(nav.state.value.pending);assertTrue(nav.state.value.unavailable)
            val aging=peer.issue(10);peer.status(aging)
            val agingRow=observeCommandInbox(owners).first().single { it.session===aging }
            now=ElapsedInstant(0,59_100u)
            nav.request(CommandNotificationTarget.from(agingRow));nav.synchronize(owners,listOf(agingRow),true)
            assertNull(nav.state.value.selected);assertTrue(nav.state.value.unavailable)
        } finally { peer.close();job.cancelAndJoin() }
    }

    @Test fun onlySignedPendingStatusPostsAnAlertAndTerminalStatusCancelsIt() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        val posted=mutableListOf<CommandRequestNotice>();val cancelled=mutableListOf<CommandNotificationTarget>()
        val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, { posted+=it;WakeNotificationResult.POSTED }, { cancelled+=it;true })
        val observing=alerts.observe(this,peer.connection)
        try {
            val session=peer.issue();repeat(10) { yield() };assertTrue(posted.isEmpty())
            peer.status(session)
            withTimeout(5000) { while(posted.isEmpty()) yield() }
            assertEquals(59_000L,posted.single().lifetimeMillis);assertTrue(posted.single().countdown);assertFalse(posted.single().update)
            assertEquals("Synthetic Mac",posted.single().text.mac)
            val row=observeCommandInbox(listOf(peer.owner)).first().single();assertTrue(posted.single().target.matches(row))
            peer.status(session,2u,null)
            withTimeout(5000) { while(cancelled.isEmpty()) yield() }
            assertEquals(posted.single().target.encode(),cancelled.single().encode())
        } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
    }

    @Test fun aRequestDeniedHereIsNotOfferedAgain() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        val posted=mutableListOf<CommandRequestNotice>();var deniedHere:String?=null
        val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, { posted+=it;WakeNotificationResult.POSTED }, { true },
            denied={ it.encode()==deniedHere })
        val denied=peer.issue(7);val other=peer.issue(9)
        deniedHere=CommandNotificationTarget.from(ScopedCommandRequest(peer.owner,denied)).encode()
        val observing=alerts.observe(this,peer.connection)
        try {
            peer.status(denied);peer.status(other)
            withTimeout(5000) { while(posted.isEmpty()) yield() }
            repeat(10) { yield() }
            assertEquals(setOf(CommandNotificationTarget.from(ScopedCommandRequest(peer.owner,other)).encode()),posted.map { it.target.encode() }.toSet())
        } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
    }

    @Test fun aShownRequestExpectsItsDeadlineAndASignedCancellationEndsIt() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        val expected=mutableListOf<Pair<String,ULong>>();val ended=mutableListOf<String>()
        val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, { WakeNotificationResult.POSTED }, { true },
            { target,deadline -> expected+=target.encode() to deadline }, { ended+=it.encode() })
        val observing=alerts.observe(this,peer.connection)
        try {
            val session=peer.issue();peer.status(session);withTimeout(5000) { while(expected.size<1) yield() }
            peer.status(session,2u,30_000u);withTimeout(5000) { while(expected.size<2) yield() }
            assertEquals(listOf<ULong>(59_100u,30_100u),expected.map { it.second });assertTrue(ended.isEmpty())
            peer.status(session,3u,null);withTimeout(5000) { while(ended.isEmpty()) yield() }
            assertEquals(expected.first().first,ended.first())
        } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
    }

    @Test fun aLiveConnectionTellsOnceThatAShownRequestEndedWithoutThisPhone() = runBlocking<Unit> {
        // Each case: who decided, and whether the wake that the Mac sends is already explained.
        for ((decidedBy,covers) in listOf(null to 1,id(77) to 1,id(101) to 0)) {
            val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
            var posts=0;var ends=0;val covered=mutableListOf<CborValue.Bytes>()
            val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, { posts++;WakeNotificationResult.POSTED }, { true },
                ended={ ends++ }, endedElsewhere={ covered+=it })
            val observing=alerts.observe(this,peer.connection)
            try {
                val session=peer.issue();peer.status(session);withTimeout(5000) { while(posts==0) yield() }
                assertTrue(covered.isEmpty())
                peer.status(session,2u,null,decidedBy);withTimeout(5000) { while(ends==0) yield() }
                peer.status(session,3u,null,decidedBy);repeat(20) { yield() }
                assertEquals(List(covers) { peer.owner.recordID },covered)
            } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
        }
    }

    @Test fun aCompleteSnapshotRemovesOnlyWhatAnEarlierProcessLeftForEndedRequests() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        try {
            val open=CommandNotificationTarget.from(ScopedCommandRequest(peer.owner,peer.issue(7)))
            // This one ended while the snapshot was on its way.
            val late=peer.issue(11);peer.status(late,2u,null);val lateTarget=CommandNotificationTarget.from(ScopedCommandRequest(peer.owner,late))
            val over=CommandNotificationTarget(open.recordID,open.macID,open.accountID,open.epoch,CborValue.Bytes(id(9)),open.digest)
            val cancelled=mutableListOf<String>();val settled=mutableListOf<String>();val asked=mutableListOf<CborValue.Bytes>()
            val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, { WakeNotificationResult.POSTED }, { cancelled+=it.encode();true },
                ended={ settled+=it.encode() },shown={ asked+=it;listOf(open,over,lateTarget) })
            alerts.removeLeftovers(peer.connection)
            assertEquals(listOf(peer.owner.recordID),asked);assertEquals(listOf(over.encode(),lateTarget.encode()),cancelled)
            assertEquals(cancelled,settled)
        } finally { peer.close();job.cancelAndJoin() }
    }

    @Test fun aRequestThatNeverAppearedExpectsNothing() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        var posts=0;var expected=0
        val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, { posts++;WakeNotificationResult.PERMISSION_DENIED }, { true }, { _,_ -> expected++ })
        val observing=alerts.observe(this,peer.connection)
        try {
            peer.status(peer.issue());withTimeout(5000) { while(posts==0) yield() };repeat(20) { yield() }
            assertEquals(0,expected)
        } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
    }

    @Test fun localNotificationFailureDoesNotStopUpdatesAndRetirementCancelsAttempts() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        var posts=0;val cancelled=mutableListOf<CommandNotificationTarget>()
        val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, { posts++;assertFalse(it.update);if(posts==1) error("Synthetic publisher failure");WakeNotificationResult.POSTED }, { cancelled+=it;true })
        val observing=alerts.observe(this,peer.connection)
        try {
            val session=peer.issue();peer.status(session)
            withTimeout(5000) { while(posts<1) yield() }
            assertTrue(observing.isActive);peer.status(session,2u,58_000u)
            withTimeout(5000) { while(posts<2) yield() }
            peer.close();withTimeout(5000) { observing.join() }
            assertTrue(cancelled.isNotEmpty())
        } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
    }

    @Test fun oneRequestAlertsOnceAndLaterPostsOnlyMoveItsDeadlineEarlier() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        val posted=mutableListOf<CommandRequestNotice>()
        val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, { posted+=it;WakeNotificationResult.POSTED }, { true })
        val observing=alerts.observe(this,peer.connection)
        try {
            val session=peer.issue();peer.status(session)
            withTimeout(5000) { while(posted.size<1) yield() }
            // A change under one second gives no new post.
            peer.status(session,2u,58_500u);repeat(20) { yield() };assertEquals(1,posted.size)
            peer.status(session,3u,30_000u)
            withTimeout(5000) { while(posted.size<2) yield() }
            assertEquals(listOf(false,true),posted.map { it.update })
            assertEquals(listOf(59_000L,30_000L),posted.map { it.lifetimeMillis })
        } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
    }

    @Test fun aRefusedPostIsNotAnAlertSoTheNextUpdateAlerts() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        val updates=mutableListOf<Boolean>()
        val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, {
            updates+=it.update;if(updates.size==1) WakeNotificationResult.PERMISSION_DENIED else WakeNotificationResult.POSTED }, { true })
        val observing=alerts.observe(this,peer.connection)
        try {
            val session=peer.issue();peer.status(session);withTimeout(5000) { while(updates.size<1) yield() }
            peer.status(session,2u,58_900u);withTimeout(5000) { while(updates.size<2) yield() }
            assertEquals(listOf(false,false),updates)
        } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
    }

    @Test fun anUncertainClockRemovesTheCountdownInASilentUpdate() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        var now=ElapsedInstant(0,100u);val posted=mutableListOf<CommandRequestNotice>()
        val alerts=CommandRequestNotifications({ now }, { posted+=it;WakeNotificationResult.POSTED }, { true })
        val observing=alerts.observe(this,peer.connection)
        try {
            val session=peer.issue();peer.status(session);withTimeout(5000) { while(posted.size<1) yield() }
            now=ElapsedInstant(1,100u);peer.status(session,2u,58_900u);withTimeout(5000) { while(posted.size<2) yield() }
            assertEquals(listOf(true,false),posted.map { it.countdown });assertTrue(posted.last().update)
        } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
    }

    @Test fun aRequestThatRunsOutOfTimeIsCancelledWithoutANewStatus() = runBlocking<Unit> {
        val peer=Peer(1,20,100);val job=launch(start=CoroutineStart.UNDISPATCHED) { peer.connection.run() }
        val start=System.nanoTime();val posted=mutableListOf<CommandRequestNotice>();val cancelled=mutableListOf<CommandNotificationTarget>()
        val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u+((System.nanoTime()-start)/1_000_000).toULong()) },
            { posted+=it;WakeNotificationResult.POSTED }, { cancelled+=it;true })
        val observing=alerts.observe(this,peer.connection)
        try {
            val session=peer.issue();peer.status(session,remaining=300u)
            withTimeout(5000) { while(cancelled.isEmpty()) delay(10) }
            assertEquals(1,posted.size);assertEquals(posted.single().target.encode(),cancelled.single().encode())
            assertFalse(session.closed.value)
        } finally { peer.close();observing.cancelAndJoin();job.cancelAndJoin() }
    }

    /** Shows one request, closes its connection after [shownMillis], and offers the same request on a new connection. */
    private fun reconnect(stillShown: Boolean, shownMillis: ULong = 5_000u, check: (first: List<CommandRequestNotice>, all: List<CommandRequestNotice>) -> Unit) = runBlocking<Unit> {
        val old=Peer(1,20,100);val next=old.reconnected();var now=ElapsedInstant(0,100u)
        val jobs=listOf(old,next).map { launch(start=CoroutineStart.UNDISPATCHED) { it.connection.run() } }
        val posted=mutableListOf<CommandRequestNotice>()
        val alerts=CommandRequestNotifications({ now }, { posted+=it;WakeNotificationResult.POSTED }, { stillShown })
        val first=alerts.observe(this,old.connection);var second: Job?=null
        try {
            old.status(old.issue(),remaining=40_000u);withTimeout(5000) { while(posted.isEmpty()) yield() }
            val before=posted.toList();now=ElapsedInstant(0,100u+shownMillis)
            old.close();withTimeout(5000) { first.join() }
            second=alerts.observe(this,next.connection);next.status(next.issue());next.status(next.issue(9))
            withTimeout(5000) { while(posted.none { it.target.requestID.copyBytes()[0].toInt()==9 }) yield() }
            repeat(20) { yield() };check(before,posted)
        } finally { old.close();next.close();first.cancelAndJoin();second?.cancelAndJoin();jobs.forEach { it.cancelAndJoin() } }
    }
    private fun List<CommandRequestNotice>.of(request: Int)=filter { it.target.requestID.copyBytes()[0].toInt()==request }

    @Test fun aReconnectShowsTheSameRequestAgainWithoutASecondAlert() = reconnect(stillShown=true) { first, all ->
        assertEquals(listOf(true),first.map { it.alert })
        assertEquals(first.single().target.encode(),all.of(7).last().target.encode())
        assertEquals(listOf(true,false),all.of(7).map { it.alert });assertEquals(listOf(false,false),all.of(7).map { it.update })
        // The new connection claims 54 seconds. The earlier deadline stays.
        assertEquals(35_000L,all.of(7).last().lifetimeMillis)
        assertEquals(listOf(true),all.of(9).map { it.alert })
    }

    @Test fun aDismissedRequestStaysAwayAfterAReconnect() = reconnect(stillShown=false) { _, all ->
        assertEquals(1,all.of(7).size);assertEquals(listOf(true),all.of(9).map { it.alert })
    }

    @Test fun aRequestThatAndroidHasNotListedYetIsNotTakenForDismissed() = reconnect(stillShown=false,shownMillis=500u) { _, all ->
        assertEquals(listOf(true,false),all.of(7).map { it.alert })
    }

    @Test fun anOldConnectionDoesNotRemoveARequestThatItsSuccessorShows() = runBlocking<Unit> {
        val old=Peer(1,20,100);val next=old.reconnected()
        val jobs=listOf(old,next).map { launch(start=CoroutineStart.UNDISPATCHED) { it.connection.run() } }
        val posted=mutableListOf<CommandRequestNotice>();val cancelled=mutableListOf<CommandNotificationTarget>()
        val alerts=CommandRequestNotifications({ ElapsedInstant(0,100u) }, { posted+=it;WakeNotificationResult.POSTED }, { cancelled+=it;true })
        val first=alerts.observe(this,old.connection);val second=alerts.observe(this,next.connection)
        try {
            old.status(old.issue());withTimeout(5000) { while(posted.isEmpty()) yield() }
            next.status(next.issue(),remaining=30_000u);withTimeout(5000) { while(posted.size<2) yield() }
            assertEquals(listOf(true,false),posted.map { it.alert })
            old.close();withTimeout(5000) { first.join() };assertTrue(cancelled.isEmpty())
            next.close();withTimeout(5000) { second.join() };assertEquals(1,cancelled.size)
        } finally { old.close();next.close();first.cancelAndJoin();second.cancelAndJoin();jobs.forEach { it.cancelAndJoin() } }
    }
}
