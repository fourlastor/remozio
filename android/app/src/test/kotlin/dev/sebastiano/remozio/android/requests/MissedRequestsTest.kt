package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.enrollment.PhoneEnrollment
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.push.WakeTestArchive
import dev.sebastiano.remozio.android.push.wakeTestRecord
import java.io.IOException
import kotlin.test.*
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.junit.Test

class MissedRequestsTest {
    private class Fixture {
        val archive = WakeTestArchive()
        val record = wakeTestRecord(1).also { archive.activate(it) }
        val target = target(record)
        val mutex = Mutex()
        var answer: suspend () -> RequestAnswer = { RequestAnswer.EXPIRED }
        var asked = 0
        /** Survives a new process, like the file and the notification itself. */
        val posted = mutableSetOf<String>()
        val shown = mutableMapOf<String, Boolean>()
        val posts = mutableListOf<Boolean>()
        var label = ""
        val scheduled = mutableListOf<ULong>()
        val cancelled = mutableListOf<String>()
        val cancelledRecords = mutableListOf<CborValue.Bytes>()
        val jobs = object : MissedRequestJobs {
            override fun schedule(target: CommandNotificationTarget, deadline: ULong) { scheduled += deadline }
            override fun cancel(target: CommandNotificationTarget) { cancelled += target.encode() }
            override fun cancelRecord(recordID: CborValue.Bytes) { cancelledRecords += recordID }
        }
        val notices = object : MissedRequestNotices {
            override fun post(target: CommandNotificationTarget, mac: String, expired: Boolean): Boolean {
                assertTrue(mutex.isLocked, "Pairing removal must not run during a post")
                posted += target.encode(); shown[target.encode()] = expired; posts += expired; label = mac
                return true
            }
            override fun wasDismissed(target: CommandNotificationTarget) = target.encode() in posted && target.encode() !in shown
            override fun remove(target: CommandNotificationTarget) { shown -= target.encode(); posted -= target.encode() }
            override fun finished(target: CommandNotificationTarget) { posted -= target.encode() }
            override fun forgetRecord(recordID: CborValue.Bytes) { posted.clear() }
        }
        fun process() = MissedRequests(archive::open, mutex, { asked++; answer() }, jobs, notices, Dispatchers.Unconfined)
        val missed = process()
        val text get() = shown[target.encode()]
    }
    private companion object {
        fun target(record: PhoneEnrollment, epoch: CborValue.Bytes = record.epoch) = CommandNotificationTarget(record.recordID, record.macID,
            record.accountID, epoch, CborValue.Bytes(ByteArray(16) { 7 }), CborValue.Bytes(ByteArray(32) { 8 }))
    }

    @Test fun anExpiredRequestLeavesANoticeWithTheMacName() = runBlocking {
        val f = Fixture()
        assertEquals(MissedRequestCheck.DONE, f.missed.check(f.target, false))
        assertEquals(true, f.text); assertEquals("Synthetic Mac", f.label)
    }

    @Test fun aRequestThatEndedInAnotherWayLeavesNothing() = runBlocking {
        val f = Fixture(); f.answer = { RequestAnswer.ENDED }
        assertEquals(MissedRequestCheck.DONE, f.missed.check(f.target, false)); assertTrue(f.posts.isEmpty())
    }

    @Test fun aMacThatForgotTheRequestGivesNoClaimAndNoRetry() = runBlocking {
        val f = Fixture(); f.answer = { RequestAnswer.UNKNOWN }
        assertEquals(MissedRequestCheck.DONE, f.missed.check(f.target, false)); assertEquals(false, f.text)
    }

    @Test fun aPendingOrBusyAnswerWaitsWithoutANotice() = runBlocking {
        for (waiting in listOf(RequestAnswer.PENDING, RequestAnswer.BUSY)) {
            val f = Fixture(); f.answer = { waiting }
            assertEquals(MissedRequestCheck.RETRY, f.missed.check(f.target, false)); assertTrue(f.posts.isEmpty())
        }
        val busy = Fixture(); busy.answer = { RequestAnswer.BUSY }
        assertEquals(MissedRequestCheck.DONE, busy.missed.check(busy.target, true)); assertEquals(false, busy.text)
        val pending = Fixture(); pending.answer = { RequestAnswer.PENDING }
        assertEquals(MissedRequestCheck.DONE, pending.missed.check(pending.target, true)); assertTrue(pending.posts.isEmpty())
    }

    @Test fun aLaterAnswerReplacesOrRemovesTheUncheckedNoticeAlsoInANewProcess() = runBlocking {
        for ((later, expected) in listOf(RequestAnswer.EXPIRED to true, RequestAnswer.ENDED to null)) {
            val f = Fixture(); f.answer = { throw IOException("offline") }
            assertEquals(MissedRequestCheck.RETRY, f.missed.check(f.target, false)); assertEquals(false, f.text)
            f.answer = { later }
            assertEquals(MissedRequestCheck.DONE, f.process().check(f.target, false)); assertEquals(expected, f.text)
        }
    }

    @Test fun aRetryDoesNotBringBackADismissedNotice() = runBlocking {
        val f = Fixture(); f.answer = { throw IOException("offline") }
        assertEquals(MissedRequestCheck.RETRY, f.missed.check(f.target, false))
        f.shown.clear(); f.answer = { RequestAnswer.EXPIRED }
        assertEquals(MissedRequestCheck.DONE, f.process().check(f.target, false))
        assertEquals(1, f.posts.size); assertEquals(1, f.asked)
    }

    @Test fun aNoticeDismissedDuringTheQuestionStaysAway() = runBlocking {
        val f = Fixture(); f.answer = { throw IOException("offline") }; f.missed.check(f.target, false)
        f.answer = { f.shown.clear(); RequestAnswer.EXPIRED }
        assertEquals(MissedRequestCheck.DONE, f.missed.check(f.target, false)); assertEquals(1, f.posts.size)
    }

    @Test fun aSettledRequestIsNeverMissedAlsoWhenTheMacDoesNotAnswer() = runBlocking {
        val before = Fixture(); before.missed.settle(before.target); before.answer = { throw IOException("offline") }
        assertEquals(MissedRequestCheck.DONE, before.missed.check(before.target, false))
        assertEquals(0, before.asked); assertEquals(listOf(before.target.encode()), before.cancelled)
        before.missed.expect(before.target, 100u); assertTrue(before.scheduled.isEmpty())
        val during = Fixture(); during.answer = { during.missed.settle(during.target); throw IOException("offline") }
        during.missed.check(during.target, false); assertTrue(during.posts.isEmpty())
        val after = Fixture(); after.missed.check(after.target, false); assertEquals(true, after.text)
        after.missed.settle(after.target); assertNull(after.text)
    }

    @Test fun aRemovedOrReplacedPairingLeavesNothing() = runBlocking {
        for (answer in listOf<suspend () -> RequestAnswer>({ RequestAnswer.EXPIRED }, { throw IOException("closed") })) {
            val f = Fixture()
            f.answer = { f.mutex.withLock { f.missed.forgetRecord(f.record.recordID); f.archive.remove(f.record) }; answer() }
            f.missed.check(f.target, false)
            assertTrue(f.posts.isEmpty()); assertEquals(listOf(f.record.recordID), f.cancelledRecords)
        }
        val f = Fixture()
        f.missed.check(target(f.record, CborValue.Bytes(ByteArray(16) { 99 })), false); assertTrue(f.posts.isEmpty())
    }

    @Test fun anUnreadablePairingStoreRetriesWithoutANotice() = runBlocking {
        val f = Fixture(); f.archive.unavailable = true
        assertEquals(MissedRequestCheck.RETRY, f.missed.check(f.target, false)); assertTrue(f.posts.isEmpty())
        f.archive.unavailable = false
        assertEquals(MissedRequestCheck.DONE, f.missed.check(f.target, false)); assertEquals(true, f.text)
    }

    @Test fun aTimeoutIsNoAnswerButCancellationEndsTheCheck() = runBlocking<Unit> {
        val f = Fixture(); f.answer = { withTimeout(1) { awaitCancellation() } }
        assertEquals(MissedRequestCheck.RETRY, f.missed.check(f.target, false)); assertEquals(false, f.text)
        val stopped = Fixture(); stopped.answer = { awaitCancellation() }
        val job = launch(start = CoroutineStart.UNDISPATCHED) { stopped.missed.check(stopped.target, false) }
        job.cancelAndJoin(); assertTrue(stopped.posts.isEmpty())
    }
}
