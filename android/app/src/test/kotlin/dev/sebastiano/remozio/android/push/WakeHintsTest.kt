package dev.sebastiano.remozio.android.push

import dev.remozio.phone.push.WakeNotificationResult
import dev.remozio.protocol.CborValue
import kotlin.test.*
import kotlinx.coroutines.*
import kotlinx.coroutines.test.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class WakeHintsTest {
    private val mac = CborValue.Bytes(ByteArray(16) { 1 })
    private val other = CborValue.Bytes(ByteArray(16) { 2 })
    private inner class Fixture(scheduler: TestCoroutineScheduler) {
        val events = mutableListOf<String>()
        var result = WakeNotificationResult.POSTED
        val shown = mutableSetOf<CborValue.Bytes>()
        val live = mutableSetOf<CborValue.Bytes>()
        private fun name(id: CborValue.Bytes) = if (id == mac) "mac" else "other"
        val hints = WakeHints({ scheduler.currentTime }, { events += "checking ${name(it)}"; WakeNotificationResult.POSTED },
            { id, alert -> events += (if (alert) "alert " else "silent ") + name(id); result }, { events += "clear ${name(it)}" }, { it in shown }, { it in live })
        private val time = { scheduler.currentTime }
        suspend fun wait(id: CborValue.Bytes) { hints.alongside(id, time()) { true } }
    }

    @Test fun aFetchWithinFiveSecondsLeavesNoAlert() = runTest {
        val f = Fixture(testScheduler); f.hints.received(mac)
        val wait = launch { f.wait(mac) }
        advanceTimeBy(4_999); runCurrent(); f.hints.finished(mac); runCurrent()
        assertTrue(wait.isCompleted)
        assertEquals(listOf("checking mac", "clear mac"), f.events)
    }

    @Test fun aSlowFetchAlertsAfterFiveSecondsAndOnlyForItsOwnMac() = runTest {
        val f = Fixture(testScheduler); f.hints.received(mac); f.hints.received(other)
        launch { f.wait(mac) }; launch { f.wait(other) }
        f.hints.finished(other)
        advanceTimeBy(4_999); runCurrent(); assertFalse("alert mac" in f.events)
        advanceTimeBy(1); runCurrent()
        assertEquals(listOf("checking mac", "checking other", "clear other", "alert mac"), f.events)
        f.hints.finished(mac); assertEquals("clear mac", f.events.last())
    }

    @Test fun aWakeOverADeadConnectionStillAlerts() = runTest {
        // The open app holds the connection, so the fetch cannot start. No request and no answer arrive.
        val f = Fixture(testScheduler); f.hints.received(mac)
        assertFalse(f.hints.alongside(mac, 0) { false })
        assertEquals(5_000, currentTime); assertEquals(listOf("checking mac", "alert mac"), f.events)
    }

    @Test fun aRequestThatAlertedCoversTheWakeThatWaitsOrTheNextOne() = runTest {
        val f = Fixture(testScheduler)
        f.hints.received(mac); f.hints.requestAlerted(mac); f.wait(mac)
        assertEquals(listOf("checking mac", "clear mac"), f.events); f.events.clear()
        f.hints.requestAlerted(mac); f.hints.received(mac); f.wait(mac); assertTrue(f.events.isEmpty())
        // It covers one wake only, for its own Mac and for a short time.
        f.hints.received(mac); f.wait(mac); assertEquals(listOf("checking mac", "alert mac"), f.events)
        f.hints.requestAlerted(mac); f.events.clear(); f.hints.received(mac); assertEquals(listOf("checking mac"), f.events)
        f.hints.finished(mac); f.hints.requestAlerted(mac); f.hints.received(other); assertEquals("checking other", f.events.last())
        advanceTimeBy(10_000); f.hints.received(mac); assertEquals("checking mac", f.events.last())
    }

    @Test fun aWakeBehindAShownRequestStaysSilentWhenItsFetchFinishes() = runTest {
        // The Mac cancelled the shown request. The fetch removes it, and nothing new needs the user.
        val f = Fixture(testScheduler); f.shown += mac; f.hints.received(mac)
        val wait = launch { f.wait(mac) }
        advanceTimeBy(19_999); runCurrent(); assertTrue(f.events.isEmpty())
        f.hints.finished(mac); runCurrent(); assertTrue(wait.isCompleted); assertEquals(listOf("clear mac"), f.events)
    }

    @Test fun aWakeBehindAShownRequestStillAlertsWhenItsFetchFails() = runTest {
        // The wake can belong to a second request, so silence is not safe.
        val f = Fixture(testScheduler); f.shown += mac; f.hints.received(mac); f.wait(mac)
        assertEquals(20_000, currentTime); assertEquals(listOf("alert mac"), f.events)
        // Without a shown request, the next wake follows the normal rule again. Another Mac never changes it.
        f.shown -= mac; f.shown += other; f.events.clear(); val start = currentTime
        advanceTimeBy(30_000); f.hints.received(mac); f.wait(mac)
        assertEquals(start + 35_000, currentTime); assertEquals(listOf("checking mac", "alert mac"), f.events)
    }

    @Test fun anEndedRequestExplainsTheNextWakeOnlyWhileItsConnectionLives() = runTest {
        val f = Fixture(testScheduler); f.live += mac
        f.hints.requestEnded(mac); f.hints.received(mac); f.wait(mac)
        assertEquals(20_000, currentTime); assertTrue(f.events.isEmpty())
        // The wake can belong to a new request that the lost connection never brought.
        f.hints.requestEnded(mac); f.hints.received(mac); f.live -= mac; f.wait(mac)
        assertEquals(40_000, currentTime); assertEquals(listOf("alert mac"), f.events)
    }

    @Test fun anEndedRequestExplainsOneWakeForAShortTime() = runTest {
        val f = Fixture(testScheduler); f.live += mac
        f.hints.requestEnded(mac); f.hints.received(mac); f.wait(mac); assertTrue(f.events.isEmpty())
        f.hints.received(mac); f.wait(mac); assertEquals(listOf("checking mac", "alert mac"), f.events); f.events.clear()
        f.hints.requestEnded(mac); advanceTimeBy(10_000); f.hints.received(mac); assertEquals(listOf("checking mac"), f.events)
    }

    @Test fun aLateOrRepeatedWorkerAlertsBeforeItSchedulesTheFetch() = runTest {
        advanceTimeBy(20_000); val start = currentTime
        // Arrived 6 seconds ago, queued without an arrival time, and queued before a restart of the phone.
        listOf(start - 6_000, 0, start + 50_000).forEach { arrived ->
            val f = Fixture(testScheduler); f.hints.received(mac)
            assertTrue(f.hints.alongside(mac, arrived) { f.events += "schedule"; true })
            assertEquals(listOf("checking mac", "alert mac", "schedule"), f.events)
        }
        assertEquals(start, currentTime)
        val f = Fixture(testScheduler); f.hints.received(mac); f.hints.alongside(mac, start - 2_000) { true }
        assertEquals(start + 3_000, currentTime)
    }

    @Test fun aFailedScheduleDoesNotCancelTheAlert() = runTest {
        val f = Fixture(testScheduler); f.hints.received(mac)
        assertFalse(f.hints.alongside(mac, 0) { error("Synthetic journal failure") })
        assertEquals("alert mac", f.events.last())
    }

    @Test fun aStoppedWorkerLeavesTheAlertToItsRepeat() = runTest {
        val f = Fixture(testScheduler); f.hints.received(mac)
        val worker = launch { f.wait(mac) }; advanceTimeBy(1_000); worker.cancelAndJoin()
        advanceTimeBy(10_000); assertEquals(listOf("checking mac"), f.events)
        f.hints.alongside(mac, 0) { true }; assertEquals("alert mac", f.events.last())
    }

    @Test fun repeatedWakesShareOneAlertUntilTheIntervalEnds() = runTest {
        val f = Fixture(testScheduler); f.hints.received(mac); f.hints.received(mac)
        listOf(launch { f.wait(mac) }, launch { f.wait(mac) }).joinAll()
        assertEquals(1, f.events.count { it == "alert mac" })
        f.hints.received(mac); f.wait(mac); assertEquals("silent mac", f.events.last())
        advanceTimeBy(30_000); f.hints.received(mac); f.wait(mac)
        assertEquals(2, f.events.count { it == "alert mac" })
    }

    @Test fun aFinishedFetchLetsTheNextSlowRequestAlertAtOnce() = runTest {
        val f = Fixture(testScheduler)
        repeat(2) { f.hints.received(mac); f.wait(mac); f.hints.finished(mac) }
        assertEquals(2, f.events.count { it == "alert mac" })
    }

    @Test fun aRefusedAlertDoesNotStartTheInterval() = runTest {
        val f = Fixture(testScheduler); f.result = WakeNotificationResult.PERMISSION_DENIED
        f.hints.received(mac); f.wait(mac); f.result = WakeNotificationResult.POSTED
        f.hints.received(mac); f.wait(mac)
        assertEquals(2, f.events.count { it == "alert mac" })
    }
}
