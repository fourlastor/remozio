package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.enrollment.*
import dev.remozio.phone.requests.CommandRequestEnrollment
import dev.remozio.phone.requests.ElapsedInstant
import dev.remozio.phone.requests.RequestLimits
import dev.remozio.protocol.CborLimits
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import dev.sebastiano.remozio.android.R
import org.junit.Test
import kotlin.test.*

class ForegroundCommandConnectionsTest {
    private val bounds = CborLimits(32768, 32, 4096)
    private val limits = RequestLimits(bounds, bounds, bounds, bounds)
    private fun id(n: Int) = ByteArray(16) { n.toByte() }
    private fun publicKey() = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair().public.encoded
    private class Wire : CommandConnectionWire {
        val ended = CompletableDeferred<Unit>()
        var closed = false
        override suspend fun receive() { ended.await() }
        override suspend fun send(bytes: ByteArray) = Unit
        override fun close() { closed = true; ended.complete(Unit) }
    }
    private val enrollments = mutableMapOf<Int, CommandRequestEnrollment>()
    private fun owner(n: Int, open: suspend () -> CommandConnectionWire): StoredCommandOwner {
        fun key(role: EnrollmentKeyRole): EnrollmentKeyReference {
            val public = publicKey()
            return EnrollmentKeyReference(role, id(10 + role.ordinal),
                "remozio.${role.aliasPart}.v1.${"%032x".format(10 + role.ordinal)}",
                if (role == EnrollmentKeyRole.TRANSPORT) public else public.takeLast(65).toByteArray())
        }
        val record = StoredPhoneEnrollment(PhoneEnrollment(id(n), id(n + 20), id(100), id(101), id(102),
            "Synthetic Mac", publicKey().takeLast(65).toByteArray(), publicKey(), key(EnrollmentKeyRole.TRANSPORT),
            key(EnrollmentKeyRole.DECISION), key(EnrollmentKeyRole.BIOMETRIC), ByteArray(32), null), EnrollmentPhase.ACTIVE)
        val connection = CommandConnection(record, limits, { _, enrollment -> enrollments[n] = enrollment; open() }, { ElapsedInstant(0, 0u) }, dispatcher = Dispatchers.Unconfined)
        val e = record.enrollment
        return StoredCommandOwner(e.recordID, e.macID, e.accountID, e.label, connection)
    }
    private suspend fun ForegroundCommandConnections.ready() = withTimeout(5000) {
        state.first { it is ForegroundCommandState.Ready } as ForegroundCommandState.Ready
    }
    private suspend fun waitUntil(predicate: () -> Boolean) = withTimeout(5000) { while (!predicate()) yield() }

    @Test fun aDenialKeepsTheConnectionsAfterTheAppIsLeft() = runBlocking<Unit> {
        val visible = MutableStateFlow(true); val denying = MutableStateFlow(false)
        var starts = 0; var active = 0
        val job = launch(Dispatchers.Unconfined) {
            runWhileNeeded(visible, denying) { starts++; active++; try { awaitCancellation() } finally { active-- } }
        }
        try {
            assertEquals(1, active)
            denying.value = true; visible.value = false
            assertEquals(1 to 1, starts to active)
            denying.value = false
            assertEquals(0, active)
            denying.value = true
            assertEquals(2 to 1, starts to active)
        } finally { job.cancelAndJoin() }
    }

    @Test fun failedPeerReconnectsByItselfAndOffersRetryOnlyAfterTwentySeconds() = runBlocking<Unit> {
        var attempts = 0; var fail = true; var now = 0L
        val first = owner(1) { attempts++; now += 5_000; if (fail) error("Synthetic network failure"); Wire() }
        val runtime = ForegroundCommandConnections(clock = { now }, reconnectDelayMillis = { 1L }, wallClock = { 1_000_000 + now }) { listOf(first) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready()
            waitUntil { attempts >= 2 }
            waitUntil { first.recordID in runtime.manualRetry.value }
            val shown = runtime.manualRetry.value.getValue(first.recordID)
            waitUntil { runtime.manualRetry.value.getValue(first.recordID) > shown }
            assertTrue(attempts >= 5, "retry is offered only after 20 s of failed automatic attempts")
            fail = false
            waitUntil { first.connection!!.connectionState.value == CommandConnectionState.CONNECTED }
            waitUntil { runtime.manualRetry.value.isEmpty() }
        } finally { running.cancelAndJoin() }
        assertTrue(runtime.manualRetry.value.isEmpty())
        first.connection!!.close()
    }

    @Test fun aShortLossKeepsTheMacReachedAndALongOneDoesNot() = runBlocking<Unit> {
        var fail = false; var now = 0L; var attempts = 0
        val wires = mutableListOf<Wire>()
        val first = owner(1) { attempts++; now += 5_000; if (fail) error("Synthetic network failure"); Wire().also { wires += it } }
        val runtime = ForegroundCommandConnections(clock = { now }, reconnectDelayMillis = { 1L }) { listOf(first) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready()
            assertTrue(runtime.reached.value.isEmpty(), "a Mac counts only after it had time to send its requests")
            waitUntil { first.recordID in runtime.reached.value }
            val before = attempts
            fail = true; wires.last().ended.complete(Unit)
            waitUntil { attempts >= before + 2 }
            assertTrue(first.recordID in runtime.reached.value)
            waitUntil { first.recordID in runtime.manualRetry.value }
            assertTrue(runtime.reached.value.isEmpty())
        } finally { running.cancelAndJoin(); first.connection!!.close() }
    }

    @Test fun aConnectionThatOpensAndEndsAtOnceCountsAsAFailure() = runBlocking<Unit> {
        var ends = false; var now = 0L
        val wires = mutableListOf<Wire>()
        val first = owner(1) { now += 5_000; Wire().also { wires += it; if (ends) it.ended.complete(Unit) } }
        val runtime = ForegroundCommandConnections(clock = { now }, reconnectDelayMillis = { 1L }) { listOf(first) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready()
            waitUntil { first.recordID in runtime.reached.value }
            ends = true; wires.last().ended.complete(Unit)
            waitUntil { first.recordID in runtime.manualRetry.value }
            assertTrue(runtime.reached.value.isEmpty())
            // The mark must not go away each time that the connection opens for a moment.
            val before = wires.size
            waitUntil { assertTrue(first.recordID in runtime.manualRetry.value); wires.size >= before + 3 }
            ends = false
            waitUntil { first.recordID in runtime.reached.value && runtime.manualRetry.value.isEmpty() }
        } finally { running.cancelAndJoin(); first.connection!!.close() }
    }

    @Test fun aMacWithMissingRequestsIsNotKeptAfterALoss() = runBlocking<Unit> {
        var fail = false
        val wires = mutableListOf<Wire>()
        val first = owner(1) { if (fail) error("Synthetic network failure"); Wire().also { wires += it } }
        val runtime = ForegroundCommandConnections(reconnectDelayMillis = { 1L }) { listOf(first) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready()
            waitUntil { first.recordID in runtime.reached.value }
            // Only a full store of signed requests sets this, which this test does not build.
            val limited = CommandRequestEnrollment::class.java.getDeclaredField("limited").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            (limited.get(enrollments.getValue(1)) as MutableStateFlow<Boolean>).value = true
            fail = true; wires.last().ended.complete(Unit)
            waitUntil { runtime.reached.value.isEmpty() }
            assertTrue(runtime.manualRetry.value.isEmpty())
        } finally { running.cancelAndJoin(); first.connection!!.close() }
    }

    @Test fun closedTransportReconnectsWithoutATap() = runBlocking<Unit> {
        val wires = mutableListOf<Wire>()
        val first = owner(1) { Wire().also { wires += it } }
        val runtime = ForegroundCommandConnections(reconnectDelayMillis = { 1L }) { listOf(first) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { wires.size == 1 }
            wires[0].ended.complete(Unit)
            waitUntil { wires.size == 2 && first.connection!!.connectionState.value == CommandConnectionState.CONNECTED }
            assertTrue(runtime.manualRetry.value.isEmpty())
        } finally { running.cancelAndJoin() }
        first.connection!!.close()
    }

    @Test fun aNetworkThatArrivesEndsTheWaitAndKeepsAWorkingConnection() = runBlocking<Unit> {
        var attempts = 0; var fail = true; val delays = mutableListOf<Int>()
        val first = owner(1) { attempts++; if (fail) error("Synthetic network failure"); Wire() }
        var healthyOpens = 0; val healthy = Wire()
        val second = owner(2) { healthyOpens++; healthy }
        val runtime = ForegroundCommandConnections(reconnectDelayMillis = { delays += it; 60_000L }) { listOf(first, second) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { delays.size == 1 }
            runtime.networkAvailable()
            waitUntil { delays.size == 2 }
            assertEquals(listOf(1, 1), delays, "the backoff starts again")
            assertEquals(2, attempts)
            fail = false; runtime.networkAvailable()
            waitUntil { first.connection!!.connectionState.value == CommandConnectionState.CONNECTED }
            runtime.networkAvailable(); repeat(20) { yield() }
            assertEquals(3, attempts); assertEquals(1, healthyOpens); assertFalse(healthy.closed)
        } finally { running.cancelAndJoin(); first.connection!!.close(); second.connection!!.close() }
    }

    @Test fun aNetworkThatArrivesDuringAFailingAttemptIsNotMissed() = runBlocking<Unit> {
        var attempts = 0
        lateinit var runtime: ForegroundCommandConnections
        val first = owner(1) { if (++attempts == 1) { runtime.networkAvailable(); error("Synthetic network failure") }; Wire() }
        runtime = ForegroundCommandConnections(reconnectDelayMillis = { 60_000L }) { listOf(first) }
        val running = launch { runtime.runForeground() }
        try { waitUntil { first.connection!!.connectionState.value == CommandConnectionState.CONNECTED } }
        finally { running.cancelAndJoin(); first.connection!!.close() }
        assertEquals(2, attempts)
    }

    @Test fun aTimeoutInsideAnAttemptDoesNotEndTheRetries() = runBlocking<Unit> {
        var attempts = 0
        val first = owner(1) { if (++attempts == 1) withTimeout(1) { awaitCancellation() }; Wire() }
        val runtime = ForegroundCommandConnections(reconnectDelayMillis = { 1L }) { listOf(first) }
        val running = launch { runtime.runForeground() }
        try { waitUntil { first.connection!!.connectionState.value == CommandConnectionState.CONNECTED } }
        finally { running.cancelAndJoin(); first.connection!!.close() }
        assertEquals(2, attempts)
    }

    @Test fun reconnectBackoffDoublesToFifteenSeconds() {
        assertEquals(listOf(1_000L, 2_000L, 4_000L, 8_000L, 15_000L, 15_000L), (1..6).map(::commandReconnectDelayMillis))
    }

    @Test fun onlyALongFailureReadsAsOutOfReach() {
        fun link(state: CommandConnectionState, offerRetry: Boolean = false, limited: Boolean = false, settled: Boolean = true,
            unreadable: Boolean = false, held: Boolean = false) = macLink(state, limited, settled, offerRetry, unreadable = unreadable, held = held)
        assertEquals(MacLink.CONNECTING, link(CommandConnectionState.DISCONNECTED))
        assertEquals(MacLink.UNREACHABLE, link(CommandConnectionState.DISCONNECTED, offerRetry = true))
        assertEquals(MacLink.CONNECTING, link(CommandConnectionState.CONNECTED, settled = false))
        // A new automatic attempt does not hide the failure.
        assertEquals(MacLink.UNREACHABLE, link(CommandConnectionState.CONNECTING, offerRetry = true, held = true))
        assertEquals(MacLink.UNREACHABLE, link(CommandConnectionState.CONNECTED, offerRetry = true, settled = false))
        assertEquals(MacLink.CONNECTED, link(CommandConnectionState.CONNECTED, offerRetry = true))
        // A short loss of the connection changes nothing.
        CommandConnectionState.entries.filter { it != CommandConnectionState.CLOSED && it != CommandConnectionState.RECOVERY_REQUIRED }
            .forEach { assertEquals(MacLink.CONNECTED, link(it, settled = false, held = true)) }
        assertEquals(MacLink.NEEDS_PAIRING, link(CommandConnectionState.RECOVERY_REQUIRED, held = true))
        assertEquals(setOf(MacLink.UNREACHABLE, MacLink.UNAVAILABLE, MacLink.NEEDS_PAIRING, MacLink.INCOMPLETE, MacLink.UNREADABLE),
            MacLink.entries.filter { it.troubled }.toSet())
        assertEquals(MacLink.CONNECTED, link(CommandConnectionState.CONNECTED))
        assertEquals(MacLink.INCOMPLETE, link(CommandConnectionState.CONNECTED, limited = true))
        assertEquals(MacLink.UNREADABLE, link(CommandConnectionState.CONNECTED, unreadable = true))
        assertEquals(MacLink.UNAVAILABLE, link(CommandConnectionState.CLOSED))
        // A pairing that expired never reads as a Mac that is only out of reach.
        assertEquals(MacLink.NEEDS_PAIRING, link(CommandConnectionState.RECOVERY_REQUIRED, offerRetry = true))
    }

    @Test fun aMacOffersARepairOnlyWhenOneHelps() {
        fun repair(link: MacLink) = macRepair(link, connection = null, onRetry = {}, onReconnect = {}, onRepair = {})?.label
        assertEquals(null, repair(MacLink.CONNECTED))
        assertEquals(null, repair(MacLink.CONNECTING))
        assertEquals(null, repair(MacLink.UNREADABLE))
        assertEquals(R.string.commands_pair_again, repair(MacLink.NEEDS_PAIRING))
        assertEquals(R.string.macs_retry, repair(MacLink.UNAVAILABLE))
    }

    @Test fun allPeersRunAndRefreshKeepsHealthyTransports() = runBlocking<Unit> {
        val wires = mutableListOf<Wire>()
        val first = owner(1) { Wire().also { wires += it } }
        val second = owner(2) { Wire().also { wires += it } }
        var loads = 0
        val runtime = ForegroundCommandConnections { loads++; listOf(first, second) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { wires.size == 2 }
            runtime.refresh(); runtime.refresh()
            waitUntil { loads >= 2 }; yield()
            assertEquals(2, wires.size)
            assertTrue(wires.none { it.closed })
            assertEquals(2, (runtime.state.value as ForegroundCommandState.Ready).owners.size)
        } finally { running.cancelAndJoin() }
        assertTrue(wires.all { it.closed })
        assertEquals(ForegroundCommandState.Stopped, runtime.state.value)
        assertEquals(CommandConnectionState.DISCONNECTED, first.connection!!.connectionState.value)
        first.connection.close(); second.connection!!.close()
    }

    @Test fun failedPeerDoesNotCancelHealthyPeerAndRefreshRetriesOnlyCompletedJobs() = runBlocking<Unit> {
        var attempts = 0; var fail = true
        val first = owner(1) { attempts++; if (fail) error("Synthetic network failure"); Wire() }
        var healthyOpens = 0; val wire = Wire()
        val second = owner(2) { healthyOpens++; wire }
        val runtime = ForegroundCommandConnections { listOf(first, second) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { attempts == 1 && healthyOpens == 1 }; yield()
            assertEquals(CommandConnectionState.DISCONNECTED, first.connection!!.connectionState.value)
            assertEquals(CommandConnectionState.CONNECTED, second.connection!!.connectionState.value)
            fail = false; runtime.refresh()
            waitUntil { first.connection.connectionState.value == CommandConnectionState.CONNECTED }
            assertEquals(2, attempts); assertEquals(1, healthyOpens); assertFalse(wire.closed)
        } finally { running.cancelAndJoin(); first.connection!!.close(); second.connection!!.close() }
    }

    @Test fun replacementJoinsOldAttemptBeforeOpeningAndLeavesOtherPeerRunning() = runBlocking<Unit> {
        val entered = CompletableDeferred<Unit>(); val release = CompletableDeferred<Unit>(); val oldWire = Wire()
        val old = owner(1) { withContext(NonCancellable) { entered.complete(Unit); release.await() }; oldWire }
        var otherOpens = 0; val otherWire = Wire()
        val other = owner(2) { otherOpens++; otherWire }
        var replacementOpens = 0
        val replacement = owner(1) { assertTrue(oldWire.closed); replacementOpens++; Wire() }
        var rows = listOf(old, other)
        val runtime = ForegroundCommandConnections { rows }
        val running = launch { runtime.runForeground() }
        try {
            entered.await(); waitUntil { otherOpens == 1 }
            rows = listOf(replacement, other); runtime.refresh(); yield()
            assertEquals(0, replacementOpens); assertFalse(otherWire.closed)
            release.complete(Unit); waitUntil { replacementOpens == 1 }
            assertEquals(1, otherOpens); assertFalse(otherWire.closed)
        } finally {
            release.complete(Unit); running.cancelAndJoin()
            old.connection!!.close(); other.connection!!.close(); replacement.connection!!.close()
        }
    }

    @Test fun unreadableArchiveClearsRowsAndJoinsEveryPeerBeforeRecovery() = runBlocking<Unit> {
        val wires = mutableListOf<Wire>(); val owner = owner(1) { Wire().also { wires += it } }
        var fail = false
        val runtime = ForegroundCommandConnections { if (fail) error("Synthetic storage failure"); listOf(owner) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { wires.size == 1 }
            fail = true; runtime.refresh()
            withTimeout(5000) { runtime.state.first { it == ForegroundCommandState.Unavailable } }
            assertTrue(wires.single().closed)
            fail = false; runtime.refresh(); runtime.ready(); waitUntil { wires.size == 2 }
        } finally { running.cancelAndJoin(); owner.connection!!.close() }
    }

    @Test fun nextForegroundHostWaitsForCancelledHostsLateOpenerCleanup() = runBlocking<Unit> {
        val entered = CompletableDeferred<Unit>(); val release = CompletableDeferred<Unit>()
        val oldWire = Wire(); var opens = 0
        val owner = owner(1) {
            opens++
            if (opens == 1) withContext(NonCancellable) { entered.complete(Unit); release.await() }
            if (opens == 1) oldWire else Wire().also { assertTrue(oldWire.closed) }
        }
        val runtime = ForegroundCommandConnections { listOf(owner) }
        val first = launch { runtime.runForeground() }
        entered.await(); first.cancel()
        val next = launch { runtime.runForeground() }
        try {
            yield(); assertEquals(1, opens); assertFalse(first.isCompleted)
            release.complete(Unit); first.join(); waitUntil { opens == 2 }
            assertTrue(oldWire.closed)
        } finally { release.complete(Unit); first.cancelAndJoin(); next.cancelAndJoin(); owner.connection!!.close() }
    }

    @Test fun missingOwnerKeepsItsRowWithoutHidingHealthyMacs() = runBlocking<Unit> {
        val healthyWire = Wire()
        val healthy = owner(1) { healthyWire }
        val failed = owner(2) { error("Missing owner must not open") }
        val missing = StoredCommandOwner(failed.recordID, failed.macID, failed.accountID, failed.label, null)
        val runtime = ForegroundCommandConnections { listOf(missing, healthy) }
        val running = launch { runtime.runForeground() }
        try {
            val rows = runtime.ready().owners
            assertNull(rows.single { it.recordID == missing.recordID }.connection)
            waitUntil { healthy.connection!!.connectionState.value == CommandConnectionState.CONNECTED }
            assertFalse(healthyWire.closed)
        } finally { running.cancelAndJoin(); healthy.connection!!.close(); failed.connection!!.close() }
    }

    @Test fun refreshWhileStoppedDoesNotOpenNetworkAndRemovingPeerStopsOnlyThatPeer() = runBlocking<Unit> {
        val firstWire = Wire(); val secondWire = Wire(); var opens = 0
        val first = owner(1) { opens++; firstWire }; val second = owner(2) { opens++; secondWire }
        var rows = listOf(first, second); var loads = 0
        val runtime = ForegroundCommandConnections { loads++; rows }
        repeat(3) { runtime.refresh() }; yield()
        assertEquals(0, loads); assertEquals(0, opens)
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { opens == 2 }
            rows = listOf(second); runtime.refresh()
            withTimeout(5000) { runtime.state.first { it is ForegroundCommandState.Ready && it.owners.size == 1 } }
            assertTrue(firstWire.closed); assertFalse(secondWire.closed); assertEquals(2, opens)
        } finally { running.cancelAndJoin(); first.connection!!.close(); second.connection!!.close() }
    }

    @Test fun cancellingWaitingHostCannotClearOrStopActiveHost() = runBlocking<Unit> {
        val wire = Wire(); var loads = 0
        val owner = owner(1) { wire }
        val runtime = ForegroundCommandConnections { loads++; listOf(owner) }
        val active = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { owner.connection!!.connectionState.value == CommandConnectionState.CONNECTED }
            val waiting = launch { runtime.runForeground() }
            yield(); waiting.cancelAndJoin()
            assertEquals(1, loads); assertFalse(wire.closed)
            assertIs<ForegroundCommandState.Ready>(runtime.state.value)
            assertEquals(CommandConnectionState.CONNECTED, owner.connection!!.connectionState.value)
        } finally { active.cancelAndJoin(); owner.connection!!.close() }
    }

    @Test fun reconnectJoinsTheSelectedLivePeerAndKeepsOtherTransports() = runBlocking<Unit> {
        val firstWires = mutableListOf<Wire>()
        val first = owner(1) {
            if (firstWires.isNotEmpty()) assertTrue(firstWires.last().closed)
            Wire().also { firstWires += it }
        }
        var otherOpens = 0; val otherWire = Wire()
        val other = owner(2) { otherOpens++; otherWire }
        val runtime = ForegroundCommandConnections { listOf(first, other) }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { firstWires.size == 1 && otherOpens == 1 }
            assertEquals(CommandConnectionState.CONNECTED, first.connection!!.connectionState.value)
            runtime.reconnect(first.connection)
            waitUntil { firstWires.size == 2 }
            assertTrue(firstWires.first().closed); assertFalse(firstWires.last().closed)
            assertEquals(1, otherOpens); assertFalse(otherWire.closed)
        } finally { running.cancelAndJoin(); first.connection!!.close(); other.connection!!.close() }
    }

    @Test fun reconnectRequestsSurviveConflatedRefreshAndStayScoped() = runBlocking<Unit> {
        val opens = IntArray(3); val wires = Array(3) { mutableListOf<Wire>() }
        val owners = List(3) { n -> owner(n + 1) {
            if (wires[n].isNotEmpty()) assertTrue(wires[n].last().closed)
            opens[n]++; Wire().also { wires[n] += it }
        } }
        val runtime = ForegroundCommandConnections { owners }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { opens.all { it == 1 } }
            runtime.reconnect(owners[0].connection!!)
            runtime.reconnect(owners[1].connection!!)
            runtime.refresh()
            waitUntil { opens[0] == 2 && opens[1] == 2 }
            assertEquals(1, opens[2]); assertFalse(wires[2].single().closed)
        } finally { running.cancelAndJoin(); owners.forEach { it.connection!!.close() } }
    }

    @Test fun reconnectForAnOldIncarnationCannotRestartItsReplacement() = runBlocking<Unit> {
        val oldWire = Wire(); val old = owner(1) { oldWire }
        val replacementWire = Wire(); var replacementOpens = 0
        val replacement = owner(1) { replacementOpens++; replacementWire }
        var rows = listOf(old); var loads = 0
        val runtime = ForegroundCommandConnections { loads++; rows }
        val running = launch { runtime.runForeground() }
        try {
            runtime.ready(); waitUntil { old.connection!!.connectionState.value == CommandConnectionState.CONNECTED }
            rows = listOf(replacement); runtime.refresh()
            waitUntil { replacementOpens == 1 }; assertTrue(oldWire.closed)
            val previousLoads = loads
            runtime.reconnect(old.connection!!)
            waitUntil { loads > previousLoads }; yield()
            assertEquals(1, replacementOpens); assertFalse(replacementWire.closed)
        } finally { running.cancelAndJoin(); old.connection!!.close(); replacement.connection!!.close() }
    }

}
