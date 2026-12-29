package dev.sebastiano.remozio.android.relay

import dev.remozio.phone.relay.PhoneRelayGrant
import dev.remozio.phone.transport.*
import dev.remozio.phone.transport.EnrolledChannelPurpose.*
import dev.remozio.phone.transport.PhoneRelayRefusal.Reason
import dev.remozio.protocol.*
import dev.sebastiano.remozio.android.transport.PhoneNetworks
import java.io.IOException
import kotlinx.coroutines.*
import kotlinx.coroutines.test.*
import org.junit.Test
import kotlin.test.*

/** Simulated networks and time. The order inside one attempt belongs to the connector, and its own tests cover it. */
@OptIn(ExperimentalCoroutinesApi::class)
class RelayRoutesTest {
    private val studio = CborValue.Bytes(ByteArray(16) { 1 })
    private val laptop = CborValue.Bytes(ByteArray(16) { 2 })
    private fun grant(state: PhoneRelayState = PhoneRelayState.READY, address: String = "https://relay.example.org") =
        PhoneRelayGrant.create(ByteArray(32) { 7 }).let { it.answered(it.secretHash, PhoneRelayRoute(address, ByteArray(32) { 1 }, ByteArray(32) { 2 },
            listOf(PhoneRelayHeader("CF-Access-Client-Secret", "synthetic-token")), state)) { error("unused") } }
    private val wifi = PhoneNetworks(setOf(1), true)
    private val mobile = PhoneNetworks(setOf(2), false)
    private val none = PhoneNetworks(emptySet(), false)

    private class Transport : EncryptedRecordTransport {
        override val maximumMessageBytes = 32_768
        override suspend fun send(ciphertext: ByteArray) = Unit
        override suspend fun receive(): ByteArray? = null
        override fun close() = Unit
    }

    private inner class Fixture(val scope: TestScope) {
        val grants = mutableMapOf<CborValue.Bytes, PhoneRelayGrant?>(studio to grant(), laptop to grant())
        var network = wifi
        var macIsHere = false
        var refusal: PhoneRelayRefusal? = null
        var setting = 3_000L
        var wall = 1_000 * 86_400_000L
        val refused = mutableListOf<Reason>()
        val tried = mutableListOf<String>()
        val opened = mutableListOf<EncryptedRecordTransport>()
        val spent = mutableMapOf<Pair<CborValue.Bytes, Long>, Long>()
        val reads = object : RelayReads {
            override fun spent(recordID: CborValue.Bytes, day: Long) = spent[recordID to day] ?: 0
            override fun add(recordID: CborValue.Bytes, day: Long, units: Long) { spent[recordID to day] = spent(recordID, day) + units }
        }
        val routes = RelayRoutes({ grants[it] }, { _, _, reason -> refused += reason }, { network }, { setting },
            { _, _ -> refusal?.let { throw it }; Transport() }, reads, { scope.currentTime }, { wall + scope.currentTime })
        val problem get() = routes.problems.value[studio]

        /** The routes in the order of the attempt. */
        suspend fun connect(mac: CborValue.Bytes = studio, purpose: EnrolledChannelPurpose = APPROVALS): List<String> {
            tried.clear()
            try { routes.attempt(mac, purpose) { plan ->
                suspend fun local(): Boolean {
                    tried += "local"
                    if (!macIsHere) { delay(plan.directTimeoutMillis); return false }
                    plan.connected(false); return true
                }
                suspend fun relay() {
                    tried += "relay"; opened += checkNotNull(plan.relay).open(scope); plan.connected(true)
                    // A read ends at once. The other connections stay open until a test closes them.
                    if (purpose == ROUTING) opened.last().close()
                }
                if (plan.relayFirst) try { relay() } catch (failure: IOException) { if (!local()) throw failure }
                else if (!local()) if (plan.relay == null) throw IOException("No route") else relay()
            } } catch (_: IOException) { tried += "failed" }
            return tried.toList()
        }
    }

    @Test fun onWiFiTheLocalNetworkComesFirst() = runTest {
        val f = Fixture(this)
        f.macIsHere = true; assertEquals(listOf("local"), f.connect()); assertEquals(0, currentTime)
        f.macIsHere = false; assertEquals(listOf("local", "relay"), f.connect()); assertEquals(3_000, currentTime)
    }

    @Test fun withoutWiFiTheRelayComesFirstAndTheHotspotStillWorks() = runTest {
        val f = Fixture(this); f.network = mobile
        assertEquals(listOf("relay"), f.connect()); assertEquals(0, currentTime)
        f.refusal = PhoneRelayRefusal(Reason.MAC_OFFLINE); f.macIsHere = true
        assertEquals(listOf("relay", "local"), f.connect()); assertNull(f.problem)
    }

    @Test fun onlyReadyAccessSkipsTheLocalSearch() = runTest {
        val f = Fixture(this); f.network = mobile
        // The old secret can still work while the relay does not have the new one.
        f.grants[studio] = grant().let { it.refused(assertNotNull(it.access), Reason.PHONE_NOT_ALLOWED) { ByteArray(32) { 8 } } }
        assertEquals(listOf("local", "relay"), f.connect())
        f.grants[studio] = grant(PhoneRelayState.WAITING); assertEquals(listOf("local", "failed"), f.connect())
        f.grants[studio] = null; assertEquals(listOf("local", "failed"), f.connect())
    }

    @Test fun onAForeignWiFiTheLocalSearchReturnsAfterFiveMinutes() = runTest {
        val f = Fixture(this)
        assertEquals(listOf("local", "relay"), f.connect())
        advanceTimeBy(299_999); assertEquals(listOf("relay"), f.connect())
        advanceTimeBy(1); assertEquals(listOf("local", "relay"), f.connect())
        assertEquals(listOf("relay"), f.connect())
    }

    @Test fun anotherNetworkOrAnotherMacStartsWithTheLocalSearch() = runTest {
        val f = Fixture(this); f.connect()
        assertEquals(listOf("local", "relay"), f.connect(laptop))
        f.network = PhoneNetworks(setOf(3), true); assertEquals(listOf("local", "relay"), f.connect())
    }

    @Test fun aMacThatIsHereAgainEndsTheMemory() = runTest {
        val f = Fixture(this); f.connect()
        f.refusal = PhoneRelayRefusal(Reason.MAC_OFFLINE); f.macIsHere = true
        assertEquals(listOf("relay", "local"), f.connect()); assertEquals(listOf("local"), f.connect())
    }

    @Test fun theLocalSearchIsAShortPartOfARequest() = runTest {
        for ((purpose, seconds) in listOf(APPROVALS to 3, PENDING_SNAPSHOT to 3, AUDIT to 10)) {
            val f = Fixture(this); f.setting = 10_000; val start = currentTime
            assertEquals(listOf("local", "relay"), f.connect(purpose = purpose)); assertEquals(seconds * 1_000L, currentTime - start)
        }
        // Without the relay nothing waits behind it, so the setting counts.
        val f = Fixture(this); f.setting = 10_000; f.grants.clear(); val start = currentTime
        f.connect(); assertEquals(10_000, currentTime - start)
    }

    @Test fun requestsAlwaysHaveAPlaceAtTheRelay() = runTest {
        val f = Fixture(this); f.network = mobile
        repeat(3) { f.connect(purpose = AUDIT) }
        val waiting = async { f.connect(purpose = AUDIT) }; runCurrent(); assertFalse(waiting.isCompleted)
        f.connect(laptop, AUDIT); f.connect(purpose = APPROVALS); assertEquals(5, f.opened.size)
        repeat(2) { f.opened[0].close() }; runCurrent(); assertTrue(waiting.isCompleted)
        // Closing twice gave back only one place.
        val another = async { f.connect(purpose = AUDIT) }; runCurrent(); assertFalse(another.isCompleted); another.cancel()
    }

    @Test fun aRefusedConnectionAndAnEndedOwnerGiveTheirPlaceBack() = runTest {
        val f = Fixture(this); f.network = mobile
        f.refusal = PhoneRelayRefusal(Reason.MAC_OFFLINE); repeat(4) { f.connect(purpose = AUDIT) }
        f.refusal = null
        repeat(4) { coroutineScope { f.routes.attempt(studio, AUDIT) { assertNotNull(it.relay).open(this@coroutineScope) } } }
    }

    @Test fun theDailyLimitStopsTheRelayUntilItsEnd() = runTest {
        val f = Fixture(this); f.network = mobile
        f.refusal = PhoneRelayRefusal(Reason.DAILY_LIMIT, 90)
        assertEquals(listOf("relay", "local", "failed"), f.connect())
        val end = f.wall + 120_000
        assertEquals(MacProblem.DailyLimit(end), f.problem)
        f.refusal = null
        assertEquals(listOf("local", "failed"), f.connect()); assertEquals(MacProblem.DailyLimit(end), f.problem)
        assertEquals(listOf("relay"), f.connect(laptop))
        advanceTimeBy(90_000); assertEquals(listOf("relay"), f.connect()); assertNull(f.problem)
    }

    @Test fun aRefusedPhoneAsksItsMacAndLeavesTheRelayAloneUntilTheAnswer() = runTest {
        for (reason in listOf(Reason.PHONE_NOT_ALLOWED, Reason.HEADERS_REFUSED)) {
            val f = Fixture(this); f.network = mobile
            f.refusal = PhoneRelayRefusal(reason)
            assertEquals(listOf("relay", "local", "failed"), f.connect())
            assertEquals(listOf(reason), f.refused); assertEquals(MacProblem.NoAccess, f.problem)
            f.grants[studio] = grant().let { it.refused(assertNotNull(it.access), reason) { ByteArray(32) { 8 } } }
            assertEquals(listOf("local", "failed"), f.connect()); assertEquals(MacProblem.NoAccess, f.problem)
            f.refusal = null; f.grants[studio] = grant()
            assertEquals(listOf("relay"), f.connect()); assertNull(f.problem)
        }
    }

    @Test fun aRefusalThatNobodyRepairsIsTriedAgainLater() = runTest {
        val f = Fixture(this); f.network = mobile
        f.refusal = PhoneRelayRefusal(Reason.HEADERS_REFUSED); f.connect()
        f.grants[studio] = grant().let { it.refused(assertNotNull(it.access), Reason.HEADERS_REFUSED) { error("unused") } }
        f.refusal = null; advanceTimeBy(600_000)
        assertEquals(listOf("local", "relay"), f.connect())
    }

    @Test fun eachFailureHasOnlyAReasonThatThePhoneKnows() = runTest {
        val f = Fixture(this)
        suspend fun after(network: PhoneNetworks, grant: PhoneRelayGrant?, refusal: Reason? = null): MacProblem? {
            f.network = network; f.grants[studio] = grant; f.refusal = PhoneRelayRefusal(refusal ?: Reason.UNAVAILABLE)
            assertEquals("failed", f.connect().last()); return f.problem
        }
        assertEquals(MacProblem.Asleep, after(wifi, grant(), Reason.MAC_OFFLINE))
        assertEquals(MacProblem.Asleep, after(mobile, grant(), Reason.MAC_DID_NOT_ANSWER))
        assertNull(after(mobile, grant(), Reason.UNAVAILABLE))
        assertEquals(MacProblem.PhoneOffline, after(none, grant()))
        assertEquals(MacProblem.NoRelay, after(mobile, null))
        assertEquals(MacProblem.NoAccess, after(mobile, grant(PhoneRelayState.WAITING)))
        // At home, a Mac without the relay can simply be asleep.
        assertNull(after(wifi, null)); assertNull(after(wifi, grant(PhoneRelayState.WAITING)))
        f.macIsHere = true; f.connect(); assertEquals(emptyMap(), f.routes.problems.value)
    }

    @Test fun unreadableAccessLeavesTheLocalNetwork() = runTest {
        val routes = RelayRoutes({ error("Relay access key unavailable") }, { _, _, _ -> }, { mobile }, { 3_000 }, { _, _ -> Transport() },
            Fixture(this).reads, { currentTime }, { currentTime })
        assertEquals("done", routes.attempt(studio, APPROVALS) { assertNull(it.relay); assertFalse(it.relayFirst); "done" })
    }

    @Test fun aCancelledAttemptSaysNothing() = runTest {
        val f = Fixture(this); f.network = none; f.grants.clear()
        val attempt = launch { f.connect() }; runCurrent(); assertEquals(listOf("local"), f.tried); attempt.cancelAndJoin(); assertNull(f.problem)
    }

    @Test fun regularReadsStopAtHalfOfTheBudgetAndOnlyOnTheRelay() = runTest {
        val f = Fixture(this); f.network = mobile
        assertEquals(10_000, f.routes.readMillis(studio))
        f.grants.remove(laptop)
        f.connect(purpose = ROUTING); assertEquals(20_000, f.routes.readMillis(studio))
        // Another Mac on another relay shares nothing.
        f.grants[laptop] = grant(address = "https://other.example.org"); f.connect(laptop, ROUTING)
        repeat(1_040) { f.connect(purpose = ROUTING) }
        assertEquals(124_920, f.reads.spent(studio, 1_000)); assertEquals(20_000, f.routes.readMillis(studio))
        // A request is not a read, and it always connects.
        f.connect(purpose = APPROVALS); assertEquals(20_000, f.routes.readMillis(studio))
        f.connect(purpose = ROUTING); assertNull(f.routes.readMillis(studio))
        assertEquals(listOf("relay"), f.connect(purpose = APPROVALS)); assertEquals(20_000, f.routes.readMillis(laptop))
        f.wall += 86_400_000; assertEquals(20_000, f.routes.readMillis(studio)); f.wall -= 86_400_000
        f.network = wifi; f.macIsHere = true; f.connect(purpose = ROUTING); assertEquals(10_000, f.routes.readMillis(studio))
    }

    @Test fun twoMacsOnOneRelayShareTheHalf() = runTest {
        val f = Fixture(this); f.network = mobile
        f.connect(laptop, ROUTING); repeat(520) { f.connect(purpose = ROUTING) }
        assertEquals(20_000, f.routes.readMillis(studio)); f.connect(purpose = ROUTING); assertNull(f.routes.readMillis(studio))
    }

    @Test fun aRefusedReadCostsNothing() = runTest {
        val f = Fixture(this); f.network = mobile; f.refusal = PhoneRelayRefusal(Reason.MAC_OFFLINE)
        f.connect(purpose = ROUTING); assertEquals(0, f.reads.spent(studio, 1_000))
    }
}
