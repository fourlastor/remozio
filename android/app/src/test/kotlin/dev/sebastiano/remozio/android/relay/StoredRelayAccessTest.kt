package dev.sebastiano.remozio.android.relay

import dev.remozio.phone.transport.PhoneRelayRefusal
import dev.sebastiano.remozio.android.push.WakeTestArchive
import dev.sebastiano.remozio.android.push.wakeTestRecord
import dev.remozio.phone.enrollment.StoredPhoneEnrollment
import dev.remozio.phone.relay.PhoneRelayGrant
import dev.remozio.protocol.*
import java.io.IOException
import java.security.MessageDigest
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.test.*
import org.junit.Test
import kotlin.test.*

@OptIn(ExperimentalCoroutinesApi::class)
class StoredRelayAccessTest {
    private fun hash(n: Int) = CborValue.Bytes(MessageDigest.getInstance("SHA-256").digest(ByteArray(32) { n.toByte() }))
    private fun route(state: PhoneRelayState, address: String = "https://relay.example.org", token: String = "synthetic-token") =
        PhoneRelayFrame.Route(ByteArray(16), PhoneRelayRoute(address, ByteArray(32) { 1 }, ByteArray(32) { 2 },
            listOf(PhoneRelayHeader("CF-Access-Client-Secret", token)), state))

    private inner class Fixture(scope: TestScope) {
        val mutex = Mutex()
        val archive = WakeTestArchive()
        val record = wakeTestRecord(1).also(archive::activate)
        val saved = mutableMapOf<CborValue.Bytes, PhoneRelayGrant>()
        val damaged = mutableSetOf<CborValue.Bytes>()
        val asked = mutableListOf<CborValue.Bytes>()
        var now = 0L
        var secrets = 0
        var answer: suspend (StoredPhoneEnrollment) -> PhoneRelayFrame = { route(PhoneRelayState.READY) }
        private fun locked() = check(mutex.isLocked)
        val files = object : RelayGrantFiles {
            override fun records(): Set<CborValue.Bytes> { locked(); return saved.keys.toSet() }
            override fun read(recordID: CborValue.Bytes): PhoneRelayGrant? { locked(); return saved[recordID].takeIf { recordID !in damaged } }
            override fun write(recordID: CborValue.Bytes, grant: PhoneRelayGrant) { locked(); damaged -= recordID; saved[recordID] = grant }
            override fun delete(recordID: CborValue.Bytes) { locked(); saved -= recordID }
        }
        val owner = StoredRelayAccess(archive::open, mutex, files, { record, hash ->
            check(!mutex.isLocked)
            // The question goes out only after its secret is saved.
            assertContentEquals(hash, assertNotNull(saved[record.enrollment.recordID]).secretHash)
            asked += CborValue.Bytes(hash); answer(record)
        }, { now }, { ByteArray(32) { (secrets + 1).toByte() }.also { secrets++ } }, StandardTestDispatcher(scope.testScheduler))
        val grant get() = saved[record.recordID]
        suspend fun refresh() = owner.refresh(record.recordID)
    }

    @Test fun aLostAnswerKeepsTheSecret() = runTest {
        val f = Fixture(this)
        f.answer = { throw IOException("lost") }
        assertEquals(RelayAccessOutcome.UNREACHABLE, f.refresh())
        f.answer = { route(PhoneRelayState.WAITING) }
        assertEquals(RelayAccessOutcome.WAITING, f.refresh()); assertNull(f.grant?.access)
        f.answer = { route(PhoneRelayState.READY) }
        assertEquals(RelayAccessOutcome.READY, f.refresh()); assertNotNull(f.grant?.access)
        assertEquals(List(3) { hash(1) }, f.asked)
    }

    @Test fun anOldMacCostsNothing() = runTest {
        val f = Fixture(this)
        f.refresh(); f.now = 3_600_000
        f.answer = { throw IOException("no such protocol") }
        assertEquals(RelayAccessOutcome.UNREACHABLE, f.refresh()); assertTrue(assertNotNull(f.grant).ready)
        f.answer = { PhoneRelayFrame.Failure(ByteArray(16), PhoneRelayFailure.INCOMPATIBLE) }
        assertEquals(RelayAccessOutcome.INCOMPATIBLE, f.refresh()); assertTrue(assertNotNull(f.grant).ready)
        f.answer = { PhoneRelayFrame.Failure(ByteArray(16), PhoneRelayFailure.UNAVAILABLE) }
        assertEquals(RelayAccessOutcome.WAITING, f.refresh()); assertTrue(assertNotNull(f.grant).ready)
    }

    @Test fun aTimeLimitInsideTheQuestionIsNotTheEndOfThePairing() = runTest {
        val f = Fixture(this)
        f.answer = { withTimeout(10) { awaitCancellation() } }
        assertEquals(RelayAccessOutcome.UNREACHABLE, f.refresh())
    }

    @Test fun aNewAddressGetsANewSecretAtOnce() = runTest {
        val f = Fixture(this)
        f.refresh(); f.now = 3_600_000
        f.answer = { route(PhoneRelayState.WAITING, "https://other.example.org") }
        assertEquals(RelayAccessOutcome.WAITING, f.refresh())
        assertEquals(listOf(hash(1), hash(1), hash(2)), f.asked); assertNull(f.grant?.access)
    }

    @Test fun anAddressThatChangesEachTimeDoesNotLoop() = runTest {
        val f = Fixture(this); var n = 0
        f.answer = { route(PhoneRelayState.READY, "https://relay${n++}.example.org") }
        assertEquals(RelayAccessOutcome.READY, f.refresh()); f.now = 3_600_000
        assertEquals(RelayAccessOutcome.WAITING, f.refresh()); assertEquals(3, f.asked.size)
    }

    @Test fun aNewTokenOnTheMacGoesFromReadyBackToWaiting() = runTest {
        val f = Fixture(this)
        f.refresh(); f.now = 3_599_999
        assertEquals(RelayAccessOutcome.READY, f.refresh()); assertEquals(1, f.asked.size)
        f.now++; f.answer = { route(PhoneRelayState.WAITING, token = "new-token") }
        assertEquals(RelayAccessOutcome.WAITING, f.refresh()); assertFalse(assertNotNull(f.grant).ready)
        f.answer = { route(PhoneRelayState.READY, token = "new-token") }
        assertEquals(RelayAccessOutcome.READY, f.refresh())
        assertEquals("new-token", f.grant?.route?.headers?.single()?.value); assertEquals(1, f.secrets)
    }

    @Test fun fullAsksAgainWithTheSameSecret() = runTest {
        val f = Fixture(this)
        f.answer = { route(PhoneRelayState.FULL) }
        assertEquals(RelayAccessOutcome.WAITING, f.refresh()); assertFalse(f.owner.refreshAll())
        assertEquals(listOf(hash(1), hash(1)), f.asked)
    }

    @Test fun offDeletesTheAccess() = runTest {
        val f = Fixture(this)
        f.refresh(); f.now = 3_600_000
        f.answer = { PhoneRelayFrame.Off(ByteArray(16)) }
        assertTrue(f.owner.refreshAll()); assertNull(f.grant)
    }

    @Test fun aDamagedFileGetsANewSecretAndNeverCostsThePairing() = runTest {
        val f = Fixture(this)
        f.refresh(); f.damaged += f.record.recordID
        assertEquals(RelayAccessOutcome.READY, f.refresh())
        assertEquals(listOf(hash(1), hash(2)), f.asked); assertEquals(1, f.archive.active().size)
    }

    @Test fun aRemovedPairingLosesItsFileAndItsOpenQuestion() = runTest {
        val f = Fixture(this)
        val second = wakeTestRecord(2).also(f.archive::activate)
        assertTrue(f.owner.refreshAll()); assertEquals(2, f.saved.size)
        f.now = 3_600_000; f.answer = { awaitCancellation() }
        val open = async { f.refresh() }
        runCurrent()
        f.mutex.withLock { f.owner.invalidateRecordsLocked(setOf(f.record.recordID)); f.archive.remove(f.record) }
        assertEquals(RelayAccessOutcome.OBSOLETE, open.await())
        f.answer = { route(PhoneRelayState.READY) }
        assertTrue(f.owner.refreshAll()); assertEquals(setOf(second.recordID), f.saved.keys)
        assertEquals(RelayAccessOutcome.OBSOLETE, f.refresh())
    }

    @Test fun anAnswerAfterTheRemovalIsNotSaved() = runTest {
        val f = Fixture(this)
        f.answer = { f.mutex.withLock { f.archive.remove(f.record) }; route(PhoneRelayState.READY) }
        // The next sweep deletes the file with the unused secret.
        assertEquals(RelayAccessOutcome.OBSOLETE, f.refresh()); assertNull(assertNotNull(f.grant).route)
    }

    @Test fun pairingsThatCannotBeReadDeleteNothing() = runTest {
        val f = Fixture(this)
        f.refresh(); f.archive.unavailable = true
        assertFails { f.owner.refreshAll() }; assertNotNull(f.grant)
    }

    @Test fun oneMacThatFailsDoesNotStopTheOthers() = runTest {
        val f = Fixture(this)
        val second = wakeTestRecord(2).also(f.archive::activate)
        f.answer = { if (it.enrollment.recordID == f.record.recordID) error("storage") else route(PhoneRelayState.READY) }
        assertFailsWith<IllegalStateException> { f.owner.refreshAll() }
        assertTrue(assertNotNull(f.saved[second.recordID]).ready)
    }

    @Test fun aRefusalKeepsTheOldSecretUntilTheMacAnswers() = runTest {
        val f = Fixture(this)
        f.refresh(); val used = assertNotNull(f.owner.current(f.record.recordID)?.access)
        f.owner.refused(f.record.recordID, used, PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED)
        assertFalse(assertNotNull(f.grant).ready)
        // The last answer was ready a moment ago, and the phone still asks, with the new secret.
        assertEquals(RelayAccessOutcome.READY, f.refresh()); assertEquals(listOf(hash(1), hash(2)), f.asked)
        val renewed = f.grant
        f.owner.refused(f.record.recordID, used, PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED); assertSame(renewed, f.grant)
    }

    @Test fun aRefusalOfARemovedPairingWritesNothing() = runTest {
        val f = Fixture(this)
        f.refresh(); val before = assertNotNull(f.grant)
        f.archive.remove(f.record)
        f.owner.refused(f.record.recordID, assertNotNull(before.access), PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED)
        assertSame(before, f.grant)
    }
}
