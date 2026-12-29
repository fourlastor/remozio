package dev.remozio.phone.relay

import dev.remozio.phone.transport.PhoneRelayAccess
import dev.remozio.phone.transport.PhoneRelayRefusal
import dev.remozio.protocol.*
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.KeyGenerator
import javax.crypto.spec.SecretKeySpec
import org.junit.Test
import kotlin.test.*

class PhoneRelayGrantTest {
    private val id = CborValue.Bytes(ByteArray(16) { 1 })
    private fun secret(n: Int) = ByteArray(32) { n.toByte() }
    private fun hash(n: Int) = MessageDigest.getInstance("SHA-256").digest(secret(n))
    private fun route(state: PhoneRelayState, address: String = "https://relay.example.org", token: String = "synthetic-token") =
        PhoneRelayRoute(address, ByteArray(32) { 8 }, ByteArray(32) { 9 }, listOf(PhoneRelayHeader("CF-Access-Client-Secret", token)), state)
    private fun PhoneRelayGrant.next(answer: PhoneRelayRoute, secret: Int = 99) = answered(secretHash, answer) { secret(secret) }
    private fun ready() = PhoneRelayGrant.create(secret(1)).next(route(PhoneRelayState.READY))
    private fun PhoneRelayGrant.secretInUse() = access?.headers?.toMap()?.get("Remozio-Secret")
    private fun text(n: Int) = Base64.getUrlEncoder().withoutPadding().encodeToString(secret(n))

    @Test fun theRelayIsUsableOnlyAfterItAcceptedTheSecret() {
        val new = PhoneRelayGrant.create(secret(1))
        assertContentEquals(hash(1), new.secretHash)
        assertNull(new.access); assertFalse(new.ready)
        for (state in listOf(PhoneRelayState.WAITING, PhoneRelayState.FULL)) {
            val waiting = new.next(route(state))
            assertNull(waiting.access); assertFalse(waiting.ready); assertContentEquals(hash(1), waiting.secretHash)
        }
        assertTrue(ready().ready); assertEquals(text(1), ready().secretInUse())
    }

    @Test fun aNewAddressNeverGetsTheOldSecretOrHeaders() {
        val moved = ready().next(route(PhoneRelayState.READY, "https://other.example.org", "other-token"), secret = 2)
        assertNull(moved.access); assertFalse(moved.ready)
        assertContentEquals(hash(2), moved.secretHash)
        val done = moved.next(route(PhoneRelayState.READY, "https://other.example.org", "other-token"))
        assertEquals(text(2), done.secretInUse())
        assertEquals("other-token", done.access?.headers?.toMap()?.get("CF-Access-Client-Secret"))
    }

    @Test fun aNewTokenOnTheMacGoesBackToWaitingWithTheNewHeaders() {
        val waiting = ready().next(route(PhoneRelayState.WAITING, token = "new-token"))
        assertFalse(waiting.ready); assertContentEquals(hash(1), waiting.secretHash)
        assertEquals("new-token", waiting.access?.headers?.toMap()?.get("CF-Access-Client-Secret"))
        assertTrue(waiting.next(route(PhoneRelayState.READY, token = "new-token")).ready)
    }

    @Test fun theOldSecretStaysUntilTheRelayAcceptsTheNewOne() {
        val ready = ready()
        val changing = ready.refused(assertNotNull(ready.access), PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED) { secret(2) }
        assertContentEquals(hash(2), changing.secretHash); assertFalse(changing.ready); assertEquals(text(1), changing.secretInUse())
        // The same refusal again keeps the new secret, because the Mac may already know its hash.
        val again = changing.refused(assertNotNull(changing.access), PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED) { secret(3) }
        assertContentEquals(hash(2), again.secretHash)
        val waiting = again.next(route(PhoneRelayState.WAITING))
        assertEquals(text(1), waiting.secretInUse()); assertContentEquals(hash(2), waiting.secretHash)
        val done = waiting.next(route(PhoneRelayState.READY))
        assertTrue(done.ready); assertEquals(text(2), done.secretInUse())
    }

    @Test fun refusedHeadersKeepTheSecretAndAskAgain() {
        val ready = ready()
        val waiting = ready.refused(assertNotNull(ready.access), PhoneRelayRefusal.Reason.HEADERS_REFUSED) { fail() }
        assertFalse(waiting.ready); assertContentEquals(hash(1), waiting.secretHash)
    }

    @Test fun otherRefusalsAndRefusalsOfOlderAccessChangeNothing() {
        val ready = ready()
        for (reason in PhoneRelayRefusal.Reason.entries - setOf(PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED, PhoneRelayRefusal.Reason.HEADERS_REFUSED)) {
            assertSame(ready, ready.refused(assertNotNull(ready.access), reason) { fail() })
        }
        for (old in listOf(PhoneRelayAccess(route(PhoneRelayState.READY), secret(7)),
            PhoneRelayAccess(route(PhoneRelayState.READY, token = "older"), secret(1)),
            PhoneRelayAccess(route(PhoneRelayState.READY, "https://older.example.org"), secret(1)))) {
            assertSame(ready, ready.refused(old, PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED) { fail() })
        }
    }

    @Test fun anAnswerForAnOlderSecretChangesNothing() {
        val ready = ready()
        val changing = ready.refused(assertNotNull(ready.access), PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED) { secret(2) }
        assertSame(changing, changing.answered(hash(1), route(PhoneRelayState.READY)) { fail() })
    }

    @Test fun aFileKeepsEachStateAndBelongsToOnePairing() {
        val cipher = PhoneRelayGrantCipher(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())
        val ready = ready()
        val changing = ready.refused(assertNotNull(ready.access), PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED) { secret(2) }
        for (grant in listOf(PhoneRelayGrant.create(secret(1)), PhoneRelayGrant.create(secret(1)).next(route(PhoneRelayState.FULL)), ready, changing)) {
            val file = cipher.seal(id, grant)
            val read = assertNotNull(cipher.open(id, file))
            assertContentEquals(grant.encode(), read.encode())
            assertEquals(grant.ready, read.ready); assertEquals(grant.secretInUse(), read.secretInUse())
            assertNull(cipher.open(CborValue.Bytes(ByteArray(16) { 2 }), file))
            for (damaged in listOf(byteArrayOf(), file.copyOf(20), file.copyOf(file.size - 1), file + 0, ByteArray(20_000),
                file.copyOf().also { it[file.size / 2] = (it[file.size / 2] + 1).toByte() })) assertNull(cipher.open(id, damaged))
        }
        val other = PhoneRelayGrantCipher(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())
        assertNull(other.open(id, cipher.seal(id, ready)))
    }

    @Test fun theLargestAnswerFits() {
        val headers = (1..4).map { PhoneRelayHeader("h$it".padEnd(64, 'x'), "v".repeat(1024)) }
        val largest = PhoneRelayRoute("https://relay.example.org:8443", secret(8), secret(9), headers, PhoneRelayState.READY)
        val ready = PhoneRelayGrant.create(secret(1)).next(largest)
        val cipher = PhoneRelayGrantCipher(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())
        val changing = ready.refused(assertNotNull(ready.access), PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED) { secret(2) }
        assertNotNull(cipher.open(id, cipher.seal(id, changing)))
    }

    @Test fun aKeyThatDoesNotWorkIsNotADamagedFile() {
        val file = PhoneRelayGrantCipher(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()).seal(id, ready())
        val broken = PhoneRelayGrantCipher(SecretKeySpec(ByteArray(5), "AES"))
        assertFailsWith<IllegalStateException> { broken.open(id, file) }
    }

    @Test fun noTextShowsAPassword() {
        val ready = ready()
        for (text in listOf("$ready", "${ready.access}", "${ready.route}")) {
            for (value in listOf("synthetic-token", text(1), "relay.example.org")) assertFalse(value in text)
        }
    }
}
