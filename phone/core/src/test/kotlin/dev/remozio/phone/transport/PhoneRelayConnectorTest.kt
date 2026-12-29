package dev.remozio.phone.transport

import dev.remozio.protocol.PhoneRelayHeader
import dev.remozio.protocol.PhoneRelayRoute
import dev.remozio.protocol.PhoneRelayState
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.util.Base64
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import okio.ByteString
import org.junit.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class PhoneRelayConnectorTest {
    private val mac = ByteArray(32) { 1 }
    private val phone = ByteArray(32) { 2 }
    private val secret = ByteArray(32) { 0xfb.toByte() }
    private val access = arrayOf("CF-Access-Client-Id" to "synthetic.access", "CF-Access-Client-Secret" to "synthetic-secret")
    private fun access(address: String, vararg headers: Pair<String, String>) = PhoneRelayAccess(
        PhoneRelayRoute(address, mac, phone, headers.map { PhoneRelayHeader(it.first, it.second) }, PhoneRelayState.READY), secret)
    private fun base64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private class Fixture : AutoCloseable {
        private val certificate = HeldCertificate.Builder().addSubjectAlternativeName("127.0.0.1").build()
        val server = MockWebServer().apply {
            useHttps(HandshakeCertificates.Builder().heldCertificate(certificate).build().sslSocketFactory())
            start(InetAddress.getByName("127.0.0.1"), 0)
        }
        val connector = RelayConnector(HandshakeCertificates.Builder().addTrustedCertificate(certificate.certificate).build().sslSocketFactory())
        val address = "https://127.0.0.1:${server.port}"
        override fun close() = server.close()
    }

    private fun refusal(response: MockResponse): PhoneRelayRefusal = runBlocking {
        Fixture().use { fixture ->
            fixture.server.enqueue(response)
            val owner = SupervisorJob()
            try {
                assertFailsWith<PhoneRelayRefusal> { fixture.connector.connect(CoroutineScope(owner), access(fixture.address, *access)) }
                    .also { assertEquals(1, fixture.server.requestCount) }
            } finally { owner.cancel(); withTimeout(5_000) { owner.join() } }
        }
    }

    @Test fun opensTheRelayPathWithTheSecretAndTheHeadersOfTheMac() = runBlocking {
        Fixture().use { fixture ->
            fixture.server.enqueue(MockResponse.Builder().webSocketUpgrade(object : WebSocketListener() {
                override fun onMessage(webSocket: WebSocket, bytes: ByteString) { webSocket.send(bytes) }
                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) { webSocket.close(1000, null) }
            }).addHeader("Sec-WebSocket-Protocol", "remozio.ciphertext.v1").build())
            val owner = SupervisorJob()
            val carrier = fixture.connector.connect(CoroutineScope(owner), access(fixture.address, *access))
            try {
                carrier.send(byteArrayOf(1, 2, 3))
                assertContentEquals(byteArrayOf(1, 2, 3), withTimeout(5_000) { carrier.receive() })
                val request = assertNotNull(fixture.server.takeRequest(5, TimeUnit.SECONDS))
                assertEquals("/v1/relay/phone", request.url.encodedPath)
                assertEquals(base64(mac), request.headers["Remozio-Mac"])
                assertEquals(base64(phone), request.headers["Remozio-Phone"])
                assertEquals(base64(secret), request.headers["Remozio-Secret"])
                for ((name, value) in access) assertEquals(value, request.headers[name])
            } finally { carrier.close(); withTimeout(5_000) { carrier.awaitClosed() }; owner.cancel() }
        }
    }

    @Test fun writesOnlyTheHeadersOfTheProtocolAndOfTheMac() {
        val output = ByteArrayOutputStream()
        val access = access("https://relay.example.org:8443", "Authorization" to "Bearer synthetic token")
        assertFailsWith<IOException> { WebSocketUpgrade.exchange(ByteArrayInputStream(byteArrayOf()), output, access.endpoint, access.headers) }
        val lines = output.toString(Charsets.US_ASCII).split("\r\n")
        assertEquals("GET /v1/relay/phone HTTP/1.1", lines.first())
        assertEquals("Host: relay.example.org:8443", lines[1])
        assertEquals(listOf("Host", "Upgrade", "Connection", "Sec-WebSocket-Version", "Sec-WebSocket-Key", "Sec-WebSocket-Protocol",
            "Remozio-Mac", "Remozio-Phone", "Remozio-Secret", "Authorization"), lines.drop(1).dropLast(2).map { it.substringBefore(':') })
        assertEquals(listOf("", ""), lines.takeLast(2))
        assertEquals("relay.example.org", access("https://relay.example.org").endpoint.authority)
    }

    @Test fun namesEachRefusalOfTheRelay() {
        for ((status, error, reason) in listOf(
            Triple(503, "mac_offline", PhoneRelayRefusal.Reason.MAC_OFFLINE),
            Triple(504, "mac_did_not_answer", PhoneRelayRefusal.Reason.MAC_DID_NOT_ANSWER),
            Triple(403, "phone_not_allowed", PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED),
            Triple(409, "replaced", PhoneRelayRefusal.Reason.UNAVAILABLE),
            Triple(429, "too_many_connections", PhoneRelayRefusal.Reason.UNAVAILABLE),
            // The relay's own answer is never a problem of the headers, also with status 403.
            Triple(403, "access_required", PhoneRelayRefusal.Reason.UNAVAILABLE),
            Triple(403, "an_error_of_a_newer_relay", PhoneRelayRefusal.Reason.UNAVAILABLE),
        )) {
            assertEquals(reason, refusal(MockResponse.Builder().code(status).body("""{"error":"$error"}""").build()).reason, error)
        }
        val limit = refusal(MockResponse.Builder().code(429).addHeader("Retry-After", "3600").body("""{ "error": "daily_limit" }""").build())
        assertEquals(PhoneRelayRefusal.Reason.DAILY_LIMIT, limit.reason)
        assertEquals(3600, limit.retryAfterSeconds)
        assertEquals(PhoneRelayRefusal.Reason.MAC_OFFLINE,
            refusal(MockResponse.Builder().code(503).chunkedBody("""{"error":"mac_offline"}""", 5).build()).reason)
    }

    @Test fun anAnswerThatIsNotFromTheRelayNeverNamesAReasonOfTheRelay() {
        val page = "<html>${"x".repeat(5_000)}</html>"
        for (response in listOf(
            MockResponse.Builder().code(403).body(page), MockResponse.Builder().code(401).body("""{"error":"mac_offline","more":1}"""),
            MockResponse.Builder().code(403).chunkedBody(page, 100), MockResponse.Builder().code(403),
            // A page can have headers that this phone does not read.
            MockResponse.Builder().code(403).addHeader("Content-Security-Policy", "a".repeat(5_000)).body("""{"error":"mac_offline"}"""),
        )) assertEquals(PhoneRelayRefusal.Reason.HEADERS_REFUSED, refusal(response.build()).reason)
        for (status in listOf(404, 429, 500, 502, 530)) {
            assertEquals(PhoneRelayRefusal.Reason.UNAVAILABLE, refusal(MockResponse.Builder().code(status).body(page).build()).reason, "$status")
        }
        for (retryAfter in listOf("-1", "soon", "99999999999999999999", "")) assertNull(PhoneRelayRefusal.of(429, null, retryAfter).retryAfterSeconds)
        assertEquals(86_400, PhoneRelayRefusal.of(429, null, "999999999").retryAfterSeconds)
    }

    @Test fun neverSendsTheSecretToTheTargetOfARedirect() = runBlocking {
        Fixture().use { target -> Fixture().use { fixture ->
            fixture.server.enqueue(MockResponse.Builder().code(302).addHeader("Location", target.server.url("/login")).build())
            val owner = SupervisorJob()
            try {
                val refusal = assertFailsWith<PhoneRelayRefusal> {
                    fixture.connector.connect(CoroutineScope(owner), access(fixture.address, *access))
                }
                assertEquals(PhoneRelayRefusal.Reason.HEADERS_REFUSED, refusal.reason)
                assertEquals(0, target.server.requestCount)
            } finally { owner.cancel(); withTimeout(5_000) { owner.join() } }
        } }
    }

    @Test fun showsNoSecretInATextOrAnError() {
        val access = access("https://relay.example.org", *access)
        // A page can repeat what it got.
        val refusal = refusal(MockResponse.Builder().code(403).body("synthetic-secret ${base64(secret)}").build())
        for (text in listOf("$access", "${access.endpoint}", "$refusal", refusal.stackTraceToString())) {
            for (value in listOf("synthetic-secret", "synthetic.access", base64(secret), base64(phone), "example.org")) assertFalse(value in text, text)
        }
    }

    @Test fun refusesASecretWithAnotherLength() {
        val route = PhoneRelayRoute("https://relay.example.org", mac, phone, emptyList(), PhoneRelayState.READY)
        for (size in listOf(0, 31, 33)) assertFailsWith<IllegalArgumentException> { PhoneRelayAccess(route, ByteArray(size)) }
    }
}
