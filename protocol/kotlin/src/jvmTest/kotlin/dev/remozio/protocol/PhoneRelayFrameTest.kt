package dev.remozio.protocol

import java.io.File
import kotlinx.serialization.json.*
import kotlin.test.*

class PhoneRelayFrameTest {
    private val id = ByteArray(16) { it.toByte() }
    private val address = "https://relay.example.workers.dev"
    private fun vectors() = Json.parseToJsonElement(File(System.getProperty("remozio.phoneRelayVectors")).readText()).jsonObject
    private fun rows(name: String) = vectors().getValue(name).jsonArray.map { value ->
        val row = value.jsonObject
        row.getValue("name").jsonPrimitive.content to
            row.getValue("hex").jsonPrimitive.content.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }
    private fun route(state: PhoneRelayState, address: String = this.address, vararg headers: Pair<String, String>) =
        PhoneRelayFrame.Route(id, PhoneRelayRoute(address, ByteArray(32) { 0xb2.toByte() }, ByteArray(32) { 0xc3.toByte() },
            headers.map { PhoneRelayHeader(it.first, it.second) }, state))

    @Test fun sharedVectorsMeanTheSameAndKeepTheirBytes() {
        assertEquals(vectors().getValue("applicationProtocol").jsonPrimitive.content, PhoneRelayFrame.APPLICATION_PROTOCOL)
        val expected = mapOf(
            "allow" to PhoneRelayFrame.Allow(id, ByteArray(32) { 0xa1.toByte() }),
            "route-waiting" to route(PhoneRelayState.WAITING),
            "route-ready-access" to route(PhoneRelayState.READY, address,
                "CF-Access-Client-Id" to "synthetic.access", "CF-Access-Client-Secret" to "synthetic-secret"),
            "route-full" to route(PhoneRelayState.FULL),
            "route-port" to route(PhoneRelayState.READY, "https://relay.example.org:8443"),
            "route-authorization" to route(PhoneRelayState.READY, address, "Authorization" to "Bearer synthetic token"),
            "route-longest-headers" to route(PhoneRelayState.READY, address,
                *Array(4) { "X-$it-" + "n".repeat(60) to "v".repeat(1024) }),
            "off" to PhoneRelayFrame.Off(id),
            "failure-unavailable" to PhoneRelayFrame.Failure(id, PhoneRelayFailure.UNAVAILABLE),
            "failure-incompatible" to PhoneRelayFrame.Failure(id, PhoneRelayFailure.INCOMPATIBLE),
        )
        val valid = rows("valid")
        assertEquals(expected.keys, valid.map { it.first }.toSet())
        for ((name, bytes) in valid) {
            assertContentEquals(bytes, expected.getValue(name).encode(), name)
            val frame = PhoneRelayFrame.decode(bytes)
            assertEquals(expected.getValue(name)::class, frame::class, name)
            assertContentEquals(bytes, frame.encode(), name)
        }
        val route = assertIs<PhoneRelayFrame.Route>(PhoneRelayFrame.decode(valid.single { it.first == "route-ready-access" }.second)).route
        assertEquals(address, route.address); assertEquals(PhoneRelayState.READY, route.state)
        assertEquals(listOf("CF-Access-Client-Id" to "synthetic.access", "CF-Access-Client-Secret" to "synthetic-secret"),
            route.headers.map { it.name to it.value })
    }
    @Test fun invalidFramesAddressesAndHeadersFail() {
        for ((name, bytes) in rows("invalid")) assertFails(name) { PhoneRelayFrame.decode(bytes) }
    }
    @Test fun noTextShowsAHeader() {
        val frame = route(PhoneRelayState.READY, address, "X-Secret" to "synthetic-secret")
        for (text in listOf("$frame", "${frame.route}", "${frame.route.headers}")) assertFalse("synthetic-secret" in text, text)
    }
}
