package dev.remozio.protocol

/**
 * A header that a request to the relay needs, for example for a service in front of the relay.
 * The value is a password: [toString] never shows it.
 */
class PhoneRelayHeader(val name: String, val value: String) {
    init {
        val lowercase = name.lowercase()
        require(name.length in 1..MAXIMUM_NAME_BYTES && name.all { it in '0'..'9' || it in 'A'..'Z' || it in 'a'..'z' || it == '-' })
        require(lowercase !in RESERVED_NAMES && RESERVED_PREFIXES.none(lowercase::startsWith))
        // Visible ASCII, with spaces only inside, so a value can never end or add a header line.
        require(value.length in 1..MAXIMUM_VALUE_BYTES && value.all { it in ' '..'~' } && value.first() != ' ' && value.last() != ' ')
    }
    override fun toString() = "PhoneRelayHeader(redacted)"
    companion object {
        const val MAXIMUM_NAME_BYTES = 64
        const val MAXIMUM_VALUE_BYTES = 1024
        /** These belong to the connection itself or to the relay protocol, so no message may set them. */
        private val RESERVED_NAMES = setOf("host", "connection", "upgrade", "content-length", "transfer-encoding")
        private val RESERVED_PREFIXES = listOf("sec-websocket-", "remozio-")
    }
}

enum class PhoneRelayState(val tag: ULong) {
    /** The relay does not accept the phone's secret yet. */
    WAITING(0u),
    /** The relay accepted the secret with the hash in the request. */
    READY(1u),
    /** The relay has no place for another phone of this Mac. */
    FULL(2u),
}

/** What a phone needs to reach its Mac through the relay. The headers go only to this address. */
class PhoneRelayRoute(
    /** `https://`, a lowercase host name, and the port only when it is not 443. */
    val address: String,
    mac: ByteArray, phone: ByteArray, headers: List<PhoneRelayHeader>, val state: PhoneRelayState,
) {
    /** SHA-256 of the Mac's relay key. */
    val mac = CborValue.Bytes(mac)
    /** The relay's name for this phone and enrollment. */
    val phone = CborValue.Bytes(phone)
    val headers = headers.toList()
    init {
        require(isAddress(address) && mac.size == 32 && phone.size == 32 && headers.size <= MAXIMUM_HEADERS)
        require(headers.distinctBy { it.name.lowercase() }.size == headers.size)
    }
    override fun toString() = "PhoneRelayRoute(redacted)"
    internal fun value() = CborValue.ArrayValue(listOf(CborValue.Text(address), mac, phone,
        CborValue.ArrayValue(headers.map { CborValue.ArrayValue(listOf(CborValue.Text(it.name), CborValue.Text(it.value))) }),
        CborValue.Unsigned(state.tag)))
    companion object {
        const val MAXIMUM_HEADERS = 4
        private const val SCHEME = "https://"
        private val LABEL = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
        private fun isAddress(address: String): Boolean {
            if (address.length > 264 || !address.startsWith(SCHEME)) return false
            val parts = address.removePrefix(SCHEME).split(":", limit = 2)
            val labels = parts[0].split(".")
            if (labels.size < 2 || !labels.all(LABEL::matches)) return false
            val text = parts.getOrNull(1) ?: return true
            val port = text.toIntOrNull() ?: return false
            return port in 1..65535 && port != 443 && port.toString() == text
        }
        internal fun decode(value: CborValue): PhoneRelayRoute {
            val fields = (value as CborValue.ArrayValue).values; require(fields.size == 5)
            return PhoneRelayRoute((fields[0] as CborValue.Text).value, (fields[1] as CborValue.Bytes).copyBytes(),
                (fields[2] as CborValue.Bytes).copyBytes(), (fields[3] as CborValue.ArrayValue).values.map {
                    val pair = (it as CborValue.ArrayValue).values; require(pair.size == 2)
                    PhoneRelayHeader((pair[0] as CborValue.Text).value, (pair[1] as CborValue.Text).value)
                }, PhoneRelayState.entries.single { CborValue.Unsigned(it.tag) == fields[4] })
        }
    }
}

enum class PhoneRelayFailure(val tag: ULong) { UNAVAILABLE(0u), INCOMPATIBLE(1u) }

/**
 * Only the dedicated mutually authenticated enrolled channel may carry these frames.
 * The phone keeps its secret. The Mac gets only the SHA-256 of it.
 */
sealed class PhoneRelayFrame(correlationID: ByteArray) {
    val correlationID = CborValue.Bytes(correlationID)
    init { require(correlationID.size == 16) }
    class Allow(correlationID: ByteArray, secretHash: ByteArray) : PhoneRelayFrame(correlationID) {
        val secretHash = CborValue.Bytes(secretHash)
        init { require(secretHash.size == 32) }
    }
    class Route(correlationID: ByteArray, val route: PhoneRelayRoute) : PhoneRelayFrame(correlationID)
    /** The Mac has no relay that phones can use. */
    class Off(correlationID: ByteArray) : PhoneRelayFrame(correlationID)
    class Failure(correlationID: ByteArray, val failure: PhoneRelayFailure) : PhoneRelayFrame(correlationID)

    fun encode(): ByteArray {
        val (kind, payload) = when (this) {
            is Allow -> 0uL to secretHash
            is Route -> 1uL to route.value()
            is Off -> 2uL to CborValue.Null
            is Failure -> 3uL to CborValue.Unsigned(failure.tag)
        }
        return DeterministicCbor.encode(CborValue.Fields(mapOf(0uL to CborValue.Text(DOMAIN), 1uL to CborValue.Unsigned(1u),
            2uL to CborValue.Unsigned(kind), 3uL to correlationID, 4uL to payload)), LIMITS)
    }
    override fun toString() = "PhoneRelayFrame(redacted)"
    companion object {
        const val APPLICATION_PROTOCOL = "remozio-relay/1"
        const val MAXIMUM_BYTES = 8192
        private const val DOMAIN = "dev.remozio.phone.relay"
        private val LIMITS = CborLimits(MAXIMUM_BYTES, 5, 64)
        fun decode(bytes: ByteArray): PhoneRelayFrame {
            require(bytes.size <= MAXIMUM_BYTES)
            val fields = (DeterministicCbor.decode(bytes, LIMITS) as CborValue.Fields).values
            require(fields.keys == (0uL..4uL).toSet() && fields[0u] == CborValue.Text(DOMAIN) && fields[1u] == CborValue.Unsigned(1u))
            val id = (fields[3u] as CborValue.Bytes).copyBytes(); val payload = fields.getValue(4u)
            val frame = when ((fields[2u] as CborValue.Unsigned).value) {
                0uL -> Allow(id, (payload as CborValue.Bytes).copyBytes())
                1uL -> Route(id, PhoneRelayRoute.decode(payload))
                2uL -> { require(payload == CborValue.Null); Off(id) }
                3uL -> Failure(id, PhoneRelayFailure.entries.single { CborValue.Unsigned(it.tag) == payload })
                else -> throw IllegalArgumentException("Unsupported relay frame")
            }
            require(frame.encode().contentEquals(bytes)); return frame
        }
    }
}
