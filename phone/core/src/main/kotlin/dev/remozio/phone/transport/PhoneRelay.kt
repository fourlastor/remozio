package dev.remozio.phone.transport

import dev.remozio.protocol.PhoneRelayRoute
import java.io.IOException
import java.util.Base64

/**
 * What a phone needs to open a connection through the relay: the Mac's answer and the phone's own secret for that address.
 * The secret and the header values are passwords, so nothing here shows them.
 */
class PhoneRelayAccess(route: PhoneRelayRoute, secret: ByteArray) {
    internal val endpoint = endpoint(route.address)
    /** In the order of the request. [PhoneRelayRoute] refuses names of the connection and of the relay protocol. */
    internal val headers: List<Pair<String, String>>

    init {
        require(secret.size == SECRET_BYTES)
        val encoder = Base64.getUrlEncoder().withoutPadding()
        headers = listOf(
            "Remozio-Mac" to encoder.encodeToString(route.mac.copyBytes()),
            "Remozio-Phone" to encoder.encodeToString(route.phone.copyBytes()),
            "Remozio-Secret" to encoder.encodeToString(secret),
        ) + route.headers.map { it.name to it.value }
    }

    override fun toString() = "PhoneRelayAccess(redacted)"

    companion object {
        const val SECRET_BYTES = 32
        private fun endpoint(address: String): RelayEndpoint {
            val authority = address.removePrefix("https://")
            return RelayEndpoint(authority.substringBefore(':'), authority.substringAfter(':', "443").toInt(), "/v1/relay/phone")
        }
    }
}

/** The relay, or a service in front of it, refused the connection. No application data was sent. */
class PhoneRelayRefusal(val reason: Reason, val retryAfterSeconds: Long? = null) : IOException("Relay refused the connection: $reason") {
    enum class Reason {
        /** The Mac has no connection to the relay. It is asleep, off or without a network. */
        MAC_OFFLINE,
        /** The relay asked the Mac, and the Mac did not open its side in time. */
        MAC_DID_NOT_ANSWER,
        /** The relay does not know this phone, or the secret is wrong. */
        PHONE_NOT_ALLOWED,
        /** The budget of this phone or Mac is used. [retryAfterSeconds] says when it starts again. */
        DAILY_LIMIT,
        /** A service in front of the relay refused the headers, for example because the owner replaced the token. */
        HEADERS_REFUSED,
        /** Anything else. Another attempt can work. */
        UNAVAILABLE,
    }

    internal companion object {
        private val ERROR = Regex("""\s*\{\s*"error"\s*:\s*"([a-z_]{1,64})"\s*\}\s*""")

        /** [body] is null when the answer had none that this phone reads. Only the relay's own error format names a reason. */
        fun of(status: Int, body: String?, retryAfter: String?): PhoneRelayRefusal {
            val error = body?.let(ERROR::matchEntire)?.groupValues?.get(1)
            val reason = when (error) {
                "mac_offline" -> Reason.MAC_OFFLINE
                "mac_did_not_answer" -> Reason.MAC_DID_NOT_ANSWER
                "phone_not_allowed" -> Reason.PHONE_NOT_ALLOWED
                "daily_limit" -> Reason.DAILY_LIMIT
                null -> if (status in 300..399 || status == 401 || status == 403) Reason.HEADERS_REFUSED else Reason.UNAVAILABLE
                else -> Reason.UNAVAILABLE
            }
            val seconds = retryAfter?.takeIf { it.length in 1..9 && it.all { digit -> digit in '0'..'9' } }?.toLong()
            return PhoneRelayRefusal(reason, seconds?.coerceAtMost(86_400))
        }
    }
}

/** The confirmations of the relay protocol: each side says how much it read, so a slow side does not fill the relay's memory. */
internal object PhoneRelayConfirmation {
    const val MAXIMUM_UNCONFIRMED_BYTES = 1_048_576
    /** A side confirms at the latest after this. */
    const val INTERVAL_BYTES = 262_144
    private const val MAXIMUM_TEXT_BYTES = 128
    private val READ = Regex("""\s*\{\s*(?:"type"\s*:\s*"read"\s*,\s*"bytes"\s*:\s*([1-9][0-9]{0,8})|"bytes"\s*:\s*([1-9][0-9]{0,8})\s*,\s*"type"\s*:\s*"read")\s*\}\s*""")

    fun text(bytes: Int): ByteArray = """{"type":"read","bytes":$bytes}""".toByteArray(Charsets.US_ASCII)

    /** Null for any other text. The relay protocol allows no other text on this connection. */
    fun bytes(text: ByteArray): Int? {
        if (text.size > MAXIMUM_TEXT_BYTES) return null
        val match = READ.matchEntire(String(text, Charsets.US_ASCII)) ?: return null
        return match.groupValues.drop(1).first { it.isNotEmpty() }.toInt()
    }
}
