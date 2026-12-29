package dev.remozio.phone.transport

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale

/** Bounded HTTP/1.1 upgrade only. No redirects, extensions, cookies, or general HTTP API. It reads a body only to name a refusal. */
internal object WebSocketUpgrade {
    const val PROTOCOL = "remozio.ciphertext.v1"
    private const val MAX_HEADERS = 16_384
    private const val MAX_REFUSAL_BYTES = 1_024
    private const val GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private val random = SecureRandom()

    fun exchange(input: InputStream, output: OutputStream, endpoint: RelayEndpoint, credential: RelayAccessCredential) {
        require(credential.endpoint == endpoint)
        exchange(input, output, endpoint, listOf("CF-Access-Client-Id" to credential.clientId, "CF-Access-Client-Secret" to credential.clientSecret))
    }

    /** The caller owns the headers. Their types refuse line breaks and names that belong to the connection. */
    fun exchange(input: InputStream, output: OutputStream, endpoint: RelayEndpoint, headers: List<Pair<String, String>>) {
        val nonce = ByteArray(16).also(random::nextBytes)
        val key = Base64.getEncoder().encodeToString(nonce)
        val request = buildString {
            append("GET ${endpoint.path} HTTP/1.1\r\nHost: ${endpoint.authority}\r\n")
            append("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n")
            append("Sec-WebSocket-Key: $key\r\nSec-WebSocket-Protocol: $PROTOCOL\r\n")
            for ((name, value) in headers) append("$name: $value\r\n")
            append("\r\n")
        }.toByteArray(Charsets.US_ASCII)
        try { output.write(request); output.flush() } finally { request.fill(0) }
        validate(input, key)
    }

    internal fun validate(input: InputStream, key: String) {
        var remaining = MAX_HEADERS
        fun read(): Int {
            if (remaining-- <= 0) throw rejected()
            return input.read().also { if (it < 0) throw rejected() }
        }
        fun line(): String {
            val result = StringBuilder()
            while (true) {
                val next = read()
                if (next == 13) { if (read() != 10) throw rejected(); return result.toString() }
                if ((next !in 0x20..0x7e && next != 9) || result.length >= 4_096) throw rejected()
                result.append(next.toChar())
            }
        }
        fun headers(): Map<String, List<String>> {
            val headers = mutableMapOf<String, MutableList<String>>()
            var count = 0
            while (true) {
                val header = line()
                if (header.isEmpty()) return headers
                if (++count > 64 || header.first() == ' ' || header.first() == '\t') throw rejected()
                val colon = header.indexOf(':')
                if (colon < 1) throw rejected()
                val name = header.substring(0, colon)
                if (!Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+").matches(name)) throw rejected()
                headers.getOrPut(name.lowercase(Locale.ROOT)) { mutableListOf() }.add(header.substring(colon + 1).trim(' ', '\t'))
            }
        }
        val status = Regex("HTTP/1\\.1 ([1-5][0-9]{2})(?: [ -~]*)?").matchEntire(line())?.groupValues?.get(1)?.toInt() ?: throw rejected()
        if (status != 101) {
            // A page of a service in front of the relay can have any headers. An answer that this parser refuses is not the relay's.
            val answer = try { headers() } catch (_: IOException) { throw PhoneRelayRefusal.of(status, null, null) }
            throw PhoneRelayRefusal.of(status, refusalBody(input, answer), answer["retry-after"]?.singleOrNull())
        }
        val headers = headers()
        fun single(name: String): String = headers[name]?.singleOrNull() ?: throw rejected()
        if (!single("upgrade").equals("websocket", ignoreCase = true)) throw rejected()
        val connections = headers["connection"] ?: throw rejected()
        if (connections.flatMap { it.split(',') }.none { it.trim().equals("upgrade", ignoreCase = true) }) throw rejected()
        val expected = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + GUID).toByteArray(Charsets.US_ASCII)))
        if (!MessageDigest.isEqual(single("sec-websocket-accept").toByteArray(Charsets.US_ASCII), expected.toByteArray(Charsets.US_ASCII))) throw rejected()
        if (single("sec-websocket-protocol") != PROTOCOL) throw rejected()
        if (headers.containsKey("sec-websocket-extensions") || headers.containsKey("transfer-encoding")) throw rejected()
        headers["content-length"]?.let { if (it.size != 1 || it.single() != "0") throw rejected() }
    }

    /** The body of a short answer, or null when it is longer, incomplete or ambiguous. */
    private fun refusalBody(input: InputStream, headers: Map<String, List<String>>): String? = try {
        val length = headers["content-length"]
        val encoding = headers["transfer-encoding"]
        val body = when {
            encoding == null && length != null -> length.singleOrNull()?.toIntOrNull()?.takeIf { it in 0..MAX_REFUSAL_BYTES }?.let { exactly(input, it) }
            length == null && encoding?.singleOrNull()?.equals("chunked", ignoreCase = true) == true -> chunks(input)
            else -> null
        }
        body?.toString(Charsets.UTF_8)
    } catch (_: IOException) { null }

    private fun exactly(input: InputStream, count: Int): ByteArray = input.readNBytes(count).also { if (it.size != count) throw rejected() }

    private fun chunks(input: InputStream): ByteArray? {
        val body = ByteArrayOutputStream()
        while (true) {
            val size = StringBuilder()
            while (true) {
                val next = exactly(input, 1)[0].toInt().toChar()
                if (next == '\r') { if (exactly(input, 1)[0] != '\n'.code.toByte()) return null; break }
                if (size.length >= 8 || Character.digit(next, 16) < 0) return null
                size.append(next)
            }
            val count = size.toString().toIntOrNull(16) ?: return null
            if (count == 0) return body.toByteArray()
            if (body.size() + count > MAX_REFUSAL_BYTES) return null
            body.write(exactly(input, count))
            if (!exactly(input, 2).contentEquals(byteArrayOf(13, 10))) return null
        }
    }

    private fun rejected() = IOException("Relay upgrade rejected")
}
