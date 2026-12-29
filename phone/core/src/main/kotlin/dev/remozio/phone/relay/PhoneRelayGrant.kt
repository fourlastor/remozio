package dev.remozio.phone.relay

import dev.remozio.phone.transport.PhoneRelayAccess
import dev.remozio.phone.transport.PhoneRelayRefusal
import dev.remozio.protocol.*
import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The relay access of one pairing, and the rules for the phone in `phone-relay.md`. Each change returns a new value.
 * Save a value before its [secretHash] goes to the Mac: a lost answer must not cost the secret that the relay accepted.
 */
class PhoneRelayGrant private constructor(
    /** The Mac's last answer. */
    val route: PhoneRelayRoute?,
    private val secret: CborValue.Bytes,
    /** The relay at this address accepted [secret] once. */
    private val accepted: Boolean,
    /** Replaces [secret] when the relay accepts it. */
    private val next: CborValue.Bytes?,
) {
    init { require(listOfNotNull(secret, next).all { it.copyBytes().size == PhoneRelayAccess.SECRET_BYTES } && (route != null || !accepted && next == null)) }

    /** What the Mac gets. It belongs to the newest secret. */
    val secretHash: ByteArray get() = MessageDigest.getInstance("SHA-256").digest((next ?: secret).copyBytes())
    /** The relay accepted the newest secret, and the Mac said so in its last answer. */
    val ready: Boolean get() = accepted && next == null && route?.state == PhoneRelayState.READY
    /** The way to the relay. It can exist while [ready] is false, because an old secret works until the relay accepts the new one. */
    val access: PhoneRelayAccess? get() = route?.takeIf { accepted }?.let { PhoneRelayAccess(it, secret.copyBytes()) }

    /** [askedHash] is the hash in the question. If it differs from [secretHash] after this call, the phone must ask again. */
    fun answered(askedHash: ByteArray, answer: PhoneRelayRoute, newSecret: () -> ByteArray): PhoneRelayGrant = when {
        !askedHash.contentEquals(secretHash) -> this
        // The old relay saw the old secret.
        route != null && route.address != answer.address -> PhoneRelayGrant(answer.waiting(), CborValue.Bytes(newSecret()), false, null)
        answer.state == PhoneRelayState.READY -> PhoneRelayGrant(answer, next ?: secret, true, null)
        else -> PhoneRelayGrant(answer, secret, accepted, next)
    }

    /** After the relay refused [used]. The phone then asks the Mac again over the local network. A refusal of older access changes nothing. */
    fun refused(used: PhoneRelayAccess, reason: PhoneRelayRefusal.Reason, newSecret: () -> ByteArray): PhoneRelayGrant {
        val current = access
        if (route == null || current == null || current.endpoint != used.endpoint || current.headers != used.headers) return this
        return when (reason) {
            PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED ->
                PhoneRelayGrant(route.waiting(), secret, true, next ?: CborValue.Bytes(newSecret()))
            PhoneRelayRefusal.Reason.HEADERS_REFUSED -> PhoneRelayGrant(route.waiting(), secret, true, next)
            else -> this
        }
    }

    private fun PhoneRelayRoute.waiting() = PhoneRelayRoute(address, mac.copyBytes(), phone.copyBytes(), headers, PhoneRelayState.WAITING)
    internal fun encode(): ByteArray = DeterministicCbor.encode(CborValue.ArrayValue(listOf(CborValue.Unsigned(VERSION),
        route?.let { CborValue.Bytes(PhoneRelayFrame.Route(ByteArray(16), it).encode()) } ?: CborValue.Null,
        secret, CborValue.Unsigned(if (accepted) 1u else 0u), next ?: CborValue.Null)), LIMITS)
    override fun toString() = "PhoneRelayGrant(redacted)"

    companion object {
        internal const val MAXIMUM_BYTES = PhoneRelayFrame.MAXIMUM_BYTES + 128
        private const val VERSION = 1uL
        private val LIMITS = CborLimits(MAXIMUM_BYTES, 3, 16)
        fun create(secret: ByteArray) = PhoneRelayGrant(null, CborValue.Bytes(secret), false, null)
        internal fun decode(bytes: ByteArray): PhoneRelayGrant {
            val fields = (DeterministicCbor.decode(bytes, LIMITS) as CborValue.ArrayValue).values
            require(fields.size == 5 && fields[0] == CborValue.Unsigned(VERSION))
            fun bytes(value: CborValue) = if (value == CborValue.Null) null else value as CborValue.Bytes
            val accepted = (fields[3] as CborValue.Unsigned).value.also { require(it <= 1u) } == 1uL
            return PhoneRelayGrant(bytes(fields[1])?.let { (PhoneRelayFrame.decode(it.copyBytes()) as PhoneRelayFrame.Route).route },
                fields[2] as CborValue.Bytes, accepted, bytes(fields[4]))
        }
    }
}

/** AES-256-GCM for one file for each pairing. The record ID is authenticated, so no file can take the place of another one. */
class PhoneRelayGrantCipher(private val key: SecretKey) {
    fun seal(recordID: CborValue.Bytes, grant: PhoneRelayGrant): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        check(cipher.iv.size == NONCE_BYTES)
        cipher.updateAAD(associatedData(recordID))
        return cipher.iv + cipher.doFinal(grant.encode())
    }

    /** Null when the file is damaged. A key that does not work now throws instead, because the file can still be good. */
    fun open(recordID: CborValue.Bytes, bytes: ByteArray): PhoneRelayGrant? {
        if (bytes.size !in NONCE_BYTES + TAG_BYTES..MAXIMUM_BYTES) return null
        val plaintext = try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, bytes.copyOf(NONCE_BYTES)))
            cipher.updateAAD(associatedData(recordID))
            cipher.doFinal(bytes, NONCE_BYTES, bytes.size - NONCE_BYTES)
        } catch (_: AEADBadTagException) { return null }
        catch (_: GeneralSecurityException) { throw IllegalStateException("Relay access key unavailable") }
        return try { PhoneRelayGrant.decode(plaintext) } catch (_: RuntimeException) { null }
    }

    private fun associatedData(recordID: CborValue.Bytes) = "dev.remozio.phone.relay-access/v1".toByteArray() + recordID.copyBytes()

    companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val NONCE_BYTES = 12
        private const val TAG_BYTES = 16
        const val MAXIMUM_BYTES = PhoneRelayGrant.MAXIMUM_BYTES + NONCE_BYTES + TAG_BYTES
    }
}
