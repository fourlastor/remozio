package dev.remozio.phone.transport

import dev.remozio.phone.enrollment.EnrollmentPhase
import dev.remozio.phone.enrollment.StoredPhoneEnrollment
import dev.remozio.protocol.*
import java.io.IOException
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeout

/** Asks the Mac once for relay access, as `phone-relay.md` says. The Mac learns the phone only from the connection. */
class PhoneRelayChannel private constructor(
    private val channel: NegotiatedTLSChannel, private val timeoutMillis: Long, private val newID: () -> ByteArray,
) : AutoCloseable {
    private val used = AtomicBoolean(false)

    /** The answer is [PhoneRelayFrame.Route], [PhoneRelayFrame.Off] or [PhoneRelayFrame.Failure]. */
    suspend fun ask(secretHash: ByteArray): PhoneRelayFrame {
        try {
            check(used.compareAndSet(false, true))
            return withTimeout(timeoutMillis) {
                val request = PhoneRelayFrame.Allow(newID(), secretHash)
                channel.send(request.encode())
                val answer = PhoneRelayFrame.decode(channel.receive() ?: throw IOException("Missing relay answer"))
                require(answer.correlationID == request.correlationID && answer !is PhoneRelayFrame.Allow)
                answer
            }
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (_: Exception) { throw IOException("Relay access unavailable") }
        finally { close() }
    }
    override fun close() = channel.close()
    suspend fun closeAndJoin() = channel.closeAndJoin()
    override fun toString() = "PhoneRelayChannel(redacted)"

    companion object {
        fun bind(record: StoredPhoneEnrollment, channel: NegotiatedTLSChannel, timeoutMillis: Long = 5_000): PhoneRelayChannel =
            bind(record, channel, timeoutMillis) { ByteArray(16).also { SecureRandom().nextBytes(it) } }

        internal fun bind(record: StoredPhoneEnrollment, channel: NegotiatedTLSChannel, timeoutMillis: Long,
                          newID: () -> ByteArray): PhoneRelayChannel {
            try {
                require(record.phase == EnrollmentPhase.ACTIVE && timeoutMillis in 1..60_000)
                val e = record.enrollment
                val scope = ChannelScope(e.macID.copyBytes(), e.accountID.copyBytes(), e.phoneID.copyBytes(), e.epoch.copyBytes())
                val peer = channel.negotiated
                require(channel.purpose == EnrolledChannelPurpose.RELAY && channel.localRequests.isEmpty() && channel.localAuditVersions.isEmpty())
                require(channel.maximumPayloadBytes >= PhoneRelayFrame.MAXIMUM_BYTES)
                require(peer.peer.role == ChannelRole.MAC && peer.peer.scope == scope && peer.envelopeVersion == 1uL &&
                    peer.envelopeVersion >= (record.pairing?.minimumEnvelopeVersion ?: 1uL) && peer.peer.requests.isEmpty() && peer.peer.auditVersions.isEmpty())
                return PhoneRelayChannel(channel, timeoutMillis, newID)
            } catch (failure: Exception) { channel.close(); throw failure }
        }
    }
}
