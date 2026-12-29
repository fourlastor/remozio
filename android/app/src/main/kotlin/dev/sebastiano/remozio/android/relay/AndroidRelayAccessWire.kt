package dev.sebastiano.remozio.android.relay

import android.content.Context
import dev.sebastiano.remozio.android.transport.AndroidTransportIdentities
import dev.sebastiano.remozio.android.transport.AndroidTransportIdentity
import dev.sebastiano.remozio.android.transport.LocalNetworkSettings
import dev.sebastiano.remozio.android.transport.androidDirectRoutes
import dev.sebastiano.remozio.android.transport.logRouteFailure
import dev.remozio.phone.enrollment.EnrollmentPhase
import dev.remozio.phone.enrollment.StoredPhoneEnrollment
import dev.remozio.phone.transport.*
import dev.remozio.protocol.*
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

/** Asks the Mac once, always over the local network. The relay must not decide about its own access. */
internal suspend fun androidRelayAccessAnswer(context: Context, record: StoredPhoneEnrollment, secretHash: ByteArray,
                                              timeoutMillis: Long): PhoneRelayFrame = coroutineScope {
    require(record.phase == EnrollmentPhase.ACTIVE)
    val e = record.enrollment
    var identity: AndroidTransportIdentity? = null
    var channel: NegotiatedTLSChannel? = null
    try {
        identity = AndroidTransportIdentities.load(context, e.transportKey)
        val connector = ApprovalChannelConnector(arrayOf(identity.keyManager), e.transportPublicKey.copyBytes(),
            ChannelScope(e.macID.copyBytes(), e.accountID.copyBytes(), e.phoneID.copyBytes(), e.epoch.copyBytes()),
            emptyList(), emptySet(), PhoneRelayFrame.MAXIMUM_BYTES,
            trustedMinimum = record.pairing?.minimumEnvelopeVersion ?: 1u, purpose = EnrolledChannelPurpose.RELAY,
            onRouteFailure = ::logRouteFailure)
        channel = connector.connect(this, androidDirectRoutes(context, e.macID.copyBytes()), relay = null,
            directTimeoutMillis = LocalNetworkSettings(context).timeoutSeconds() * 1000L)
        PhoneRelayChannel.bind(record, channel, timeoutMillis).ask(secretHash)
    } finally {
        withContext(NonCancellable) { try { channel?.closeAndJoin() } finally { identity?.close() } }
    }
}
