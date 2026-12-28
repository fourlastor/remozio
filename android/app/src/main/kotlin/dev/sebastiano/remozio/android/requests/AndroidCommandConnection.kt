package dev.sebastiano.remozio.android.requests

import android.content.Context
import android.util.Log
import androidx.annotation.WorkerThread
import dev.remozio.phone.enrollment.EnrollmentPhase
import dev.sebastiano.remozio.android.decisions.AndroidDecisionIdentities
import dev.sebastiano.remozio.android.transport.AndroidTransportIdentities
import dev.sebastiano.remozio.android.transport.LocalNetworkSettings
import dev.sebastiano.remozio.android.transport.androidDirectRoutes
import dev.sebastiano.remozio.android.transport.logRouteFailure
import dev.sebastiano.remozio.android.transport.AndroidTransportIdentity
import dev.remozio.phone.enrollment.StoredPhoneEnrollment
import dev.remozio.phone.requests.CommandMemoryBudget
import dev.remozio.phone.requests.CommandRequestEnrollment
import dev.remozio.phone.requests.CommandSnapshotReceiver
import dev.remozio.phone.requests.CommandRequestReceiver
import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.CommandStatusQuery
import dev.remozio.phone.requests.RequestLimits
import dev.remozio.phone.transport.*
import dev.remozio.protocol.ApprovalMessage
import dev.remozio.protocol.ChannelRequestCapability
import dev.remozio.protocol.ChannelScope
import dev.remozio.protocol.DecisionRefusalFrame
import dev.remozio.protocol.PendingRequestSnapshotFrame
import dev.remozio.protocol.PhoneRepairNoticeFrame
import dev.remozio.protocol.RequestDeliveryResult
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import java.util.concurrent.atomic.AtomicBoolean

/** Direct-first routing uses the same enrolled TLS pin and protocol scope on every path. */
@WorkerThread
internal fun androidCommandConnection(context: Context, record: StoredPhoneEnrollment, limits: RequestLimits, memoryBudget: CommandMemoryBudget? = null,
                                      onDecision: (CommandRequestSession) -> Unit = {},
                                      isDenied: (CommandRequestSession) -> Boolean = { false }): CommandConnection {
    require(record.phase == EnrollmentPhase.ACTIVE)
    val retired = AndroidRetiredCommandRequests.open(context, record.enrollment)
    try {
        suspend fun openWire(scope: CoroutineScope, enrollment: CommandRequestEnrollment, snapshot: Boolean): CommandConnectionWire {
            val e = record.enrollment
            var identity: AndroidTransportIdentity? = null
            var channel: NegotiatedTLSChannel? = null
            try {
                identity = AndroidTransportIdentities.load(context, e.transportKey)
                val maximumPayloadBytes = if (snapshot) CommandSnapshotReceiver.requiredChannelPayloadBytes(limits)
                    else maxOf(limits.body.maxBytes, limits.status.maxBytes) + ApprovalMessage.OVERHEAD_BYTES
                val capabilities = if (snapshot) commandInspectionCapabilities() else liveCommandCapabilities(maximumPayloadBytes)
                val connector = ApprovalChannelConnector(arrayOf(identity.keyManager), e.transportPublicKey.copyBytes(),
                    ChannelScope(e.macID.copyBytes(), e.accountID.copyBytes(), e.phoneID.copyBytes(), e.epoch.copyBytes()),
                    capabilities, emptySet(), maximumPayloadBytes,
                    trustedMinimum = record.pairing?.minimumEnvelopeVersion ?: 1u,
                    purpose = if (snapshot) EnrolledChannelPurpose.PENDING_SNAPSHOT else EnrolledChannelPurpose.APPROVALS,
                    onRouteFailure = ::logRouteFailure)
                val relay = e.relayCredential?.let { credential -> ApprovalCarrierRoute { parent -> RelayConnector().connect(parent, credential) } }
                channel = connector.connect(scope, androidDirectRoutes(context, e.macID.copyBytes()), relay,
                    directTimeoutMillis = LocalNetworkSettings(context).timeoutSeconds() * 1000L)
                return if (snapshot) NativeSnapshotWire(CommandSnapshotReceiver.bind(enrollment, channel,
                    e.phoneID.copyBytes(), e.epoch.copyBytes(), PendingRequestSnapshotFrame.MAXIMUM_FRAMES,
                    PendingRequestSnapshotFrame.MAXIMUM_SNAPSHOT_BYTES, RequestElapsedClock::now), identity)
                else NativeCommandWire(CommandRequestReceiver.bind(enrollment, channel,
                    e.phoneID.copyBytes(), e.epoch.copyBytes(), clock = RequestElapsedClock::now), identity)
            } catch (failure: Throwable) {
                channel?.close()
                identity?.close()
                throw failure
            }
        }
        return CommandConnection(record, limits, open = { scope, enrollment -> openWire(scope, enrollment, false) },
            clock = RequestElapsedClock::now, retired = retired, memoryBudget = memoryBudget,
            openSnapshot = { scope, enrollment -> openWire(scope, enrollment, true) },
            signRepairNotice = { reason -> AndroidDecisionIdentities.load(record).use { it.phoneRepairNotice(reason) } },
            onDecision = onDecision, isDenied = isDenied,
            onFailure = { wasOpen, failure ->
                Log.w("RemozioRequests", "Mac connection ${if (wasOpen) "ended" else "not opened"}: ${failureTypes(failure)}")
            })
    } catch (failure: Throwable) { retired.close(); throw failure }
}

internal fun liveCommandCapabilities(maximumPayloadBytes: Int): List<ChannelRequestCapability> {
    val features = buildSet {
        if (maximumPayloadBytes >= RequestDeliveryResult.MAXIMUM_BYTES) add(RequestDeliveryResult.CAPABILITY)
        if (maximumPayloadBytes >= DecisionRefusalFrame.MAXIMUM_BYTES) add(DecisionRefusalFrame.CAPABILITY)
        if (maximumPayloadBytes >= PhoneRepairNoticeFrame.MAXIMUM_BYTES) add(PhoneRepairNoticeFrame.CAPABILITY)
    }
    return commandInspectionCapabilities().map {
        ChannelRequestCapability(it.kind, it.wireVersion, it.schemaVersion, it.features + features)
    }
}

private class NativeCommandWire(
    private val receiver: CommandRequestReceiver,
    private val identity: AndroidTransportIdentity,
) : CommandConnectionWire {
    private val closed = AtomicBoolean(false)
    override suspend fun receive() = receiver.run()
    override suspend fun send(bytes: ByteArray) = receiver.sendDecision(bytes)
    override suspend fun sendWithRefusal(bytes: ByteArray, onRefusal: (DecisionRefusalFrame.Reason) -> Unit) =
        receiver.sendDecision(bytes, onRefusal)
    override suspend fun queryStatus(query: CommandStatusQuery) = receiver.queryStatus(query)
    override val supportsPhoneRepairNotices get() = receiver.supportsPhoneRepairNotices
    override suspend fun sendPhoneRepairNotice(notice: PhoneRepairNoticeFrame) = receiver.sendPhoneRepairNotice(notice)
    override fun close() {
        if (closed.compareAndSet(false, true)) {
            try { receiver.close() } finally { identity.close() }
        }
    }
}

/** Read-only snapshot transport. The connection owner never publishes it for decisions. */
private class NativeSnapshotWire(
    private val receiver: CommandSnapshotReceiver,
    private val identity: AndroidTransportIdentity,
) : CommandConnectionWire {
    private val closed = AtomicBoolean(false)
    override suspend fun receive() = receiver.run()
    override suspend fun send(bytes: ByteArray): Unit = throw IOException("Snapshot is read-only")
    override fun close() {
        if (closed.compareAndSet(false, true)) {
            try { receiver.close() } finally { identity.close() }
        }
    }
}
