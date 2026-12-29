package dev.remozio.phone.transport

import dev.remozio.protocol.ChannelRequestCapability
import dev.remozio.protocol.ChannelScope
import dev.remozio.protocol.PairingReceiptFrame
import dev.remozio.protocol.PendingRequestSnapshotFrame
import dev.remozio.protocol.PhonePushRegistrationFrame
import dev.remozio.protocol.PhoneAuditFrame
import dev.remozio.protocol.PhoneRoutingFrame
import dev.remozio.protocol.PhonePushRecoveryFrame
import dev.remozio.protocol.PhoneRelayFrame
import java.io.IOException
import javax.net.ssl.KeyManager
import kotlin.time.TimeSource
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

enum class EnrolledChannelPurpose(val applicationProtocol: String) {
    APPROVALS("remozio/1"), PAIRING_RECEIPT(PairingReceiptFrame.APPLICATION_PROTOCOL),
    PENDING_SNAPSHOT(PendingRequestSnapshotFrame.APPLICATION_PROTOCOL),
    PUSH_REGISTRATION(PhonePushRegistrationFrame.APPLICATION_PROTOCOL),
    PUSH_RECOVERY(PhonePushRecoveryFrame.APPLICATION_PROTOCOL),
    ROUTING(PhoneRoutingFrame.APPLICATION_PROTOCOL),
    UPDATE_SCHEDULING(dev.remozio.protocol.PhoneUpdateSchedulingFrame.APPLICATION_PROTOCOL),
    UPDATE_SCHEDULING_V2(dev.remozio.protocol.PhoneUpdateSchedulingFrameV2.APPLICATION_PROTOCOL),
    UPDATE_PROGRESS(dev.remozio.protocol.PhoneUpdateProgressFrame.APPLICATION_PROTOCOL),
    AUDIT(PhoneAuditFrame.APPLICATION_PROTOCOL),
    RELAY(PhoneRelayFrame.APPLICATION_PROTOCOL),
}

/** Supplies ciphertext only. All routes use the same enrolled identity and peer pin. */
fun interface ApprovalCarrierRoute {
    suspend fun open(parent: CoroutineScope): EncryptedRecordTransport
}

/** How far an attempt came. [AUTHENTICATION] covers pinned TLS and the protocol negotiation. */
enum class ChannelConnectStage { DISCOVERY, CONNECTION, AUTHENTICATION }

/** One failed or cancelled route, for diagnostics. It holds type names only, because an error message can contain an address. */
class ChannelConnectFailure internal constructor(
    val purpose: EnrolledChannelPurpose, val relay: Boolean, val stage: ChannelConnectStage, val elapsedMillis: Long, val error: String,
) {
    override fun toString() =
        "${purpose.name} ${if (relay) "relay" else "direct"} route failed at ${stage.name} after $elapsedMillis ms: $error"
}

/** The type names of a failure and its causes, without any message. */
fun failureTypes(failure: Throwable): String =
    generateSequence(failure) { it.cause }.take(4).joinToString(" < ") { it.javaClass.simpleName.ifEmpty { "Anonymous" } }

/** Selects a route only after pinned TLS and protocol negotiation succeed. Never retries an application message. */
class ApprovalChannelConnector(
    localKeys: Array<KeyManager>, peerPublicKey: ByteArray,
    private val scope: ChannelScope,
    requests: List<ChannelRequestCapability>, auditVersions: Set<ULong>,
    private val maximumPayloadBytes: Int, private val trustedMinimum: ULong = 1u,
    private val purpose: EnrolledChannelPurpose = EnrolledChannelPurpose.APPROVALS,
    private val onRouteFailure: (ChannelConnectFailure) -> Unit = {},
) {
    private val keys = localKeys.copyOf()
    private val pin = peerPublicKey.copyOf()
    private val requests = requests.toList()
    private val auditVersions = auditVersions.toSet()

    /**
     * [relayFirst] skips the wait for a Mac that is probably not on this network. The direct routes follow when the relay fails.
     * [onConnected] tells whether the working channel uses the relay.
     */
    suspend fun connect(parent: CoroutineScope, direct: Flow<ApprovalCarrierRoute>, relay: ApprovalCarrierRoute?,
                        directTimeoutMillis: Long = 3_000, relayFirst: Boolean = false,
                        onConnected: (relayed: Boolean) -> Unit = {}): NegotiatedTLSChannel {
        var relayed = false
        var stage = ChannelConnectStage.DISCOVERY
        var started = TimeSource.Monotonic.markNow()
        fun report(error: String) {
            onRouteFailure(ChannelConnectFailure(purpose, relayed, stage, started.elapsedNow().inWholeMilliseconds, error))
            stage = ChannelConnectStage.DISCOVERY
            started = TimeSource.Monotonic.markNow()
        }
        try {
            val open: suspend (ApprovalCarrierRoute) -> NegotiatedTLSChannel = { route ->
                relayed = route === relay
                started = TimeSource.Monotonic.markNow()
                try { open(parent, route) { stage = it } }
                catch (failure: Exception) {
                    // An inner timeout is also a CancellationException, but it is a failure of this route.
                    if (failure is CancellationException) currentCoroutineContext().ensureActive()
                    report(failureTypes(failure))
                    throw failure
                }
            }
            val channel = if (relayFirst && relay != null) relayFirst(relay, direct, directTimeoutMillis, open, { it.close() }, { relayed = false; report(it) })
                else directFirst(direct, relay, directTimeoutMillis, open, { it.close() }, ::report)
            onConnected(relayed)
            return channel
        } catch (cancelled: CancellationException) {
            if (!currentCoroutineContext().isActive) report("Cancelled")
            throw cancelled
        }
    }

    private suspend fun open(parent: CoroutineScope, route: ApprovalCarrierRoute, reached: (ChannelConnectStage) -> Unit): NegotiatedTLSChannel {
        var carrier: EncryptedRecordTransport? = null
        var engine: PinnedTLSClient? = null
        var session: TLSRecordSession? = null
        var channel: NegotiatedTLSChannel? = null
        try {
            reached(ChannelConnectStage.CONNECTION)
            carrier = route.open(parent)
            currentCoroutineContext().ensureActive()
            reached(ChannelConnectStage.AUTHENTICATION)
            engine = PinnedTLSClient(keys, pin, purpose.applicationProtocol, 1_048_576)
            session = TLSRecordSession(parent, engine, carrier)
            channel = NegotiatedTLSChannel.connect(session, scope, requests, auditVersions, maximumPayloadBytes, trustedMinimum, purpose = purpose)
            currentCoroutineContext().ensureActive()
            return channel
        } catch (failure: Throwable) {
            // Abort I/O now. The parent still owns workers that finish provider calls and release their engine later.
            when {
                channel != null -> channel.close()
                session != null -> session.close()
                else -> { engine?.close(); carrier?.close() }
            }
            throw failure
        }
    }
}

/** When every route fails, the failure of the relay is the one that explains more. */
internal suspend fun <R, T : Any> relayFirst(relay: R, direct: Flow<R>, timeoutMillis: Long, open: suspend (R) -> T,
                                             release: suspend (T) -> Unit, onNoDirectRoute: (String) -> Unit = {}): T {
    val refusal = try { return open(relay) }
    catch (failure: Exception) {
        // A timeout inside the route is a failure of the route.
        if (failure is CancellationException) currentCoroutineContext().ensureActive()
        failure as? IOException ?: IOException("Relay route failed", failure)
    }
    return try { directFirst(direct, null, timeoutMillis, open, release, onNoDirectRoute) }
    catch (_: IOException) { throw refusal }
}

/** The opener releases failed attempts. The selector owns a successful result until it returns it. */
internal suspend fun <R, T : Any> directFirst(direct: Flow<R>, relay: R?, timeoutMillis: Long,
                                       open: suspend (R) -> T, release: suspend (T) -> Unit,
                                       onNoDirectRoute: (String) -> Unit = {}): T {
    require(timeoutMillis in 1..10_000)
    var selected: T? = null
    var transferred = false
    var tried = false
    var noRoute: String? = "Timeout"
    try {
        val result = withTimeoutOrNull(timeoutMillis) {
            try {
                direct.take(8).mapNotNull { route ->
                    tried = true
                    try { open(route).also { selected = it } }
                    catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) { null }
                }.firstOrNull().also { noRoute = if (tried) null else "NoRoute" }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) { noRoute = failureTypes(failure); null }
        }
        currentCoroutineContext().ensureActive()
        if (result != null) { transferred = true; return result }
        noRoute?.let(onNoDirectRoute)
    } finally {
        if (!transferred) selected?.let { withContext(NonCancellable) { release(it) } }
    }
    currentCoroutineContext().ensureActive()
    val route = relay ?: throw IOException("No authenticated route available")
    return open(route)
}
