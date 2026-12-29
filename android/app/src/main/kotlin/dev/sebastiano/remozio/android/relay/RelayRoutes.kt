package dev.sebastiano.remozio.android.relay

import android.content.Context
import dev.remozio.phone.relay.PhoneRelayGrant
import dev.remozio.phone.transport.*
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.routing.ROUTING_REFRESH_MILLIS
import dev.sebastiano.remozio.android.transport.PhoneNetworks
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Semaphore

/** Why the phone does not reach a Mac, when it knows more than that. */
internal sealed interface MacProblem {
    /** The relay works, and the Mac is not connected to it or does not answer. */
    data object Asleep : MacProblem
    data object PhoneOffline : MacProblem
    /** The Mac never gave this phone a relay, and the phone is on no network that the Mac can share. */
    data object NoRelay : MacProblem
    /** The relay does not accept this phone, or not yet. Only the Mac can change that, on its own network. */
    data object NoAccess : MacProblem
    /** The relay's limit for today is used up. [until] is a wall-clock time. */
    data class DailyLimit(val until: Long) : MacProblem
}

/** The relay units that this phone spent today to read the state of a Mac. */
internal interface RelayReads {
    fun spent(recordID: CborValue.Bytes, day: Long): Long
    fun add(recordID: CborValue.Bytes, day: Long, units: Long)
}

/** How one connection attempt goes. [connected] reports the route that worked. */
internal class RoutePlan(val relay: ApprovalCarrierRoute?, val relayFirst: Boolean, val directTimeoutMillis: Long, val connected: (relayed: Boolean) -> Unit)

/** The one place that decides between the local network and the relay, for each Mac separately. It never sends a message. */
internal class RelayRoutes(
    private val grant: suspend (CborValue.Bytes) -> PhoneRelayGrant?,
    private val refused: suspend (CborValue.Bytes, PhoneRelayAccess, PhoneRelayRefusal.Reason) -> Unit,
    private val networks: () -> PhoneNetworks,
    private val directTimeoutMillis: () -> Long,
    private val open: suspend (CoroutineScope, PhoneRelayAccess) -> EncryptedRecordTransport,
    private val reads: RelayReads,
    private val clock: () -> Long,
    private val wallClock: () -> Long,
) {
    /** The Mac answered through the relay and not on these [networks], so the next attempts begin with the relay. */
    private class Away(val until: Long, val networks: Set<Long>)
    private class Mac {
        /** The relay closes the oldest connection of a phone at the fifth one. That is usually the one that waits for requests. */
        val slots = Semaphore(MAXIMUM_SHORT_CONNECTIONS)
        @Volatile var away: Away? = null
        @Volatile var limitedUntil: Long? = null
        @Volatile var refusedUntil: Long? = null
        @Volatile var address: String? = null
        /** The last connection that read the state of the Mac used the relay. */
        @Volatile var readsRelayed = false
    }
    private val macs = ConcurrentHashMap<CborValue.Bytes, Mac>()
    private val mutableProblems = MutableStateFlow<Map<CborValue.Bytes, MacProblem>>(emptyMap())
    /** The reason of the last failure for each Mac. A connection that works removes it. */
    val problems = mutableProblems.asStateFlow()

    suspend fun connect(parent: CoroutineScope, recordID: CborValue.Bytes, purpose: EnrolledChannelPurpose,
                        connector: ApprovalChannelConnector, direct: Flow<ApprovalCarrierRoute>): NegotiatedTLSChannel =
        attempt(recordID, purpose) { plan ->
            connector.connect(parent, direct, plan.relay, plan.directTimeoutMillis, plan.relayFirst, plan.connected)
        }

    suspend fun <T> attempt(recordID: CborValue.Bytes, purpose: EnrolledChannelPurpose, connect: suspend (RoutePlan) -> T): T {
        val mac = macs.getOrPut(recordID) { Mac() }
        // Without readable access, the local network still works.
        val grant = try { grant(recordID) } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { null }
        mac.address = grant?.route?.address
        val network = networks()
        val now = clock()
        val limited = mac.limitedUntil?.let { now < it } == true
        val denied = grant?.ready != true && mac.refusedUntil?.let { now < it } == true
        val access = grant?.access?.takeIf { !limited && !denied }
        val away = mac.away?.let { now < it.until && it.networks == network.ids } == true
        // Without Wi-Fi, the Mac can still use this phone's own hotspot. So the local network follows when the relay fails.
        val relayFirst = access != null && grant.ready && (!network.local || away)
        var refusal: PhoneRelayRefusal? = null
        val relay = access?.let { ApprovalCarrierRoute { parent ->
            carry(mac, parent, purpose) {
                try { open(parent, access).also { if (purpose in READS) reads.add(recordID, day(), READ_UNITS) } }
                catch (failure: PhoneRelayRefusal) { refusal = failure; onRefusal(recordID, mac, access, failure); throw failure }
            }
        } }
        val setting = directTimeoutMillis()
        // Some requests live for only a minute, so the local search must stay a small part of it.
        val timeout = if (access != null && purpose in REQUESTS) setting.coerceAtMost(REQUEST_DIRECT_MILLIS) else setting
        try {
            return connect(RoutePlan(relay, relayFirst, timeout) { relayed ->
                if (!relayed) mac.away = null else if (!relayFirst) mac.away = Away(clock() + AWAY_MILLIS, network.ids)
                if (purpose in READS) mac.readsRelayed = relayed
                mutableProblems.update { it - recordID }
            })
        } catch (failure: Exception) {
            if (failure is CancellationException) throw failure
            val problem = when {
                !network.online -> MacProblem.PhoneOffline
                else -> refusal?.let { problem(it, mac) } ?: when {
                    limited -> limit(mac)
                    denied -> MacProblem.NoAccess
                    // On Wi-Fi, a Mac without the relay is probably only asleep. The phone cannot know it.
                    access != null || network.local -> null
                    grant?.route == null -> MacProblem.NoRelay
                    else -> MacProblem.NoAccess
                }
            }
            mutableProblems.update { if (problem == null) it - recordID else it + (recordID to problem) }
            throw failure
        }
    }

    /** The pause before the next regular read of the state of a Mac. Null when the rest of today's relay budget belongs to requests. */
    fun readMillis(recordID: CborValue.Bytes): Long? {
        val mac = macs[recordID] ?: return ROUTING_REFRESH_MILLIS
        if (!mac.readsRelayed) return ROUTING_REFRESH_MILLIS
        // The relay shares its budget between its Macs. The phone knows only its own ones, so this is an estimate.
        val sharing = macs.values.count { it.address != null && it.address == mac.address }.coerceAtLeast(1)
        return RELAY_READ_MILLIS.takeIf { reads.spent(recordID, day()) < PHONE_DAILY_UNITS / 2 / sharing }
    }

    private suspend fun onRefusal(recordID: CborValue.Bytes, mac: Mac, access: PhoneRelayAccess, failure: PhoneRelayRefusal) {
        when (failure.reason) {
            PhoneRelayRefusal.Reason.DAILY_LIMIT -> mac.limitedUntil = clock() + (failure.retryAfterSeconds ?: 3_600) * 1_000
            PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED, PhoneRelayRefusal.Reason.HEADERS_REFUSED -> {
                mac.refusedUntil = clock() + REFUSED_MILLIS
                try { refused(recordID, access, failure.reason) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { currentCoroutineContext().ensureActive() }
            }
            else -> Unit
        }
    }

    private fun problem(refusal: PhoneRelayRefusal, mac: Mac): MacProblem? = when (refusal.reason) {
        PhoneRelayRefusal.Reason.MAC_OFFLINE, PhoneRelayRefusal.Reason.MAC_DID_NOT_ANSWER -> MacProblem.Asleep
        PhoneRelayRefusal.Reason.PHONE_NOT_ALLOWED, PhoneRelayRefusal.Reason.HEADERS_REFUSED -> MacProblem.NoAccess
        PhoneRelayRefusal.Reason.DAILY_LIMIT -> limit(mac)
        PhoneRelayRefusal.Reason.UNAVAILABLE -> null
    }
    /** Rounded up to a minute, because the time would else change a little with each attempt. */
    private fun limit(mac: Mac): MacProblem? = mac.limitedUntil?.let { until ->
        MacProblem.DailyLimit((wallClock() + until - clock() + 59_999) / 60_000 * 60_000)
    }
    private fun day() = wallClock() / 86_400_000

    /** Requests never wait for a slot. [parent] owns the connection, so its end also frees the slot. */
    private suspend fun carry(mac: Mac, parent: CoroutineScope, purpose: EnrolledChannelPurpose,
                              open: suspend () -> EncryptedRecordTransport): EncryptedRecordTransport {
        if (purpose in REQUESTS) return open()
        mac.slots.acquire()
        val held = AtomicBoolean(true)
        val release = { if (held.compareAndSet(true, false)) mac.slots.release() }
        try {
            val transport = open()
            parent.coroutineContext[Job]?.invokeOnCompletion { release() }
            return object : EncryptedRecordTransport by transport {
                override fun close() { try { transport.close() } finally { release() } }
            }
        } catch (failure: Throwable) { release(); throw failure }
    }

    override fun toString() = "RelayRoutes(redacted)"

    internal companion object {
        const val MAXIMUM_SHORT_CONNECTIONS = 3
        const val AWAY_MILLIS = 300_000L
        const val REFUSED_MILLIS = 600_000L
        const val REQUEST_DIRECT_MILLIS = 3_000L
        const val RELAY_READ_MILLIS = 20_000L
        /** `RELAY-PROTOCOL.md`: 40 units to open, and a group of 40 for each side. */
        const val READ_UNITS = 120L
        /** One phone gets a quarter of the relay's 1,000,000 units a day. Its Macs share it. */
        const val PHONE_DAILY_UNITS = 250_000L
        val REQUESTS = setOf(EnrolledChannelPurpose.APPROVALS, EnrolledChannelPurpose.PENDING_SNAPSHOT)
        val READS = setOf(EnrolledChannelPurpose.ROUTING, EnrolledChannelPurpose.UPDATE_PROGRESS,
            EnrolledChannelPurpose.UPDATE_SCHEDULING, EnrolledChannelPurpose.UPDATE_SCHEDULING_V2)
    }
}

/** For a watcher that cannot stop: after this time the budget can be a new one. */
internal const val RELAY_READS_PAUSED_MILLIS = 3_600_000L

/** Keeps the count across restarts of the app. A lost count only costs budget, so damage reads as zero. */
internal class AndroidRelayReads(context: Context, name: String = "relay-reads") : RelayReads {
    private val preferences = context.applicationContext.getSharedPreferences(name, Context.MODE_PRIVATE)
    private fun key(recordID: CborValue.Bytes) = recordID.copyBytes().joinToString("") { "%02x".format(it.toInt() and 255) }
    private fun stored(name: String) = try { preferences.getString(name, null) } catch (_: ClassCastException) { null }
    override fun spent(recordID: CborValue.Bytes, day: Long): Long =
        stored(key(recordID))?.split(':')?.takeIf { it.size == 2 && it[0] == day.toString() }?.get(1)?.toLongOrNull() ?: 0
    @Synchronized override fun add(recordID: CborValue.Bytes, day: Long, units: Long) {
        val total = spent(recordID, day) + units
        preferences.edit().apply {
            // Counts of other days are over, also those of removed pairings.
            preferences.all.keys.filter { stored(it)?.startsWith("$day:") != true }.forEach(::remove)
            putString(key(recordID), "$day:$total")
        }.apply()
    }
}

internal fun Context.relayRoutes(): RelayRoutes = (applicationContext as RemozioApplication).relayRoutes
