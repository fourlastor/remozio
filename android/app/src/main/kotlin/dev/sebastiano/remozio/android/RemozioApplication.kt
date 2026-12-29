package dev.sebastiano.remozio.android

import dev.sebastiano.remozio.android.transport.phoneNetworks
import dev.sebastiano.remozio.android.transport.LocalNetworkSettings
import dev.remozio.phone.transport.RelayConnector
import android.app.Application
import android.os.SystemClock
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import dev.sebastiano.remozio.android.relay.*
import dev.sebastiano.remozio.android.routing.*
import dev.sebastiano.remozio.android.decisions.AndroidDecisionIdentities
import dev.remozio.phone.transport.PhoneRoutingChallenge
import dev.sebastiano.remozio.android.push.*
import dev.sebastiano.remozio.android.push.androidPushClient
import dev.sebastiano.remozio.android.push.AndroidWakeNotifications
import dev.sebastiano.remozio.android.push.StoredWakeNotifications
import dev.sebastiano.remozio.android.push.PushDeliveryReports
import dev.remozio.phone.requests.ElapsedInstant
import dev.remozio.phone.transport.PhoneRelayAccess
import dev.sebastiano.remozio.android.audit.androidStoredAuditReader
import dev.sebastiano.remozio.android.audit.androidAuditConnections
import dev.sebastiano.remozio.android.audit.ForegroundAuditConnections
import dev.sebastiano.remozio.android.enrollment.AndroidPairingAttempt
import dev.sebastiano.remozio.android.enrollment.AndroidEnrollmentStore
import dev.sebastiano.remozio.android.enrollment.validatePairingKeys
import dev.sebastiano.remozio.android.enrollment.AndroidRePairKeyCleanup
import dev.sebastiano.remozio.android.transport.AndroidTransportLeaves
import dev.sebastiano.remozio.android.transport.networkArrivals
import dev.sebastiano.remozio.android.enrollment.StoredPairingHost
import dev.sebastiano.remozio.android.enrollment.StoredMacReader
import dev.sebastiano.remozio.android.enrollment.PairingReceiptRecovery
import dev.sebastiano.remozio.android.enrollment.androidPairingReceiptWire
import dev.sebastiano.remozio.android.enrollment.androidRePairRecoveryWire
import dev.sebastiano.remozio.android.updates.androidUpdateHost
import dev.sebastiano.remozio.android.updates.MacUpdateProgressConnection
import dev.sebastiano.remozio.android.updates.MacUpdateSchedulingConnection
import dev.sebastiano.remozio.android.updates.androidMacUpdateProgressConnections
import dev.sebastiano.remozio.android.updates.androidMacUpdateSchedulingConnections
import dev.sebastiano.remozio.android.updates.applicationMacUpdateScheduling
import dev.sebastiano.remozio.android.widget.RequestsWidgetUpdates
import dev.remozio.phone.push.WakeNotificationResult
import dev.remozio.phone.transport.PhoneUpdateSchedulingStatus
import dev.remozio.protocol.UpdateSchedulingAction
import dev.sebastiano.remozio.android.requests.CommandConnectionState
import dev.sebastiano.remozio.android.requests.CommandNotificationTarget
import dev.sebastiano.remozio.android.requests.CommandRequestNotifications
import dev.sebastiano.remozio.android.requests.MissedRequests
import dev.sebastiano.remozio.android.requests.PendingDenials
import dev.sebastiano.remozio.android.requests.runWhileNeeded
import dev.sebastiano.remozio.android.requests.RequestElapsedClock
import dev.sebastiano.remozio.android.requests.ForegroundCommandState
import dev.sebastiano.remozio.android.requests.ForegroundCommandConnections
import dev.sebastiano.remozio.android.requests.StoredCommandConnections
import dev.sebastiano.remozio.android.requests.androidCommandConnection
import dev.sebastiano.remozio.android.requests.commandRequestLimits
import dev.sebastiano.remozio.android.requests.recordedRequestChanges
import dev.remozio.phone.requests.CommandMemoryBudget
import java.security.SecureRandom
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.launch

class RemozioApplication : Application() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val enrollmentAccess = Mutex()
    internal val pushDelivery by lazy { PushDeliveryReports(this) }
    internal val pushClient by lazy { androidPushClient(this) }
    internal val pushChallenges by lazy {
        ApplicationPushChallenges(pushClient, { AndroidPushChallenges.moment(this) }) { AndroidPushChallenges.open(this) }
    }
    private val pushProofs by lazy { ApplicationPushProofs(pushClient) { AndroidPushProofs.open(this) } }
    internal val pushRegistrations by lazy {
        StoredPushRegistrations(
            { AndroidEnrollmentStore.openExisting(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            enrollmentAccess, pushClient, pushChallenges, pushProofs,
            { parent, record -> androidPushRecoveryWire(this, parent, record, REGISTRATION_TIMEOUT_MILLIS) },
            { parent, record -> androidPushProofWire(this, parent, record, REGISTRATION_TIMEOUT_MILLIS) },
            { REGISTRATION_TIMEOUT_MILLIS },
        )
    }
    internal val pushRegistrationWork by lazy {
        AndroidPushRegistrationWork(this, pushClient, pushRegistrations::records)
    }
    internal val relayAccess by lazy {
        StoredRelayAccess(
            { AndroidEnrollmentStore.openExisting(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            enrollmentAccess, AndroidRelayGrantFiles(this),
            { record, hash -> androidRelayAccessAnswer(this, record, hash, RELAY_ACCESS_TIMEOUT_MILLIS) },
            SystemClock::elapsedRealtime, { ByteArray(PhoneRelayAccess.SECRET_BYTES).also { SecureRandom().nextBytes(it) } },
        )
    }
    private val relayAccessRefresh by lazy { RelayAccessRefresh(relayAccess::refreshAll, ::logRelayAccessFailure) }
    /** Every connection of a pairing takes its way from here. */
    internal val relayRoutes by lazy {
        RelayRoutes(relayAccess::current, { id, used, reason ->
            try { relayAccess.refused(id, used, reason) } finally { relayAccessRefresh.request() }
        }, { phoneNetworks(this) }, { LocalNetworkSettings(this).timeoutSeconds() * 1000L }, { parent, access -> RelayConnector().connect(parent, access) },
            AndroidRelayReads(this), SystemClock::elapsedRealtime, System::currentTimeMillis)
    }
    private val wakeDemand by lazy { ApplicationWakeDemand(pushClient) { AndroidWakeDemand.open(this) } }
    internal val wakeFetches by lazy {
        StoredWakeFetches(
            { AndroidEnrollmentStore.openExisting(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            enrollmentAccess, pushClient, wakeDemand, { commands.acquire(it) },
            { WAKE_SNAPSHOT_MILLIS }, onComplete = {
                try { commandNotifications.removeLeftovers(it) } finally { wakeHints.finished(it.record.enrollment.recordID) }
            },
        )
    }
    internal val wakeWork by lazy { AndroidWakeWork(this, pushClient, wakeFetches) { generation, status ->
        pushClient.withCurrent(generation) { pushDelivery.record(generation, status) }
    } }
    /** The only one that posts and removes, so the widget learns of each change. */
    internal val notificationPublisher by lazy { AndroidWakeNotifications(this) { widget.changed() } }
    internal val widget: RequestsWidgetUpdates by lazy { RequestsWidgetUpdates(this, macs::read, macModels.state, notificationPublisher) }
    private val commandNotifications: CommandRequestNotifications by lazy {
        CommandRequestNotifications(RequestElapsedClock::now, { notice ->
            notificationPublisher.postRequest(notice).also {
                if (notice.alert && it == WakeNotificationResult.POSTED) wakeHints.requestAlerted(notice.target.recordID)
            }
        }, notificationPublisher::cancelRequest, missedRequests::expect, missedRequests::settle, denied = { denials.isDenied(it) },
            endedElsewhere = { wakeHints.requestEnded(it) }, shown = notificationPublisher::shownRequests)
    }
    internal val missedRequests: MissedRequests by lazy {
        MissedRequests(
            { AndroidEnrollmentStore.openExisting(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            enrollmentAccess,
            ask = { target ->
                commands.acquire(target.recordID).askStatus(target.requestID, target.digest,
                    WAKE_SNAPSHOT_MILLIS)
            },
            jobs = AndroidMissedRequestWork(this, scope),
            notices = AndroidMissedNotices(this, notificationPublisher),
        )
    }
    internal val denials: PendingDenials by lazy {
        PendingDenials(CoroutineScope(scope.coroutineContext + Dispatchers.IO), AndroidDenialStore(this),
            schedule = { AndroidDenialWork.schedule(this, it) },
            connect = { commands.acquire(it) },
            reconnect = { foregroundCommands.reconnect(it) },
            sign = { connection, session ->
                AndroidDecisionIdentities.load(connection.record).use {
                    it.declineSession(session, RequestElapsedClock::now, connection.limits)
                }
            },
            notifyFailure = { target, mac, result -> notificationPublisher.postDenialFailed(target, mac, result) },
            onDenied = { target ->
                try { missedRequests.settle(target) } finally { notificationPublisher.cancelRequest(target) }
            },
            askTimeoutMillis = { WAKE_SNAPSHOT_MILLIS },
            clock = RequestElapsedClock::now, boot = { AndroidMissedRequestWork.bootCount(this) })
    }
    internal val wakeHints by lazy {
        WakeHints(SystemClock::elapsedRealtime, notificationPublisher::postChecking, notificationPublisher::postGeneric,
            notificationPublisher::clearHints, showsRequest = { notificationPublisher.shownRequests(it).isNotEmpty() },
            connected = { recordID ->
                (foregroundCommands.state.value as? ForegroundCommandState.Ready)?.owners?.firstOrNull { it.recordID == recordID }
                    ?.connection?.connectionState?.value == CommandConnectionState.CONNECTED
            })
    }
    internal val wakeNotifications by lazy {
        val notifications = notificationPublisher
        StoredWakeNotifications(
            { AndroidEnrollmentStore.openExisting(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            enrollmentAccess, pushClient, { ElapsedInstant(1, SystemClock.elapsedRealtime().toULong()) },
            // WakeHints limits its own alerts, because this first note is always silent.
            { recordID, _ -> wakeHints.received(recordID) },
            wakeHints::finished, { recordID ->
                try { missedRequests.forgetRecord(recordID) } finally { notifications.cancelRecord(recordID) }
            },
            admit = { generation, selected, active ->
                wakeDemand.admit(generation, selected.enrollment.enrollmentTag, active.map { it.enrollment.enrollmentTag }.toSet())
            },
        )
    }
    override fun onCreate() {
        super.onCreate()
        scope.launch { AndroidNotificationSetup(this@RemozioApplication).prepare() }
        scope.launch(Dispatchers.IO) { widget.run() }
        pushClient.restore()
        wakeWork.start(scope)
        pushRegistrationWork.start(scope)
        scope.launch { pairing.reconcileRePairOnStartup() }
        scope.launch(Dispatchers.IO) { denials.resume() }
        scope.launch(Dispatchers.IO) { relayAccessRefresh.run() }
        scope.launch(Dispatchers.Main.immediate) {
            ProcessLifecycleOwner.get().lifecycle.currentStateFlow.map { it.isAtLeast(Lifecycle.State.STARTED) }
                .distinctUntilChanged().filter { it }.collect { relayAccessRefresh.request() }
        }
        scope.launch(Dispatchers.Main.immediate) {
            val visible = ProcessLifecycleOwner.get().lifecycle.currentStateFlow.map { it.isAtLeast(Lifecycle.State.STARTED) }
            runWhileNeeded(visible, denials.pending.map { it.isNotEmpty() }) {
                coroutineScope {
                    launch { networkArrivals(this@RemozioApplication).collect {
                        foregroundCommands.networkAvailable()
                        // The regular reads can have ended on the relay, and this network can reach the Mac directly.
                        foregroundRouting.refresh()
                    } }
                    foregroundCommands.runForeground()
                }
            }
        }
    }
    internal val macs by lazy {
        StoredMacReader({ AndroidEnrollmentStore.openExisting(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            enrollmentAccess = enrollmentAccess)
    }
    private val commandMemory = CommandMemoryBudget(8_388_608, 262_144)
    internal val commands: StoredCommandConnections by lazy {
        StoredCommandConnections(
            { AndroidEnrollmentStore.openExisting(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            { androidCommandConnection(this, it, commandRequestLimits(), commandMemory,
                onDecision = { session -> missedRequests.settle(CommandNotificationTarget.from(it, session)) },
                isDenied = { session -> denials.isDenied(CommandNotificationTarget.from(it, session)) }).also { owner ->
                commandNotifications.observe(CoroutineScope(scope.coroutineContext + Dispatchers.IO), owner)
            } }, enrollmentAccess,
        )
    }
    internal val foregroundCommands by lazy { ForegroundCommandConnections(acquireActive = commands::acquireActive) }
    internal val routing by lazy {
        StoredRoutingConnections(
            { AndroidEnrollmentStore.openExisting(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            { record, current -> MacRoutingConnection(record,
                open = { parent, active -> androidRoutingWire(this, parent, active, ROUTING_TIMEOUT_MILLIS) },
                loadSigner = { active ->
                    val identity = AndroidDecisionIdentities.load(active)
                    object : RoutingDecisionSigner {
                        override fun sign(challenge: PhoneRoutingChallenge) = identity.signRoutingAway(challenge)
                        override fun close() = identity.close()
                    }
                }, current = current, freshnessMillis = { ROUTING_FRESHNESS_MILLIS },
                timeoutMillis = { ROUTING_TIMEOUT_MILLIS }) }, enrollmentAccess,
        )
    }
    internal val macModels by lazy { dev.sebastiano.remozio.android.routing.MacModels(this) }
    internal val foregroundRouting by lazy { ForegroundRoutingConnections(routing::acquireActive, macModels, relayRoutes::readMillis) }

    /** The application owns explicit routing work across navigation and activity replacement. */
    internal fun setRoutingAway(connection: MacRoutingConnection): kotlinx.coroutines.Deferred<Boolean> =
        applicationRoutingAway(scope, connection)

    internal fun refreshRouting(connection: MacRoutingConnection): kotlinx.coroutines.Deferred<Boolean> =
        scope.async(Dispatchers.IO) { connection.refresh() }

    internal val macUpdateScheduling by lazy {
        androidMacUpdateSchedulingConnections(this, enrollmentAccess,
            freshnessMillis = { ROUTING_FRESHNESS_MILLIS },
            timeoutMillis = { ROUTING_TIMEOUT_MILLIS })
    }

    internal val macUpdateProgress by lazy {
        androidMacUpdateProgressConnections(this, enrollmentAccess,
            freshnessMillis = { ROUTING_FRESHNESS_MILLIS },
            timeoutMillis = { ROUTING_TIMEOUT_MILLIS })
    }

    internal fun refreshMacUpdateProgress(connection: MacUpdateProgressConnection): kotlinx.coroutines.Deferred<Boolean> =
        scope.async(Dispatchers.IO) { connection.refresh() }

    internal fun scheduleMacUpdate(connection: MacUpdateSchedulingConnection, expected: PhoneUpdateSchedulingStatus,
        action: UpdateSchedulingAction): kotlinx.coroutines.Deferred<Boolean> =
        applicationMacUpdateScheduling(scope, connection, expected, action)

    internal fun refreshMacUpdateScheduling(connection: MacUpdateSchedulingConnection): kotlinx.coroutines.Deferred<Boolean> =
        scope.async(Dispatchers.IO) { connection.refresh() }

    internal val pairing by lazy {
        StoredPairingHost(
            { AndroidEnrollmentStore.open(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            { AndroidEnrollmentStore.openExisting(this, maximumRecords = 1024, maximumPlaintextBytes = 16_777_216) },
            enrollmentAccess, { ids ->
                try { macUpdateProgress.invalidateRecordsLocked(ids) }
                finally {
                    try { macUpdateScheduling.invalidateRecordsLocked(ids) }
                    finally { retireEnrollmentConnectionsLocked(ids) }
                }
            }, { validatePairingKeys(this, it) },
            rePairKeys = AndroidRePairKeyCleanup(
                hasRetainedLeaf = { AndroidTransportLeaves.hasArtifacts(this, it) },
                onRetired = { AndroidTransportLeaves.retire(this, it) },
            ),
            onChanged = {
                widget.changed()
                foregroundCommands.refresh()
                foregroundRouting.refresh()
                foregroundAudits.enrollmentsChanged()
                relayAccessRefresh.request()
                scope.launch(Dispatchers.IO) { pushRegistrationWork.changed() }
            },
        )
    }

    private suspend fun retireEnrollmentConnectionsLocked(ids: Set<dev.remozio.protocol.CborValue.Bytes>) {
        try { auditConnections.invalidateRecordsLocked(ids) }
        finally {
            try { routing.invalidateRecordsLocked(ids) }
            finally {
                try { commands.invalidateRecordsLocked(ids) }
                finally {
                    try { wakeFetches.invalidateRecordsLocked(ids) }
                    finally {
                        try { wakeNotifications.invalidateRecordsLocked(ids) }
                        finally {
                            try { pushRegistrations.invalidateRecordsLocked(ids) }
                            finally { relayAccess.invalidateRecordsLocked(ids) }
                        }
                    }
                }
            }
        }
    }
    internal val pairingReceipts by lazy {
        PairingReceiptRecovery(pairing, { parent, record -> androidPairingReceiptWire(this, parent, record) },
            openRePair = { parent, access, budget -> androidRePairRecoveryWire(this, parent, pairing, access, budget) },
            onSlowJoin = { elapsed -> android.util.Log.w("RemozioPairing", "Recovery I/O cleanup exceeded its attempt budget ($elapsed ms)") })
    }
    internal fun retirePairing(attempt: AndroidPairingAttempt): kotlinx.coroutines.Deferred<Result<Unit>> {
        attempt.close()
        return scope.async { runCatching { attempt.closeAndJoin() } }
    }
    internal val auditConnections by lazy { androidAuditConnections(this, scope, enrollmentAccess) }
    internal val foregroundAudits by lazy { ForegroundAuditConnections(auditConnections::activeRecords, auditConnections::acquire,
        recordedRequestChanges(foregroundCommands.state.mapNotNull { (it as? ForegroundCommandState.Ready)?.owners }, RequestElapsedClock::now)) }
    internal val audits by lazy { androidStoredAuditReader(this, enrollmentAccess, auditConnections::readSnapshot) }
    internal val updates by lazy { androidUpdateHost(this, scope) }
}
