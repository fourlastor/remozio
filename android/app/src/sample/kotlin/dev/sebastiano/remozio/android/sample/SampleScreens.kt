package dev.sebastiano.remozio.android.sample

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import dev.remozio.phone.audit.AuditSyncFailure
import dev.remozio.phone.audit.AuditSyncPhase
import dev.remozio.phone.requests.ElapsedInstant
import dev.remozio.protocol.AuditEventKind
import dev.remozio.protocol.AuditOutcome
import dev.sebastiano.remozio.android.SettingsRows
import dev.sebastiano.remozio.android.audit.*
import dev.sebastiano.remozio.android.push.LocalNotificationResult
import dev.sebastiano.remozio.android.push.NotificationAccess

/** The real screen with invented events. */
@Composable
internal fun SampleHistory(unreachable: String? = null) {
    val scopes = remember {
        val now = System.currentTimeMillis()
        fun event(request: Int, kind: AuditEventKind, outcome: AuditOutcome, minutesAgo: Int) =
            PreviewEvent(kind, outcome, (now - minutesAgo * 60_000L).toULong(), request = request,
                answeredHere = kind == AuditEventKind.CONSUMED || kind == AuditEventKind.VERIFIED_RESULT)
        listOf(previewAuditScope(SampleMac.NAME, listOf(PreviewArchive(listOf(
            event(1, AuditEventKind.EXPIRED, AuditOutcome.EXPIRED, 1_600), event(2, AuditEventKind.CANCELLED, AuditOutcome.CANCELLED, 1_500),
            event(3, AuditEventKind.CONSUMED, AuditOutcome.ACCEPTED, 31), event(3, AuditEventKind.VERIFIED_RESULT, AuditOutcome.VERIFIED_FAILURE, 30),
            event(4, AuditEventKind.REQUEST_CREATED, AuditOutcome.PENDING, 4), event(4, AuditEventKind.CONSUMED, AuditOutcome.ACCEPTED, 3),
            event(4, AuditEventKind.VERIFIED_RESULT, AuditOutcome.VERIFIED_SUCCESS, 3)), missing = 0))),
            previewAuditScope("MacBook Pro", listOf(PreviewArchive(listOf(event(1, AuditEventKind.UNKNOWN_OUTCOME, AuditOutcome.UNRESOLVED, 4_000)), missing = 0)), mac = 5))
    }
    val macs = scopes.map { AuditMacOption(it.scope.macID, it.label) }
    val sync = remember(scopes, unreachable) { AuditSyncDisplays.Ready(scopes.map { scope ->
        AuditSyncDisplay(AuditSyncScope(scope.scope.macID, scope.scope.accountID, scope.archives.first().authorityPublicKey),
            AuditSyncProgress.Observed(if (scope.label == unreachable) AuditSyncPhase.FAILED else AuditSyncPhase.COMPLETE,
                if (scope.label == unreachable) AuditSyncFailure.TRANSPORT else null, ElapsedInstant(1, 3_480_000u), ElapsedInstant(1, 3_480_000u), null, null), working = false)
    }) }
    AuditContent(StoredAuditState.Ready(macs, scopes), macs, sync = sync, moment = ElapsedInstant(1, 3_600_000u))
}

/** The real rows with invented values. They change nothing on the phone. */
@Composable
internal fun SampleSettings(alertsOff: Boolean) {
    var test by remember { mutableStateOf<LocalNotificationResult?>(null) }
    SettingsRows(if (alertsOff) NotificationAccess.PERMISSION_REQUIRED else NotificationAccess.ALLOWED,
    networkAllowed = !alertsOff, version = "0.1", updateWaits = false, test = test, problem = null,
    onNotifications = {}, onAlertStyle = {}, onTest = { test = LocalNotificationResult.SUBMITTED }, onNetwork = {}, onAdvanced = {}, onUpdates = {})
}
