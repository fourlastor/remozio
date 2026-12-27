package dev.sebastiano.remozio.android.routing

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.RoutingStatusMode
import dev.remozio.protocol.RoutingStatusReason
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import dev.sebastiano.remozio.android.ui.OutlinedButton
import dev.sebastiano.remozio.android.ui.TextButton

/** What the phone knows now about where a Mac sends its requests, and the one thing to do about it. */
internal class MacRoutingControls(val model: MacRoutingDisplay, val working: Boolean = false, val refreshing: Boolean = false,
    val incomplete: Boolean = false, val onSetAway: () -> Unit = {}, val onRefresh: () -> Unit = {})

private fun noRouting(availability: MacRoutingAvailability) =
    MacRoutingDisplay(availability, null, null, null, null, false, null, MacRoutingAction.IDLE, false)

@Composable
internal fun rememberRoutingDisplay(recordID: CborValue.Bytes): MacRoutingDisplay = rememberRoutingControls(recordID).model

/** Observes the application owner. Navigation never starts another routing connection. */
@Composable
internal fun rememberRoutingControls(recordID: CborValue.Bytes): MacRoutingControls {
    val app = LocalContext.current.applicationContext as RemozioApplication
    val foreground by app.foregroundRouting.state.collectAsStateWithLifecycle()
    val owner = (foreground as? ForegroundRoutingState.Ready)?.owners?.singleOrNull { it.recordID == recordID }
    val connection = owner?.connection?.takeIf {
        val enrollment = it.record.enrollment
        enrollment.recordID == recordID && enrollment.macID == owner.macID && enrollment.accountID == owner.accountID
    }
    if (connection == null) {
        val checking = foreground is ForegroundRoutingState.Loading || foreground is ForegroundRoutingState.Stopped
        return MacRoutingControls(noRouting(if (checking) MacRoutingAvailability.UNKNOWN else MacRoutingAvailability.CLOSED),
            onRefresh = app.foregroundRouting::refresh)
    }
    return key(connection) {
        val published by connection.state.collectAsStateWithLifecycle()
        val policy by app.routingWorkSettings.state.collectAsStateWithLifecycle()
        val lifecycle = LocalLifecycleOwner.current.lifecycle
        var tick by remember { mutableLongStateOf(0) }
        var working by remember { mutableStateOf(false) }
        var refreshing by remember { mutableStateOf(false) }
        var incomplete by remember { mutableStateOf(false) }
        val scope = rememberCoroutineScope()
        LaunchedEffect(connection, lifecycle) {
            lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
                while (isActive) { tick++; delay(1000) }
            }
        }
        val model = remember(published, policy, tick) {
            routingDisplay(connection.snapshot(), policy.freshnessSeconds * 1000L, connection.canSetAway())
        }
        MacRoutingControls(model, working, refreshing, incomplete, onSetAway = {
            if (!working && !refreshing && connection.canSetAway()) {
                working = true; incomplete = false
                // Application ownership lets an explicit operation finish after this screen leaves composition.
                val operation = app.setRoutingAway(connection)
                scope.launch {
                    try { incomplete = !operation.await() }
                    catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) { incomplete = true }
                    finally { working = false }
                }
            }
        }, onRefresh = {
            if (!working && !refreshing) {
                refreshing = true
                val operation = app.refreshRouting(connection)
                scope.launch {
                    try { operation.await() }
                    catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) { /* The owner keeps the last-known observation. */ }
                    finally { refreshing = false }
                }
            }
        })
    }
}

/** The page of a Mac. Its band already says whether the phone reaches it. */
@Composable
internal fun RoutingStatusContent(controls: MacRoutingControls, macName: String, reachable: Boolean = true) {
    val model = controls.model
    val quiet = MaterialTheme.colorScheme.onSurfaceVariant
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(stringResource(R.string.routing_send_to), style = MaterialTheme.typography.bodySmall, color = quiet)
        val current = model.currentMode.takeIf { reachable }
        val known = model.lastKnownMode ?: model.currentMode
        Text(when {
            current != null -> modeName(current, macName)
            known != null -> stringResource(R.string.routing_last_known, modeName(known, macName))
            else -> stringResource(R.string.routing_no_current_state)
        }, style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        if (reachable) model.reason?.let { Text(stringResource(reasonLabel(it)), style = MaterialTheme.typography.bodySmall, color = quiet) }
        if (reachable && model.detectionLimited) Text(stringResource(R.string.routing_detection_limited), style = MaterialTheme.typography.bodySmall, color = quiet)
        model.sampleAgeMilliseconds?.let { age ->
            val seconds = age / 1000 + if (age % 1000 == 0L) 0 else 1
            Text(if (age < 1000) stringResource(R.string.routing_just_checked)
                else pluralStringResource(R.plurals.routing_verified_age, seconds.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), seconds),
                style = MaterialTheme.typography.bodySmall, color = quiet)
        }
    }
    if (reachable) RoutingAwayAction(controls, macName)
}

/** The phone can choose itself, but only the Mac can change that back, so the phone asks first. */
@Composable
private fun RoutingAwayAction(controls: MacRoutingControls, macName: String) {
    var confirming by remember { mutableStateOf(false) }
    if (confirming) AlertDialog(onDismissRequest = { confirming = false },
        title = { Text(stringResource(R.string.routing_set_away_title)) },
        text = { Text(stringResource(R.string.routing_set_away_description, macName)) },
        confirmButton = { TextButton({ confirming = false; controls.onSetAway() }) { Text(stringResource(R.string.routing_set_away_confirm)) } },
        dismissButton = { TextButton({ confirming = false }) { Text(stringResource(android.R.string.cancel)) } })
    val model = controls.model
    val action = when {
        controls.working || model.action == MacRoutingAction.SETTING_AWAY -> R.string.routing_setting_away
        model.action == MacRoutingAction.UNCERTAIN -> R.string.routing_away_unknown
        model.action == MacRoutingAction.CONFLICT -> R.string.routing_away_conflict
        model.action == MacRoutingAction.FAILED -> R.string.routing_away_failed
        controls.incomplete -> R.string.routing_away_incomplete
        else -> null
    }
    action?.let { Text(stringResource(it), style = MaterialTheme.typography.bodySmall, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
    if (model.canSetAway && !controls.working) Column {
        OutlinedButton({ confirming = true }, Modifier.padding(top = 8.dp), enabled = !controls.refreshing) { Text(stringResource(R.string.routing_set_away)) }
        Text(stringResource(R.string.routing_set_away_hint), Modifier.padding(top = 4.dp), style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
    } else if (model.currentMode == RoutingStatusMode.AWAY) Text(stringResource(R.string.routing_set_away_hint),
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun modeName(mode: RoutingStatusMode, macName: String) = if (mode == RoutingStatusMode.PRESENT) macName else stringResource(modeLabel(mode))

internal fun modeLabel(mode: RoutingStatusMode) = when (mode) {
    RoutingStatusMode.AUTOMATIC -> R.string.routing_mode_automatic
    RoutingStatusMode.PRESENT -> R.string.routing_mode_present
    RoutingStatusMode.AWAY -> R.string.routing_mode_away
}
internal fun reasonLabel(reason: RoutingStatusReason) = when (reason) {
    RoutingStatusReason.MANUAL_PRESENT -> R.string.routing_reason_present
    RoutingStatusReason.MANUAL_AWAY -> R.string.routing_reason_away
    RoutingStatusReason.REMOTE_DESKTOP -> R.string.routing_reason_remote
    RoutingStatusReason.LOCKED -> R.string.routing_reason_locked
    RoutingStatusReason.DISPLAYS_OFF -> R.string.routing_reason_displays_off
    RoutingStatusReason.DISPLAYS_DARK -> R.string.routing_reason_displays_dark
    RoutingStatusReason.IDLE -> R.string.routing_reason_idle
    RoutingStatusReason.ACTIVE -> R.string.routing_reason_active
    RoutingStatusReason.DETECTOR_UNAVAILABLE -> R.string.routing_reason_unavailable
}
