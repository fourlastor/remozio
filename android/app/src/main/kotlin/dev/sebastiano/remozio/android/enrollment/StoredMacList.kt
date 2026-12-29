package dev.sebastiano.remozio.android.enrollment

import dev.sebastiano.remozio.android.relay.MacProblem
import dev.sebastiano.remozio.android.requests.macProblem
import dev.sebastiano.remozio.android.requests.problemDetail
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.key
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.semantics.heading
import dev.sebastiano.remozio.android.ui.fitsPanes
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.Alignment
import dev.sebastiano.remozio.android.requests.CardAction
import dev.sebastiano.remozio.android.ui.DetailPane
import dev.sebastiano.remozio.android.ui.Edge
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.LocalMacKinds
import dev.sebastiano.remozio.android.ui.MacDrawing
import dev.sebastiano.remozio.android.ui.MacScreen
import dev.sebastiano.remozio.android.ui.Panel
import dev.sebastiano.remozio.android.ui.Rule
import dev.sebastiano.remozio.android.ui.StateCard
import dev.sebastiano.remozio.android.ui.TabPage
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.requests.LastAttempt
import dev.sebastiano.remozio.android.requests.MacLink
import dev.sebastiano.remozio.android.requests.MacRepair
import dev.sebastiano.remozio.android.requests.MacStatus
import dev.sebastiano.remozio.android.requests.rememberMacStatus
import dev.sebastiano.remozio.android.routing.MacRoutingControls
import dev.sebastiano.remozio.android.routing.RoutingStatusContent
import dev.sebastiano.remozio.android.routing.rememberRoutingControls
import dev.sebastiano.remozio.android.ui.Button
import dev.sebastiano.remozio.android.ui.SubPage
import dev.sebastiano.remozio.android.ui.TextButton
import dev.sebastiano.remozio.android.updates.MacUpdateStatusContent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch

@Composable
internal fun StoredMacList(onPair: () -> Unit, onRepair: (CborValue.Bytes) -> Unit, onCheck: (CborValue.Bytes) -> Unit, revision: Any, pairLabel: Int, checking: Boolean) {
    val app = LocalContext.current.applicationContext as RemozioApplication
    val reader = app.macs
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var retry by remember { mutableIntStateOf(0) }
    val state by produceState<MacInventoryState>(MacInventoryState.Loading, reader, lifecycle, retry, revision) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            value = MacInventoryState.Loading
            try {
                value = reader.read()
                awaitCancellation()
            } finally {
                value = MacInventoryState.Loading
            }
        }
    }
    StoredMacSurface(state, onChanged = { retry++ }, onPair = onPair, onRemove = { mac ->
        when {
            mac.setupIncomplete && mac.rePair -> app.pairing.abandonAmbiguousRePair(mac.recordID, mac.revision)
            mac.setupIncomplete -> app.pairing.discardOrdinarySetup(mac.recordID, mac.revision)
            else -> app.pairing.remove(mac.recordID, mac.revision)
        }
    }, status = { mac -> rememberMacStatus(mac.recordID, onRepair) }, routing = { mac -> rememberRoutingControls(mac.recordID) }, update = { mac -> MacUpdateStatusContent(mac.recordID) },
        onCheck = { onCheck(it.recordID) }, pairLabel = pairLabel, checking = checking)
}

/**
 * The list and the page of one Mac, without their storage. The caller reads the Macs, removes them and gives their live status.
 * [checking]: the phone asks a Mac about an unfinished pairing, so that pairing cannot be discarded now.
 */
@Composable
internal fun StoredMacSurface(state: MacInventoryState, onChanged: () -> Unit, onPair: () -> Unit,
    onRemove: suspend (StoredMac) -> Unit, status: @Composable (StoredMac) -> MacStatus, routing: @Composable (StoredMac) -> MacRoutingControls, update: @Composable (StoredMac) -> Unit,
    onCheck: (StoredMac) -> Unit, pairLabel: Int = R.string.pairing_setup_title,
    checking: Boolean = false) {
    // A pairing that the Mac did not confirm has no connection.
    val statusOf: @Composable (StoredMac) -> MacStatus = { mac ->
        if (mac.setupIncomplete) MacStatus(MacLink.SETUP, MacRepair(R.string.pairing_check_again) { onCheck(mac) }) else status(mac)
    }
    val scope = rememberCoroutineScope()
    // Saved, because a new window size starts the activity again.
    var openedID by rememberSaveable { mutableStateOf<ByteArray?>(null) }
    val opened = remember(openedID) { openedID?.let { CborValue.Bytes(it) } }
    var removal by remember { mutableStateOf<StoredMac?>(null) }
    var removing by remember { mutableStateOf(false) }
    var removalError by remember { mutableStateOf<Int?>(null) }
    removal?.let { mac ->
        val abandonRePair = mac.setupIncomplete && mac.rePair
        val discardSetup = mac.setupIncomplete && !mac.rePair
        val title = when {
            abandonRePair -> R.string.macs_abandon_repair_title
            discardSetup -> R.string.macs_discard_setup_title
            else -> R.string.macs_remove_local_title
        }
        val confirm = when {
            abandonRePair -> R.string.macs_abandon_repair_confirm
            discardSetup -> R.string.macs_discard_setup_confirm
            else -> R.string.macs_remove_local_confirm
        }
        val description = when {
            abandonRePair -> R.string.macs_abandon_repair_description
            discardSetup -> R.string.macs_discard_setup_description
            else -> R.string.macs_remove_local_description
        }
        AlertDialog(
            onDismissRequest = { if (!removing) removal = null },
            title = { Text(stringResource(title, mac.label)) },
            text = { Text(stringResource(description)) },
            confirmButton = {
                TextButton(enabled = !removing, onClick = {
                    removing = true
                    removalError = null
                    scope.launch {
                        try {
                            onRemove(mac)
                        } catch (_: PairingRecoveryInProgress) {
                            removalError = R.string.pairing_receipt_in_progress
                        } catch (_: OrdinaryPairingReplacementPending) {
                            removalError = R.string.macs_remove_local_pairing_pending
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (_: Exception) {
                            removalError = if (abandonRePair) R.string.macs_abandon_repair_failed else R.string.macs_remove_local_failed
                        } finally {
                            removal = null
                            removing = false
                            onChanged()
                        }
                    }
                }) { Text(stringResource(confirm)) }
            },
            dismissButton = {
                TextButton(enabled = !removing, onClick = { removal = null }) { Text(stringResource(android.R.string.cancel)) }
            },
        )
    }
    val error: @Composable () -> Unit = {
        removalError?.let { Text(stringResource(it), Modifier.semantics { liveRegion = LiveRegionMode.Polite }, color = MaterialTheme.colorScheme.error) }
    }
    when (state) {
        MacInventoryState.Loading -> TabPage(stringResource(R.string.nav_macs)) { insets ->
            LinearProgressIndicator(Modifier.padding(insets).fillMaxWidth())
        }
        MacInventoryState.Unavailable -> TabPage(stringResource(R.string.nav_macs)) { insets ->
            Box(Modifier.padding(insets).padding(horizontal = Edge, vertical = 8.dp)) {
                StateCard(stringResource(R.string.macs_unavailable), stringResource(R.string.macs_unavailable_description),
                    drawing = { MacDrawing(null, MacScreen.OFF, 56.dp) }, below = { CardAction(R.string.macs_retry, onChanged) })
            }
        }
        is MacInventoryState.Ready -> {
            val mac = state.macs.singleOrNull { it.recordID == opened }
            val close = { removalError = null; openedID = null }
            val details: @Composable ColumnScope.(StoredMac, MacRoutingControls, MacStatus) -> Unit = { shown, controls, current ->
                MacDetails(shown, controls, current, error, update, removable = !(checking && shown.setupIncomplete)) { removal = shown }
            }
            BoxWithConstraints {
                if (mac != null && !fitsPanes(maxWidth)) {
                    val controls = routing(mac)
                    val current = statusOf(mac)
                    SubPage(mac.label, macLine(current.link, controls.model, macProblem(mac.recordID, current.link)), onBack = close) { details(mac, controls, current) }
                } else MacRows(state.macs, statusOf, routing, onOpen = { removalError = null; openedID = it.recordID.copyBytes() }, onPair = onPair, pairLabel = pairLabel,
                    notice = error.takeIf { removalError != null && mac == null }, open = mac) {
                    if (mac != null) key(mac.recordID) { DetailPane(mac.label, onClose = close) {
                        val controls = routing(mac)
                        val current = statusOf(mac)
                        // The last line can scroll out from under the button.
                        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                            Column(Modifier.widthIn(max = 560.dp).fillMaxWidth().padding(start = Edge, end = Edge, top = 8.dp, bottom = 96.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                Text(mac.label, Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineSmall)
                                Text(macLine(current.link, controls.model, macProblem(mac.recordID, current.link)), Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                details(mac, controls, current)
                            }
                        }
                    } } else if (state.macs.isNotEmpty()) Text(stringResource(R.string.macs_select), Modifier.padding(Edge * 2), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

/** What the phone knows about one Mac and can do with it, on its own page or in the pane beside the list. */
@Composable
private fun ColumnScope.MacDetails(mac: StoredMac, controls: MacRoutingControls, current: MacStatus, error: @Composable () -> Unit,
    update: @Composable (StoredMac) -> Unit, removable: Boolean, onRemove: () -> Unit) {
    // It checks once when it opens. After that the connection keeps its own pace.
    LaunchedEffect(mac.recordID) { if (!mac.setupIncomplete) controls.onRefresh() }
    var tried by remember(mac.recordID) { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        MacDrawing(LocalMacKinds.current(mac.recordID), macScreen(current.link), 112.dp)
        Rule(4.dp)
    }
    error()
    if (mac.setupIncomplete) {
        Text(stringResource(if (mac.rePair) R.string.pairing_repair_pending else R.string.macs_setup_incomplete_description))
    } else current.link.missing?.let { Text(stringResource(it)) }
    // The line above already says it all about a Mac that sleeps, or a phone that is offline.
    macProblem(mac.recordID, current.link)?.takeIf { it != MacProblem.Asleep && it != MacProblem.PhoneOffline }?.let { Text(problemDetail(it)) }
    // Only after a tap on this page. The attempts that the phone makes by itself stay silent.
    if (tried && current.link == MacLink.CONNECTING) Text(stringResource(R.string.macs_trying_again), Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    current.repair?.let { Button(onClick = { tried = true; it.run() }, modifier = Modifier.widthIn(max = 480.dp).fillMaxWidth()) { Text(stringResource(it.label)) }; LastAttempt(it) }
    // An expired pairing gets no requests, so where they went does not matter.
    if (!current.link.broken) {
        Panel { RoutingStatusContent(controls, mac.label, reachable = current.link.reaches) }
        update(mac)
    }
    ListRow(stringResource(when {
        !mac.setupIncomplete -> R.string.macs_remove_local
        mac.rePair -> R.string.macs_abandon_repair
        else -> R.string.macs_discard_setup
    }), minHeight = 56.dp, titleColor = MaterialTheme.colorScheme.error, enabled = removable, onClick = onRemove)
}
