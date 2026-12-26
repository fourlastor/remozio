package dev.sebastiano.remozio.android.enrollment

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.SideEffect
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
import dev.sebastiano.remozio.android.requests.BandAction
import dev.sebastiano.remozio.android.routing.MacRoutingControls
import dev.sebastiano.remozio.android.routing.RoutingStatusContent
import dev.sebastiano.remozio.android.routing.rememberRoutingControls
import dev.sebastiano.remozio.android.ui.Band
import dev.sebastiano.remozio.android.ui.BandScreen
import dev.sebastiano.remozio.android.ui.Side
import dev.sebastiano.remozio.android.ui.SubPage
import dev.sebastiano.remozio.android.ui.TextButton
import dev.sebastiano.remozio.android.ui.alignLabelToStart
import dev.sebastiano.remozio.android.updates.MacUpdateStatusContent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch

@Composable
internal fun StoredMacList(onPair: () -> Unit) {
    val app = LocalContext.current.applicationContext as RemozioApplication
    val reader = app.macs
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var retry by remember { mutableIntStateOf(0) }
    val state by produceState<MacInventoryState>(MacInventoryState.Loading, reader, lifecycle, retry) {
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
    }, routing = { mac -> rememberRoutingControls(mac.recordID) }, update = { mac -> MacUpdateStatusContent(mac.recordID) },
        receipt = { mac, receiptState -> PairingReceiptControl(mac, status = receiptState, onChecked = { retry++ }) })
}

/** The list and the page of one Mac, without their storage. The caller reads the Macs, removes them and gives their live status. */
@Composable
internal fun StoredMacSurface(state: MacInventoryState, onChanged: () -> Unit, onPair: () -> Unit,
    onRemove: suspend (StoredMac) -> Unit, routing: @Composable (StoredMac) -> MacRoutingControls, update: @Composable (StoredMac) -> Unit,
    receipt: @Composable (StoredMac, MutableState<ReceiptCheckState>) -> Unit) {
    val scope = rememberCoroutineScope()
    var opened by remember { mutableStateOf<CborValue.Bytes?>(null) }
    var removal by remember { mutableStateOf<StoredMac?>(null) }
    var removing by remember { mutableStateOf(false) }
    var removalError by remember { mutableStateOf<Int?>(null) }
    val receiptStates = remember { mutableMapOf<CborValue.Bytes, MutableState<ReceiptCheckState>>() }
    removal?.let { mac ->
        val abandonRePair = mac.setupIncomplete && mac.rePair
        val discardSetup = mac.setupIncomplete && !mac.rePair
        val title = when {
            abandonRePair -> R.string.macs_abandon_repair
            discardSetup -> R.string.macs_discard_setup
            else -> R.string.macs_remove_local
        }
        val description = when {
            abandonRePair -> R.string.macs_abandon_repair_description
            discardSetup -> R.string.macs_discard_setup_description
            else -> R.string.macs_remove_local_description
        }
        AlertDialog(
            onDismissRequest = { if (!removing) removal = null },
            title = { Text(stringResource(title)) },
            text = { Text(stringResource(description, mac.label)) },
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
                }) { Text(stringResource(title)) }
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
        MacInventoryState.Loading -> BandScreen {
            Band(stringResource(R.string.macs_loading))
            LinearProgressIndicator(Modifier.fillMaxWidth())
        }
        MacInventoryState.Unavailable -> BandScreen(solid = false) {
            Band(stringResource(R.string.macs_unavailable), stringResource(R.string.macs_unavailable_description), solid = false)
            BandAction(R.string.macs_retry, onChanged)
        }
        is MacInventoryState.Ready -> {
            SideEffect { receiptStates.keys.retainAll(state.macs.filter { it.setupIncomplete }.map { it.recordID }.toSet()) }
            val mac = state.macs.singleOrNull { it.recordID == opened }
            if (mac == null) {
                MacRows(state.macs, routing, onOpen = { removalError = null; opened = it.recordID }, onPair = onPair,
                    notice = { if (removalError != null) androidx.compose.foundation.layout.Box(Modifier.padding(horizontal = Side, vertical = 16.dp)) { error() } })
                return
            }
            val receiptState = remember(receiptStates, mac.recordID) {
                receiptStates.getOrPut(mac.recordID) { mutableStateOf(ReceiptCheckState.IDLE) }
            }
            val controls = routing(mac)
            SubPage(mac.label, macLine(mac, controls.model), onBack = { removalError = null; opened = null }) {
                error()
                if (mac.setupIncomplete) {
                    Text(stringResource(if (mac.rePair) R.string.pairing_repair_pending else R.string.macs_setup_incomplete_description))
                    receipt(mac, receiptState)
                } else {
                    RoutingStatusContent(controls, mac.label)
                    HorizontalDivider()
                    update(mac)
                }
                HorizontalDivider()
                TextButton(enabled = !mac.setupIncomplete || receiptState.value != ReceiptCheckState.CHECKING, onClick = { removal = mac },
                    modifier = Modifier.alignLabelToStart()) {
                    Text(stringResource(when {
                        !mac.setupIncomplete -> R.string.macs_remove_local
                        mac.rePair -> R.string.macs_abandon_repair
                        else -> R.string.macs_discard_setup
                    }), color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
}
