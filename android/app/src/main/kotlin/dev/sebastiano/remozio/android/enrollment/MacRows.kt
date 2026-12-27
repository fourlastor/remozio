package dev.sebastiano.remozio.android.enrollment

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.remozio.protocol.RoutingStatusDestination
import dev.remozio.protocol.RoutingStatusMode
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.requests.BandAction
import dev.sebastiano.remozio.android.routing.MacRoutingAvailability
import dev.sebastiano.remozio.android.routing.MacRoutingControls
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import dev.sebastiano.remozio.android.routing.RoutingAwayAction
import dev.sebastiano.remozio.android.routing.modeLabel
import dev.sebastiano.remozio.android.routing.reasonLabel
import dev.sebastiano.remozio.android.ui.Band
import dev.sebastiano.remozio.android.ui.BandScreen
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.Mark
import dev.sebastiano.remozio.android.ui.Side
import dev.sebastiano.remozio.android.ui.StateMark
import dev.sebastiano.remozio.android.ui.TextButton
import dev.sebastiano.remozio.android.ui.alignLabelToStart

/** One row for each Mac. The page of a Mac keeps its details and Remove. */
@Composable
internal fun MacRows(macs: List<StoredMac>, routing: @Composable (StoredMac) -> MacRoutingControls, onOpen: (StoredMac) -> Unit, onPair: () -> Unit,
    pairLabel: Int = R.string.pairing_setup_title, notice: @Composable ColumnScope.() -> Unit = {}) {
    val states = macs.map { mac -> key(mac.recordID) { mac to routing(mac) } }
    val reachable = states.count { (mac, state) -> isReachable(mac, state.model) }
    BandScreen {
        Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState())) {
            if (macs.isEmpty()) {
                Band(stringResource(R.string.no_macs_paired), stringResource(R.string.pairing_empty_description))
                notice()
                BandAction(pairLabel, onPair)
            } else {
                Band(stringResource(R.string.nav_macs), stringResource(R.string.macs_reachable, reachable, macs.size))
                notice()
                states.forEach { (mac, state) -> key(mac.recordID) { MacRow(mac, state, onlyMac = macs.size == 1) { onOpen(mac) } } }
                TextButton(onPair, Modifier.padding(horizontal = Side, vertical = 8.dp).alignLabelToStart()) { Text(stringResource(pairLabel)) }
            }
        }
    }
}

private fun isReachable(mac: StoredMac, model: MacRoutingDisplay) = !mac.setupIncomplete && model.availability == MacRoutingAvailability.ONLINE

/** Whether the phone reaches this Mac, and where its requests go. An old answer never reads as a current one. */
@Composable
internal fun macLine(mac: StoredMac, model: MacRoutingDisplay): String {
    val current = model.currentMode
    val known = model.lastKnownMode
    return when {
        mac.setupIncomplete -> stringResource(R.string.macs_setup_incomplete)
        model.availability == MacRoutingAvailability.UNKNOWN -> stringResource(R.string.routing_checking)
        model.availability == MacRoutingAvailability.INCOMPATIBLE -> stringResource(R.string.routing_incompatible)
        model.availability == MacRoutingAvailability.CLOSED -> stringResource(R.string.routing_unavailable)
        model.availability == MacRoutingAvailability.OFFLINE -> if (known == null) stringResource(R.string.macs_line_offline)
            else stringResource(R.string.macs_line_offline_mode, stringResource(modeLabel(known)))
        current == null -> stringResource(R.string.routing_no_current_state)
        current == RoutingStatusMode.PRESENT -> stringResource(R.string.routing_to_mac)
        current == RoutingStatusMode.AWAY -> stringResource(R.string.routing_to_phones)
        else -> stringResource(if (model.destination == RoutingStatusDestination.PHONES) R.string.macs_line_away else R.string.macs_line_here,
            stringResource(modeLabel(current)))
    }
}

@Composable
private fun MacRow(mac: StoredMac, state: MacRoutingControls, onlyMac: Boolean, onOpen: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val online = isReachable(mac, state.model)
    ListRow(mac.label, minHeight = 72.dp, large = true, top = onlyMac, bright = true, support = macLine(mac, state.model), onClick = onOpen,
        clickLabel = stringResource(R.string.macs_open),
        supportColor = if (mac.setupIncomplete) colors.error else colors.onSurfaceVariant,
        mark = { StateMark(if (online) Mark.REACHABLE else Mark.UNREACHABLE, if (mac.setupIncomplete) colors.error else colors.primary, 24.dp) },
        below = {
            if (onlyMac && online) {
                state.model.reason?.let { Text(stringResource(reasonLabel(it)), style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant) }
                RoutingAwayAction(state)
            }
        })
}
