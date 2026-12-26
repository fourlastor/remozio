package dev.sebastiano.remozio.android.enrollment

import androidx.compose.foundation.layout.Column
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
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.routing.MacRoutingAvailability
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import dev.sebastiano.remozio.android.routing.modeLabel
import dev.sebastiano.remozio.android.routing.reasonLabel
import dev.sebastiano.remozio.android.ui.Band
import dev.sebastiano.remozio.android.ui.BandScreen
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.Mark
import dev.sebastiano.remozio.android.ui.OutlinedButton
import dev.sebastiano.remozio.android.ui.Side
import dev.sebastiano.remozio.android.ui.StateMark
import dev.sebastiano.remozio.android.ui.TextButton
import dev.sebastiano.remozio.android.ui.alignLabelToStart

/** One row for each Mac. The page of a Mac keeps its details and Remove. */
@Composable
internal fun MacRows(macs: List<StoredMac>, routing: @Composable (StoredMac) -> MacRoutingDisplay?, onOpen: (StoredMac) -> Unit,
    onSetAway: (StoredMac) -> Unit, onPair: () -> Unit) {
    val states = macs.map { mac -> key(mac.recordID) { mac to routing(mac) } }
    val reachable = states.count { (mac, state) -> !mac.setupIncomplete && state?.availability == MacRoutingAvailability.ONLINE }
    BandScreen {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
            Band(stringResource(R.string.nav_macs), stringResource(R.string.macs_reachable, reachable, macs.size))
            states.forEach { (mac, state) -> key(mac.recordID) { MacRow(mac, state, onlyMac = macs.size == 1, { onOpen(mac) }, { onSetAway(mac) }) } }
            TextButton(onPair, Modifier.padding(horizontal = Side, vertical = 8.dp).alignLabelToStart()) { Text(stringResource(R.string.pairing_setup_title)) }
        }
    }
}

@Composable
private fun MacRow(mac: StoredMac, state: MacRoutingDisplay?, onlyMac: Boolean, onOpen: () -> Unit, onSetAway: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val online = !mac.setupIncomplete && state?.availability == MacRoutingAvailability.ONLINE
    val current = state?.currentMode
    val known = state?.lastKnownMode
    val line = when {
        mac.setupIncomplete -> stringResource(R.string.macs_setup_incomplete)
        online && current != null -> stringResource(if (state.destination == RoutingStatusDestination.PHONES) R.string.macs_line_away else R.string.macs_line_here,
            stringResource(modeLabel(current)))
        known != null -> stringResource(R.string.macs_line_offline_mode, stringResource(modeLabel(known)))
        else -> stringResource(R.string.macs_line_offline)
    }
    ListRow(mac.label, minHeight = 72.dp, large = true, top = onlyMac, bright = true, support = line, onClick = onOpen,
        supportColor = if (mac.setupIncomplete) colors.error else colors.onSurfaceVariant,
        mark = { StateMark(if (online) Mark.REACHABLE else Mark.UNREACHABLE, if (mac.setupIncomplete) colors.error else colors.primary, 24.dp) },
        below = {
            if (onlyMac && online) {
                state.reason?.let { Text(stringResource(reasonLabel(it)), style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant) }
                if (state.canSetAway) OutlinedButton(onSetAway, Modifier.padding(top = 8.dp)) { Text(stringResource(R.string.routing_set_away)) }
            }
        },
        end = { StateMark(Mark.CHEVRON, colors.onSurfaceVariant) })
}
