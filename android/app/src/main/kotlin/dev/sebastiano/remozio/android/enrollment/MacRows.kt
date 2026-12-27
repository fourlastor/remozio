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
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.remozio.protocol.RoutingStatusDestination
import dev.remozio.protocol.RoutingStatusMode
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.requests.BandAction
import dev.sebastiano.remozio.android.requests.MacLink
import dev.sebastiano.remozio.android.requests.MacStatus
import dev.sebastiano.remozio.android.routing.MacRoutingAvailability
import dev.sebastiano.remozio.android.routing.MacRoutingControls
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import dev.sebastiano.remozio.android.routing.modeLabel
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
internal fun MacRows(macs: List<StoredMac>, status: @Composable (StoredMac) -> MacStatus, routing: @Composable (StoredMac) -> MacRoutingControls, onOpen: (StoredMac) -> Unit, onPair: () -> Unit,
    pairLabel: Int = R.string.pairing_setup_title, notice: @Composable ColumnScope.() -> Unit = {}) {
    val states = macs.map { mac -> key(mac.recordID) { Triple(mac, status(mac).link, routing(mac).model) } }
    val troubled = states.count { (_, link) -> link.troubled }
    BandScreen {
        Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState())) {
            if (macs.isEmpty()) {
                Band(stringResource(R.string.no_macs_paired), stringResource(R.string.pairing_empty_description))
                notice()
                BandAction(pairLabel, onPair)
            } else {
                Band(stringResource(R.string.nav_macs), if (troubled > 0) pluralStringResource(R.plurals.macs_attention, troubled, troubled) else pluralStringResource(R.plurals.macs_count, macs.size, macs.size))
                notice()
                states.forEach { (mac, link, model) -> key(mac.recordID) { MacRow(mac, link, model) { onOpen(mac) } } }
                TextButton(onPair, Modifier.padding(horizontal = Side, vertical = 8.dp).alignLabelToStart()) { Text(stringResource(pairLabel)) }
            }
        }
    }
}

/** The state of this Mac, and where its requests go while the phone reaches it. An old answer never reads as a current one. */
@Composable
internal fun macLine(link: MacLink, model: MacRoutingDisplay): String {
    val current = model.currentMode
    val known = model.lastKnownMode ?: current
    return when {
        link == MacLink.UNREACHABLE && known != null -> stringResource(R.string.macs_line_offline_mode, stringResource(modeLabel(known)))
        link == MacLink.CONNECTING && known != null -> stringResource(modeLabel(known))
        link != MacLink.CONNECTED -> stringResource(link.line)
        model.availability == MacRoutingAvailability.INCOMPATIBLE -> stringResource(R.string.routing_incompatible)
        current == null -> stringResource(link.line)
        current == RoutingStatusMode.PRESENT -> stringResource(R.string.routing_to_mac)
        current == RoutingStatusMode.AWAY -> stringResource(R.string.routing_to_phones)
        else -> stringResource(if (model.destination == RoutingStatusDestination.PHONES) R.string.macs_line_away else R.string.macs_line_here,
            stringResource(modeLabel(current)))
    }
}

@Composable
private fun MacRow(mac: StoredMac, link: MacLink, model: MacRoutingDisplay, onOpen: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    ListRow(mac.label, minHeight = 72.dp, large = true, bright = true, support = macLine(link, model), onClick = onOpen,
        clickLabel = stringResource(R.string.macs_open),
        supportColor = if (link.broken) colors.error else colors.onSurfaceVariant,
        mark = { StateMark(if (link.reaches || link == MacLink.CONNECTING) Mark.REACHABLE else Mark.UNREACHABLE, if (link.broken) colors.error else colors.primary, 24.dp) })
}
