package dev.sebastiano.remozio.android.enrollment

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.ui.res.painterResource
import dev.sebastiano.remozio.android.requests.CardAction
import dev.sebastiano.remozio.android.ui.Edge
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.LocalMacKinds
import dev.sebastiano.remozio.android.ui.MacInRow
import dev.sebastiano.remozio.android.ui.MacDrawing
import dev.sebastiano.remozio.android.ui.MacScreen
import dev.sebastiano.remozio.android.ui.Panes
import dev.sebastiano.remozio.android.ui.Place
import dev.sebastiano.remozio.android.ui.StateCard
import dev.sebastiano.remozio.android.ui.TabPage
import dev.sebastiano.remozio.android.ui.focusRing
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
import dev.sebastiano.remozio.android.requests.MacLink
import dev.sebastiano.remozio.android.requests.MacStatus
import dev.sebastiano.remozio.android.requests.macProblem
import dev.sebastiano.remozio.android.requests.problemLine
import dev.sebastiano.remozio.android.relay.MacProblem
import dev.sebastiano.remozio.android.routing.MacRoutingAvailability
import dev.sebastiano.remozio.android.routing.MacRoutingControls
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import dev.sebastiano.remozio.android.routing.modeLabel

/** One row for each Mac. The page of a Mac keeps its details and Remove. [detail] is the page of the Mac that is [open], in the pane beside the rows. */
@Composable
internal fun MacRows(macs: List<StoredMac>, status: @Composable (StoredMac) -> MacStatus, routing: @Composable (StoredMac) -> MacRoutingControls, onOpen: (StoredMac) -> Unit, onPair: () -> Unit,
    pairLabel: Int = R.string.pairing_setup_title, notice: (@Composable () -> Unit)? = null,
    open: StoredMac? = null, detail: @Composable () -> Unit = {}) {
    TabPage(stringResource(R.string.nav_macs), action = {
        val label = stringResource(pairLabel)
        // Material hides the text of this button from a screen reader, so the icon has the name.
        // It stays above the list, so it never scrolls away. Without a Mac, the card has this action.
        if (macs.isNotEmpty()) ExtendedFloatingActionButton({ Text(label) }, { Icon(painterResource(R.drawable.ic_add), label) }, onPair, Modifier.focusRing(),
            containerColor = MaterialTheme.colorScheme.secondaryContainer, contentColor = MaterialTheme.colorScheme.onSecondaryContainer)
    }) { insets -> Panes(insets, detail = { pane -> if (pane) detail() }, list = {
        // The last row can scroll out from under the button.
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(start = Edge, end = Edge, top = 8.dp, bottom = 96.dp)) {
            if (notice != null) Box(Modifier.padding(bottom = 16.dp)) { notice() }
            if (macs.isEmpty()) StateCard(stringResource(R.string.no_macs_paired), stringResource(R.string.pairing_empty_description),
                drawing = { MacDrawing(null, MacScreen.OFF, 56.dp) }, below = { CardAction(pairLabel, onPair) })
            macs.forEachIndexed { index, mac -> key(mac.recordID) { MacRow(mac, status(mac), routing(mac).model, Place(index, macs.size), open = mac.recordID == open?.recordID) { onOpen(mac) } } }
        }
    }) }
}

/** The state of this Mac, and where its requests go while the phone reaches it. An old answer never reads as a current one. */
@Composable
internal fun macLine(link: MacLink, model: MacRoutingDisplay, problem: MacProblem? = null): String {
    val current = model.currentMode
    val known = model.lastKnownMode ?: current
    return when {
        // The page of the Mac still has the last known mode. Both together do not fit in a row.
        problem != null -> problemLine(problem)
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
private fun MacRow(mac: StoredMac, status: MacStatus, model: MacRoutingDisplay, place: Place, open: Boolean, onOpen: () -> Unit) {
    val link = status.link
    ListRow(mac.label, minHeight = 80.dp, place = place, open = open, support = macLine(link, model, macProblem(mac.recordID, link)), onClick = onOpen, clickLabel = stringResource(R.string.macs_open),
        supportColor = if (link.broken) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        mark = { MacInRow(LocalMacKinds.current(mac.recordID), macScreen(link), 48.dp) },
        end = status.repair?.takeIf { link.troubled }?.let { { FilledTonalButton(it.run, Modifier.focusRing()) { Text(stringResource(it.label)) } } })
}

internal fun macScreen(link: MacLink) = when {
    link.reaches -> MacScreen.ON
    link == MacLink.CONNECTING -> MacScreen.CHECKS
    else -> MacScreen.OFF
}
