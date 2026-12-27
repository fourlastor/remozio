package dev.sebastiano.remozio.android.requests

import dev.sebastiano.remozio.android.ui.alignLabelToStart
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.runtime.key
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.enrollment.MacInventoryState
import dev.sebastiano.remozio.android.enrollment.StoredMac
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import dev.sebastiano.remozio.android.routing.rememberRoutingDisplay
import dev.remozio.protocol.RoutingStatusDestination
import dev.remozio.protocol.RoutingStatusMode
import dev.remozio.protocol.RoutingStatusReason
import dev.sebastiano.remozio.android.ui.Band
import dev.sebastiano.remozio.android.ui.BandLine
import dev.sebastiano.remozio.android.ui.BandScreen
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.Mark
import dev.sebastiano.remozio.android.ui.RowsHeading
import dev.sebastiano.remozio.android.ui.Side
import dev.sebastiano.remozio.android.ui.StateMark
import dev.sebastiano.remozio.android.ui.alignLabelToEnd
import androidx.compose.ui.res.pluralStringResource
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import dev.sebastiano.remozio.android.ui.Button
import dev.sebastiano.remozio.android.ui.TextButton

@Composable
internal fun CombinedCommandInboxScreen(onPair: () -> Unit, navigation: CommandInboxNavigation,
    onRepair: (CborValue.Bytes) -> Unit, onCheck: (CborValue.Bytes) -> Unit, pairingOpen: Boolean, pairLabel: Int) {
    val app = LocalContext.current.applicationContext as RemozioApplication
    val runtime = app.foregroundCommands
    val denying by app.denials.pending.collectAsStateWithLifecycle()
    val state by runtime.state.collectAsStateWithLifecycle()
    val manualRetry by runtime.manualRetry.collectAsStateWithLifecycle()
    // A pairing that the Mac did not confirm has no connection, so only the list of Macs knows it.
    val unfinished by produceState<StoredMac?>(null, state, pairingOpen) {
        val macs = if ((state as? ForegroundCommandState.Ready)?.owners?.isEmpty() == true) (app.macs.read() as? MacInventoryState.Ready)?.macs else null
        value = macs?.firstOrNull { it.setupIncomplete }
    }
    CombinedCommandInboxSurface(state, onPair, runtime::refresh, navigation, unfinished = unfinished, onCheck = onCheck, pairLabel = pairLabel, onReconnect = runtime::reconnect,
        onRepair = onRepair, manualRetry = manualRetry, denying = denying,
        routing = { rememberRoutingDisplay(it) },
        notificationWarning = { dev.sebastiano.remozio.android.push.NotificationWarningRow() })
}

/** Selection belongs to the display. All foreground connection jobs remain app-owned. */
@Composable
internal fun CombinedCommandInboxSurface(state: ForegroundCommandState, onPair: () -> Unit, onRetry: () -> Unit,
    navigation: CommandInboxNavigation = remember { CommandInboxNavigation() },
    onReconnect: (CommandConnection) -> Unit = { onRetry() },
    onRepair: ((CborValue.Bytes) -> Unit)? = null, manualRetry: Set<CborValue.Bytes> = emptySet(),
    denying: Set<String> = emptySet(),
    unfinished: StoredMac? = null, onCheck: (CborValue.Bytes) -> Unit = {}, pairLabel: Int = R.string.pairing_setup_title,
    routing: @Composable (CborValue.Bytes) -> MacRoutingDisplay? = { null },
    notificationWarning: @Composable () -> Unit = {}) {
    val ready = state is ForegroundCommandState.Ready
    val owners = (state as? ForegroundCommandState.Ready)?.owners.orEmpty()
    val route by navigation.state.collectAsStateWithLifecycle()
    val inbox = rememberInbox(owners, denying)
    val (open, others) = inbox.waiting to inbox.others
    val links = owners.associateWith { owner -> key(owner.recordID) { macLink(owner, owner.recordID in manualRetry, open.any { it.owner.recordID == owner.recordID }) } }
    val unsettled = owners.filter { links.getValue(it) != MacLink.CONNECTED }
    val unchecked = others.any { it.session.snapshot(RequestElapsedClock::now).status == null }
    val routes = owners.map { owner -> key(owner.recordID) { routing(owner.recordID) } }
    val headline = when {
        !ready -> null
        open.isNotEmpty() -> InboxHeadline.WAITING
        owners.isEmpty() -> if (unfinished != null) InboxHeadline.UNFINISHED else InboxHeadline.NO_MACS
        else -> unsettled.minOfOrNull { links.getValue(it).headline } ?: if (unchecked) InboxHeadline.CONNECTING else InboxHeadline.NOTHING
    }
    val solid = headline?.solid == true
    val band: @Composable () -> Unit = {
        InboxBand(state, headline, open.size, owners, unsettled.filter { links.getValue(it).headline == headline }, routes, unfinished?.label)
    }
    // One Mac without a connection is what the band already says. Then only the way out follows.
    val onlyTask = unsettled.size == 1 && open.isEmpty()
    BandScreen(solid) {
        BoxWithConstraints(Modifier.weight(1f).fillMaxWidth()) {
            val twoPanes = maxWidth >= 840.dp && inbox.finished.isNotEmpty()
            fun LazyListScope.row(request: ScopedCommandRequest, finished: Boolean = false) = item(key = request.key) {
                val macName = commandMacLabel(request.owner, owners)
                CommandRequestRow(request, finished, macName, macName, request.connection.record.enrollment.phoneID,
                    onOpen = { navigation.show(request) },
                    accountName = commandReviewAccountSuffix(request.owner, owners)?.let { stringResource(R.string.commands_account_suffix, it) },
                    denying = isDenying(request, denying))
            }
            val waitingItems: LazyListScope.() -> Unit = {
                open.forEach { row(it) }
                if (open.isNotEmpty()) item(key = "closed") { BandLine(4.dp) }
                item(key = "notices") {
                    notificationWarning()
                    Column(Modifier.widthIn(max = 720.dp).padding(horizontal = Side), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        InboxNotices(route, navigation)
                    }
                }
                others.forEach { row(it) }
                if (state == ForegroundCommandState.Unavailable) item(key = "retry") { BandAction(R.string.macs_retry, onRetry) }
                if (ready && owners.isEmpty()) item(key = "pair") {
                    if (unfinished != null) BandAction(R.string.pairing_check_again) { onCheck(unfinished.recordID) }
                    else BandAction(pairLabel, onPair)
                }
                items(unsettled, key = { "connection:${commandIdentityText(it.recordID)}" }) { owner ->
                    CommandPeerStatus(owner, owners, onRetry, onReconnect, onRepair, owner.recordID in manualRetry, onlyTask)
                }
            }
            val finishedItems: LazyListScope.() -> Unit = {
                if (inbox.finished.isNotEmpty()) item(key = "finished") { RowsHeading(stringResource(R.string.commands_finished)) }
                inbox.finished.forEach { row(it, finished = true) }
            }
            val end = PaddingValues(bottom = 16.dp)
            if (twoPanes) Column {
                band()
                Row(Modifier.weight(1f)) {
                    LazyColumn(Modifier.weight(.64f).fillMaxHeight(), contentPadding = end, content = waitingItems)
                    LazyColumn(Modifier.weight(.36f).fillMaxHeight(), contentPadding = end, content = finishedItems)
                }
            } else LazyColumn(Modifier.fillMaxSize(), contentPadding = end) {
                // A list keeps its first row in place. The band stays first, so a new request never arrives above the screen.
                item(key = "band") { band() }
                waitingItems()
                finishedItems()
            }
        }
    }
}

private class Inbox(val waiting: List<ScopedCommandRequest>, val others: List<ScopedCommandRequest>, val finished: List<ScopedCommandRequest>)

private fun isDenying(request: ScopedCommandRequest, denying: Set<String>) = CommandNotificationTarget.from(request).encode() in denying

/** [Inbox.waiting] has what the phone can still answer. [Inbox.others] has what did not finish but needs no answer. */
@Composable
private fun rememberInbox(owners: List<StoredCommandOwner>, denying: Set<String>): Inbox {
    val requestFlow = remember(owners) { observeCommandInbox(owners) }
    // The first frame already has the requests that the phone holds, so it never claims that nothing waits.
    val received = key(requestFlow) { requestFlow.collectAsStateWithLifecycle(remember { currentCommandInbox(owners) }).value }
    val sections = rememberInboxSections(received.filter { it.isCurrent(owners) }) { it.session.snapshot(RequestElapsedClock::now).status }
    val answerable = rememberAnswerable(sections.waiting, denying) { isDenying(it, denying) }
    val (open, others) = sections.waiting.partition { it.key in answerable }
    return Inbox(open, others, sections.finished)
}

/** Reports the number that the band also shows, for the pages without the band. */
@Composable
internal fun WaitingCount(state: ForegroundCommandState, denying: Set<String>, onCount: (Int) -> Unit) {
    val count = rememberInbox((state as? ForegroundCommandState.Ready)?.owners.orEmpty(), denying).waiting.size
    SideEffect { onCount(count) }
}

/** The most urgent one is first. Only [solid] ones say what waits, as far as the phone can tell. */
internal enum class InboxHeadline(val solid: Boolean) {
    WAITING(true), NEEDS_PAIRING(false), UNAVAILABLE(false), UNREACHABLE(false), INCOMPLETE(false), CONNECTING(false), UNFINISHED(false), NO_MACS(true), NOTHING(true),
}

internal enum class MacLink(val headline: InboxHeadline) {
    CONNECTED(InboxHeadline.NOTHING), CONNECTING(InboxHeadline.CONNECTING), INCOMPLETE(InboxHeadline.INCOMPLETE),
    UNREACHABLE(InboxHeadline.UNREACHABLE), UNAVAILABLE(InboxHeadline.UNAVAILABLE), NEEDS_PAIRING(InboxHeadline.NEEDS_PAIRING),
}

@Composable
private fun macLink(owner: StoredCommandOwner, offerRetry: Boolean, asks: Boolean): MacLink {
    val connection = owner.connection ?: return MacLink.UNAVAILABLE
    val state by connection.connectionState.collectAsStateWithLifecycle()
    val limited by connection.capacityLimited.collectAsStateWithLifecycle()
    val settled by connection.settled.collectAsStateWithLifecycle()
    return when (state) {
        CommandConnectionState.CONNECTED -> when {
            limited -> MacLink.INCOMPLETE
            // The Mac sends its waiting requests just after the connection opens. When one already asks, the band shows it.
            settled || asks -> MacLink.CONNECTED
            else -> MacLink.CONNECTING
        }
        CommandConnectionState.CONNECTING -> MacLink.CONNECTING
        // Between automatic attempts a peer still counts as connecting.
        CommandConnectionState.DISCONNECTED -> if (offerRetry) MacLink.UNREACHABLE else MacLink.CONNECTING
        CommandConnectionState.CLOSED -> MacLink.UNAVAILABLE
        CommandConnectionState.RECOVERY_REQUIRED -> MacLink.NEEDS_PAIRING
    }
}

/** The keys of the requests that the phone can still answer. Time alone also changes them. */
@Composable
private fun rememberAnswerable(waiting: List<ScopedCommandRequest>, denying: Set<String>, isDenying: (ScopedCommandRequest) -> Boolean): Set<String> {
    fun read() = waiting.filter { needsAnswer(it.session.snapshot(RequestElapsedClock::now).status, isDenying(it)) }.map { it.key }.toSet()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { while (isActive) { delay(1_000); tick++ } }
    }
    return remember(waiting, denying, tick) { read() }
}

@Composable
private fun InboxBand(state: ForegroundCommandState, headline: InboxHeadline?, waiting: Int, owners: List<StoredCommandOwner>,
    affected: List<StoredCommandOwner>, routes: List<MacRoutingDisplay?>, unfinished: String?) {
    val name = affected.singleOrNull()?.let { commandMacLabel(it, owners) }
    val macs = pluralStringResource(R.plurals.macs_count, affected.size, affected.size)
    val title = when (headline) {
        null -> stringResource(if (state == ForegroundCommandState.Unavailable) R.string.macs_unavailable else R.string.macs_loading)
        InboxHeadline.WAITING -> pluralStringResource(R.plurals.commands_waiting, waiting, waiting)
        InboxHeadline.NEEDS_PAIRING -> stringResource(R.string.band_needs_pairing, name ?: macs)
        InboxHeadline.UNAVAILABLE -> stringResource(R.string.band_unavailable, name ?: macs)
        InboxHeadline.UNREACHABLE -> stringResource(R.string.band_unreachable, name ?: macs)
        InboxHeadline.INCOMPLETE -> stringResource(R.string.band_incomplete, name ?: macs)
        InboxHeadline.CONNECTING -> if (name != null) stringResource(R.string.band_connecting, name) else stringResource(R.string.commands_waiting_status)
        InboxHeadline.UNFINISHED -> stringResource(R.string.band_unfinished, unfinished.orEmpty())
        InboxHeadline.NO_MACS -> stringResource(R.string.no_macs_paired)
        InboxHeadline.NOTHING -> stringResource(R.string.commands_empty)
    }
    val support = when (headline) {
        InboxHeadline.NEEDS_PAIRING -> stringResource(R.string.band_needs_pairing_detail)
        InboxHeadline.UNREACHABLE -> stringResource(if (affected.size == 1) R.string.band_unknown_there else R.string.band_unknown_elsewhere)
        InboxHeadline.UNAVAILABLE -> stringResource(R.string.band_unavailable_detail)
        InboxHeadline.UNFINISHED -> stringResource(R.string.band_unfinished_detail)
        InboxHeadline.NO_MACS -> stringResource(R.string.pairing_empty_description)
        InboxHeadline.NOTHING -> {
            val only = owners.singleOrNull()
            val destinations = routes.map { it?.destination }
            val toPhones = destinations.count { it == RoutingStatusDestination.PHONES }
            if (only == null) {
                if (null in destinations) stringResource(R.string.band_macs_connected, pluralStringResource(R.plurals.macs_count, owners.size, owners.size))
                else pluralStringResource(R.plurals.band_some_to_phones, toPhones, toPhones, owners.size)
            } else stringResource(when (destinations.single()) {
                RoutingStatusDestination.PHONES -> R.string.band_to_phones
                null -> R.string.band_mac_connected
                // Automatic sends them to the phones as soon as the Mac is locked or idle.
                else -> when {
                    routes.single()?.currentMode != RoutingStatusMode.AUTOMATIC -> R.string.band_stay_on_mac
                    routes.single()?.reason == RoutingStatusReason.ACTIVE -> R.string.band_stay_while_used
                    else -> R.string.band_stay_for_now
                }
            }, only.label)
        }
        else -> null
    }
    Band(title, support, solid = headline?.solid == true)
}

@Composable
private fun InboxNotices(route: CommandNavigationState, navigation: CommandInboxNavigation) {
    if (route.pending != null && route.selected == null) {
        Text(stringResource(R.string.commands_opening_notification))
        TextButton(onClick = navigation::cancelPending, modifier = Modifier.alignLabelToStart()) { Text(stringResource(R.string.commands_keep_browsing)) }
    }
    if (route.unavailable) Text(stringResource(R.string.commands_notification_unavailable), Modifier.padding(vertical = 12.dp))
}

/** The one thing to do about what the band says. */
@Composable
internal fun BandAction(label: Int, onClick: () -> Unit) =
    Button(onClick, Modifier.padding(horizontal = Side, vertical = 16.dp).widthIn(max = 480.dp).fillMaxWidth().heightIn(min = 52.dp)) { Text(stringResource(label)) }

/** [onlyTask]: the band already names this Mac and its state, so only the action follows. */
@Composable
private fun CommandPeerStatus(owner: StoredCommandOwner, owners: List<StoredCommandOwner>, onRetry: () -> Unit,
    onReconnect: (CommandConnection) -> Unit, onRepair: ((CborValue.Bytes) -> Unit)?, offerRetry: Boolean, onlyTask: Boolean) {
    val connection = owner.connection
    val state = connection?.connectionState?.collectAsStateWithLifecycle()?.value
    val limited = connection?.capacityLimited?.collectAsStateWithLifecycle()?.value == true
    val broken = state == CommandConnectionState.RECOVERY_REQUIRED
    val action: Pair<Int, () -> Unit>? = when {
        connection == null || state == null -> R.string.macs_retry to onRetry
        broken -> onRepair?.let { repair -> R.string.commands_pair_again to { repair(owner.recordID) } }
        showsCommandReconnect(state, offerRetry, limited) -> R.string.commands_reconnect to { onReconnect(connection) }
        else -> null
    }
    val detail = when {
        limited -> R.string.commands_capacity
        connection == null || state == null -> R.string.commands_storage_unavailable
        state == CommandConnectionState.CONNECTED -> R.string.commands_connecting
        else -> commandConnectionLabel(state, offerRetry)
    }
    if (onlyTask) {
        if (limited || state == null || state == CommandConnectionState.CLOSED) Text(stringResource(detail), Modifier.padding(start = Side, end = Side, top = 16.dp))
        if (action != null) BandAction(action.first, action.second)
        return
    }
    val account = commandReviewAccountSuffix(owner, owners)?.let { stringResource(R.string.commands_account_suffix, it) }
    ListRow(listOfNotNull(commandMacLabel(owner, owners), account).joinToString(" · "), minHeight = 72.dp,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        support = stringResource(detail), supportColor = if (broken) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        mark = { StateMark(Mark.UNREACHABLE, if (broken) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface) },
        end = { if (action != null) TextButton(action.second, Modifier.alignLabelToEnd()) { Text(stringResource(action.first)) } })
}

/** Between automatic attempts a peer reads as connecting. "Disconnected" appears with the manual retry. */
internal fun commandConnectionLabel(state: CommandConnectionState, offerRetry: Boolean): Int = when (state) {
    CommandConnectionState.CONNECTING -> R.string.commands_connecting
    CommandConnectionState.CONNECTED -> R.string.commands_connected
    CommandConnectionState.DISCONNECTED -> if (offerRetry) R.string.commands_disconnected else R.string.commands_connecting
    CommandConnectionState.CLOSED -> R.string.commands_enrollment_unavailable
    CommandConnectionState.RECOVERY_REQUIRED -> R.string.commands_certificate_recovery
}

internal fun showsCommandReconnect(state: CommandConnectionState, offerRetry: Boolean, limited: Boolean): Boolean =
    limited || state == CommandConnectionState.CLOSED || (state == CommandConnectionState.DISCONNECTED && offerRetry)
