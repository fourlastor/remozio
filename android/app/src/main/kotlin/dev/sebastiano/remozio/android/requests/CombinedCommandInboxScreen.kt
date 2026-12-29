package dev.sebastiano.remozio.android.requests

import androidx.compose.ui.platform.LocalDensity
import android.text.format.DateUtils
import dev.sebastiano.remozio.android.ui.alignLabelToStart
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.runtime.key
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.relay.MacProblem
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.enrollment.MacInventoryState
import dev.sebastiano.remozio.android.enrollment.StoredMac
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import dev.sebastiano.remozio.android.routing.rememberRoutingDisplay
import dev.remozio.protocol.RoutingStatusDestination
import dev.remozio.protocol.RoutingStatusMode
import dev.remozio.protocol.RoutingStatusReason
import dev.sebastiano.remozio.android.ui.Edge
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.LocalMacKinds
import dev.sebastiano.remozio.android.ui.MacInRow
import dev.sebastiano.remozio.android.ui.MacDrawing
import dev.sebastiano.remozio.android.ui.MacScreen
import dev.sebastiano.remozio.android.ui.Place
import dev.sebastiano.remozio.android.ui.StateCard
import dev.sebastiano.remozio.android.ui.TabPage
import dev.sebastiano.remozio.android.ui.RowsHeading
import androidx.compose.ui.res.pluralStringResource
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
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
    val reached by runtime.reached.collectAsStateWithLifecycle()
    // A pairing that the Mac did not confirm has no connection, so only the list of Macs knows it.
    val unfinished by produceState<StoredMac?>(null, state, pairingOpen) {
        val macs = if ((state as? ForegroundCommandState.Ready)?.owners?.isEmpty() == true) (app.macs.read() as? MacInventoryState.Ready)?.macs else null
        value = macs?.firstOrNull { it.setupIncomplete }
    }
    CombinedCommandInboxSurface(state, onPair, runtime::refresh, navigation, unfinished = unfinished, onCheck = onCheck, pairLabel = pairLabel, onReconnect = runtime::reconnect,
        onRepair = onRepair, manualRetry = manualRetry, reached = reached, denying = denying,
        routing = { rememberRoutingDisplay(it) },
        notificationWarning = { dev.sebastiano.remozio.android.push.NotificationWarningRow() })
}

/** Selection belongs to the display. All foreground connection jobs remain app-owned. */
@Composable
internal fun CombinedCommandInboxSurface(state: ForegroundCommandState, onPair: () -> Unit, onRetry: () -> Unit,
    navigation: CommandInboxNavigation = remember { CommandInboxNavigation() },
    onReconnect: (CommandConnection) -> Unit = { onRetry() },
    onRepair: ((CborValue.Bytes) -> Unit)? = null, manualRetry: Map<CborValue.Bytes, Long> = emptyMap(), reached: Set<CborValue.Bytes> = emptySet(),
    denying: Set<String> = emptySet(),
    unfinished: StoredMac? = null, onCheck: (CborValue.Bytes) -> Unit = {}, pairLabel: Int = R.string.pairing_setup_title,
    routing: @Composable (CborValue.Bytes) -> MacRoutingDisplay? = { null },
    notificationWarning: @Composable () -> Unit = {}) {
    val ready = state is ForegroundCommandState.Ready
    val owners = (state as? ForegroundCommandState.Ready)?.owners.orEmpty()
    val route by navigation.state.collectAsStateWithLifecycle()
    val inbox = rememberInbox(owners, denying)
    val (open, others) = inbox.waiting to inbox.others
    val links = owners.associateWith { owner -> key(owner.recordID) { macLink(owner, owner.recordID in manualRetry, open.any { it.owner.recordID == owner.recordID }, owner.recordID in reached) } }
    val answering = owners.filter { links.getValue(it).reaches }
    val checking = owners.any { links.getValue(it) == MacLink.CONNECTING }
    // This screen is about requests. A Mac out of reach has its place on the Macs tab, unless no Mac answers at all.
    val shown = owners.filter { links.getValue(it).let { link -> link.missing != null || link.troubled && answering.isEmpty() && !checking } }
    val unchecked = others.any { it.session.snapshot(RequestElapsedClock::now).status == null }
    val routes = answering.map { owner -> key(owner.recordID) { routing(owner.recordID) } }
    val headline = when {
        !ready -> null
        open.isNotEmpty() -> InboxHeadline.WAITING
        owners.isEmpty() -> if (unfinished != null) InboxHeadline.UNFINISHED else InboxHeadline.NO_MACS
        shown.isNotEmpty() -> shown.minOf { links.getValue(it).headline }
        answering.isEmpty() || unchecked -> InboxHeadline.CHECKING
        else -> InboxHeadline.NOTHING
    }
    // One Mac without a connection is what the card already says. Then only the way out follows, in the card.
    val onlyTask = shown.singleOrNull().takeIf { answering.isEmpty() && open.isEmpty() }
    val card: @Composable () -> Unit = {
        InboxCard(state, headline, open, owners, answering, shown.filter { links.getValue(it).headline == headline }, routes, unfinished?.label,
            screen = { owner -> when {
                open.any { it.owner.recordID == owner.recordID } -> MacScreen.ASKS
                links.getValue(owner).troubled -> MacScreen.OFF
                links.getValue(owner) == MacLink.CONNECTING -> MacScreen.CHECKS
                else -> MacScreen.ON
            } }, onOpen = { navigation.show(it) }, below = when {
                state == ForegroundCommandState.Unavailable -> { { CardAction(R.string.macs_retry, onRetry) } }
                ready && owners.isEmpty() -> { {
                    if (unfinished != null) CardAction(R.string.pairing_check_again) { onCheck(unfinished.recordID) } else CardAction(pairLabel, onPair)
                } }
                onlyTask != null -> { { OnlyTask(onlyTask, links.getValue(onlyTask), onRetry, onReconnect, onRepair, manualRetry[onlyTask.recordID]) } }
                else -> null
            })
    }
    val finished = finishedDays(inbox.finished)
    // The record is a copy, so it stays when its request leaves the list.
    var record by rememberSaveable(stateSaver = FinishedRequest.Saver) { mutableStateOf(null) }
    var recordMac by rememberSaveable { mutableStateOf("") }
    record?.let { RequestRecordSheet(it.record(), recordMac, onDismiss = { record = null }) }
    TabPage(stringResource(R.string.nav_requests)) { insets ->
        BoxWithConstraints(Modifier.padding(insets).fillMaxSize()) {
            val twoPanes = maxWidth >= 840.dp && inbox.finished.isNotEmpty()
            fun LazyListScope.row(request: ScopedCommandRequest, place: Place, finished: Boolean = false, dated: Boolean = false) = item(key = request.key) {
                val macName = commandMacLabel(request.owner, owners)
                val accountName = accountName(request.owner, owners)
                CommandRequestRow(request, finished, macName, request.connection.record.enrollment.phoneID, place,
                    onOpen = { navigation.show(request) }, onRecord = { record = it; recordMac = listOfNotNull(macName, accountName).joinToString(" · ") },
                    accountName = accountName, denying = isDenying(request, denying), dated = dated)
            }
            val waitingItems: LazyListScope.() -> Unit = {
                // A list keeps its first row in place. The card stays first, so a new request never arrives above the screen.
                item(key = "card") { card() }
                item(key = "notices") {
                    Column(Modifier.widthIn(max = 720.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        notificationWarning()
                        InboxNotices(route, navigation)
                    }
                }
                if (others.isNotEmpty()) item(key = "others") { Spacer(Modifier.height(16.dp)) }
                others.forEachIndexed { index, request -> row(request, Place(index, others.size)) }
                val rest = shown.filter { it != onlyTask }
                if (rest.isNotEmpty()) item(key = "macs") { Spacer(Modifier.height(16.dp)) }
                itemsIndexed(rest, key = { _, owner -> "connection:${commandIdentityText(owner.recordID)}" }) { index, owner ->
                    CommandPeerStatus(owner, owners, Place(index, rest.size), onRetry, onReconnect, onRepair, links.getValue(owner), manualRetry[owner.recordID])
                }
            }
            val finishedItems: LazyListScope.() -> Unit = {
                finished.forEach { day ->
                    item(key = "day:${day.requests.first().key}") { RowsHeading(day.name ?: stringResource(R.string.commands_finished)) }
                    day.requests.forEachIndexed { index, request -> row(request, Place(index, day.requests.size), finished = true, dated = day.name != null) }
                }
            }
            val edges = PaddingValues(start = Edge, end = Edge, top = 8.dp, bottom = 24.dp)
            if (twoPanes) Row(Modifier.fillMaxSize()) {
                LazyColumn(Modifier.weight(.56f).fillMaxHeight(), contentPadding = edges, content = waitingItems)
                LazyColumn(Modifier.weight(.44f).fillMaxHeight(), contentPadding = edges, content = finishedItems)
            } else LazyColumn(Modifier.fillMaxSize(), contentPadding = edges) {
                waitingItems()
                finishedItems()
            }
        }
    }
}

@Composable
private fun accountName(owner: StoredCommandOwner, owners: List<StoredCommandOwner>) =
    commandReviewAccountSuffix(owner, owners)?.let { stringResource(R.string.commands_account_suffix, it) }

/** [name] is null when the phone cannot place these requests in time. */
private class FinishedDay(val name: String?, val requests: List<ScopedCommandRequest>)

/** Neighbors that ended on the same day. The order of the requests stays the same. */
@Composable
private fun finishedDays(finished: List<ScopedCommandRequest>): List<FinishedDay> = remember(finished, LocalDate.now()) {
    val now = System.currentTimeMillis()
    val dated = finished.map { request ->
        request to request.session.snapshot(RequestElapsedClock::now).status?.let { finishedRequestTimes(it, now)?.ended }
    }
    fun day(ended: Long?) = ended?.let { Instant.ofEpochMilli(it).atZone(ZoneId.systemDefault()).toLocalDate() }
    val groups = mutableListOf<MutableList<Pair<ScopedCommandRequest, Long?>>>()
    dated.forEach { entry ->
        val last = groups.lastOrNull()
        if (last != null && day(last.last().second) == day(entry.second)) last += entry else groups += mutableListOf(entry)
    }
    groups.map { group ->
        FinishedDay(group.first().second?.let { DateUtils.getRelativeTimeSpanString(it, now, DateUtils.DAY_IN_MILLIS).toString() }, group.map { it.first })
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

/** Reports the number of requests that wait, for the pages that do not show them. */
@Composable
internal fun WaitingCount(state: ForegroundCommandState, denying: Set<String>, onCount: (Int) -> Unit) {
    val count = rememberInbox((state as? ForegroundCommandState.Ready)?.owners.orEmpty(), denying).waiting.size
    SideEffect { onCount(count) }
}

/** The most urgent one is first. */
internal enum class InboxHeadline {
    WAITING, NEEDS_PAIRING, UNAVAILABLE, UNREACHABLE, INCOMPLETE, CHECKING, UNFINISHED, NO_MACS, NOTHING,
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
private fun InboxCard(state: ForegroundCommandState, headline: InboxHeadline?, open: List<ScopedCommandRequest>, owners: List<StoredCommandOwner>, answering: List<StoredCommandOwner>,
    affected: List<StoredCommandOwner>, routes: List<MacRoutingDisplay?>, unfinished: String?, screen: (StoredCommandOwner) -> MacScreen,
    onOpen: (ScopedCommandRequest) -> Unit, below: (@Composable ColumnScope.() -> Unit)?) {
    val name = affected.singleOrNull()?.let { commandMacLabel(it, owners) }
    val macs = pluralStringResource(R.plurals.macs_count, affected.size, affected.size)
    val only = open.singleOrNull()
    val title = when (headline) {
        null -> if (state == ForegroundCommandState.Unavailable) stringResource(R.string.macs_unavailable) else null
        InboxHeadline.WAITING -> if (only != null) stringResource(R.string.commands_asking, commandMacLabel(only.owner, owners))
            else pluralStringResource(R.plurals.commands_waiting, open.size, open.size)
        InboxHeadline.NEEDS_PAIRING -> stringResource(R.string.band_needs_pairing, name ?: macs)
        InboxHeadline.UNAVAILABLE -> stringResource(R.string.band_unavailable, name ?: macs)
        InboxHeadline.UNREACHABLE -> stringResource(R.string.band_unreachable, name ?: macs)
        InboxHeadline.INCOMPLETE -> stringResource(R.string.band_incomplete, name ?: macs)
        // The phone makes no claim yet, and it needs nothing from the user.
        InboxHeadline.CHECKING -> null
        InboxHeadline.UNFINISHED -> stringResource(R.string.band_unfinished, unfinished.orEmpty())
        InboxHeadline.NO_MACS -> stringResource(R.string.no_macs_paired)
        // The phone speaks only for the Macs that answered.
        InboxHeadline.NOTHING -> if (answering.size == owners.size) stringResource(R.string.commands_empty)
            else stringResource(R.string.commands_empty_on, answering.singleOrNull()?.let { commandMacLabel(it, owners) }
                ?: pluralStringResource(R.plurals.macs_count, answering.size, answering.size))
    }
    val support = when (headline) {
        InboxHeadline.NEEDS_PAIRING -> stringResource(R.string.band_needs_pairing_detail)
        // Several Macs get one reason only when it is the same for all of them.
        InboxHeadline.UNREACHABLE -> affected.map { LocalMacProblems.current[it.recordID] }.distinct().singleOrNull()
            ?.takeIf { affected.size == 1 || it == MacProblem.PhoneOffline }?.let { problemDetail(it) }
            ?: stringResource(if (affected.size == 1) R.string.band_unknown_there else R.string.band_unknown_elsewhere)
        InboxHeadline.UNAVAILABLE -> stringResource(R.string.band_unavailable_detail)
        InboxHeadline.UNFINISHED -> stringResource(R.string.band_unfinished_detail)
        InboxHeadline.NO_MACS -> stringResource(R.string.pairing_empty_description)
        InboxHeadline.NOTHING -> {
            val only = answering.singleOrNull()
            val destinations = routes.map { it?.destination }
            val toPhones = destinations.count { it == RoutingStatusDestination.PHONES }
            if (only == null) {
                if (null in destinations) stringResource(R.string.band_macs_connected, pluralStringResource(R.plurals.macs_count, answering.size, answering.size))
                else pluralStringResource(R.plurals.band_some_to_phones, toPhones, toPhones, answering.size)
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
    // More than two computers do not fit next to the words, and only one next to large text. Those that ask come first.
    val room = if (LocalDensity.current.fontScale > 1.5f) 1 else 2
    val kinds = LocalMacKinds.current
    val drawn = owners.map { kinds(it.recordID) to screen(it) }.sortedBy { (_, screen) -> screen != MacScreen.ASKS }.take(room)
        .ifEmpty { listOf(null to if (headline == InboxHeadline.CHECKING) MacScreen.CHECKS else MacScreen.OFF) }
    StateCard(title, support, asks = open.isNotEmpty(), drawing = { drawn.forEachIndexed { index, (kind, screen) -> MacDrawing(kind, screen, if (index > 0) 40.dp else if (screen == MacScreen.ASKS) 72.dp else 56.dp) } },
        detail = only?.let { { TimeToAnswer(it, accountName(it.owner, owners)) } },
        below = when {
            only != null -> { { CardAction(R.string.commands_review_short) { onOpen(only) } } }
            open.isNotEmpty() -> { { open.forEach { request -> key(request.key) { WaitingRow(request, owners) { onOpen(request) } } } } }
            else -> below
        })
}

/** One of several requests that wait. */
@Composable
private fun WaitingRow(request: ScopedCommandRequest, owners: List<StoredCommandOwner>, onOpen: () -> Unit) =
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(commandMacLabel(request.owner, owners), style = MaterialTheme.typography.titleSmall)
            TimeToAnswer(request, accountName(request.owner, owners))
        }
        Button(onOpen) { Text(stringResource(R.string.commands_review_short)) }
    }

@Composable
private fun TimeToAnswer(request: ScopedCommandRequest, accountName: String?) {
    if (accountName != null) Text(accountName, style = MaterialTheme.typography.bodySmall)
    rememberRequestStatus(request, finished = false)?.status?.let { RequestTimeLeft(it, words = true); RequestStatusNote(it) }
}

@Composable
private fun InboxNotices(route: CommandNavigationState, navigation: CommandInboxNavigation) {
    if (route.pending != null && route.selected == null) {
        Text(stringResource(R.string.commands_opening_notification))
        TextButton(onClick = navigation::cancelPending, modifier = Modifier.alignLabelToStart()) { Text(stringResource(R.string.commands_keep_browsing)) }
    }
    if (route.unavailable) Text(stringResource(R.string.commands_notification_unavailable), Modifier.padding(vertical = 12.dp))
}

/** The one thing to do about what the card says. */
@Composable
internal fun CardAction(label: Int, onClick: () -> Unit) =
    Button(onClick, Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(stringResource(label)) }

private fun problemText(link: MacLink, owner: StoredCommandOwner) = when (link) {
    MacLink.UNAVAILABLE -> if (owner.connection == null) R.string.commands_storage_unavailable else R.string.commands_enrollment_unavailable
    else -> link.missing ?: link.line
}

/** The card already names this Mac and its state, so only the action follows. */
@Composable
private fun OnlyTask(owner: StoredCommandOwner, link: MacLink, onRetry: () -> Unit, onReconnect: (CommandConnection) -> Unit,
    onRepair: ((CborValue.Bytes) -> Unit)?, failedAt: Long?) {
    val action = macRepair(link, owner.connection, onRetry, onReconnect, onRepair?.let { repair -> { repair(owner.recordID) } }, failedAt)
    if (link.missing != null || link == MacLink.UNAVAILABLE) Text(stringResource(problemText(link, owner)))
    if (action != null) {
        CardAction(action.label, action.run)
        LastAttempt(action)
    }
}

@Composable
private fun CommandPeerStatus(owner: StoredCommandOwner, owners: List<StoredCommandOwner>, place: Place, onRetry: () -> Unit,
    onReconnect: (CommandConnection) -> Unit, onRepair: ((CborValue.Bytes) -> Unit)?, link: MacLink, failedAt: Long?) {
    val action = macRepair(link, owner.connection, onRetry, onReconnect, onRepair?.let { repair -> { repair(owner.recordID) } }, failedAt)
    ListRow(listOfNotNull(commandMacLabel(owner, owners), accountName(owner, owners)).joinToString(" · "), minHeight = 72.dp, place = place,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        support = macProblem(owner.recordID, link)?.let { problemLine(it) } ?: stringResource(problemText(link, owner)), supportColor = if (link.broken) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        mark = { MacInRow(LocalMacKinds.current(owner.recordID), if (link.reaches) MacScreen.ON else MacScreen.OFF, 40.dp) },
        end = action?.let { { TextButton(it.run) { Text(stringResource(it.label)) } } })
}
