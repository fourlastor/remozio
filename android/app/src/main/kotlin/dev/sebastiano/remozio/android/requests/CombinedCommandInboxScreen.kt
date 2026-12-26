package dev.sebastiano.remozio.android.requests

import dev.sebastiano.remozio.android.ui.alignLabelToStart
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.runtime.key
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.ui.Side
import dev.sebastiano.remozio.android.ui.Button
import dev.sebastiano.remozio.android.ui.OutlinedButton
import dev.sebastiano.remozio.android.ui.TextButton

@Composable
internal fun CombinedCommandInboxScreen(onPair: () -> Unit, navigation: CommandInboxNavigation,
    onRepair: (CborValue.Bytes) -> Unit) {
    val app = LocalContext.current.applicationContext as RemozioApplication
    val runtime = app.foregroundCommands
    val denying by app.denials.pending.collectAsStateWithLifecycle()
    val state by runtime.state.collectAsStateWithLifecycle()
    val manualRetry by runtime.manualRetry.collectAsStateWithLifecycle()
    CombinedCommandInboxSurface(state, onPair, runtime::refresh, navigation, onReconnect = runtime::reconnect,
        onRepair = onRepair, manualRetry = manualRetry, denying = denying,
        notificationWarning = { dev.sebastiano.remozio.android.push.NotificationWarningRow() })
}

/** Filters and selection belong to the display. All foreground connection jobs remain app-owned. */
@Composable
internal fun CombinedCommandInboxSurface(state: ForegroundCommandState, onPair: () -> Unit, onRetry: () -> Unit,
    navigation: CommandInboxNavigation = remember { CommandInboxNavigation() },
    onReconnect: (CommandConnection) -> Unit = { onRetry() },
    onRepair: ((CborValue.Bytes) -> Unit)? = null, manualRetry: Set<CborValue.Bytes> = emptySet(),
    denying: Set<String> = emptySet(),
    notificationWarning: @Composable () -> Unit = {}) {
    val owners = (state as? ForegroundCommandState.Ready)?.owners.orEmpty()
    var filter by rememberSaveable { mutableStateOf<String?>(null) }
    val route by navigation.state.collectAsStateWithLifecycle()
    val requestFlow = remember(owners) { observeCommandInbox(owners) }
    val received by requestFlow.collectAsStateWithLifecycle(initialValue = emptyList())
    val requests = received.filter { it.isCurrent(owners) && (filter == null || commandIdentityText(it.owner.recordID) == filter) }
    LaunchedEffect(route.showAllScopes) {
        if (route.showAllScopes) { filter = null; navigation.allScopesShown() }
    }
    val visibleOwners = owners.filter { filter == null || commandIdentityText(it.recordID) == filter }
    // The list shows a Mac only when the phone does not know what waits on it.
    val unsettled = visibleOwners.filterNot { key(it.recordID) { it.connection?.let { connection -> isSettled(connection) } ?: false } }
    val sections = rememberInboxSections(requests) { it.session.snapshot(RequestElapsedClock::now).status }
    LaunchedEffect(owners, state, received, route.pending, route.selected) {
        if (state is ForegroundCommandState.Ready && owners.none { commandIdentityText(it.recordID) == filter }) filter = null
    }
    BoxWithConstraints(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        val twoPanes = maxWidth >= 840.dp
        Column(Modifier.widthIn(max = if (twoPanes) 1200.dp else 720.dp).fillMaxSize().padding(top = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Column(Modifier.padding(horizontal = Side), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(stringResource(R.string.nav_requests), style = MaterialTheme.typography.headlineLarge,
                modifier = Modifier.semantics { heading() })
            notificationWarning()
            if (owners.size > 1) LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                item { FilterChip(selected = filter == null, onClick = { filter = null },
                    label = { Text(stringResource(R.string.commands_all_hosts)) }) }
                items(owners, key = { commandIdentityText(it.recordID) }) { owner ->
                    val id = commandIdentityText(owner.recordID)
                    FilterChip(selected = filter == id, onClick = { filter = id }, label = {
                        Column {
                            Text(commandMacLabel(owner, owners))
                            Text(stringResource(R.string.commands_account_suffix, commandAccountSuffix(owner, owners)),
                                style = MaterialTheme.typography.labelSmall)
                        }
                    })
                }
            }
            if (route.pending != null && route.selected == null) {
                Text(stringResource(R.string.commands_opening_notification))
                TextButton(onClick = navigation::cancelPending) { Text(stringResource(R.string.commands_keep_browsing)) }
            }
            if (route.unavailable) Text(stringResource(R.string.commands_notification_unavailable))
            }
            when (state) {
                ForegroundCommandState.Loading, ForegroundCommandState.Stopped -> Column(Modifier.padding(horizontal = Side)) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    Text(stringResource(R.string.macs_loading), Modifier.padding(top = 8.dp))
                }
                ForegroundCommandState.Unavailable -> Column(Modifier.padding(horizontal = Side), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(stringResource(R.string.commands_storage_unavailable))
                    OutlinedButton(onClick = onRetry) { Text(stringResource(R.string.macs_retry)) }
                }
                is ForegroundCommandState.Ready -> {
                    fun LazyListScope.rows(rows: List<ScopedCommandRequest>) = items(rows, key = { it.key }) { request ->
                        val macName = commandMacLabel(request.owner, owners)
                        CommandRequestRow(request.session, macName, macName, request.connection.record.enrollment.phoneID,
                            onOpen = { navigation.show(request) },
                            accountName = commandReviewAccountSuffix(request.owner, owners)?.let { stringResource(R.string.commands_account_suffix, it) },
                            denying = CommandNotificationTarget.from(request).encode() in denying)
                    }
                    val waitingItems: LazyListScope.() -> Unit = {
                        // A list keeps its first row in place. This one stays first, so a new request never arrives above the screen.
                        item(key = "top") { Spacer(Modifier) }
                        rows(sections.waiting)
                        if (owners.isEmpty()) item {
                            Column(Modifier.padding(horizontal = Side), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                Text(stringResource(R.string.no_macs_paired), style = MaterialTheme.typography.titleLarge)
                                Text(stringResource(R.string.pairing_empty_description))
                                Button(onClick = onPair) { Text(stringResource(R.string.pairing_setup_title)) }
                            }
                        }
                        items(unsettled, key = { "connection:${commandIdentityText(it.recordID)}" }) { owner ->
                            CommandPeerStatus(owner, owners, onRetry, onReconnect, onRepair, owner.recordID in manualRetry,
                                onlyTask = unsettled.size == 1 && sections.waiting.isEmpty())
                        }
                        if (owners.isNotEmpty() && unsettled.isEmpty() && sections.waiting.isEmpty()) item {
                            Text(stringResource(R.string.commands_empty), Modifier.padding(horizontal = Side), color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    val space = Arrangement.spacedBy(8.dp)
                    val end = PaddingValues(bottom = 16.dp)
                    if (twoPanes && sections.finished.isNotEmpty()) Row(Modifier.weight(1f)) {
                        LazyColumn(Modifier.weight(.64f).fillMaxHeight(), contentPadding = end, verticalArrangement = space, content = waitingItems)
                        LazyColumn(Modifier.weight(.36f).fillMaxHeight(), contentPadding = end, verticalArrangement = space, content = { rows(sections.finished) })
                    } else LazyColumn(Modifier.weight(1f), contentPadding = end, verticalArrangement = space) { waitingItems(); rows(sections.finished) }
                }
            }
        }
    }
}

/** Connected, and every request fits. */
@Composable
private fun isSettled(connection: CommandConnection): Boolean {
    val state by connection.connectionState.collectAsStateWithLifecycle()
    val limited by connection.capacityLimited.collectAsStateWithLifecycle()
    return state == CommandConnectionState.CONNECTED && !limited
}

/** [onlyTask]: nothing else on the screen needs the user, so the action is the filled button. */
@Composable
private fun CommandPeerStatus(owner: StoredCommandOwner, owners: List<StoredCommandOwner>, onRetry: () -> Unit,
    onReconnect: (CommandConnection) -> Unit, onRepair: ((CborValue.Bytes) -> Unit)?, offerRetry: Boolean, onlyTask: Boolean) {
    val connection = owner.connection
    val action: @Composable (Int, () -> Unit) -> Unit = { label, onClick ->
        if (onlyTask) Button(onClick, Modifier.padding(top = 8.dp)) { Text(stringResource(label)) }
        else TextButton(onClick, Modifier.alignLabelToStart()) { Text(stringResource(label)) }
    }
    Column(Modifier.fillMaxWidth().padding(horizontal = Side, vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(commandMacLabel(owner, owners), style = MaterialTheme.typography.titleMedium)
        commandReviewAccountSuffix(owner, owners)?.let {
            Text(stringResource(R.string.commands_account_suffix, it), style = MaterialTheme.typography.bodySmall)
        }
        if (connection == null) {
            Text(stringResource(R.string.commands_storage_unavailable))
            action(R.string.macs_retry, onRetry)
        } else {
            val state by connection.connectionState.collectAsStateWithLifecycle()
            val limited by connection.capacityLimited.collectAsStateWithLifecycle()
            val broken = state == CommandConnectionState.RECOVERY_REQUIRED
            Text(stringResource(commandConnectionLabel(state, offerRetry)),
                Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                color = if (broken) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
            if (limited) Text(stringResource(R.string.commands_capacity))
            if (broken) {
                if (onRepair != null) action(R.string.commands_pair_again) { onRepair(owner.recordID) }
            } else if (showsCommandReconnect(state, offerRetry, limited)) action(R.string.commands_reconnect) { onReconnect(connection) }
        }
    }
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
