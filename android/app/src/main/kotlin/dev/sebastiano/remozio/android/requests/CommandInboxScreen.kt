package dev.sebastiano.remozio.android.requests

import dev.sebastiano.remozio.android.ui.alignLabelToStart
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.enrollment.StoredMac
import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.CommandRequestSnapshot
import dev.remozio.protocol.CborValue
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import dev.sebastiano.remozio.android.ui.Side
import dev.sebastiano.remozio.android.ui.TextButton

/** Screens observe application-owned connections without opening or stopping their transports. */
@Composable
internal fun CommandInboxScreen(mac: StoredMac, onBack: () -> Unit, navigation: CommandInboxNavigation,
    onRepair: (CborValue.Bytes) -> Unit) {
    val app = LocalContext.current.applicationContext as RemozioApplication
    val runtime = app.foregroundCommands
    val denying by app.denials.pending.collectAsState()
    val runtimeState by runtime.state.collectAsState()
    val manualRetry by runtime.manualRetry.collectAsState()
    val selectedOwner = (runtimeState as? ForegroundCommandState.Ready)?.owners?.singleOrNull { it.recordID == mac.recordID }
    val owner = selectedOwner?.connection
    val failure = when (runtimeState) {
        ForegroundCommandState.Unavailable -> R.string.commands_storage_unavailable
        is ForegroundCommandState.Ready -> when {
            selectedOwner == null -> R.string.commands_enrollment_unavailable
            owner == null -> R.string.commands_storage_unavailable
            else -> null
        }
        else -> null
    }
    Column(Modifier.fillMaxSize().padding(vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(Modifier.padding(horizontal = Side), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        TextButton(onClick = onBack, modifier = Modifier.alignLabelToStart()) { Text(stringResource(R.string.commands_back)) }
        Text(mac.label, style = MaterialTheme.typography.headlineLarge, modifier = Modifier.semantics { heading() })
        owner?.let { connection ->
            val state by connection.connectionState.collectAsState()
            val limited by connection.capacityLimited.collectAsState()
            if (limited) Text(stringResource(R.string.commands_capacity))
            val offerRetry = mac.recordID in manualRetry
            Text(stringResource(commandConnectionLabel(state, offerRetry)))
            if (state == CommandConnectionState.RECOVERY_REQUIRED) {
                TextButton(onClick = { onRepair(mac.recordID) }, modifier = Modifier.alignLabelToStart()) { Text(stringResource(R.string.commands_pair_again)) }
            } else if (showsCommandReconnect(state, offerRetry, limited)) {
                TextButton(onClick = { runtime.reconnect(connection) }, modifier = Modifier.alignLabelToStart()) { Text(stringResource(R.string.commands_reconnect)) }
            }
        } ?: run { if (failure == null) CircularProgressIndicator() }
        failure?.let {
            Text(stringResource(it))
            if (owner == null) TextButton(onClick = runtime::refresh) { Text(stringResource(R.string.macs_retry)) }
        }
        }
        owner?.let { connection ->
            val requests by connection.requests.collectAsState()
            val state by connection.connectionState.collectAsState()
            // Without a connection the phone does not know what waits.
            if (requests.isEmpty() && state == CommandConnectionState.CONNECTED) Text(stringResource(R.string.commands_empty), Modifier.padding(horizontal = Side))
            val sections = rememberInboxSections(requests) { it.snapshot(RequestElapsedClock::now).status }
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                itemsIndexed(sections.waiting + sections.finished, key = { _, session -> session.identity.requestID.copyBytes().joinToString("") { "%02x".format(it) } }) { index, session ->
                    CommandRequestRow(session, stringResource(R.string.commands_request_number, index + 1), mac.label,
                        connection.record.enrollment.phoneID, onOpen = { navigation.show(ScopedCommandRequest(checkNotNull(selectedOwner), session)) },
                        denying = CommandNotificationTarget.from(connection.record, session).encode() in denying)
                }
            }

        }
    }
}

@Composable
internal fun CommandRequestRow(session: CommandRequestSession, title: String, macName: String, phoneID: CborValue.Bytes, onOpen: () -> Unit,
    accountName: String? = null, denying: Boolean = false) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var snapshot by remember(session) { mutableStateOf<CommandRequestSnapshot?>(null) }
    LaunchedEffect(session, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            try {
                while (isActive) { snapshot = session.snapshot(RequestElapsedClock::now); delay(1000) }
            } finally { snapshot = null }
        }
    }
    snapshot?.takeUnless { it.closed }?.let { current ->
        val waiting = current.status?.status?.phase?.isTerminal != true
        val open = if (waiting) Modifier.clickable(onClickLabel = stringResource(R.string.commands_review), role = Role.Button, onClick = onOpen) else Modifier
        // Only a request that waits has the bright surface.
        Surface(Modifier.fillMaxWidth(), color = if (waiting) MaterialTheme.colorScheme.surfaceContainerLow else MaterialTheme.colorScheme.background) {
            Column {
            HorizontalDivider()
            Column(open.padding(horizontal = Side, vertical = 14.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                val status = current.status
                if (status != null && status.status.phase.isTerminal) {
                    FinishedRequestSummary(status, macName, phoneID.copyBytes(), listOfNotNull(title.takeIf { it != macName }, accountName))
                } else {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(title, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                        if (status != null && !timeRanOut(status)) RequestTimeLeft(status)
                    }
                    accountName?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    if (status != null) RequestStatusSummary(status, denying) else Text(stringResource(R.string.commands_waiting_status))
                }
            }
            HorizontalDivider()
            }
        }
    }
}
