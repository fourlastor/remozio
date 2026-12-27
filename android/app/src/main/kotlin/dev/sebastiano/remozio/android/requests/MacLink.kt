package dev.sebastiano.remozio.android.requests

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication

/** The one state of a Mac on every screen. [line] is what a row says about it. */
internal enum class MacLink(val headline: InboxHeadline, val line: Int) {
    CONNECTED(InboxHeadline.NOTHING, R.string.commands_connected),
    /** The phone is still finding out. It is no problem, so no screen presents it as one. */
    CONNECTING(InboxHeadline.CHECKING, R.string.macs_line_paired),
    /** Connected, but some requests did not fit. */
    INCOMPLETE(InboxHeadline.INCOMPLETE, R.string.macs_line_incomplete),
    /** Connected, but the phone could not read a request. A new connection does not help. */
    UNREADABLE(InboxHeadline.INCOMPLETE, R.string.macs_line_incomplete),
    UNREACHABLE(InboxHeadline.UNREACHABLE, R.string.commands_disconnected),
    UNAVAILABLE(InboxHeadline.UNAVAILABLE, R.string.macs_line_unavailable),
    NEEDS_PAIRING(InboxHeadline.NEEDS_PAIRING, R.string.commands_certificate_recovery),
    SETUP(InboxHeadline.UNFINISHED, R.string.macs_setup_incomplete);

    val reaches get() = this == CONNECTED || this == INCOMPLETE || this == UNREADABLE
    /** Why some requests are missing. */
    val missing get() = when (this) {
        INCOMPLETE -> R.string.commands_capacity
        UNREADABLE -> R.string.commands_unreadable
        else -> null
    }
    /** A real problem of a paired Mac. The Macs tab gets a mark for it. */
    val troubled get() = !reaches && this != CONNECTING && this != SETUP || missing != null
    /** Only a new pairing, or the end of this one, helps. */
    val broken get() = this == NEEDS_PAIRING || this == SETUP
}

/**
 * The label and the action that can end [link]. Null when nothing is wrong, or when the phone already tries.
 * [failedAt]: when the last attempt failed.
 */
internal class MacRepair(val label: Int, val failedAt: Long? = null, val run: () -> Unit)

internal class MacStatus(val link: MacLink, val repair: MacRepair? = null)

/**
 * [offerRetry]: the automatic attempts have failed for a while. [asks]: one of its requests already waits.
 * [held]: the phone reached this Mac a moment ago, so a short loss of the connection changes nothing.
 */
internal fun macLink(state: CommandConnectionState?, limited: Boolean, settled: Boolean, offerRetry: Boolean, asks: Boolean = false,
    unreadable: Boolean = false, held: Boolean = false): MacLink = when (state) {
    null, CommandConnectionState.CLOSED -> MacLink.UNAVAILABLE
    CommandConnectionState.CONNECTED -> when {
        limited -> MacLink.INCOMPLETE
        unreadable -> MacLink.UNREADABLE
        // The Mac sends its waiting requests just after the connection opens. When one already asks, the band shows it.
        settled || asks -> MacLink.CONNECTED
        // Open again, but not yet for long enough. A failure that already shows stays until then.
        offerRetry -> MacLink.UNREACHABLE
        held -> MacLink.CONNECTED
        else -> MacLink.CONNECTING
    }
    // The automatic attempts go on after a real failure. They do not hide it until one works.
    CommandConnectionState.CONNECTING, CommandConnectionState.DISCONNECTED -> when {
        offerRetry -> MacLink.UNREACHABLE
        held -> MacLink.CONNECTED
        else -> MacLink.CONNECTING
    }
    CommandConnectionState.RECOVERY_REQUIRED -> MacLink.NEEDS_PAIRING
}

@Composable
internal fun macLink(owner: StoredCommandOwner, offerRetry: Boolean, asks: Boolean = false, held: Boolean = false): MacLink {
    val connection = owner.connection ?: return MacLink.UNAVAILABLE
    val state by connection.connectionState.collectAsStateWithLifecycle()
    val limited by connection.capacityLimited.collectAsStateWithLifecycle()
    val settled by connection.settled.collectAsStateWithLifecycle()
    val unreadable by connection.unreadableRequests.collectAsStateWithLifecycle()
    return macLink(state, limited, settled, offerRetry, asks, unreadable.isNotEmpty(), held)
}

internal fun macRepair(link: MacLink, connection: CommandConnection?, onRetry: () -> Unit, onReconnect: (CommandConnection) -> Unit,
    onRepair: (() -> Unit)?, failedAt: Long? = null): MacRepair? = when (link) {
    MacLink.CONNECTED, MacLink.CONNECTING, MacLink.UNREADABLE, MacLink.SETUP -> null
    MacLink.NEEDS_PAIRING -> onRepair?.let { MacRepair(R.string.commands_pair_again, run = it) }
    MacLink.INCOMPLETE, MacLink.UNREACHABLE, MacLink.UNAVAILABLE ->
        if (connection == null) MacRepair(R.string.macs_retry, run = onRetry) else MacRepair(R.string.commands_reconnect, failedAt) { onReconnect(connection) }
}

/** The state of one stored Mac, from the same connection that Requests uses. */
@Composable
internal fun rememberMacStatus(recordID: CborValue.Bytes, onRepair: (CborValue.Bytes) -> Unit): MacStatus {
    val runtime = (LocalContext.current.applicationContext as RemozioApplication).foregroundCommands
    val state by runtime.state.collectAsStateWithLifecycle()
    val manualRetry by runtime.manualRetry.collectAsStateWithLifecycle()
    val reached by runtime.reached.collectAsStateWithLifecycle()
    val owner = when (val current = state) {
        ForegroundCommandState.Stopped, ForegroundCommandState.Loading -> return MacStatus(MacLink.CONNECTING)
        ForegroundCommandState.Unavailable -> null
        is ForegroundCommandState.Ready -> current.owners.find { it.recordID == recordID }
    }
    // Requests also counts a Mac as connected when one of its requests already waits. That can differ from this only for the
    // two seconds in which the connection settles.
    val link = if (owner == null) MacLink.UNAVAILABLE else macLink(owner, recordID in manualRetry, held = recordID in reached)
    return MacStatus(link, macRepair(link, owner?.connection, runtime::refresh, runtime::reconnect, { onRepair(recordID) }, manualRetry[recordID]))
}

/** Reports how many paired Macs have a real problem, for the mark on the Macs tab. */
@Composable
internal fun TroubledCount(state: ForegroundCommandState, manualRetry: Map<CborValue.Bytes, Long>, reached: Set<CborValue.Bytes>, onCount: (Int) -> Unit) {
    val count = (state as? ForegroundCommandState.Ready)?.owners.orEmpty().count { owner ->
        key(owner.recordID) { macLink(owner, owner.recordID in manualRetry, held = owner.recordID in reached) }.troubled
    }
    SideEffect { onCount(count) }
}

/** It proves that the phone tried. No live region: the time changes with each automatic attempt. */
@Composable
internal fun LastAttempt(repair: MacRepair, modifier: Modifier = Modifier) {
    val failedAt = repair.failedAt ?: return
    val time = requestTimeText(failedAt, LocalContext.current).replace('\n', ' ')
    Text(stringResource(R.string.commands_last_attempt, time), modifier, style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant)
}
