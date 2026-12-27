package dev.sebastiano.remozio.android.requests

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication

/** The one state of a Mac on every screen. [line] is what a row says about it. */
internal enum class MacLink(val headline: InboxHeadline, val line: Int) {
    CONNECTED(InboxHeadline.NOTHING, R.string.commands_connected),
    CONNECTING(InboxHeadline.CONNECTING, R.string.commands_connecting),
    /** Connected, but some requests did not fit. */
    INCOMPLETE(InboxHeadline.INCOMPLETE, R.string.macs_line_incomplete),
    UNREACHABLE(InboxHeadline.UNREACHABLE, R.string.commands_disconnected),
    UNAVAILABLE(InboxHeadline.UNAVAILABLE, R.string.macs_line_unavailable),
    NEEDS_PAIRING(InboxHeadline.NEEDS_PAIRING, R.string.commands_certificate_recovery),
    SETUP(InboxHeadline.UNFINISHED, R.string.macs_setup_incomplete);

    val reaches get() = this == CONNECTED || this == INCOMPLETE
    /** Only a new pairing, or the end of this one, helps. */
    val broken get() = this == NEEDS_PAIRING || this == SETUP
}

/** The label and the action that can end [link]. Null when nothing is wrong, or when the phone already tries. */
internal class MacRepair(val label: Int, val run: () -> Unit)

internal class MacStatus(val link: MacLink, val repair: MacRepair? = null)

/** [offerRetry]: the automatic attempts have failed for a while. [asks]: one of its requests already waits. */
internal fun macLink(state: CommandConnectionState?, limited: Boolean, settled: Boolean, offerRetry: Boolean, asks: Boolean = false): MacLink = when (state) {
    null, CommandConnectionState.CLOSED -> MacLink.UNAVAILABLE
    CommandConnectionState.CONNECTED -> when {
        limited -> MacLink.INCOMPLETE
        // The Mac sends its waiting requests just after the connection opens. When one already asks, the band shows it.
        settled || asks -> MacLink.CONNECTED
        else -> MacLink.CONNECTING
    }
    CommandConnectionState.CONNECTING -> MacLink.CONNECTING
    // Between automatic attempts a peer still counts as connecting.
    CommandConnectionState.DISCONNECTED -> if (offerRetry) MacLink.UNREACHABLE else MacLink.CONNECTING
    CommandConnectionState.RECOVERY_REQUIRED -> MacLink.NEEDS_PAIRING
}

@Composable
internal fun macLink(owner: StoredCommandOwner, offerRetry: Boolean, asks: Boolean = false): MacLink {
    val connection = owner.connection ?: return MacLink.UNAVAILABLE
    val state by connection.connectionState.collectAsStateWithLifecycle()
    val limited by connection.capacityLimited.collectAsStateWithLifecycle()
    val settled by connection.settled.collectAsStateWithLifecycle()
    return macLink(state, limited, settled, offerRetry, asks)
}

internal fun macRepair(link: MacLink, connection: CommandConnection?, onRetry: () -> Unit, onReconnect: (CommandConnection) -> Unit,
    onRepair: (() -> Unit)?): MacRepair? = when (link) {
    MacLink.CONNECTED, MacLink.CONNECTING, MacLink.SETUP -> null
    MacLink.NEEDS_PAIRING -> onRepair?.let { MacRepair(R.string.commands_pair_again, it) }
    MacLink.INCOMPLETE, MacLink.UNREACHABLE, MacLink.UNAVAILABLE ->
        if (connection == null) MacRepair(R.string.macs_retry, onRetry) else MacRepair(R.string.commands_reconnect) { onReconnect(connection) }
}

/** The state of one stored Mac, from the same connection that Requests uses. */
@Composable
internal fun rememberMacStatus(recordID: CborValue.Bytes, onRepair: (CborValue.Bytes) -> Unit): MacStatus {
    val runtime = (LocalContext.current.applicationContext as RemozioApplication).foregroundCommands
    val state by runtime.state.collectAsStateWithLifecycle()
    val manualRetry by runtime.manualRetry.collectAsStateWithLifecycle()
    val owner = when (val current = state) {
        ForegroundCommandState.Stopped, ForegroundCommandState.Loading -> return MacStatus(MacLink.CONNECTING)
        ForegroundCommandState.Unavailable -> null
        is ForegroundCommandState.Ready -> current.owners.find { it.recordID == recordID }
    }
    // Requests also counts a Mac as connected when one of its requests already waits. That can differ from this only for the
    // two seconds in which the connection settles.
    val link = if (owner == null) MacLink.UNAVAILABLE else macLink(owner, recordID in manualRetry)
    return MacStatus(link, macRepair(link, owner?.connection, runtime::refresh, runtime::reconnect) { onRepair(recordID) })
}
