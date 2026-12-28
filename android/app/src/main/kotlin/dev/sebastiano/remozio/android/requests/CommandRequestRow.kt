package dev.sebastiano.remozio.android.requests

import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.sebastiano.remozio.android.R
import dev.remozio.protocol.CborValue
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.Place
import dev.remozio.phone.requests.CommandRequestSnapshot
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.RequestPhase

/** The state of [request] now, or null while the app is in the background. It is read again each second, because time alone changes it. */
@Composable
internal fun rememberRequestStatus(request: ScopedCommandRequest, finished: Boolean): CommandRequestSnapshot? {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var visible by remember { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) }
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            visible = true
            try { while (isActive) { delay(1_000); tick++ } } finally { visible = false }
        }
    }
    // Each new status arrives as a new [request], in the same frame in which the list moves it.
    return if (visible) remember(request, finished, tick) { request.session.snapshot(RequestElapsedClock::now) }.takeUnless { it.closed } else null
}

/**
 * A request that needs no answer now. The card shows those that wait.
 * [finished]: the group that the list put this request in. The row reads the same status, so the two never disagree.
 */
@Composable
internal fun CommandRequestRow(request: ScopedCommandRequest, finished: Boolean, macName: String, phoneID: CborValue.Bytes, place: Place, onOpen: () -> Unit,
    onRecord: (FinishedRequest) -> Unit, accountName: String? = null, denying: Boolean = false, dated: Boolean = false) {
    val current = rememberRequestStatus(request, finished) ?: return
    val status = current.status
    if (status != null && status.status.phase.isTerminal) {
        FinishedRequestRow(status, macName, phoneID.copyBytes(), listOfNotNull(accountName), place, dated) { times ->
            finishedRequest(status, phoneID.copyBytes(), times)?.let(onRecord)
        }
        return
    }
    ListRow(macName, place = place, minHeight = 72.dp, support = accountName, onClick = onOpen, clickLabel = stringResource(R.string.commands_review),
        below = {
            if (status == null) Text(stringResource(R.string.commands_waiting_status), style = MaterialTheme.typography.bodySmall)
            else RequestStatusSummary(status, denying)
        })
}

/** The phone can still answer this request. */
internal fun needsAnswer(status: TrackedRequestStatus?, denying: Boolean) =
    status != null && !denying && status.status.phase in setOf(RequestPhase.QUEUED, RequestPhase.PRESENTED) && !timeRanOut(status)
