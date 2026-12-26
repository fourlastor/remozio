package dev.sebastiano.remozio.android.requests

import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.sebastiano.remozio.android.R
import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.CommandRequestSnapshot
import dev.remozio.protocol.CborValue
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import dev.sebastiano.remozio.android.ui.ListRow
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.RequestPhase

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
        val status = current.status
        if (status != null && status.status.phase.isTerminal) {
            FinishedRequestRow(status, macName, phoneID.copyBytes(), listOfNotNull(title.takeIf { it != macName }, accountName))
            return@let
        }
        val answerable = needsAnswer(status, denying)
        ListRow(title, minHeight = 72.dp, bright = true, large = true, support = accountName, onClick = onOpen,
            clickLabel = stringResource(R.string.commands_review),
            below = {
                when {
                    status == null -> Text(stringResource(R.string.commands_waiting_status), style = MaterialTheme.typography.bodySmall)
                    answerable -> { RequestTimeLeft(status, words = true); RequestStatusNote(status) }
                    else -> RequestStatusSummary(status, denying)
                }
            }, end = {
                if (answerable) Text(stringResource(R.string.commands_review_short), style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary)
            })
    }
}

/** The phone can still answer this request. */
internal fun needsAnswer(status: TrackedRequestStatus?, denying: Boolean) =
    status != null && !denying && status.status.phase in setOf(RequestPhase.QUEUED, RequestPhase.PRESENTED) && !timeRanOut(status)
