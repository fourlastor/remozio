package dev.sebastiano.remozio.android.requests

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.LocalSheetClose
import dev.sebastiano.remozio.android.ui.MarkDisc
import dev.sebastiano.remozio.android.ui.Sheet
import dev.sebastiano.remozio.android.ui.TextButton
import dev.sebastiano.remozio.android.ui.alignLabelToStart
import dev.sebastiano.remozio.android.ui.sheetMargins
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

/** What a finished request leaves, the same from Requests and from History. It never has the command. [ran] is null for a request that was not about a command. */
internal class RequestRecord(val result: FinishedResult, val ran: Int?, val answeredBy: Int, val asked: Long?, val answered: Long?, val ended: Long?)

/** What a record in Requests needs. It holds no texts of the app, so it can be saved: an update of the app can change their numbers. */
internal class FinishedRequest(private val headline: StatusHeadline, private val thisPhone: Boolean?, private val asked: Long?, private val ended: Long?) {
    /** The status names no time for the answer. */
    fun record() = RequestRecord(finishedResult(headline), commandRan(headline), answeredBy(thisPhone), asked, answered = null, ended)

    companion object {
        /** An outcome that this version does not know closes the record. */
        val Saver = listSaver<FinishedRequest?, Any?>(
            save = { request -> request?.run { listOf(headline.name, thisPhone, asked, ended) }.orEmpty() },
            restore = { saved -> StatusHeadline.entries.find { it.name == saved.firstOrNull() }?.let {
                FinishedRequest(it, saved[1] as Boolean?, saved[2] as Long?, saved[3] as Long?)
            } })
    }
}

/** Null for a request that did not finish. [times] are those that its row shows, so the two never disagree. */
internal fun finishedRequest(snapshot: TrackedRequestStatus, phoneID: ByteArray, times: FinishedRequestTimes?): FinishedRequest? =
    if (!snapshot.status.phase.isTerminal) null
    else FinishedRequest(statusHeadline(snapshot), snapshot.status.decisionPhoneID?.contentEquals(phoneID), asked = times?.firstSeen, ended = times?.ended)

/** The Mac starts a command only after an approval, so every end without one means that nothing ran. */
internal fun commandRan(headline: StatusHeadline): Int = when (headline) {
    StatusHeadline.SUCCEEDED -> R.string.result_finished
    StatusHeadline.FAILED -> R.string.result_failed
    StatusHeadline.DECLINED, StatusHeadline.CANCELLED, StatusHeadline.DISAPPEARED, StatusHeadline.REQUESTER_EXITED,
    StatusHeadline.RESTART_CANCELLED, StatusHeadline.NOT_DISPATCHED,
    StatusHeadline.AUTHORIZATION_EXPIRED, StatusHeadline.TARGET_EXPIRED -> R.string.result_not_run
    StatusHeadline.QUEUED, StatusHeadline.PRESENTED, StatusHeadline.AUTHORIZED, StatusHeadline.EXECUTING, StatusHeadline.UNKNOWN -> R.string.record_ran_unknown
}

/** [thisPhone] is null when the Mac names no phone. */
internal fun answeredBy(thisPhone: Boolean?): Int = when (thisPhone) {
    true -> R.string.record_this_phone
    false -> R.string.record_other_phone
    null -> R.string.record_nobody
}

/** [onTechnical]: only History has more to show. */
@Composable
internal fun RequestRecordSheet(record: RequestRecord, macName: String, onDismiss: () -> Unit, onTechnical: (() -> Unit)? = null) =
    Sheet(onDismiss) { RequestRecordContent(record, macName, onDismiss, onTechnical) }

@Composable
internal fun RequestRecordContent(record: RequestRecord, macName: String, onDismiss: () -> Unit, onTechnical: (() -> Unit)?) {
    val close = LocalSheetClose.current
    Column(Modifier.fillMaxWidth().sheetMargins().verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
            MarkDisc(record.result.mark)
            Text(stringResource(record.result.word), Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.headlineSmall)
            TextButton(onClick = { close(onDismiss) }) { Text(stringResource(R.string.audit_close)) }
        }
        // The other details repeat a fact that has its own line here.
        record.result.detail?.takeIf { it == R.string.result_restarted || it == R.string.result_requester_exited }?.let { Text(stringResource(it)) }
        RecordFact(R.string.record_mac, macName)
        record.ran?.let { RecordFact(R.string.record_command, stringResource(it)) }
        RecordFact(R.string.record_answer, stringResource(record.answeredBy))
        RecordTime(R.string.record_asked, record.asked)
        RecordTime(R.string.record_answered, record.answered)
        RecordTime(R.string.record_ended, record.ended)
        if (record.ran != null) Text(stringResource(R.string.record_no_command), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (onTechnical != null) TextButton(onClick = onTechnical, modifier = Modifier.alignLabelToStart()) { Text(stringResource(R.string.record_technical)) }
    }
}

@Composable
private fun RecordFact(label: Int, value: String) = Column(Modifier.semantics(mergeDescendants = true) {}) {
    Text(stringResource(label), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    Text(value, style = MaterialTheme.typography.bodyMedium)
}

/** A time that is not known has no line. */
@Composable
private fun RecordTime(label: Int, millis: Long?) {
    if (millis != null) RecordFact(label, DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT).format(Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault())))
}
