package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.requests.TrackedRequestStatus

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import dev.sebastiano.remozio.android.R
import dev.remozio.protocol.RequestPhase
import dev.remozio.protocol.RequestStatusReason
import java.text.DateFormat
import java.time.Instant
import java.time.ZoneId
import java.util.Date
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.Mark
import dev.sebastiano.remozio.android.ui.MarkDisc
import dev.sebastiano.remozio.android.ui.Place

internal enum class StatusHeadline {
    QUEUED, PRESENTED, AUTHORIZED, EXECUTING, SUCCEEDED, FAILED, UNKNOWN, DECLINED,
    CANCELLED, DISAPPEARED, REQUESTER_EXITED, RESTART_CANCELLED, NOT_DISPATCHED, AUTHORIZATION_EXPIRED, TARGET_EXPIRED,
}

internal fun statusHeadline(status: TrackedRequestStatus): StatusHeadline = when (status.status.phase) {
    RequestPhase.QUEUED -> StatusHeadline.QUEUED
    RequestPhase.PRESENTED -> StatusHeadline.PRESENTED
    RequestPhase.AUTHORIZED -> StatusHeadline.AUTHORIZED
    RequestPhase.EXECUTING -> StatusHeadline.EXECUTING
    RequestPhase.SUCCEEDED -> StatusHeadline.SUCCEEDED
    RequestPhase.FAILED -> StatusHeadline.FAILED
    RequestPhase.UNKNOWN -> StatusHeadline.UNKNOWN
    RequestPhase.DECLINED -> StatusHeadline.DECLINED
    RequestPhase.CANCELLED -> when (status.status.reason) {
        RequestStatusReason.TARGET_DISAPPEARED -> StatusHeadline.DISAPPEARED
        RequestStatusReason.REQUESTER_EXITED -> StatusHeadline.REQUESTER_EXITED
        RequestStatusReason.AUTHORITY_RESTARTED -> StatusHeadline.RESTART_CANCELLED
        RequestStatusReason.NO_DISPATCH_PROVED -> StatusHeadline.NOT_DISPATCHED
        else -> StatusHeadline.CANCELLED
    }
    RequestPhase.EXPIRED -> if (status.status.reason == RequestStatusReason.TARGET_TIMED_OUT)
        StatusHeadline.TARGET_EXPIRED else StatusHeadline.AUTHORIZATION_EXPIRED
}

internal fun statusHeadlineResource(snapshot: TrackedRequestStatus): Int = when (statusHeadline(snapshot)) {
        // The phone can answer in both phases. Only the Mac needs the difference.
        StatusHeadline.QUEUED, StatusHeadline.PRESENTED -> R.string.status_presented
        StatusHeadline.AUTHORIZED -> R.string.status_authorized
        StatusHeadline.EXECUTING -> R.string.status_executing
        StatusHeadline.SUCCEEDED -> R.string.status_succeeded
        StatusHeadline.FAILED -> R.string.status_failed
        StatusHeadline.UNKNOWN -> R.string.status_unknown
        StatusHeadline.DECLINED -> R.string.status_declined
        StatusHeadline.CANCELLED -> R.string.status_cancelled
        StatusHeadline.DISAPPEARED -> R.string.status_disappeared
        StatusHeadline.REQUESTER_EXITED -> R.string.status_requester_exited
        StatusHeadline.RESTART_CANCELLED -> R.string.status_restart_cancelled
        StatusHeadline.NOT_DISPATCHED -> R.string.status_not_dispatched
        StatusHeadline.AUTHORIZATION_EXPIRED -> R.string.status_authorization_expired
        StatusHeadline.TARGET_EXPIRED -> R.string.status_target_expired
    }

/** Read-only status. Countdown changes never enter the status announcement node. */
@Composable
internal fun RequestStatusCard(snapshot: TrackedRequestStatus) {
    val status = snapshot.status
    val timing = snapshot.timing
    val headline = statusHeadlineResource(snapshot)
    Column(Modifier.fillMaxWidth()) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(headline), style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading(); liveRegion = LiveRegionMode.Polite })
            Text(stringResource(R.string.status_age_lower_bound, seconds(timing.ageLowerBoundMs)))
            if (timing.clockUncertain) Text(stringResource(R.string.status_clock_uncertain))
            if (timing.deliveryDelayUnknown) Text(stringResource(R.string.status_delivery_unknown), style = MaterialTheme.typography.bodySmall)
            if (!status.phase.isTerminal) {
                timing.authorizationRemainingUpperBoundMs?.let { remaining ->
                    Text(if (remaining == 0uL) stringResource(R.string.status_authorization_elapsed)
                        else stringResource(R.string.status_authorization_remaining, secondsCeiling(remaining)))
                }
                timing.estimatedTargetRemainingMs?.let { remaining ->
                    Text(if (remaining == 0uL) stringResource(R.string.status_estimate_elapsed)
                        else stringResource(R.string.status_estimate_remaining, secondsCeiling(remaining)))
                    Text(stringResource(R.string.status_estimate_explanation), style = MaterialTheme.typography.bodySmall)
                }
                if (status.lateObservation) Text(stringResource(R.string.status_late_observation))
            } else {
                status.terminalAgeMs?.let { Text(stringResource(R.string.status_terminal_age, seconds(it))) }
            }
            if (status.decisionPhoneID != null) Text(stringResource(R.string.status_phone_decided))
        }
    }
}

/** The phone's own clock says that the time to answer is over, and the Mac did not send a result yet. */
internal fun timeRanOut(snapshot: TrackedRequestStatus) =
    snapshot.status.phase in setOf(RequestPhase.QUEUED, RequestPhase.PRESENTED) && snapshot.timing.authorizationRemainingUpperBoundMs == 0uL

/** A denial on its way replaces only the wait for a decision. Every signed result wins. */
internal fun requestSummaryHeadline(snapshot: TrackedRequestStatus, denying: Boolean): Int = when {
    denying && snapshot.status.phase in setOf(RequestPhase.QUEUED, RequestPhase.PRESENTED) -> R.string.approval_denying
    timeRanOut(snapshot) -> R.string.status_time_ran_out
    else -> statusHeadlineResource(snapshot)
}

/** Wall-clock times of a finished request. The real times are these or earlier, because the delivery delay is unknown. */
internal class FinishedRequestTimes(val ended: Long, val firstSeen: Long)

/** Null for a request that did not finish, or after a clock change, when the phone cannot place it in time. */
internal fun finishedRequestTimes(snapshot: TrackedRequestStatus, nowMillis: Long): FinishedRequestTimes? {
    val lifetime = snapshot.status.terminalAgeMs ?: return null
    val age = snapshot.timing.ageLowerBoundMs
    if (snapshot.timing.clockUncertain || nowMillis < 0 || age > nowMillis.toULong() || lifetime > age) return null
    return FinishedRequestTimes(ended = nowMillis - (age - lifetime).toLong(), firstSeen = nowMillis - age.toLong())
}

/** Only the time for today. Another day adds a line with its date, and another year adds the year. So a row keeps its width for its words. */
internal fun requestTimeText(millis: Long, nowMillis: Long, zone: ZoneId, time: DateFormat, date: (withYear: Boolean) -> DateFormat): String {
    fun day(value: Long) = Instant.ofEpochMilli(value).atZone(zone).toLocalDate()
    val moment = Date(millis)
    val then = day(millis)
    val today = day(nowMillis)
    return if (then == today) time.format(moment) else "${date(then.year != today.year).format(moment)}\n${time.format(moment)}"
}

/** [requestTimeText] in the language and clock format of the phone. */
internal fun requestTimeText(millis: Long, context: android.content.Context): String =
    requestTimeText(millis, System.currentTimeMillis(), ZoneId.systemDefault(), android.text.format.DateFormat.getTimeFormat(context)) { withYear ->
        val locale = context.resources.configuration.locales[0]
        java.text.SimpleDateFormat(android.text.format.DateFormat.getBestDateTimePattern(locale, if (withYear) "yMMMd" else "MMMd"), locale)
    }

/** The time at the end of a row. */
@Composable
internal fun RowTime(text: String) = Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall,
    textAlign = androidx.compose.ui.text.style.TextAlign.End)

/** The result, the Mac and the time. The details sheet and the history keep every other fact. [identity] tells equal names apart. [dated]: the group already names the day. */
@Composable
internal fun FinishedRequestRow(snapshot: TrackedRequestStatus, macName: String, phoneID: ByteArray, identity: List<String>,
    place: Place = Place.Alone, dated: Boolean = false, onOpen: (FinishedRequestTimes?) -> Unit) {
    // The age grows with the clock, so the times are taken once and do not move.
    val times = remember(snapshot.status.revision, snapshot.timing.clockUncertain) { finishedRequestTimes(snapshot, System.currentTimeMillis()) }
    val result = finishedResult(snapshot, phoneID)
    val failed = snapshot.status.phase == RequestPhase.FAILED
    ListRow(stringResource(result.word), Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }, place,
        support = (listOf(macName) + identity + listOfNotNull(result.detail?.let { stringResource(it) })).joinToString(" · "),
        supportColor = if (failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        onClick = { onOpen(times) }, clickLabel = stringResource(R.string.record_open), mark = { MarkDisc(result.mark) },
        end = times?.let { {
            val context = LocalContext.current
            RowTime(if (dated) android.text.format.DateFormat.getTimeFormat(context).format(Date(it.ended)) else requestTimeText(it.ended, context))
        } })
}

internal class FinishedResult(val mark: Mark, val word: Int, val detail: Int?)

/** What happened, as one word, and the one thing that the word does not say. */
internal fun finishedResult(snapshot: TrackedRequestStatus, phoneID: ByteArray): FinishedResult {
    val elsewhere = R.string.result_other_phone.takeIf { snapshot.status.decisionPhoneID?.contentEquals(phoneID) == false }
    return finishedResult(statusHeadline(snapshot), elsewhere)
}

/** Requests and History use the same words. [elsewhere] replaces the detail when another phone answered. */
internal fun finishedResult(headline: StatusHeadline, elsewhere: Int? = null): FinishedResult =
    when (headline) {
        StatusHeadline.AUTHORIZED -> FinishedResult(Mark.CHECK, R.string.status_authorized, null)
        StatusHeadline.SUCCEEDED -> FinishedResult(Mark.CHECK, R.string.status_authorized, elsewhere ?: R.string.result_finished)
        StatusHeadline.FAILED -> FinishedResult(Mark.CHECK, R.string.status_authorized, R.string.result_failed)
        StatusHeadline.DECLINED -> FinishedResult(Mark.CROSS, R.string.status_declined, elsewhere ?: R.string.result_not_run)
        StatusHeadline.AUTHORIZATION_EXPIRED -> FinishedResult(Mark.CLOCK, R.string.status_time_ran_out, R.string.result_not_run)
        StatusHeadline.TARGET_EXPIRED -> FinishedResult(Mark.CLOCK, R.string.status_target_expired, null)
        StatusHeadline.CANCELLED -> FinishedResult(Mark.DASH, R.string.result_cancelled, null)
        StatusHeadline.REQUESTER_EXITED -> FinishedResult(Mark.DASH, R.string.result_cancelled, R.string.result_requester_exited)
        StatusHeadline.RESTART_CANCELLED -> FinishedResult(Mark.DASH, R.string.result_cancelled, R.string.result_restarted)
        StatusHeadline.NOT_DISPATCHED -> FinishedResult(Mark.DASH, R.string.result_cancelled, R.string.result_not_run)
        StatusHeadline.DISAPPEARED -> FinishedResult(Mark.QUESTION, R.string.result_disappeared, null)
        else -> FinishedResult(Mark.QUESTION, R.string.result_unknown, null)
    }

/** List summary of a request that did not finish. The approval sheet keeps the complete signed timing under its technical details. */
@Composable
internal fun RequestStatusSummary(snapshot: TrackedRequestStatus, denying: Boolean = false) {
    Text(stringResource(requestSummaryHeadline(snapshot, denying)), modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        style = MaterialTheme.typography.bodySmall)
    RequestStatusNote(snapshot)
}

/** Only what changes how much the user can trust the time. */
@Composable
internal fun RequestStatusNote(snapshot: TrackedRequestStatus) {
    val timing = snapshot.timing
    val note = when {
        timing.clockUncertain -> R.string.status_clock_uncertain
        timeRanOut(snapshot) -> R.string.approval_time_ran_out
        timing.estimatedTargetRemainingMs == 0uL -> R.string.status_estimate_elapsed
        snapshot.status.lateObservation -> R.string.status_late_observation
        else -> null
    }
    if (note != null) Text(stringResource(note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

internal fun seconds(milliseconds: ULong): String = (milliseconds / 1000u).toString()
internal fun secondsCeiling(milliseconds: ULong): String = (milliseconds / 1000u + if (milliseconds % 1000u == 0uL) 0u else 1u).toString()
