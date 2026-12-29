package dev.sebastiano.remozio.android.audit

import dev.remozio.protocol.*
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.requests.FinishedResult
import dev.sebastiano.remozio.android.requests.StatusHeadline
import dev.sebastiano.remozio.android.requests.finishedResult

/** The words that the rows of requests show for a result, once each. The history filters by them. */
internal val auditOutcomes: List<Int> = StatusHeadline.entries.map { finishedResult(it).word }.distinct().sortedBy { it == R.string.result_unknown }

/** What happened to a request, from its latest event. Null for an event that has no request or no answer yet. */
internal fun auditResult(event: AuditEventMetadata): FinishedResult? {
    val result = finishedResult(auditHeadline(event) ?: return null)
    // The details speak about a command.
    return if (event.category == AuditCategory.COMMAND) result else FinishedResult(result.mark, result.word, null)
}

internal fun auditHeadline(event: AuditEventMetadata): StatusHeadline? {
    if (event.requestID == null) return null
    return when (event.outcome) {
        AuditOutcome.ACCEPTED, AuditOutcome.ATTEMPTED -> StatusHeadline.AUTHORIZED
        AuditOutcome.VERIFIED_SUCCESS -> StatusHeadline.SUCCEEDED
        AuditOutcome.VERIFIED_FAILURE -> StatusHeadline.FAILED
        // The Mac records a denial and a cancellation with this outcome.
        AuditOutcome.NO_DISPATCH -> when (event.reason) {
            AuditReason.USER_DECLINED -> StatusHeadline.DECLINED
            AuditReason.USER_CANCELLED -> StatusHeadline.CANCELLED
            AuditReason.REQUESTER_EXITED -> StatusHeadline.REQUESTER_EXITED
            AuditReason.AUTHORITY_RESTARTED -> StatusHeadline.RESTART_CANCELLED
            else -> StatusHeadline.NOT_DISPATCHED
        }
        AuditOutcome.CANCELLED -> StatusHeadline.CANCELLED
        AuditOutcome.EXPIRED -> if (event.reason == AuditReason.TARGET_TIMED_OUT) StatusHeadline.TARGET_EXPIRED else StatusHeadline.AUTHORIZATION_EXPIRED
        // Nobody approved a request whose program disappeared, so nothing ran.
        AuditOutcome.UNRESOLVED -> if (event.reason == AuditReason.TARGET_DISAPPEARED) StatusHeadline.DISAPPEARED else StatusHeadline.UNKNOWN
        AuditOutcome.PENDING, AuditOutcome.REJECTED, AuditOutcome.UNKNOWN -> null
    }
}
