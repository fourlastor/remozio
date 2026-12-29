package dev.sebastiano.remozio.android.audit

import dev.remozio.protocol.*
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.Mark
import org.junit.Test
import kotlin.test.*

class AuditResultTest {
    private fun result(kind: AuditEventKind, outcome: AuditOutcome, reason: AuditReason = AuditReason.NONE,
                       category: AuditCategory = AuditCategory.COMMAND, request: Boolean = true): Triple<Mark, Int, Int?>? {
        fun id(n: Int) = ByteArray(16) { n.toByte() }
        return auditResult(AuditEventMetadata(id(1), id(2), id(3), id(4), 1u, if (request) id(5) else null, null, null, kind, category,
            null, null, AuditAuthentication.SYSTEM, outcome, reason, null, null))?.let { Triple(it.mark, it.word, it.detail) }
    }

    /** The events are those that a Mac writes: ConsumptionJournalTables, ConsumptionOutcome and ApprovalRequestCoordinator. */
    @Test fun aRequestInHistoryHasTheSameWordsAsOnRequests() {
        assertEquals(Triple(Mark.CHECK, R.string.status_authorized, null), result(AuditEventKind.CONSUMED, AuditOutcome.ACCEPTED))
        assertEquals(Triple(Mark.CHECK, R.string.status_authorized, null), result(AuditEventKind.DISPATCHED, AuditOutcome.ATTEMPTED))
        assertEquals(Triple(Mark.CHECK, R.string.status_authorized, R.string.result_finished),
            result(AuditEventKind.VERIFIED_RESULT, AuditOutcome.VERIFIED_SUCCESS))
        assertEquals(Triple(Mark.CHECK, R.string.status_authorized, R.string.result_failed),
            result(AuditEventKind.VERIFIED_RESULT, AuditOutcome.VERIFIED_FAILURE))
        // The Mac records a denial and a cancellation with the same outcome. Only the reason tells them apart.
        assertEquals(Triple(Mark.CROSS, R.string.status_declined, R.string.result_not_run),
            result(AuditEventKind.CONSUMED, AuditOutcome.NO_DISPATCH, AuditReason.USER_DECLINED))
        assertEquals(Triple(Mark.DASH, R.string.result_cancelled, null),
            result(AuditEventKind.CANCELLED, AuditOutcome.NO_DISPATCH, AuditReason.USER_CANCELLED))
        assertEquals(Triple(Mark.DASH, R.string.result_cancelled, R.string.result_restarted),
            result(AuditEventKind.CANCELLED, AuditOutcome.NO_DISPATCH, AuditReason.AUTHORITY_RESTARTED))
        assertEquals(Triple(Mark.DASH, R.string.result_cancelled, R.string.result_requester_exited),
            result(AuditEventKind.CANCELLED, AuditOutcome.NO_DISPATCH, AuditReason.REQUESTER_EXITED))
        // The last phone was revoked while the request waited.
        assertEquals(Triple(Mark.DASH, R.string.result_cancelled, R.string.result_not_run),
            result(AuditEventKind.CANCELLED, AuditOutcome.NO_DISPATCH, AuditReason.REVOKED))
        assertEquals(Triple(Mark.QUESTION, R.string.result_disappeared, null),
            result(AuditEventKind.UNKNOWN_OUTCOME, AuditOutcome.UNRESOLVED, AuditReason.TARGET_DISAPPEARED))
        assertEquals(Triple(Mark.CLOCK, R.string.status_time_ran_out, R.string.result_not_run),
            result(AuditEventKind.EXPIRED, AuditOutcome.EXPIRED, AuditReason.AUTHORIZATION_EXPIRED))
        assertEquals(Triple(Mark.QUESTION, R.string.result_unknown, null),
            result(AuditEventKind.UNKNOWN_OUTCOME, AuditOutcome.UNRESOLVED, AuditReason.OUTCOME_UNAVAILABLE))
    }

    @Test fun onlyACommandSaysWhetherACommandRan() {
        assertEquals(Triple(Mark.CROSS, R.string.status_declined, null),
            result(AuditEventKind.CONSUMED, AuditOutcome.NO_DISPATCH, AuditReason.USER_DECLINED, AuditCategory.ONE_PASSWORD_ACCESS))
    }

    @Test fun anEventWithoutARequestOrAResultKeepsItsOwnName() {
        assertNull(result(AuditEventKind.ENROLLMENT_ADDED, AuditOutcome.ACCEPTED, category = AuditCategory.ENROLLMENT, request = false))
        assertNull(result(AuditEventKind.REQUEST_CREATED, AuditOutcome.PENDING))
    }
}
