package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.requests.RequestTiming
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.*
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.audit.auditRecord
import kotlin.test.*

/** The events and states are those that a Mac writes: ConsumptionJournalTables, ConsumptionOutcome and ApprovalRequestCoordinator. */
class RequestRecordTest {
    private val asked = 1_000_000_000L
    private fun id(n: Int) = ByteArray(16) { n.toByte() }
    private val mine = id(1); private val other = id(2)

    private fun status(phase: RequestPhase, reason: RequestStatusReason, by: ByteArray?, clockUncertain: Boolean = false) = TrackedRequestStatus(
        RequestStatusPayload(id(3), id(3), id(3), ByteArray(32), ByteArray(32), 1u, phase, reason, id(3), 70_000u, null, null, false, 60_000u, by),
        RequestTiming(70_000u, null, null, clockUncertain))

    private fun event(sequence: Int, kind: AuditEventKind, outcome: AuditOutcome, reason: AuditReason, after: Long?, by: ByteArray? = null) =
        AuditEventMetadata(id(sequence), id(3), id(3), id(4), sequence.toULong(), id(5), null, after?.let { (asked + it).toULong() }, kind,
            AuditCategory.COMMAND, null, by, AuditAuthentication.SYSTEM, outcome, reason, null, null)
    private val created = event(1, AuditEventKind.REQUEST_CREATED, AuditOutcome.PENDING, AuditReason.NONE, 0)
    private fun consumed(outcome: AuditOutcome, reason: AuditReason, by: ByteArray) = event(2, AuditEventKind.CONSUMED, outcome, reason, 20_000, by)

    private fun fromStatus(status: TrackedRequestStatus) = finishedRequest(status, mine, finishedRequestTimes(status, asked + 70_000))?.record()
    private fun facts(record: RequestRecord?) = record?.let { listOf(it.result.word, it.ran, it.answeredBy) }

    @Test fun requestsAndHistoryTellTheSameStory() {
        fun same(word: Int, ran: Int, answeredBy: Int, onRequests: TrackedRequestStatus, vararg inHistory: AuditEventMetadata) {
            assertEquals(listOf(word, ran, answeredBy), facts(fromStatus(onRequests)))
            assertEquals(listOf(word, ran, answeredBy), facts(auditRecord(inHistory.toList(), setOf(CborValue.Bytes(mine)))))
        }
        same(R.string.status_authorized, R.string.result_finished, R.string.record_this_phone,
            status(RequestPhase.SUCCEEDED, RequestStatusReason.VERIFIED_RESULT, mine), created, consumed(AuditOutcome.ACCEPTED, AuditReason.NONE, mine),
            event(3, AuditEventKind.VERIFIED_RESULT, AuditOutcome.VERIFIED_SUCCESS, AuditReason.NONE, 60_000, mine))
        same(R.string.status_declined, R.string.result_not_run, R.string.record_other_phone,
            status(RequestPhase.DECLINED, RequestStatusReason.DECLINED, other), created, consumed(AuditOutcome.NO_DISPATCH, AuditReason.USER_DECLINED, other))
        same(R.string.status_time_ran_out, R.string.result_not_run, R.string.record_nobody,
            status(RequestPhase.EXPIRED, RequestStatusReason.AUTHORIZATION_EXPIRED, null), created,
            event(2, AuditEventKind.EXPIRED, AuditOutcome.EXPIRED, AuditReason.AUTHORIZATION_EXPIRED, 60_000))
        // The Mac approved nothing, so a program that went away left nothing that ran.
        same(R.string.result_disappeared, R.string.result_not_run, R.string.record_nobody,
            status(RequestPhase.CANCELLED, RequestStatusReason.TARGET_DISAPPEARED, null), created,
            event(2, AuditEventKind.UNKNOWN_OUTCOME, AuditOutcome.UNRESOLVED, AuditReason.TARGET_DISAPPEARED, 60_000))
        same(R.string.result_cancelled, R.string.result_not_run, R.string.record_nobody,
            status(RequestPhase.CANCELLED, RequestStatusReason.REQUESTER_EXITED, null), created,
            event(2, AuditEventKind.CANCELLED, AuditOutcome.NO_DISPATCH, AuditReason.REQUESTER_EXITED, 60_000))
        same(R.string.result_unknown, R.string.record_ran_unknown, R.string.record_this_phone,
            status(RequestPhase.UNKNOWN, RequestStatusReason.OUTCOME_UNAVAILABLE, mine), created, consumed(AuditOutcome.ACCEPTED, AuditReason.NONE, mine),
            event(3, AuditEventKind.UNKNOWN_OUTCOME, AuditOutcome.UNRESOLVED, AuditReason.OUTCOME_UNAVAILABLE, 60_000, mine))
    }

    @Test fun theTimesAreThoseOfTheRequestTheAnswerAndTheEnd() {
        val history = assertNotNull(auditRecord(listOf(created, consumed(AuditOutcome.ACCEPTED, AuditReason.NONE, mine),
            event(3, AuditEventKind.VERIFIED_RESULT, AuditOutcome.VERIFIED_SUCCESS, AuditReason.NONE, 60_000, mine)), emptySet()))
        assertEquals(listOf<Long?>(asked, asked + 20_000, asked + 60_000), listOf(history.asked, history.answered, history.ended))
        // A denial is also the end.
        val denied = assertNotNull(auditRecord(listOf(created, consumed(AuditOutcome.NO_DISPATCH, AuditReason.USER_DECLINED, mine)), emptySet()))
        assertEquals(listOf<Long?>(asked, asked + 20_000, null), listOf(denied.asked, denied.answered, denied.ended))
        // A gap can hide the answer. The result still names the phone, but its time is not that of the answer.
        val gap = assertNotNull(auditRecord(listOf(event(3, AuditEventKind.VERIFIED_RESULT, AuditOutcome.VERIFIED_SUCCESS, AuditReason.NONE, 60_000, mine)), setOf(CborValue.Bytes(mine))))
        assertEquals(listOf<Any?>(R.string.record_this_phone, null, null, asked + 60_000), listOf(gap.answeredBy, gap.asked, gap.answered, gap.ended))
        // The status names no time for the answer.
        val onRequests = assertNotNull(fromStatus(status(RequestPhase.SUCCEEDED, RequestStatusReason.VERIFIED_RESULT, mine)))
        assertEquals(listOf<Long?>(asked, null, asked + 60_000), listOf(onRequests.asked, onRequests.answered, onRequests.ended))
        val uncertain = assertNotNull(fromStatus(status(RequestPhase.SUCCEEDED, RequestStatusReason.VERIFIED_RESULT, mine, clockUncertain = true)))
        assertEquals(listOf<Long?>(null, null, null), listOf(uncertain.asked, uncertain.answered, uncertain.ended))
    }

    @Test fun aRequestWithoutAResultHasNoRecordAndAnApprovalWithoutOneSaysSo() {
        assertNull(auditRecord(listOf(created), emptySet()))
        assertEquals(listOf(R.string.status_authorized, R.string.record_ran_unknown, R.string.record_this_phone),
            facts(auditRecord(listOf(created, consumed(AuditOutcome.ACCEPTED, AuditReason.NONE, mine)), setOf(CborValue.Bytes(mine)))))
        // The command runs now, or a gap hides its result.
        val running = assertNotNull(auditRecord(listOf(created, consumed(AuditOutcome.ACCEPTED, AuditReason.NONE, mine),
            event(3, AuditEventKind.DISPATCHED, AuditOutcome.ATTEMPTED, AuditReason.NONE, 21_000, mine)), setOf(CborValue.Bytes(mine))))
        assertEquals(listOf<Any?>(R.string.record_started, asked + 20_000, null), listOf(running.ran, running.answered, running.ended))
    }
}
