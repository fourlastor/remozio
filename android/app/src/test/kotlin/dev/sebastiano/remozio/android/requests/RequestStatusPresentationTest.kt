package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.requests.RequestTiming
import dev.remozio.phone.requests.TrackedRequestStatus

import dev.remozio.protocol.RequestPhase
import dev.remozio.protocol.RequestStatusPayload
import dev.remozio.protocol.RequestStatusReason
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.Mark
import java.text.SimpleDateFormat
import java.time.LocalDateTime
import java.time.ZoneId
import java.util.Locale
import java.util.TimeZone
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class RequestStatusPresentationTest {
    private fun snapshot(phase: RequestPhase, reason: RequestStatusReason, estimateRemaining: ULong? = null,
        clockUncertain: Boolean = false, age: ULong = 70_000u, decidedBy: ByteArray? = null): TrackedRequestStatus {
        val id = ByteArray(16)
        val pending = phase == RequestPhase.QUEUED || phase == RequestPhase.PRESENTED
        val status = RequestStatusPayload(id, id, id, ByteArray(32), ByteArray(32), 1u, phase, reason, id,
            70_000u, if (pending) 0u else null, if (estimateRemaining == null) null else 60_000u,
            false, if (phase.isTerminal) 69_000u else null, decidedBy)
        return TrackedRequestStatus(status, RequestTiming(age, if (pending) 0u else null, estimateRemaining, clockUncertain))
    }

    @Test fun aDenialOnItsWayNeverReplacesASignedResult() {
        val pending = snapshot(RequestPhase.PRESENTED, RequestStatusReason.NONE)
        assertEquals(R.string.approval_denying, requestSummaryHeadline(pending, denying = true))
        assertEquals(R.string.status_time_ran_out, requestSummaryHeadline(pending, denying = false))
        for (result in listOf(snapshot(RequestPhase.SUCCEEDED, RequestStatusReason.VERIFIED_RESULT),
            snapshot(RequestPhase.DECLINED, RequestStatusReason.DECLINED))) {
            assertEquals(statusHeadlineResource(result), requestSummaryHeadline(result, denying = true))
        }
    }

    @Test fun aRequestSaysThatItWaitsForTheUserUntilItsTimeRunsOut() {
        for (phase in listOf(RequestPhase.QUEUED, RequestPhase.PRESENTED)) {
            val status = snapshot(phase, RequestStatusReason.NONE).status
            fun left(remaining: ULong) = TrackedRequestStatus(status, RequestTiming(1_000u, remaining, null, false))
            assertEquals(R.string.status_presented, requestSummaryHeadline(left(9_000u), denying = false))
            assertEquals(R.string.status_time_ran_out, requestSummaryHeadline(left(0u), denying = false))
            assertEquals(R.string.approval_denying, requestSummaryHeadline(left(0u), denying = true))
        }
    }

    @Test fun elapsedEstimatesAndClockUncertaintyCannotChangeTheHeadline() {
        assertEquals(StatusHeadline.PRESENTED,
            statusHeadline(snapshot(RequestPhase.PRESENTED, RequestStatusReason.NONE, estimateRemaining = 0u)))
        assertEquals(StatusHeadline.PRESENTED,
            statusHeadline(snapshot(RequestPhase.PRESENTED, RequestStatusReason.NONE, estimateRemaining = 0u, clockUncertain = true)))
    }

    @Test fun distinguishesTargetTimeoutAuthorizationExpiryAndDisappearance() {
        assertEquals(StatusHeadline.TARGET_EXPIRED,
            statusHeadline(snapshot(RequestPhase.EXPIRED, RequestStatusReason.TARGET_TIMED_OUT)))
        assertEquals(StatusHeadline.AUTHORIZATION_EXPIRED,
            statusHeadline(snapshot(RequestPhase.EXPIRED, RequestStatusReason.AUTHORIZATION_EXPIRED)))
        assertEquals(StatusHeadline.DISAPPEARED,
            statusHeadline(snapshot(RequestPhase.CANCELLED, RequestStatusReason.TARGET_DISAPPEARED)))
    }

    @Test fun uncertainExecutionRemainsUnknownAfterRestartOrElapsedEstimate() {
        assertEquals(StatusHeadline.UNKNOWN,
            statusHeadline(snapshot(RequestPhase.UNKNOWN, RequestStatusReason.AUTHORITY_RESTARTED, estimateRemaining = 0u)))
        assertEquals(StatusHeadline.UNKNOWN,
            statusHeadline(snapshot(RequestPhase.UNKNOWN, RequestStatusReason.OUTCOME_UNAVAILABLE)))
    }

    @Test fun distinguishesCancellationEvidence() {
        assertEquals(StatusHeadline.CANCELLED, statusHeadline(snapshot(RequestPhase.CANCELLED, RequestStatusReason.USER_CANCELLED)))
        assertEquals(StatusHeadline.REQUESTER_EXITED, statusHeadline(snapshot(RequestPhase.CANCELLED, RequestStatusReason.REQUESTER_EXITED)))
        assertEquals(StatusHeadline.RESTART_CANCELLED, statusHeadline(snapshot(RequestPhase.CANCELLED, RequestStatusReason.AUTHORITY_RESTARTED)))
        assertEquals(StatusHeadline.NOT_DISPATCHED, statusHeadline(snapshot(RequestPhase.CANCELLED, RequestStatusReason.NO_DISPATCH_PROVED)))
    }

    @Test fun aFinishedRequestKeepsItsTimesWhileItsAgeGrows() {
        val now = 1_000_000_000L
        for (later in listOf(0L, 3_600_000L)) {
            val times = assertNotNull(finishedRequestTimes(
                snapshot(RequestPhase.SUCCEEDED, RequestStatusReason.VERIFIED_RESULT, age = 70_000u + later.toULong()), now + later))
            assertEquals(now - 1_000L, times.ended)
            assertEquals(now - 70_000L, times.firstSeen)
        }
    }

    @Test fun noTimeIsClaimedWithoutAnEndOrAReliableClock() {
        val now = 1_000_000_000L
        assertNull(finishedRequestTimes(snapshot(RequestPhase.PRESENTED, RequestStatusReason.NONE), now))
        assertNull(finishedRequestTimes(snapshot(RequestPhase.SUCCEEDED, RequestStatusReason.VERIFIED_RESULT, clockUncertain = true), now))
        assertNull(finishedRequestTimes(snapshot(RequestPhase.SUCCEEDED, RequestStatusReason.VERIFIED_RESULT, age = ULong.MAX_VALUE), now))
    }

    @Test fun onlyAnotherDayShowsItsDate() {
        val zone = ZoneId.of("Europe/Rome")
        fun format(pattern: String) = SimpleDateFormat(pattern, Locale.ROOT).apply { timeZone = TimeZone.getTimeZone(zone) }
        fun millis(text: String) = LocalDateTime.parse(text).atZone(zone).toInstant().toEpochMilli()
        fun text(at: String) = requestTimeText(millis(at), millis("2026-12-26T00:30"), zone, format("HH:mm")) { withYear -> format(if (withYear) "yyyy-MM-dd" else "MM-dd") }
        assertEquals("00:10", text("2026-12-26T00:10"))
        assertEquals("12-25\n23:50", text("2026-12-25T23:50"))
        assertEquals("2025-12-26\n00:30", text("2025-12-26T00:30"))
    }

    @Test fun aFinishedRowNamesTheOtherPhoneAndSaysWhenNothingRan() {
        val mine = ByteArray(16) { 1 }; val other = ByteArray(16) { 2 }
        fun result(phase: RequestPhase, reason: RequestStatusReason, by: ByteArray?) = finishedResult(snapshot(phase, reason, decidedBy = by), mine)
            .let { Triple(it.mark, it.word, it.detail) }
        assertEquals(Triple(Mark.CHECK, R.string.status_authorized, R.string.result_finished), result(RequestPhase.SUCCEEDED, RequestStatusReason.VERIFIED_RESULT, mine))
        assertEquals(Triple(Mark.CROSS, R.string.status_declined, R.string.result_other_phone), result(RequestPhase.DECLINED, RequestStatusReason.DECLINED, other))
        assertEquals(Triple(Mark.CLOCK, R.string.status_time_ran_out, R.string.result_not_run), result(RequestPhase.EXPIRED, RequestStatusReason.AUTHORIZATION_EXPIRED, null))
        assertEquals(Triple(Mark.QUESTION, R.string.result_unknown, null), result(RequestPhase.UNKNOWN, RequestStatusReason.OUTCOME_UNAVAILABLE, null))
    }

    @Test fun roundsAgeDownAndRemainingTimeUpWithoutOverflow() {
        assertEquals("0", seconds(999u))
        assertEquals("1", secondsCeiling(1u))
        assertEquals("1", secondsCeiling(1000u))
        assertEquals("2", secondsCeiling(1001u))
        assertEquals("18446744073709551", seconds(ULong.MAX_VALUE))
        assertEquals("18446744073709552", secondsCeiling(ULong.MAX_VALUE))
    }

    @Test fun whatWaitsComesFirstAndTheNewestResultFollows() {
        fun waiting(left: ULong) = snapshot(RequestPhase.PRESENTED, RequestStatusReason.NONE).let {
            TrackedRequestStatus(it.status, RequestTiming(1_000u, left, null, false))
        }
        fun denied(age: ULong) = snapshot(RequestPhase.DECLINED, RequestStatusReason.DECLINED, age = age)
        val old = denied(900_000u); val recent = denied(80_000u); val soon = waiting(9_000u); val later = waiting(200_000u)
        val ranOut = waiting(0u)
        val sections = orderedInbox(listOf(old, ranOut, later, recent, null, soon)) { it }
        assertEquals(listOf(soon, later, null, ranOut), sections.waiting)
        assertEquals(listOf(recent, old), sections.finished)
    }
}
