package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.requests.RequestTiming
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.RequestPhase
import dev.remozio.protocol.RequestStatusPayload
import dev.remozio.protocol.RequestStatusReason
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.Test

class ApprovalPresentationTest {
    private val phone = ByteArray(16) { 1 }
    private val other = ByteArray(16) { 2 }

    private fun status(
        phase: RequestPhase,
        reason: RequestStatusReason = RequestStatusReason.NONE,
        remaining: ULong? = null,
        decidingPhone: ByteArray? = null,
    ) = TrackedRequestStatus(
        RequestStatusPayload(ByteArray(16), ByteArray(16), ByteArray(16), ByteArray(32), ByteArray(32),
            1u, phase, reason, ByteArray(16), 1_000u, remaining, null, false,
            if (phase.isTerminal) 0u else null, decidingPhone),
        RequestTiming(1_000u, remaining, null, false),
    )

    @Test fun onlyMacConfirmationIdentifiesTheDecisionForThisPhone() {
        assertEquals(ApprovalResult.PENDING, approvalResult(status(RequestPhase.PRESENTED, remaining = 59_000u), phone))
        assertEquals(ApprovalResult.APPROVED, approvalResult(status(RequestPhase.AUTHORIZED, decidingPhone = phone), phone))
        assertEquals(ApprovalResult.DENIED, approvalResult(status(RequestPhase.DECLINED, RequestStatusReason.DECLINED, decidingPhone = phone), phone))
        assertEquals(ApprovalResult.OTHER_PHONE, approvalResult(status(RequestPhase.AUTHORIZED, decidingPhone = other), phone))
        assertEquals(ApprovalResult.OTHER_PHONE, approvalResult(status(RequestPhase.DECLINED, RequestStatusReason.DECLINED, decidingPhone = other), phone))
    }

    @Test fun theUpperBoundCanExpireWhileMacStatusIsStillPending() {
        assertEquals(ApprovalResult.EXPIRED, approvalResult(status(RequestPhase.PRESENTED, remaining = 0u), phone))
        assertEquals(ApprovalResult.UNCONFIRMED, approvalResult(status(RequestPhase.PRESENTED, remaining = 0u), phone,
            decisionMayHaveReachedMac = true))
        assertEquals(ApprovalResult.UNCONFIRMED, approvalResult(status(RequestPhase.QUEUED, remaining = 0u), phone,
            decisionMayHaveReachedMac = true))
        assertEquals(ApprovalResult.EXPIRED, approvalResult(status(RequestPhase.EXPIRED, RequestStatusReason.AUTHORIZATION_EXPIRED), phone,
            decisionMayHaveReachedMac = true))
    }

    @Test fun theRenderedLineCountControlsFullReview() {
        assertFalse(approvalNeedsFullCommand(8))
        assertTrue(approvalNeedsFullCommand(9))
    }
}
