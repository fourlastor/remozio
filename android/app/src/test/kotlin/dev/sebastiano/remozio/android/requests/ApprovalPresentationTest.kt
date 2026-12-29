package dev.sebastiano.remozio.android.requests

import android.view.HapticFeedbackConstants
import dev.remozio.phone.requests.RequestTiming
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.RequestPhase
import dev.remozio.protocol.RequestStatusPayload
import dev.remozio.protocol.RequestStatusReason
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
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

    @Test fun aRequestWhoseProgramEndedNamesThatReason() {
        assertEquals(ApprovalResult.REQUESTER_EXITED,
            approvalResult(status(RequestPhase.CANCELLED, RequestStatusReason.REQUESTER_EXITED), phone, decisionMayHaveReachedMac = true))
        assertEquals(ApprovalResult.CANCELLED, approvalResult(status(RequestPhase.CANCELLED, RequestStatusReason.USER_CANCELLED), phone))
    }

    @Test fun theEndOfTheTimeVibratesOnceForBothClocks() {
        assertEquals(HapticFeedbackConstants.REJECT, approvalFeedback(null, ApprovalResult.TIME_RAN_OUT))
        assertNull(approvalFeedback(ApprovalResult.TIME_RAN_OUT, ApprovalResult.EXPIRED))
        assertEquals(HapticFeedbackConstants.REJECT, approvalFeedback(null, ApprovalResult.EXPIRED))
        assertEquals(HapticFeedbackConstants.CONFIRM, approvalFeedback(ApprovalResult.TIME_RAN_OUT, ApprovalResult.APPROVED))
        assertNull(approvalFeedback(null, ApprovalResult.CANCELLED))
    }

    @Test fun theUpperBoundCanExpireWhileMacStatusIsStillPending() {
        // The phone can miss a signed answer while it is offline, so its own clock never says that the command did not run.
        assertEquals(ApprovalResult.TIME_RAN_OUT, approvalResult(status(RequestPhase.PRESENTED, remaining = 0u), phone))
        assertEquals(ApprovalResult.TIME_RAN_OUT, approvalResult(status(RequestPhase.QUEUED, remaining = 0u), phone))
        assertEquals(ApprovalResult.UNCONFIRMED, approvalResult(status(RequestPhase.PRESENTED, remaining = 0u), phone,
            decisionMayHaveReachedMac = true))
        assertEquals(ApprovalResult.UNCONFIRMED, approvalResult(status(RequestPhase.QUEUED, remaining = 0u), phone,
            decisionMayHaveReachedMac = true))
        assertEquals(ApprovalResult.EXPIRED, approvalResult(status(RequestPhase.EXPIRED, RequestStatusReason.AUTHORIZATION_EXPIRED), phone,
            decisionMayHaveReachedMac = true))
    }

    @Test fun onlyTheAgeAtTheOpeningOfTheSheetGivesTheWarning() {
        val waiting = status(RequestPhase.PRESENTED, remaining = 30_000u)
        assertNull(approvalTimingNotice(waiting, initialAgeMs = 19_999))
        assertEquals(dev.sebastiano.remozio.android.R.string.approval_age_warning, approvalTimingNotice(waiting, initialAgeMs = 20_000))
    }

    @Test fun aHiddenCharacterInTheAlternateNameShowsTheWarning() {
        fun bytes(value: String) = CborValue.Bytes(value.encodeToByteArray())
        val command = ApprovalCommandText(bytes("/usr/bin/id"), listOf(bytes("id\u202e"), bytes("-u")))
        assertEquals("\"id\\u{202e}\"", command.alternateName)
        assertTrue(command.commandEscapes.isEmpty())
        assertTrue(command.hasUnusualCharacters)
        assertFalse(ApprovalCommandText(bytes("/usr/bin/id"), listOf(bytes("alternate"), bytes("-u"))).hasUnusualCharacters)
    }
}
