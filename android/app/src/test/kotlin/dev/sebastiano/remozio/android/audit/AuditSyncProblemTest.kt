package dev.sebastiano.remozio.android.audit

import dev.remozio.phone.audit.AuditSyncFailure
import dev.remozio.phone.audit.AuditSyncPhase
import dev.sebastiano.remozio.android.R
import kotlin.test.assertEquals
import org.junit.Test

class AuditSyncProblemTest {
    private fun problem(phase: AuditSyncPhase, failure: AuditSyncFailure? = null) =
        auditSyncProblem(AuditSyncProgress.Observed(phase, failure, null, null, null))

    @Test fun aMacThatIsStillConnectingOrReadingHasNoProblem() {
        assertEquals(null, auditSyncProblem(AuditSyncProgress.Loading))
        for (phase in listOf(AuditSyncPhase.IDLE, AuditSyncPhase.SYNCING, AuditSyncPhase.CANCELLED, AuditSyncPhase.COMPLETE))
            assertEquals(null, problem(phase), "$phase")
    }

    @Test fun aMacThatCannotBeReadGetsOnePlainLineAndDoubtfulEvidenceKeepsItsOwn() {
        assertEquals(R.string.audit_sync_failed, auditSyncProblem(AuditSyncProgress.Unavailable))
        for (failure in listOf(AuditSyncFailure.TRANSPORT, AuditSyncFailure.STORAGE, AuditSyncFailure.HISTORY_CHANGED))
            assertEquals(R.string.audit_sync_failed, problem(AuditSyncPhase.FAILED, failure), "$failure")
        assertEquals(R.string.audit_sync_invalid, problem(AuditSyncPhase.FAILED, AuditSyncFailure.INVALID_RESPONSE))
        assertEquals(R.string.audit_sync_conflict, problem(AuditSyncPhase.FAILED, AuditSyncFailure.CONFLICT))
    }
}
