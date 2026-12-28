package dev.sebastiano.remozio.android.requests

import android.text.format.DateUtils
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasStateDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import dev.remozio.protocol.AuditEventKind
import dev.remozio.protocol.AuditOutcome
import dev.remozio.protocol.AuditReason
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioNavigation
import dev.sebastiano.remozio.android.audit.AuditContent
import dev.sebastiano.remozio.android.audit.AuditMacOption
import dev.sebastiano.remozio.android.audit.PreviewArchive
import dev.sebastiano.remozio.android.audit.PreviewEvent
import dev.sebastiano.remozio.android.audit.StoredAuditState
import dev.sebastiano.remozio.android.audit.previewAuditScope
import dev.sebastiano.remozio.android.enrollment.StoredMac
import dev.sebastiano.remozio.android.ui.RemozioTheme
import dev.sebastiano.remozio.android.ui.TestWindow
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/** The phone says that nothing waits only for the Macs that answered and had time to send their requests. */
class InboxCardTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()

    @Test fun onlyConnectedMacsLetTheCardSayThatNothingWaits() {
        show(listOf(mac(1, "Studio Mac"), mac(2, "MacBook Pro")))
        waitFor(text(R.string.commands_empty))
    }

    @Test fun aRequestJustAfterTheConnectionNeverFollowsNothingIsWaiting() {
        show(listOf(mac(1, "Studio Mac", waiting = true, lateMillis = 1_000)))
        val one = text(R.string.commands_asking, "Studio Mac")
        rule.waitUntil(5_000) {
            neverSaysThatNothingWaits()
            rule.onAllNodesWithText(one).fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test fun aFinishedRequestDoesNotShortenTheWait() {
        show(listOf(mac(1, "Studio Mac", waiting = true, lateMillis = 1_000, finished = true)))
        waitFor(today())
        val one = text(R.string.commands_asking, "Studio Mac")
        rule.waitUntil(5_000) {
            neverSaysThatNothingWaits()
            rule.onAllNodesWithText(one).fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test fun aFinishedRowNeverOffersAnAnswer() {
        show(listOf(mac(1, "Studio Mac", waiting = true, endsAfterMillis = 1_500)))
        waitFor(text(R.string.commands_review_short))
        // The end arrives between two ticks of the clock. The row and its group must change together.
        rule.waitUntil(5_000) {
            val finished = rule.onAllNodesWithText(today()).fetchSemanticsNodes().isNotEmpty()
            if (finished) rule.onNodeWithText(text(R.string.commands_review_short)).assertDoesNotExist()
            finished
        }
        rule.onNodeWithText(text(R.string.result_cancelled)).assertIsDisplayed()
    }

    @Test fun severalWaitingRequestsEachHaveTheirOwnAnswer() {
        show(listOf(mac(1, "Studio Mac", waiting = true), mac(2, "MacBook Pro", waiting = true)))
        waitFor(rule.activity.resources.getQuantityString(R.plurals.commands_waiting, 2, 2))
        rule.onNodeWithText("Studio Mac").assertIsDisplayed()
        rule.onNodeWithText("MacBook Pro").assertIsDisplayed()
        assertEquals(2, rule.onAllNodesWithText(text(R.string.commands_review_short)).fetchSemanticsNodes().size)
    }

    @Test fun theNavigationSaysThatARequestWaitsOnOtherPages() {
        val state = ForegroundCommandState.Ready(listOf(mac(1, "Studio Mac", waiting = true, endsAfterMillis = 1_500)))
        rule.runOnUiThread {
            rule.activity.setContent { RemozioTheme {
                var waiting by remember { mutableIntStateOf(0) }
                WaitingCount(state, emptySet()) { waiting = it }
                RemozioNavigation(1, {}, waiting) {}
            } }
        }
        val one = rule.activity.resources.getQuantityString(R.plurals.commands_waiting, 1, 1)
        val item = hasText(text(R.string.nav_requests)) and hasStateDescription(one)
        rule.waitUntil(5_000) { rule.onAllNodes(item).fetchSemanticsNodes().isNotEmpty() }
        rule.waitUntil(5_000) { rule.onAllNodes(item).fetchSemanticsNodes().isEmpty() }
    }

    @Test fun aHeldRequestIsInTheFirstFrame() {
        val owner = mac(1, "Studio Mac", waiting = true)
        rule.waitUntil(5_000) { checkNotNull(owner.connection).requests.value.isNotEmpty() }
        assertEquals(1, currentCommandInbox(listOf(owner)).size)
        show(listOf(owner))
        neverSaysThatNothingWaits()
        rule.onNodeWithText(text(R.string.commands_asking, "Studio Mac")).assertIsDisplayed()
    }

    @Test fun aMacThatIsStillConnectingShowsNoStateAndLeavesTheQuestionOpen() {
        show(listOf(mac(1, "Studio Mac", reachable = false)))
        waitFor(text(R.string.nav_requests))
        neverSaysThatNothingWaits()
        rule.onNodeWithText("Studio Mac", substring = true).assertDoesNotExist()
    }

    @Test fun aMacThatWorksSpeaksForItselfOnly() {
        show(listOf(mac(1, "Studio Mac"), mac(2, "MacBook Pro", reachable = false)))
        waitFor(text(R.string.commands_empty_on, "Studio Mac"))
        neverSaysThatNothingWaits()
    }

    @Test fun anUnreachableMacStaysOffTheRequestsWhileAnotherWorks() {
        val silent = mac(2, "MacBook Pro", reachable = false)
        show(listOf(mac(1, "Studio Mac"), silent), manualRetry = mapOf(silent.recordID to System.currentTimeMillis()))
        waitFor(text(R.string.commands_empty_on, "Studio Mac"))
        neverSaysThatNothingWaits()
        rule.onNodeWithText("MacBook Pro", substring = true).assertDoesNotExist()
        rule.onNodeWithText(text(R.string.commands_reconnect)).assertDoesNotExist()
    }

    @Test fun theOnlyMacOutOfReachIsNamedWithItsWayOut() {
        val silent = mac(2, "MacBook Pro", reachable = false)
        val failedAt = System.currentTimeMillis()
        show(listOf(silent), manualRetry = mapOf(silent.recordID to failedAt))
        waitFor(text(R.string.band_unreachable, "MacBook Pro"))
        neverSaysThatNothingWaits()
        rule.onNodeWithText(text(R.string.commands_reconnect)).assertIsDisplayed()
        waitFor(text(R.string.commands_last_attempt, requestTimeText(failedAt, rule.activity)))
    }

    @Test fun aMacWithoutReadableSetupStaysOffTheRequestsWhileAnotherWorks() {
        val unreadable = CborValue.Bytes(ByteArray(16) { 9 }).let { StoredCommandOwner(it, it, it, "MacBook Pro", null) }
        show(listOf(mac(1, "Studio Mac"), unreadable))
        waitFor(text(R.string.commands_empty_on, "Studio Mac"))
        neverSaysThatNothingWaits()
        show(listOf(unreadable))
        waitFor(text(R.string.band_unavailable, "MacBook Pro"))
    }

    @Test fun theMacsTabSaysThatAMacNeedsAttention() {
        val silent = mac(2, "MacBook Pro", reachable = false)
        val state = ForegroundCommandState.Ready(listOf(mac(1, "Studio Mac"), silent))
        var retry by mutableStateOf(emptyMap<CborValue.Bytes, Long>())
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme {
            var troubled by remember { mutableIntStateOf(0) }
            TroubledCount(state, retry, emptySet()) { troubled = it }
            RemozioNavigation(0, {}, troubled = troubled) {}
        } } }
        val item = hasText(text(R.string.nav_macs)) and hasStateDescription(rule.activity.resources.getQuantityString(R.plurals.macs_attention, 1, 1))
        rule.waitForIdle()
        rule.onNode(item).assertDoesNotExist()
        rule.runOnUiThread { retry = mapOf(silent.recordID to 1L) }
        rule.waitUntil(5_000) { rule.onAllNodes(item).fetchSemanticsNodes().isNotEmpty() }
    }

    @Test fun aFinishedRequestOpensTheSameRecordFromRequestsAndFromHistory() {
        fun opensTheRecord(row: String, history: Boolean) {
            waitFor(row)
            rule.onNodeWithText(row).performClick()
            waitFor(text(R.string.record_no_command))
            for (fact in listOf(R.string.result_not_run, R.string.record_nobody)) rule.onNodeWithText(text(fact)).assertExists()
            rule.onNodeWithText(text(R.string.record_technical)).run { if (history) assertExists() else assertDoesNotExist() }
            rule.onNodeWithText(text(R.string.audit_close)).performClick()
            rule.waitUntil(5_000) { rule.onAllNodesWithText(text(R.string.record_no_command)).fetchSemanticsNodes().isEmpty() }
        }
        show(listOf(mac(1, "Studio Mac", waiting = false, finished = true)))
        opensTheRecord(text(R.string.result_cancelled), history = false)

        val scope = previewAuditScope("Studio Mac", listOf(PreviewArchive(listOf(
            PreviewEvent(AuditEventKind.REQUEST_CREATED, AuditOutcome.PENDING, 1_000_000u, request = 1),
            PreviewEvent(AuditEventKind.CANCELLED, AuditOutcome.NO_DISPATCH, 1_060_000u, AuditReason.USER_CANCELLED, request = 1)), missing = 0)))
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme {
            AuditContent(StoredAuditState.Ready(listOf(AuditMacOption(scope.scope.macID, scope.label)), listOf(scope)), emptyList())
        } } }
        opensTheRecord(text(R.string.result_cancelled), history = true)
    }

    @Test fun anOpenRecordStaysWhenTheWindowChangesItsSize() {
        val owner = mac(1, "Studio Mac", finished = true)
        val window = TestWindow(rule, 400f) { CombinedCommandInboxSurface(ForegroundCommandState.Ready(listOf(owner)), {}, {}) }
        waitFor(text(R.string.result_cancelled))
        rule.onNodeWithText(text(R.string.result_cancelled)).performClick()
        waitFor(text(R.string.record_no_command))
        for (width in listOf(900f, 400f)) {
            window.resize(width)
            waitFor(text(R.string.record_no_command))
            for (fact in listOf(R.string.result_not_run, R.string.record_nobody, R.string.record_ended)) rule.onNodeWithText(text(fact)).assertExists()
        }
        rule.onNodeWithText(text(R.string.audit_close)).performClick()
        rule.waitUntil(5_000) { rule.onAllNodesWithText(text(R.string.record_no_command)).fetchSemanticsNodes().isEmpty() }
    }

    @Test fun anUnfinishedPairingIsNamedAndCanBeChecked() {
        val id = CborValue.Bytes(ByteArray(16) { 9 })
        var checked: CborValue.Bytes? = null
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme {
            CombinedCommandInboxSurface(ForegroundCommandState.Ready(emptyList()), {}, {},
                unfinished = StoredMac(id, "Studio Mac", setupIncomplete = true, revision = 1u, rePair = false), onCheck = { checked = it })
        } } }
        waitFor(text(R.string.band_unfinished, "Studio Mac"))
        rule.onNodeWithText(text(R.string.no_macs_paired)).assertDoesNotExist()
        rule.onNodeWithText(text(R.string.pairing_check_again)).performClick()
        rule.waitForIdle()
        assertEquals(id, checked)
    }

    private fun mac(number: Int, name: String, waiting: Boolean = false, reachable: Boolean = true, lateMillis: Long = 0,
        finished: Boolean = false, endsAfterMillis: Long? = null): StoredCommandOwner {
        var owner: StoredCommandOwner? = null
        rule.runOnUiThread { owner = rule.activity.peer(number, 19 + number, 100, name, waiting, reachable, lateMillis, finished, endsAfterMillis) }
        return checkNotNull(owner)
    }
    private fun show(owners: List<StoredCommandOwner>, manualRetry: Map<CborValue.Bytes, Long> = emptyMap()) = rule.runOnUiThread {
        rule.activity.setContent { RemozioTheme { CombinedCommandInboxSurface(ForegroundCommandState.Ready(owners), {}, {}, manualRetry = manualRetry) } }
    }
    /** The name of the group of requests that ended today. */
    private fun today() = System.currentTimeMillis().let { DateUtils.getRelativeTimeSpanString(it, it, DateUtils.DAY_IN_MILLIS).toString() }
    private fun text(id: Int, vararg values: Any) = rule.activity.getString(id, *values)
    private fun waitFor(text: String) = rule.waitUntil(5_000) { rule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }
    private fun neverSaysThatNothingWaits() = rule.onNodeWithText(text(R.string.commands_empty)).assertDoesNotExist()
}
