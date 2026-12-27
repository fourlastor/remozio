package dev.sebastiano.remozio.android.requests

import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasStateDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioNavigation
import dev.sebastiano.remozio.android.enrollment.StoredMac
import dev.sebastiano.remozio.android.ui.RemozioTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/** The phone says "Nothing is waiting" only when every Mac is connected and had time to send its requests. */
class InboxBandTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()

    @Test fun onlyConnectedMacsLetTheBandSayThatNothingWaits() {
        show(listOf(mac(1, "Studio Mac"), mac(2, "MacBook Pro")))
        waitFor(text(R.string.commands_empty))
    }

    @Test fun aRequestJustAfterTheConnectionNeverFollowsNothingIsWaiting() {
        show(listOf(mac(1, "Studio Mac", waiting = true, lateMillis = 1_000)))
        val one = rule.activity.resources.getQuantityString(R.plurals.commands_waiting, 1, 1)
        rule.waitUntil(5_000) {
            neverSaysThatNothingWaits()
            rule.onAllNodesWithText(one).fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test fun aFinishedRequestDoesNotShortenTheWait() {
        show(listOf(mac(1, "Studio Mac", waiting = true, lateMillis = 1_000, finished = true)))
        waitFor(text(R.string.commands_finished))
        val one = rule.activity.resources.getQuantityString(R.plurals.commands_waiting, 1, 1)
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
            val finished = rule.onAllNodesWithText(text(R.string.commands_finished)).fetchSemanticsNodes().isNotEmpty()
            if (finished) rule.onNodeWithText(text(R.string.commands_review_short)).assertDoesNotExist()
            finished
        }
        rule.onNodeWithText(text(R.string.result_cancelled)).assertIsDisplayed()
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
        rule.onNodeWithText(rule.activity.resources.getQuantityString(R.plurals.commands_waiting, 1, 1)).assertIsDisplayed()
    }

    @Test fun aMacThatIsStillConnectingLeavesTheQuestionOpen() {
        show(listOf(mac(1, "Studio Mac"), mac(2, "MacBook Pro", reachable = false)))
        waitFor(text(R.string.band_connecting, "MacBook Pro"))
        neverSaysThatNothingWaits()
    }

    @Test fun anUnreachableMacIsNamed() {
        val silent = mac(2, "MacBook Pro", reachable = false)
        val failedAt = System.currentTimeMillis()
        show(listOf(mac(1, "Studio Mac"), silent), manualRetry = mapOf(silent.recordID to failedAt))
        waitFor(text(R.string.band_unreachable, "MacBook Pro"))
        neverSaysThatNothingWaits()
        rule.onNodeWithText(text(R.string.commands_reconnect)).assertIsDisplayed()
        // The other Mac needs a moment to settle. Then this one has the whole screen.
        waitFor(text(R.string.commands_last_attempt, requestTimeText(failedAt, rule.activity)))
    }

    @Test fun aMacWithoutReadableSetupIsNamed() {
        show(listOf(mac(1, "Studio Mac"), CborValue.Bytes(ByteArray(16) { 9 }).let { StoredCommandOwner(it, it, it, "MacBook Pro", null) }))
        waitFor(text(R.string.band_unavailable, "MacBook Pro"))
        neverSaysThatNothingWaits()
    }

    @Test fun aWaitingRequestDoesNotHideTheUnreachableMac() {
        val silent = mac(2, "MacBook Pro", reachable = false)
        show(listOf(mac(1, "Studio Mac", waiting = true), silent), manualRetry = mapOf(silent.recordID to System.currentTimeMillis()))
        waitFor(rule.activity.resources.getQuantityString(R.plurals.commands_waiting, 1, 1))
        rule.onNodeWithText("MacBook Pro").assertIsDisplayed()
        rule.onNodeWithText(text(R.string.commands_disconnected)).assertIsDisplayed()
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
    private fun text(id: Int, vararg values: Any) = rule.activity.getString(id, *values)
    private fun waitFor(text: String) = rule.waitUntil(5_000) { rule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }
    private fun neverSaysThatNothingWaits() = rule.onNodeWithText(text(R.string.commands_empty)).assertDoesNotExist()
}
