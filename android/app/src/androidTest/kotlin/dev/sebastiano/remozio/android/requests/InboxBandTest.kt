package dev.sebastiano.remozio.android.requests

import androidx.activity.compose.setContent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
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
        show(listOf(mac(1, "Studio Mac"), silent), manualRetry = setOf(silent.recordID))
        waitFor(text(R.string.band_unreachable, "MacBook Pro"))
        neverSaysThatNothingWaits()
        rule.onNodeWithText(text(R.string.commands_reconnect)).assertIsDisplayed()
    }

    @Test fun aMacWithoutReadableSetupIsNamed() {
        show(listOf(mac(1, "Studio Mac"), CborValue.Bytes(ByteArray(16) { 9 }).let { StoredCommandOwner(it, it, it, "MacBook Pro", null) }))
        waitFor(text(R.string.band_unavailable, "MacBook Pro"))
        neverSaysThatNothingWaits()
    }

    @Test fun aWaitingRequestDoesNotHideTheUnreachableMac() {
        val silent = mac(2, "MacBook Pro", reachable = false)
        show(listOf(mac(1, "Studio Mac", waiting = true), silent), manualRetry = setOf(silent.recordID))
        waitFor(rule.activity.resources.getQuantityString(R.plurals.commands_waiting, 1, 1))
        rule.onNodeWithText("MacBook Pro").assertIsDisplayed()
        rule.onNodeWithText(text(R.string.commands_disconnected)).assertIsDisplayed()
    }

    private fun mac(number: Int, name: String, waiting: Boolean = false, reachable: Boolean = true, lateMillis: Long = 0,
        finished: Boolean = false): StoredCommandOwner {
        var owner: StoredCommandOwner? = null
        rule.runOnUiThread { owner = rule.activity.peer(number, 19 + number, 100, name, waiting, reachable, lateMillis, finished) }
        return checkNotNull(owner)
    }
    private fun show(owners: List<StoredCommandOwner>, manualRetry: Set<CborValue.Bytes> = emptySet()) = rule.runOnUiThread {
        rule.activity.setContent { RemozioTheme { CombinedCommandInboxSurface(ForegroundCommandState.Ready(owners), {}, {}, manualRetry = manualRetry) } }
    }
    private fun text(id: Int, vararg values: Any) = rule.activity.getString(id, *values)
    private fun waitFor(text: String) = rule.waitUntil(5_000) { rule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }
    private fun neverSaysThatNothingWaits() = rule.onNodeWithText(text(R.string.commands_empty)).assertDoesNotExist()
}
