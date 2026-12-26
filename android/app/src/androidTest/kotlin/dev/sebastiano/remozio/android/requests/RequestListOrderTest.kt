package dev.sebastiano.remozio.android.requests

import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.RemozioTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class RequestListOrderTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()

    @Test fun aNewRequestArrivesAboveTheMacsThatDoNotAnswer() {
        fun id(value: Int) = CborValue.Bytes(ByteArray(16) { value.toByte() })
        val silent = (50..61).map { StoredCommandOwner(id(it), id(it), id(100), "Old Mac $it", null) }
        var state: ForegroundCommandState by mutableStateOf(ForegroundCommandState.Ready(silent))
        rule.runOnUiThread {
            rule.activity.setContent { RemozioTheme { CombinedCommandInboxSurface(state, {}, {}) } }
        }
        fun firstSilentMac() = rule.onAllNodesWithText("Old Mac 50")
        rule.waitUntil(5_000) { firstSilentMac().fetchSemanticsNodes().isNotEmpty() }

        rule.runOnUiThread { state = ForegroundCommandState.Ready(silent + rule.activity.peer(1, 20, 100, "Studio Mac")) }
        val answer = rule.activity.getString(R.string.status_presented)
        rule.waitUntil(5_000) { rule.onAllNodes(hasText(answer)).fetchSemanticsNodes().isNotEmpty() }

        rule.onNodeWithText(answer).assertIsDisplayed()
        val request = rule.onNodeWithText(answer).getUnclippedBoundsInRoot()
        // The name is also on a filter above the list, so the last one is the row.
        val rows = firstSilentMac()
        val mac = rows[rows.fetchSemanticsNodes().lastIndex].getUnclippedBoundsInRoot()
        assertTrue("The request is at ${request.bottom} and the Mac at ${mac.top}", request.bottom <= mac.top)
    }
}
