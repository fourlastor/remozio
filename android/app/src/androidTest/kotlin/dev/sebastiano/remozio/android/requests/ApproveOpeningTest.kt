package dev.sebastiano.remozio.android.requests

import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.RemozioTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Rule
import org.junit.Test

/** While its sheet opens, Approve has its normal color only when it waits for nothing but the command. */
class ApproveOpeningTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()
    private var primary = Color.Unspecified

    @Test fun aShortCommandShowsTheNormalColorButStaysOff() {
        show(ready = true, needsReading = true)
        approve().assertIsNotEnabled()
        assertEquals(primary.toArgb(), background())
    }

    @Test fun anotherReasonShowsThatApproveIsOffFromTheFirstFrame() {
        show(ready = false, needsReading = true)
        approve().assertIsNotEnabled()
        assertNotEquals(primary.toArgb(), background())
    }

    @Test fun aReadCommandTurnsApproveOnOnlyWhenNothingElseStopsIt() {
        show(ready = true, needsReading = false)
        approve().assertIsEnabled()
        show(ready = false, needsReading = false)
        approve().assertIsNotEnabled()
        assertNotEquals(primary.toArgb(), background())
    }

    private fun approve() = rule.onNodeWithText(rule.activity.getString(R.string.command_action_approve))

    /** Near the left edge in the middle of the height: inside the shape and outside the label. */
    private fun background(): Int {
        val pixels = approve().captureToImage().toPixelMap()
        return pixels[pixels.width / 20, pixels.height / 2].toArgb()
    }

    private fun show(ready: Boolean, needsReading: Boolean) {
        rule.runOnUiThread {
            rule.activity.setContent { RemozioTheme {
                primary = MaterialTheme.colorScheme.primary
                CompositionLocalProvider(LocalApprovalOpening provides true) {
                    ApprovalDecisionButtons(showDeny = true, denyEnabled = true, approveLabel = R.string.command_action_approve,
                        approveReady = ready, onDeny = {}, onApprove = {}, approveNeedsReading = needsReading)
                }
            } }
        }
        rule.waitForIdle()
    }
}
