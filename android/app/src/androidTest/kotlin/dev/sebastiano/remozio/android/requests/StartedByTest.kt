package dev.sebastiano.remozio.android.requests

import androidx.activity.compose.setContent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.text.TextStyle
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.RemozioTheme
import org.junit.Rule
import org.junit.Test

class StartedByTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()

    @Test fun aCompleteChainStartsWithItsFirstProgram() {
        show(complete = true)
        rule.onNodeWithText(text(R.string.approval_started_by_line, "Terminal › zsh")).assertIsDisplayed()
    }

    /** The sheet must not present the first program that the Mac could see as the one that started everything. */
    @Test fun anIncompleteChainSaysThatSomethingCameBefore() {
        show(complete = false)
        rule.onNodeWithText(text(R.string.approval_started_by_line, "… › Terminal › zsh")).assertIsDisplayed()
        rule.onNodeWithContentDescription(text(R.string.approval_started_by_partly, "Terminal › zsh")).assertIsDisplayed()
    }

    private fun show(complete: Boolean) = rule.runOnUiThread {
        rule.activity.setContent { RemozioTheme { StartedBy(listOf("Terminal", "zsh"), complete, TextStyle.Default) } }
    }
    private fun text(id: Int, vararg values: Any) = rule.activity.getString(id, *values)
}
