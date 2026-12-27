package dev.sebastiano.remozio.android.ui

import android.view.KeyEvent
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import dev.sebastiano.remozio.android.requests.InboxEmptyPreviewActivity
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class SheetTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()
    @After fun touchMode() = InstrumentationRegistry.getInstrumentation().resetInTouchMode()

    private var open by mutableStateOf(true)
    private var closes = 0

    @Test fun aCloseButtonClosesTheSheetOnce() {
        showSheet()
        rule.onNodeWithText("Close").assertIsDisplayed().performClick()
        rule.onNodeWithText("Close").assertDoesNotExist()
        rule.runOnIdle { assertEquals(1, closes) }
    }

    @Test fun escapeClosesTheSheetUnlessItIsHeld() {
        showSheet(held = true)
        press(KeyEvent.KEYCODE_ESCAPE)
        rule.onNodeWithText("Close").assertIsDisplayed()
        rule.runOnIdle { assertEquals(0, closes) }
        showSheet()
        press(KeyEvent.KEYCODE_ESCAPE)
        rule.onNodeWithText("Close").assertDoesNotExist()
        rule.runOnIdle { assertEquals(1, closes) }
    }

    /** The ring lies outside the button, on the background of the sheet, where nothing else is drawn. */
    @Test fun keyboardFocusDrawsALineAroundAFilledButton() {
        InstrumentationRegistry.getInstrumentation().setInTouchMode(true)
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme(darkTheme = false) {
            Box(Modifier.testTag("around").background(Color.White).padding(12.dp)) { Button(onClick = {}) { Text("Approve") } }
        } } }
        assertEquals(0, ringPixels())
        press(KeyEvent.KEYCODE_TAB)
        rule.onNodeWithText("Approve").performSemanticsAction(SemanticsActions.RequestFocus) { assertTrue(it()) }
        rule.onNodeWithText("Approve").assertIsFocused()
        assertTrue(ringPixels() > 0)
    }

    /** The pixels of the line in the middle of the left margin. */
    private fun ringPixels(): Int {
        val image = rule.onNodeWithTag("around").captureToImage().toPixelMap()
        val margin = with(rule.density) { 12.dp.roundToPx() }
        return (0 until margin).count { image[it, image.height / 2] == LightColors.onSurface }
    }

    private fun showSheet(held: Boolean = false) = rule.runOnUiThread { rule.activity.setContent { RemozioTheme {
        if (open) Sheet({ closes++; open = false }, held = held, backHeld = held) {
            val close = LocalSheetClose.current
            Button(onClick = { close { closes++; open = false } }, Modifier.sheetMargins()) { Text("Close") }
        }
    } } }

    private fun press(key: Int) {
        rule.waitForIdle()
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(key)
        rule.waitForIdle()
    }
}
