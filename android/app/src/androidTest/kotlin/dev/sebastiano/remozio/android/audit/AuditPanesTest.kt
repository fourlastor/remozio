package dev.sebastiano.remozio.android.audit

import android.view.KeyEvent
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isFocused
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.requestFocus
import androidx.test.platform.app.InstrumentationRegistry
import dev.remozio.protocol.AuditEventKind
import dev.remozio.protocol.AuditOutcome
import dev.remozio.protocol.AuditReason
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.requests.InboxEmptyPreviewActivity
import dev.sebastiano.remozio.android.ui.TestWindow
import org.junit.Rule
import org.junit.Test

class AuditPanesTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()

    private val scope = previewAuditScope("Studio Mac", listOf(PreviewArchive(listOf(
        PreviewEvent(AuditEventKind.CANCELLED, AuditOutcome.NO_DISPATCH, 1_000_000u, AuditReason.USER_CANCELLED, request = 1)), missing = 0)))

    @Test fun anOpenRecordStaysWhenTheWindowChangesItsSize() {
        val window = TestWindow(rule, 400f) {
            AuditContent(StoredAuditState.Ready(listOf(AuditMacOption(scope.scope.macID, scope.label)), listOf(scope)), emptyList())
        }
        waitFor(R.string.result_cancelled)
        rule.onNodeWithText(text(R.string.audit_select)).assertDoesNotExist()
        rule.onNodeWithText(text(R.string.result_cancelled)).performClick()
        waitFor(R.string.record_no_command)

        window.resize(900f)
        waitFor(R.string.record_no_command)
        rule.onNodeWithText(text(R.string.audit_close)).performClick()
        waitFor(R.string.audit_select)
        rule.onNodeWithText(text(R.string.result_cancelled)).performClick()
        waitFor(R.string.record_no_command)
        // A screen reader says that the pane opened, as it does for a dialog.
        rule.onNode(SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, text(R.string.result_cancelled))).assertExists()

        window.resize(400f)
        waitFor(R.string.record_no_command)
        rule.onNodeWithText(text(R.string.record_technical)).performClick()
        waitFor(R.string.audit_details)
        window.resize(900f)
        waitFor(R.string.audit_details)
    }

    /** The pane is in the same window as the list, so nothing gives the focus back by itself. */
    @Test fun theKeyboardGoesIntoTheRecordAndBackToItsRow() {
        TestWindow(rule, 900f) {
            AuditContent(StoredAuditState.Ready(listOf(AuditMacOption(scope.scope.macID, scope.label)), listOf(scope)), emptyList())
        }
        waitFor(R.string.audit_select)
        val row = rule.onNode(hasText(text(R.string.result_cancelled)) and hasClickAction())
        val inRecord = isFocused() and hasAnyAncestor(SemanticsMatcher.keyIsDefined(SemanticsProperties.PaneTitle))
        press(KeyEvent.KEYCODE_TAB)
        row.requestFocus()
        listOf(KeyEvent.KEYCODE_ESCAPE, KeyEvent.KEYCODE_BACK).forEach { key ->
            press(KeyEvent.KEYCODE_ENTER)
            waitFor(R.string.record_no_command)
            rule.onNode(inRecord).assertExists()
            press(key)
            waitFor(R.string.audit_select)
            row.assertIsFocused()
        }
        press(KeyEvent.KEYCODE_ENTER)
        waitFor(R.string.record_no_command)
        rule.onNodeWithText(text(R.string.record_technical)).requestFocus()
        press(KeyEvent.KEYCODE_ENTER)
        waitFor(R.string.audit_details)
        rule.onNode(inRecord).assertExists()
        rule.onNodeWithText(text(R.string.audit_close)).requestFocus()
        press(KeyEvent.KEYCODE_ENTER)
        waitFor(R.string.audit_select)
        row.assertIsFocused()
    }

    private fun press(key: Int) {
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(key)
        rule.waitForIdle()
    }
    private fun text(resource: Int) = rule.activity.getString(resource)
    private fun waitFor(resource: Int) = rule.waitUntil("'${text(resource)}' is shown", 5_000) { rule.onAllNodes(hasText(text(resource))).fetchSemanticsNodes().isNotEmpty() }
}
