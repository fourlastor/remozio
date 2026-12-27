package dev.sebastiano.remozio.android.audit

import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.Density
import dev.remozio.protocol.AuditEventKind
import dev.remozio.protocol.AuditOutcome
import dev.remozio.protocol.AuditReason
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.requests.InboxEmptyPreviewActivity
import dev.sebastiano.remozio.android.ui.RemozioTheme
import org.junit.Rule
import org.junit.Test

class AuditPanesTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()

    @Test fun anOpenRecordStaysWhenTheWindowChangesItsSize() {
        val scope = previewAuditScope("Studio Mac", listOf(PreviewArchive(listOf(
            PreviewEvent(AuditEventKind.CANCELLED, AuditOutcome.NO_DISPATCH, 1_000_000u, AuditReason.USER_CANCELLED, request = 1)), missing = 0)))
        var windowDp by mutableStateOf(400f)
        // A new size also starts the activity again, so only saved state is left.
        var shown by mutableStateOf(true)
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme {
            val holder = rememberSaveableStateHolder()
            val density = Density(rule.activity.resources.displayMetrics.widthPixels / windowDp)
            CompositionLocalProvider(LocalDensity provides density) {
                if (shown) holder.SaveableStateProvider("history") {
                    AuditContent(StoredAuditState.Ready(listOf(AuditMacOption(scope.scope.macID, scope.label)), listOf(scope)), emptyList())
                }
            }
        } } }
        fun resize(dp: Float) {
            shown = false
            rule.waitForIdle()
            windowDp = dp
            shown = true
        }
        waitFor(R.string.result_cancelled)
        rule.onNodeWithText(text(R.string.audit_select)).assertDoesNotExist()
        rule.onNodeWithText(text(R.string.result_cancelled)).performClick()
        waitFor(R.string.record_no_command)

        resize(900f)
        waitFor(R.string.record_no_command)
        rule.onNodeWithText(text(R.string.audit_close)).performClick()
        waitFor(R.string.audit_select)
        rule.onNodeWithText(text(R.string.result_cancelled)).performClick()
        waitFor(R.string.record_no_command)

        resize(400f)
        waitFor(R.string.record_no_command)
    }

    private fun text(resource: Int) = rule.activity.getString(resource)
    private fun waitFor(resource: Int) = rule.waitUntil(5_000) { rule.onAllNodes(hasText(text(resource))).fetchSemanticsNodes().isNotEmpty() }
}
