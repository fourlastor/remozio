package dev.sebastiano.remozio.android

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import androidx.test.espresso.Espresso
import dev.sebastiano.remozio.android.transport.LocalNetworkSettings
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class AdvancedSettingsTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()

    @Test fun advancedHasOnlyTheConnectionTimeoutToTuneAndBackLeavesOnePageAtATime() {
        fun text(id: Int) = ui.activity.getString(id)
        ui.onNodeWithText(text(R.string.nav_settings)).performClick()
        ui.onNodeWithText(text(R.string.settings_advanced)).performScrollTo().performClick()
        ui.onNodeWithText(text(R.string.fcm_settings_title)).assertExists()
        ui.onAllNodes(hasSetTextAction()).assertCountEquals(0)
        ui.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.SetProgress)).assertCountEquals(1)

        // Back goes to Settings, then to the requests. Only the next Back leaves the app.
        Espresso.pressBackUnconditionally()
        ui.waitUntil(5_000) { ui.onAllNodesWithText(text(R.string.fcm_settings_title)).fetchSemanticsNodes().isEmpty() }
        ui.onNodeWithText(text(R.string.app_updates)).assertExists()
        Espresso.pressBackUnconditionally()
        ui.waitUntil(5_000) { ui.onAllNodesWithText(text(R.string.app_updates)).fetchSemanticsNodes().isEmpty() }
        assertEquals(Lifecycle.State.RESUMED, ui.activityRule.scenario.state)
        Espresso.pressBackUnconditionally()
        ui.waitUntil(5_000) { ui.activityRule.scenario.state != Lifecycle.State.RESUMED }
    }

    @Test fun theConnectionTimeoutThatTheUserChoosesIsSaved() {
        fun open() {
            ui.onNodeWithText(ui.activity.getString(R.string.nav_settings)).performClick()
            ui.onNodeWithText(ui.activity.getString(R.string.settings_advanced)).performScrollTo().performClick()
        }
        fun shows(seconds: Int) = hasContentDescription(ui.activity.getString(R.string.lan_timeout_label)) and
            hasStateDescription(ui.activity.resources.getQuantityString(R.plurals.lan_timeout_seconds, seconds, seconds)) and isEnabled()
        fun choose(seconds: Int) = ui.onNodeWithContentDescription(ui.activity.getString(R.string.lan_timeout_label))
            .performSemanticsAction(SemanticsActions.SetProgress) { it(seconds.toFloat()) }

        open()
        ui.waitUntil(5_000) { ui.onAllNodes(shows(3)).fetchSemanticsNodes().isNotEmpty() }
        try {
            choose(7)
            ui.waitUntil(5_000) { ui.onAllNodes(shows(7)).fetchSemanticsNodes().isNotEmpty() }
            assertEquals(7, LocalNetworkSettings(ui.activity).timeoutSeconds())
        } finally { choose(3) }
        ui.waitForIdle()
        assertEquals(3, LocalNetworkSettings(ui.activity).timeoutSeconds())
    }
}
