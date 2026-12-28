package dev.sebastiano.remozio.android

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import androidx.test.espresso.Espresso
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class AdvancedSettingsTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()

    @Test fun advancedHasNoValuesToTuneAndBackLeavesOnePageAtATime() {
        fun text(id: Int) = ui.activity.getString(id)
        ui.onNodeWithText(text(R.string.nav_settings)).performClick()
        ui.onNodeWithText(text(R.string.settings_advanced)).performScrollTo().performClick()
        ui.onNodeWithText(text(R.string.fcm_settings_title)).assertExists()
        ui.onAllNodes(hasSetTextAction() or SemanticsMatcher.keyIsDefined(SemanticsActions.SetProgress)).assertCountEquals(0)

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
}
