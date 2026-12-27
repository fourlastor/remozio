package dev.sebastiano.remozio.android.enrollment

import android.view.KeyEvent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isFocused
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.requestFocus
import androidx.test.espresso.Espresso
import androidx.test.platform.app.InstrumentationRegistry
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.RoutingStatusDestination
import dev.remozio.protocol.RoutingStatusMode
import dev.remozio.protocol.RoutingStatusReason
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.requests.InboxEmptyPreviewActivity
import dev.sebastiano.remozio.android.requests.MacLink
import dev.sebastiano.remozio.android.requests.MacRepair
import dev.sebastiano.remozio.android.requests.MacStatus
import dev.sebastiano.remozio.android.routing.MacRoutingAction
import dev.sebastiano.remozio.android.routing.MacRoutingAvailability
import dev.sebastiano.remozio.android.routing.MacRoutingControls
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import dev.sebastiano.remozio.android.ui.TestWindow
import dev.sebastiano.remozio.android.updates.MacUpdateDisplay
import dev.sebastiano.remozio.android.updates.MacUpdateStatusBody
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class MacPageTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()
    private var mac by mutableStateOf(StoredMac(CborValue.Bytes(ByteArray(16) { 1 }), "Studio Mac", false, 1u, false))
    private var repairs = 0
    private var aways = 0
    private var checks = 0
    private var removed = 0

    /** An expired pairing is not a Mac out of reach, also when the last answer about its requests is still there. */
    @Test fun anExpiredPairingOffersTheSameRepairAsRequests() {
        open(MacStatus(MacLink.NEEDS_PAIRING, MacRepair(R.string.commands_pair_again) { repairs++ }))
        rule.onNodeWithText(text(R.string.commands_certificate_recovery)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.routing_send_to)).assertDoesNotExist()
        rule.onNodeWithText(text(R.string.commands_pair_again)).performClick()
        rule.runOnIdle { assertEquals(1, repairs) }
    }

    @Test fun thePhoneAsksBeforeItAlwaysGetsTheRequests() {
        open(MacStatus(MacLink.CONNECTED))
        rule.onNodeWithText(text(R.string.routing_set_away)).performScrollTo().performClick()
        rule.onNodeWithText(rule.activity.getString(R.string.routing_set_away_description, mac.label)).assertIsDisplayed()
        rule.onNodeWithText(text(android.R.string.cancel)).performClick()
        rule.runOnIdle { assertEquals(0, aways) }
        rule.onNodeWithText(text(R.string.routing_set_away)).performClick()
        rule.onNodeWithText(text(R.string.routing_set_away_confirm)).performClick()
        rule.runOnIdle { assertEquals(1, aways) }
    }

    @Test fun thePageChecksOnceAndHidesAnEmptyUpdateSection() {
        open(MacStatus(MacLink.CONNECTED))
        rule.onNodeWithText(text(R.string.mac_update_heading)).assertDoesNotExist()
        rule.runOnIdle { assertEquals(1, checks) }
    }

    @Test fun theRemovalNamesTheMac() {
        open(MacStatus(MacLink.UNREACHABLE, MacRepair(R.string.commands_reconnect) {}))
        rule.onNodeWithText(text(R.string.routing_set_away)).assertDoesNotExist()
        rule.onNodeWithText(text(R.string.macs_remove_local)).performScrollTo().performClick()
        rule.onNodeWithText(rule.activity.getString(R.string.macs_remove_local_title, mac.label)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.macs_remove_local_confirm)).performClick()
        rule.waitUntil { removed == 1 }
    }

    @Test fun theOpenMacIsBesideTheListOnALargeWindowAndStaysWhenTheWindowChangesItsSize() {
        val window = open(MacStatus(MacLink.CONNECTED), width = 900f)
        // Only the list has this button. A screen reader says its name.
        rule.onNodeWithContentDescription(text(R.string.pairing_setup_title)).assertIsDisplayed()
        rule.onNodeWithText(text(R.string.macs_remove_local)).assertExists()
        // A screen reader says which Mac opened.
        rule.onNode(SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, mac.label)).assertExists()

        window.resize(400f)
        rule.onNodeWithText(text(R.string.macs_remove_local)).assertExists()
        rule.onNodeWithContentDescription(text(R.string.pairing_setup_title)).assertDoesNotExist()

        window.resize(900f)
        rule.onNodeWithText(text(R.string.macs_remove_local)).assertExists()
        Espresso.pressBack()
        rule.onNodeWithText(text(R.string.macs_select)).assertIsDisplayed()

        // The keyboard goes into the pane and back to the row.
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(KeyEvent.KEYCODE_TAB)
        val row = rule.onNode(hasText(mac.label) and hasClickAction())
        row.requestFocus()
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(KeyEvent.KEYCODE_ENTER)
        rule.onNode(isFocused() and hasAnyAncestor(SemanticsMatcher.keyIsDefined(SemanticsProperties.PaneTitle))).assertExists()
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(KeyEvent.KEYCODE_ESCAPE)
        rule.onNodeWithText(text(R.string.macs_select)).assertIsDisplayed()
        row.assertIsFocused()

        // A change of an open Mac does not take the keyboard away from the list.
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(KeyEvent.KEYCODE_ENTER)
        row.requestFocus()
        mac = StoredMac(mac.recordID, "Office Mac", false, 2u, false)
        rule.onNode(hasText("Office Mac") and hasClickAction()).assertIsFocused()
    }

    private fun open(status: MacStatus, width: Float = 400f): TestWindow {
        val routing = MacRoutingDisplay(MacRoutingAvailability.ONLINE, RoutingStatusMode.AUTOMATIC, null, RoutingStatusDestination.PHONES,
            RoutingStatusReason.IDLE, false, 1000, MacRoutingAction.IDLE, true)
        val window = TestWindow(rule, width) {
            StoredMacSurface(MacInventoryState.Ready(listOf(mac)), onChanged = {}, onPair = {}, onRemove = { removed++ }, status = { status },
                routing = { MacRoutingControls(routing, onSetAway = { aways++ }, onRefresh = { checks++ }) }, update = {
                    MacUpdateStatusBody(MacUpdateDisplay(null, null, null, null, emptyList(), null, tooLate = false, canInstall = false,
                        canDefer = false, canCancelDrain = false), working = false, incomplete = false, onSchedule = {})
                }, onCheck = {})
        }
        rule.onNodeWithText(mac.label).performClick()
        return window
    }

    private fun text(id: Int) = rule.activity.getString(id)
}
