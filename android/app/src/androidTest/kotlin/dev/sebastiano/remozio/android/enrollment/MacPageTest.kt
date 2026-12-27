package dev.sebastiano.remozio.android.enrollment

import androidx.activity.compose.setContent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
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
import dev.sebastiano.remozio.android.ui.RemozioTheme
import dev.sebastiano.remozio.android.updates.MacUpdateDisplay
import dev.sebastiano.remozio.android.updates.MacUpdateStatusBody
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class MacPageTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()
    private val mac = StoredMac(CborValue.Bytes(ByteArray(16) { 1 }), "Studio Mac", false, 1u, false)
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

    private fun open(status: MacStatus) {
        val routing = MacRoutingDisplay(MacRoutingAvailability.ONLINE, RoutingStatusMode.AUTOMATIC, null, RoutingStatusDestination.PHONES,
            RoutingStatusReason.IDLE, false, 1000, MacRoutingAction.IDLE, true)
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme {
            StoredMacSurface(MacInventoryState.Ready(listOf(mac)), onChanged = {}, onPair = {}, onRemove = { removed++ }, status = { status },
                routing = { MacRoutingControls(routing, onSetAway = { aways++ }, onRefresh = { checks++ }) }, update = {
                    MacUpdateStatusBody(MacUpdateDisplay(null, null, null, null, emptyList(), null, tooLate = false, canInstall = false,
                        canDefer = false, canCancelDrain = false), checking = false, working = false, incomplete = false, onSchedule = {})
                }, onCheck = {})
        } } }
        rule.onNodeWithText(mac.label).performClick()
    }

    private fun text(id: Int) = rule.activity.getString(id)
}
