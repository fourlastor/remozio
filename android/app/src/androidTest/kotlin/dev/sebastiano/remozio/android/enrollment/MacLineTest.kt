package dev.sebastiano.remozio.android.enrollment

import androidx.activity.compose.setContent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.RoutingStatusDestination
import dev.remozio.protocol.RoutingStatusMode
import dev.remozio.protocol.RoutingStatusReason
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.requests.InboxEmptyPreviewActivity
import dev.sebastiano.remozio.android.requests.MacLink
import dev.sebastiano.remozio.android.requests.MacStatus
import dev.sebastiano.remozio.android.routing.MacRoutingAction
import dev.sebastiano.remozio.android.routing.MacRoutingAvailability
import dev.sebastiano.remozio.android.routing.MacRoutingControls
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import dev.sebastiano.remozio.android.ui.RemozioTheme
import org.junit.Rule
import org.junit.Test

class MacLineTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()

    /** The line about a Mac names its mode, and where its requests go now. */
    @Test fun eachMacNamesItsModeAndDestination() {
        val away = mac(1, "Studio Mac")
        val here = mac(2, "MacBook Pro")
        val silent = mac(3, "Mac mini")
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme {
            MacRows(listOf(away, here, silent), { mac -> MacStatus(if (mac === silent) MacLink.UNREACHABLE else MacLink.CONNECTED) }, { mac -> MacRoutingControls(when (mac) {
                away -> online(RoutingStatusDestination.PHONES)
                here -> online(RoutingStatusDestination.LOCAL_MAC)
                else -> MacRoutingDisplay(MacRoutingAvailability.OFFLINE, null, RoutingStatusMode.AUTOMATIC, null, null, false, null, MacRoutingAction.IDLE, false)
            }) }, onOpen = {}, onPair = {}, notice = {})
        } } }
        val automatic = rule.activity.getString(R.string.routing_mode_automatic)
        listOf(R.string.macs_line_away, R.string.macs_line_here, R.string.macs_line_offline_mode).forEach {
            rule.onNodeWithText(rule.activity.getString(it, automatic)).assertIsDisplayed()
        }
    }

    private fun mac(number: Int, name: String) = StoredMac(CborValue.Bytes(ByteArray(16) { number.toByte() }), name, false, 1u, false)
    private fun online(destination: RoutingStatusDestination) = MacRoutingDisplay(MacRoutingAvailability.ONLINE, RoutingStatusMode.AUTOMATIC, null,
        destination, RoutingStatusReason.IDLE, false, 1000, MacRoutingAction.IDLE, true)
}
