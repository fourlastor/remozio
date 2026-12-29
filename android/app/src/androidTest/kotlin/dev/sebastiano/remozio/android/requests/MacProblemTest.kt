package dev.sebastiano.remozio.android.requests

import androidx.activity.compose.setContent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.RoutingStatusMode
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.enrollment.MacInventoryState
import dev.sebastiano.remozio.android.enrollment.MacRows
import dev.sebastiano.remozio.android.enrollment.StoredMac
import dev.sebastiano.remozio.android.enrollment.StoredMacSurface
import dev.sebastiano.remozio.android.relay.MacProblem
import dev.sebastiano.remozio.android.routing.MacRoutingAction
import dev.sebastiano.remozio.android.routing.MacRoutingAvailability
import dev.sebastiano.remozio.android.routing.MacRoutingControls
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import dev.sebastiano.remozio.android.ui.RemozioTheme
import java.util.Date
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Rule
import org.junit.Test

/** Each place that shows the state of a Mac says why the phone does not reach it. */
class MacProblemTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()
    private val until = 1_800_000_000_000
    private val time get() = android.text.format.DateFormat.getTimeFormat(rule.activity).format(Date(until))
    private val problems get() = listOf(
        Triple(MacProblem.Asleep, text(R.string.macs_line_asleep), text(R.string.problem_asleep)),
        Triple(MacProblem.PhoneOffline, text(R.string.macs_line_phone_offline), text(R.string.problem_phone_offline)),
        Triple(MacProblem.NoRelay, text(R.string.macs_line_not_from_here), text(R.string.problem_no_relay)),
        Triple(MacProblem.NoAccess, text(R.string.macs_line_not_from_here), text(R.string.problem_no_access)),
        Triple(MacProblem.DailyLimit(until), text(R.string.macs_line_not_from_here_until, time), text(R.string.problem_daily_limit, time)))

    @Test fun theRowOfAMacNamesTheReason() {
        for ((problem, line, _) in problems) for (known in listOf(null, RoutingStatusMode.AUTOMATIC)) {
            show(mapOf(id(1) to problem)) { MacRows(listOf(mac(1)), { MacStatus(MacLink.UNREACHABLE) }, { routing(known) }, onOpen = {}, onPair = {}) }
            rule.onNodeWithText(line).assertIsDisplayed()
        }
    }

    /** The reason of an attempt that the phone repeats by itself is not the state of the Mac. */
    @Test fun aShortInterruptionShowsNoReason() {
        for (link in listOf(MacLink.CONNECTING, MacLink.CONNECTED)) {
            show(mapOf(id(1) to MacProblem.Asleep)) { MacRows(listOf(mac(1)), { MacStatus(link) }, { routing(null) }, onOpen = {}, onPair = {}) }
            rule.onNodeWithText(text(link.line)).assertIsDisplayed()
            rule.onNodeWithText(text(R.string.macs_line_asleep)).assertDoesNotExist()
        }
    }

    @Test fun thePageOfAMacSaysWhatHelps() {
        for ((problem, line, detail) in problems) {
            show(mapOf(id(1) to problem)) { StoredMacSurface(MacInventoryState.Ready(listOf(mac(1))), onChanged = {}, onPair = {}, onRemove = { error("unused") },
                status = { MacStatus(MacLink.UNREACHABLE) }, routing = { routing(null) }, update = {}, onCheck = {}) }
            rule.onNodeWithText("Studio Mac").performClick(); rule.waitForIdle()
            rule.onNodeWithText(line).assertIsDisplayed()
            if (problem == MacProblem.Asleep || problem == MacProblem.PhoneOffline) rule.onNodeWithText(detail).assertDoesNotExist()
            else rule.onNodeWithText(detail).assertIsDisplayed()
        }
    }

    @Test fun theOnlyMacOutOfReachHasItsReasonOnTheCard() {
        for ((problem, _, detail) in problems) {
            val silent = peer(1, reachable = false)
            show(mapOf(silent.recordID to problem)) { Requests(listOf(silent), listOf(silent)) }
            waitFor(text(R.string.band_unreachable, "Mac 1")); rule.onNodeWithText(detail).assertIsDisplayed()
        }
    }

    @Test fun severalMacsShareOnlyTheReasonOfThePhone() {
        val silent = listOf(peer(1, reachable = false), peer(2, reachable = false))
        show(silent.associate { it.recordID to MacProblem.PhoneOffline }) { Requests(silent, silent) }
        waitFor(text(R.string.problem_phone_offline))
        show(silent.associate { it.recordID to MacProblem.Asleep }) { Requests(silent, silent) }
        waitFor(text(R.string.band_unknown_elsewhere))
    }

    /** One Mac out of reach neither takes the requests screen nor hides the request of another Mac. */
    @Test fun aMacOutOfReachStaysOffTheRequestsOfTheOthers() {
        val asks = peer(1, reachable = true, waiting = true); val silent = peer(2, reachable = false)
        for ((problem, line, detail) in problems) {
            show(mapOf(silent.recordID to problem)) { Requests(listOf(asks, silent), listOf(silent)) }
            waitFor(text(R.string.commands_asking, "Mac 1"))
            for (words in listOf(line, detail, "Mac 2")) rule.onNodeWithText(words, substring = true).assertDoesNotExist()
        }
    }

    @Test fun theOpenRequestSaysWhyItCannotBeAnswered() {
        val owner = peer(1, reachable = true, waiting = true); val connection = checkNotNull(owner.connection)
        rule.waitUntil(5_000) { connection.requests.value.isNotEmpty() }
        val request = connection.requests.value.single()
        var problem by mutableStateOf(problems.first().first)
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme { CompositionLocalProvider(LocalMacProblems provides mapOf(owner.recordID to problem)) { OpenRequest(connection, request) } } } }
        // The sheet says nothing in its first ten seconds. After that, a new reason replaces the old one at once.
        val first = text(R.string.approval_connection_problem, "Mac 1", problems.first().third)
        rule.waitUntil(20_000) { rule.onAllNodesWithText(first).fetchSemanticsNodes().isNotEmpty() }
        for ((next, _, detail) in problems) {
            rule.runOnUiThread { problem = next }
            waitFor(text(R.string.approval_connection_problem, "Mac 1", detail))
        }
    }

    @Composable private fun OpenRequest(connection: CommandConnection, request: dev.remozio.phone.requests.CommandRequestSession) = CommandRequestApproval(request, "Mac 1",
        CommandApprovalContext(connection.record, connection.limits, MutableStateFlow(CommandConnectionState.DISCONNECTED), {}, null, {}) { _, _, _ -> error("unused") },
        remember { ApprovalActivityModel {} }, rememberSaveableStateHolder(), {})
    @Composable private fun Requests(owners: List<StoredCommandOwner>, silent: List<StoredCommandOwner>) =
        CombinedCommandInboxSurface(ForegroundCommandState.Ready(owners), {}, {}, manualRetry = silent.associate { it.recordID to 1L })
    private fun id(number: Int) = CborValue.Bytes(ByteArray(16) { number.toByte() })
    private fun mac(number: Int) = StoredMac(id(number), "Studio Mac", false, 1u, false)
    private fun routing(known: RoutingStatusMode?) = MacRoutingControls(
        MacRoutingDisplay(MacRoutingAvailability.OFFLINE, null, known, null, null, false, null, MacRoutingAction.IDLE, false))
    private fun peer(number: Int, reachable: Boolean, waiting: Boolean = false): StoredCommandOwner {
        var owner: StoredCommandOwner? = null
        rule.runOnUiThread { owner = rule.activity.peer(number, 19 + number, 100, "Mac $number", waiting, reachable) }
        return checkNotNull(owner)
    }
    private fun show(problems: Map<CborValue.Bytes, MacProblem>, content: @Composable () -> Unit) {
        // A new activity content forgets the page that the last case opened.
        rule.runOnUiThread { rule.activity.setContent { androidx.compose.runtime.key(problems) { RemozioTheme { CompositionLocalProvider(LocalMacProblems provides problems, content = content) } } } }
        rule.waitForIdle()
    }
    private fun text(id: Int, vararg values: Any) = rule.activity.getString(id, *values)
    private fun waitFor(text: String) = rule.waitUntil(5_000) { rule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }
}
