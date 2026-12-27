package dev.sebastiano.remozio.android.enrollment

import android.Manifest
import android.content.pm.PackageManager
import android.os.SystemClock
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.espresso.Espresso.pressBack
import dev.sebastiano.remozio.android.MainActivity
import dev.sebastiano.remozio.android.R
import org.junit.Assert.*
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import dev.sebastiano.remozio.android.ui.RemozioTheme

/**
 * The live comparison window with a synthetic code. The second test needs a build with
 * `-PremozioRefuseOverlayProtection=true`, where Android refuses to hide overlays.
 */
class PairingComparisonProtectionTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    private val code = "37MRQ S9XSE 3EMYL 7QA8F"
    private var compared = 0
    private var closed = 0
    private var restarted = 0
    private var hidden = 0
    private val canHideOverlays get() =
        ui.activity.checkSelfPermission(Manifest.permission.HIDE_OVERLAY_WINDOWS) == PackageManager.PERMISSION_GRANTED

    @Test fun aProtectedWindowOffersTheComparison() {
        assumeTrue("This build cannot hide overlays", canHideOverlays)
        show()
        for (group in code.split(' ')) ui.onNodeWithText(group).assertIsDisplayed()
        ui.onNodeWithText(text(R.string.pairing_setup_match)).assertIsEnabled().performClick()
        ui.waitForIdle()
        assertEquals(1, compared)
        ui.onNodeWithText(text(R.string.pairing_setup_protection_unavailable)).assertDoesNotExist()
    }

    @Test fun onlyTheLastGroupStaysAfterTheComparison() {
        assumeTrue("This build cannot hide overlays", canHideOverlays)
        show(PairingPhase.SUBMITTING)
        val groups = code.split(' ')
        ui.onNodeWithText(groups.last()).assertIsDisplayed()
        for (group in groups.dropLast(1)) ui.onNodeWithText(group, substring = true).assertDoesNotExist()
        ui.onNodeWithText(text(R.string.pairing_setup_type_title)).assertIsDisplayed()
        ui.onNodeWithText(text(R.string.pairing_setup_submitting)).assertIsDisplayed()
        ui.onNodeWithText(text(R.string.pairing_setup_match)).assertDoesNotExist()
    }

    @Test fun anExpiredCodeOffersToStartAgain() {
        show(PairingPhase.EXPIRED)
        ui.onNodeWithText(text(R.string.pairing_setup_start_again)).assertIsEnabled().performClick()
        ui.waitForIdle()
        assertEquals(1, restarted)
        assertEquals(0, closed)
    }

    @Test fun aFinishedPairingSaysSoAndCloses() {
        // Android's own question about notifications would cover the window, and a preview does not ask it.
        show(preview = true) { PairingPhase.COMPLETE }
        ui.onNodeWithText(text(R.string.pairing_setup_complete_title)).assertIsDisplayed()
        ui.onNodeWithText(text(R.string.pairing_setup_title)).assertDoesNotExist()
        ui.onNodeWithText(text(R.string.pairing_setup_done)).performClick()
        ui.waitForIdle()
        assertEquals(1, closed)
    }

    @Test fun thePhoneShowsTheIDThatTheMacLists() {
        show(PairingPhase.CONNECTING)
        ui.onNodeWithText(text(R.string.pairing_setup_choose_title)).assertIsDisplayed()
        ui.onNodeWithText("C4D8E012").assertIsDisplayed()
    }

    @Test fun backHidesAPairingThatGoesOn() {
        assumeTrue("This build cannot hide overlays", canHideOverlays)
        show()
        pressBack()
        ui.waitUntil(5_000) { hidden + closed > 0 }
        assertEquals(1, hidden)
        assertEquals(0, closed)
    }

    @Test fun backClosesAnExpiredPairing() {
        show(PairingPhase.EXPIRED)
        pressBack()
        ui.waitUntil(5_000) { hidden + closed > 0 }
        assertEquals(1, closed)
        assertEquals(0, hidden)
    }

    @Test fun aSlowCleanupStaysVisibleAndItsFailureToo() {
        var phase by mutableStateOf(PairingPhase.CONNECTING)
        show { phase }
        ui.onNodeWithText(text(R.string.pairing_biometric_cancel)).performClick()
        ui.runOnIdle { assertEquals(1, closed); phase = PairingPhase.CLOSING }
        ui.onNodeWithText(text(R.string.pairing_setup_closing)).assertIsDisplayed()
        ui.runOnIdle { phase = PairingPhase.FAILED }
        ui.onNodeWithText(text(R.string.pairing_setup_start_again)).assertIsDisplayed()
    }

    @Test fun aCleanupThatFailsAfterBackBringsTheSheetBack() {
        var phase by mutableStateOf(PairingPhase.EXPIRED)
        show { phase }
        pressBack()
        ui.waitUntil(5_000) { closed > 0 }
        ui.runOnIdle { phase = PairingPhase.CLOSING }
        ui.waitForIdle()
        ui.runOnIdle { phase = PairingPhase.FAILED }
        ui.waitUntil(5_000) { runCatching { ui.onNodeWithText(text(R.string.pairing_setup_start_again)).assertIsDisplayed() }.isSuccess }
    }

    @Test fun aPairingThatTheMacMayHaveSavedDoesNotStartAgain() {
        show(PairingPhase.FAILED, mayHaveSavedSetup = true)
        ui.onNodeWithText(text(R.string.pairing_setup_incomplete)).assertIsDisplayed()
        ui.onNodeWithText(text(R.string.pairing_setup_start_again)).assertDoesNotExist()
    }

    @Test fun anUnprotectedWindowOffersOnlyToClose() {
        assumeFalse("This build can hide overlays", canHideOverlays)
        show()
        ui.onNodeWithText(text(R.string.pairing_setup_protection_unavailable)).assertExists()
        ui.onNodeWithText(text(R.string.pairing_setup_match)).assertDoesNotExist()
        for (group in code.split(' ')) assertEquals(0, ui.onAllNodesWithText(group, substring = true).fetchSemanticsNodes().size)
        ui.onNodeWithText(text(R.string.pairing_biometric_cancel)).performClick()
        ui.waitForIdle()
        assertEquals(1, closed)
        assertEquals(0, compared)
    }

    private fun text(id: Int) = ui.activity.getString(id)

    private fun show(phase: PairingPhase = PairingPhase.COMPARING, mayHaveSavedSetup: Boolean = false) = show(mayHaveSavedSetup) { phase }

    private fun show(mayHaveSavedSetup: Boolean = false, preview: Boolean = false, phase: () -> PairingPhase) {
        val first = PairingScreenState(phase = phase(), phoneSuffix = "C4D8E012", comparisonCode = code,
            expiresElapsedMillis = SystemClock.elapsedRealtime() + 60_000, mayHaveSavedSetup = mayHaveSavedSetup)
        ui.runOnUiThread {
            ui.activity.setContent {
                RemozioTheme {
                    PairingSetupSurface(first.copy(phase = phase()), onConnect = { false }, onCompare = { compared++ }, onExpire = {}, onClose = { closed++ },
                        onStartAgain = { restarted++ }, onHide = { hidden++ }, preview = preview)
                }
            }
        }
        ui.waitForIdle()
    }
}
