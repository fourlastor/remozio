package dev.sebastiano.remozio.android.enrollment

import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import com.google.mlkit.common.MlKitException
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PairingScanTest {
    @Test fun aScannedCodeConnectsOnlyAfterItsChecksPassed() {
        assertEquals(ScannedCodeStep.WAIT, scannedCodeStep(checking = true, canConnect = false))
        assertEquals(ScannedCodeStep.WAIT, scannedCodeStep(checking = true, canConnect = true))
        assertEquals(ScannedCodeStep.CONNECT, scannedCodeStep(checking = false, canConnect = true))
        assertEquals(ScannedCodeStep.KEEP_BUTTON, scannedCodeStep(checking = false, canConnect = false))
    }

    @Test fun onlyAScanThatTheUserClosedIsNotAnError() {
        assertTrue(isCancelledScan(MlKitException.CODE_SCANNER_CANCELLED))
        for (code in listOf(null, MlKitException.CODE_SCANNER_UNAVAILABLE, MlKitException.CODE_SCANNER_CAMERA_PERMISSION_NOT_GRANTED,
            MlKitException.CODE_SCANNER_GOOGLE_PLAY_SERVICES_VERSION_TOO_OLD)) assertFalse(isCancelledScan(code))
    }

    @Test fun theInvitationHintIsReadableInLightAndDark() {
        fun contrast(a: Color, b: Color): Float {
            val (dark, light) = listOf(a.luminance(), b.luminance()).sorted()
            return (light + .05f) / (dark + .05f)
        }
        for (colors in listOf(lightColorScheme(), darkColorScheme())) {
            // The bottom sheet and the dialog of the pairing screen.
            for (background in listOf(colors.surfaceContainerLow, colors.surface)) {
                assertTrue(contrast(invitationHintColor(colors), background) >= 4.5f)
            }
        }
    }
}
