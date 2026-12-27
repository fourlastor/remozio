package dev.sebastiano.remozio.android.enrollment

import androidx.compose.material3.ColorScheme
import androidx.compose.ui.graphics.Color
import com.google.mlkit.common.MlKitException

internal enum class ScannedCodeStep { WAIT, CONNECT, KEEP_BUTTON }

/**
 * A code from the scanner connects without another tap when every check allows it.
 * Otherwise the sheet keeps its text and its button, also when the user removes the cause later.
 */
internal fun scannedCodeStep(checking: Boolean, canConnect: Boolean): ScannedCodeStep = when {
    checking -> ScannedCodeStep.WAIT
    canConnect -> ScannedCodeStep.CONNECT
    else -> ScannedCodeStep.KEEP_BUTTON
}

/** The scanner reports a scan that the user closed as a failure with its own code. */
internal fun isCancelledScan(errorCode: Int?): Boolean = errorCode == MlKitException.CODE_SCANNER_CANCELLED

/** The invitation field is an Android view, which does not take its colors from the Compose theme. */
internal fun invitationHintColor(colors: ColorScheme): Color = colors.onSurfaceVariant
