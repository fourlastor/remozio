package dev.sebastiano.remozio.android.ui

import androidx.compose.material3.ColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import org.junit.Assert.assertTrue
import org.junit.Test

/** WCAG AA: 4.5 to 1 for text, 3 to 1 for the edge of a control. */
class ThemeContrastTest {
    @Test fun textAndControlsAreReadableInBothThemes() {
        for ((name, colors) in listOf("light" to LightColors, "dark" to DarkColors)) with(colors) {
            val grounds = listOf(background, surface, surfaceContainerLow, surfaceContainer, surfaceContainerHigh, surfaceContainerHighest, surfaceBright)
            for (ground in grounds) {
                for ((role, ink) in listOf("text" to onSurface, "quiet text" to onSurfaceVariant, "accent" to primary, "error" to error)) {
                    check("$name $role", ink, ground, 4.5f)
                }
                check("$name outline", outline, ground, 3f)
            }
            for ((role, pair) in pairs()) check("$name $role", pair.first, pair.second, 4.5f)
        }
    }

    private fun ColorScheme.pairs() = listOf(
        "primary" to (onPrimary to primary), "primary container" to (onPrimaryContainer to primaryContainer),
        "secondary" to (onSecondary to secondary), "secondary container" to (onSecondaryContainer to secondaryContainer),
        "tertiary" to (onTertiary to tertiary), "tertiary container" to (onTertiaryContainer to tertiaryContainer),
        "error" to (onError to error), "error container" to (onErrorContainer to errorContainer),
        "surface variant" to (onSurfaceVariant to surfaceVariant), "inverse" to (inverseOnSurface to inverseSurface),
    )

    private fun check(name: String, ink: Color, ground: Color, least: Float) {
        val (dark, light) = listOf(ink.luminance(), ground.luminance()).sorted()
        val ratio = (light + 0.05f) / (dark + 0.05f)
        assertTrue("$name: $ratio is less than $least", ratio >= least)
    }
}
