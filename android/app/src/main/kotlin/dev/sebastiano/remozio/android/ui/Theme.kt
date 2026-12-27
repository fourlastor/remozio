package dev.sebastiano.remozio.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.sebastiano.remozio.android.R

/** Neutral surfaces and one petrol accent. Amber is only for a request that waits, and red only for something wrong. The wallpaper never changes these colors. */
internal val LightColors = lightColorScheme(
    primary = Color(0xFF0F4A50), onPrimary = Color.White,
    primaryContainer = Color(0xFFDCE7E7), onPrimaryContainer = Color(0xFF0F4A50),
    secondary = Color(0xFF435A5D), onSecondary = Color.White,
    secondaryContainer = Color(0xFFBFDDD9), onSecondaryContainer = Color(0xFF05282B),
    tertiary = Color(0xFF7A5900), onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFFDEA6), onTertiaryContainer = Color(0xFF271900),
    background = Color(0xFFEFF3F2), onBackground = Color(0xFF14191B),
    surface = Color(0xFFEFF3F2), onSurface = Color(0xFF14191B),
    surfaceVariant = Color(0xFFE4E9E9), onSurfaceVariant = Color(0xFF535E62),
    surfaceContainerLowest = Color.White, surfaceContainerLow = Color.White, surfaceContainer = Color(0xFFDFE7E5),
    surfaceContainerHigh = Color.White, surfaceContainerHighest = Color.White,
    surfaceBright = Color.White, surfaceDim = Color(0xFFE4E9E9), surfaceTint = Color(0xFF0F4A50),
    outline = Color(0xFF6F7B7E), outlineVariant = Color(0xFFD3D9DA),
    error = Color(0xFFA3211B), onError = Color.White, errorContainer = Color(0xFFF8E4E2), onErrorContainer = Color(0xFF6B130F),
    inverseSurface = Color(0xFF2B3236), inverseOnSurface = Color(0xFFF1F3F3), inversePrimary = Color(0xFF93CDCB),
)

internal val DarkColors = darkColorScheme(
    primary = Color(0xFF93CDCB), onPrimary = Color(0xFF05282B),
    primaryContainer = Color(0xFF223B3D), onPrimaryContainer = Color(0xFFB9E2E0),
    secondary = Color(0xFFB3C4C5), onSecondary = Color(0xFF1D2B2D),
    secondaryContainer = Color(0xFF24474A), onSecondaryContainer = Color(0xFFB9E2E0),
    tertiary = Color(0xFFF6BE48), onTertiary = Color(0xFF402D00),
    tertiaryContainer = Color(0xFF40300A), onTertiaryContainer = Color(0xFFFFDEA6),
    background = Color(0xFF0F1414), onBackground = Color(0xFFE8ECEC),
    surface = Color(0xFF0F1414), onSurface = Color(0xFFE8ECEC),
    surfaceVariant = Color(0xFF283033), onSurfaceVariant = Color(0xFFA4AFB2),
    surfaceContainerLowest = Color(0xFF0D1011), surfaceContainerLow = Color(0xFF1A1F21), surfaceContainer = Color(0xFF1B2222),
    surfaceContainerHigh = Color(0xFF1A1F21), surfaceContainerHighest = Color(0xFF1A1F21),
    surfaceBright = Color(0xFF1D2525), surfaceDim = Color(0xFF0D1011), surfaceTint = Color(0xFF93CDCB),
    outline = Color(0xFF849094), outlineVariant = Color(0xFF364043),
    error = Color(0xFFFFB4A9), onError = Color(0xFF55100B), errorContainer = Color(0xFF4A1B17), onErrorContainer = Color(0xFFFFDAD4),
    inverseSurface = Color(0xFFE8ECEC), inverseOnSurface = Color(0xFF14191B), inversePrimary = Color(0xFF0F4A50),
)

/** The colors at the top of the approval sheet. */
internal class BandColors(val solid: Color, val onSolid: Color, val quietOnSolid: Color, val dark: Boolean)

internal val LightBand = BandColors(solid = Color(0xFF0F4A50), onSolid = Color.White, quietOnSolid = Color(0xFFB9D6D6), dark = false)
internal val DarkBand = BandColors(solid = Color(0xFF143E42), onSolid = Color(0xFFE8ECEC), quietOnSolid = Color(0xFFA9CFCE), dark = true)
internal val LocalBandColors = staticCompositionLocalOf { LightBand }

private val RemozioShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp), small = RoundedCornerShape(6.dp), medium = RoundedCornerShape(8.dp),
    large = RoundedCornerShape(16.dp), extraLarge = RoundedCornerShape(14.dp),
)

private fun style(size: Int, line: Int, weight: FontWeight = FontWeight.Normal) =
    TextStyle(fontWeight = weight, fontSize = size.sp, lineHeight = line.sp)

private val RemozioTypography = Typography(
    headlineLarge = style(28, 36, FontWeight.Medium), headlineMedium = style(22, 28, FontWeight.SemiBold),
    headlineSmall = style(22, 30, FontWeight.SemiBold),
    titleLarge = style(20, 27, FontWeight.SemiBold), titleMedium = style(18, 24, FontWeight.SemiBold),
    titleSmall = style(16, 22, FontWeight.SemiBold),
    bodyLarge = style(16, 22), bodyMedium = style(15, 21), bodySmall = style(14, 19),
    labelLarge = style(16, 22, FontWeight.SemiBold),
    // Four of these share the width of the screen at every text size, so they get no extra letter spacing.
    labelMedium = style(12, 16, FontWeight.Medium),
)

/** Exact strings use this typeface: commands, paths, identifiers and pairing codes. Labels never do. Its `0O`, `1lI` and dashes are easy to tell apart. */
internal val CommandFont = FontFamily(Font(R.font.plex_mono_medium, FontWeight.Medium), Font(R.font.plex_mono_bold, FontWeight.Bold))

/** Always left to right, so a command keeps its order in every language. */
internal fun commandStyle(size: Int, weight: FontWeight = FontWeight.Medium) = TextStyle(fontFamily = CommandFont, fontWeight = weight,
    fontSize = size.sp, lineHeight = (size * 1.4f).sp, textDirection = TextDirection.Ltr)

/** The distance between the content and the edge of a screen or a sheet. */
internal val Side = 20.dp

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
internal fun RemozioTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    // The approval sheet opens many times a day, so nothing bounces.
    MaterialExpressiveTheme(colorScheme = if (darkTheme) DarkColors else LightColors, motionScheme = MotionScheme.standard(),
        shapes = RemozioShapes, typography = RemozioTypography) {
        CompositionLocalProvider(LocalBandColors provides if (darkTheme) DarkBand else LightBand, content = content)
    }
}
