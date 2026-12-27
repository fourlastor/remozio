package dev.sebastiano.remozio.android.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.unit.Dp

/** The screen of a drawn computer. Words beside it always say the same, so it is not read aloud. */
internal enum class MacScreen { ON, ASKS, OFF }

private const val WIDTH = 180f
private const val HEIGHT = 132f

/** A computer that stands on the line below it. Its screen shows the app icon: a command between two lines. */
@Composable
internal fun MacDrawing(screen: MacScreen, height: Dp, modifier: Modifier = Modifier) {
    val scheme = MaterialTheme.colorScheme
    val dark = LocalBandColors.current.dark
    val body = if (dark) Color(0xFFAEBCBC) else Color(0xFFB9C6C5)
    val stand = if (dark) Color(0xFF8A9A9A) else Color(0xFF9DAEAD)
    val ink = if (dark) Color(0xFF05090A) else Color(0xFF14191B)
    val state = when (screen) {
        MacScreen.ON -> if (dark) Color(0xFF2C7C83) else scheme.primary
        MacScreen.ASKS -> Color(0xFFFFB627)
        MacScreen.OFF -> if (dark) Color(0xFF39444A) else Color(0xFF59666A)
    }
    Canvas(modifier.size(height * (WIDTH / HEIGHT), height)) {
        scale(size.height / HEIGHT, Offset.Zero) {
            box(74f, 108f, 32f, 20f, 0f, stand)
            box(50f, 124f, 80f, 8f, 4f, body)
            box(0f, 0f, 180f, 112f, 10f, ink)
            box(8f, 8f, 164f, 96f, 4f, state)
            if (screen != MacScreen.OFF) command(90f, 56f, if (screen == MacScreen.ASKS) ink else Color.White.copy(alpha = .85f))
        }
    }
}

private fun DrawScope.box(x: Float, y: Float, width: Float, height: Float, radius: Float, color: Color) =
    drawRoundRect(color, Offset(x, y), Size(width, height), CornerRadius(radius))

private fun DrawScope.command(x: Float, y: Float, color: Color) {
    box(x - 28, y - 22, 56f, 5f, 2.5f, color)
    box(x - 21, y - 8, 42f, 16f, 3f, color)
    box(x - 28, y + 17, 56f, 5f, 2.5f, color)
}
