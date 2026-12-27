package dev.sebastiano.remozio.android.ui

import android.graphics.Bitmap
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.graphics.drawscope.CanvasDrawScope
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import dev.remozio.protocol.CborValue
import kotlin.math.ceil

/** The screen of a drawn computer. Words beside it always say the same, so it is not read aloud. */
internal enum class MacScreen {
    ON, ASKS, OFF,
    /** The phone is still finding out. The screen is on but empty, so the drawing makes no claim and does not flash. */
    CHECKS,
}

/** Draws the right kind of Mac for an enrollment record. Null draws a plain screen. */
internal val LocalMacKinds = staticCompositionLocalOf<(CborValue.Bytes) -> MacKind?> { { null } }

/** The size of the drawing in its own units, and its height next to the other kinds. */
private class Frame(val width: Float, val height: Float, val scale: Float)

private fun frame(kind: MacKind?) = when (kind) {
    null -> Frame(180f, 132f, 1f)
    MacKind.LAPTOP -> Frame(176f, 116f, .95f)
    MacKind.IMAC -> Frame(196f, 176f, 1.1f)
    MacKind.MINI -> Frame(108f, 50f, .5f)
    MacKind.STUDIO -> Frame(130f, 78f, .7f)
    MacKind.PRO -> Frame(152f, 220f, 1.2f)
}

/** The same width for every kind, so the names of the Macs in a list start at the same place. */
@Composable
internal fun MacInRow(kind: MacKind?, screen: MacScreen, height: Dp) = Box(Modifier.size(height * 1.45f, height * 1.2f), Alignment.BottomCenter) { MacDrawing(kind, screen, height) }

/** A computer that stands on the line below it. A screen shows the app icon: a command between two lines. [height] is that of a plain screen. */
@Composable
internal fun MacDrawing(kind: MacKind?, screen: MacScreen, height: Dp, modifier: Modifier = Modifier) {
    val dark = LocalBandColors.current.dark
    val frame = frame(kind)
    val tall = height * frame.scale
    Canvas(modifier.size(tall * (frame.width / frame.height), tall)) { mac(kind, screen, dark) }
}

/** The same drawing for the home screen, which takes only pictures. [height] is that of a plain screen, in pixels. */
internal fun macBitmap(kind: MacKind?, screen: MacScreen, dark: Boolean, height: Float): Bitmap {
    val frame = frame(kind)
    val tall = height * frame.scale
    val size = Size(tall * (frame.width / frame.height), tall)
    val image = ImageBitmap(ceil(size.width).toInt(), ceil(size.height).toInt())
    CanvasDrawScope().draw(Density(1f), LayoutDirection.Ltr, androidx.compose.ui.graphics.Canvas(image), size) { mac(kind, screen, dark) }
    return image.asAndroidBitmap()
}

private fun DrawScope.mac(kind: MacKind?, screen: MacScreen, dark: Boolean) {
    val body = if (dark) Color(0xFFAEBCBC) else Color(0xFFB9C6C5)
    val metal = if (dark) Color(0xFF8A9A9A) else Color(0xFF9DAEAD)
    val ink = if (dark) Color(0xFF05090A) else Color(0xFF14191B)
    val state = when (screen) {
        MacScreen.ON, MacScreen.CHECKS -> if (dark) Color(0xFF2C7C83) else LightColors.primary
        MacScreen.ASKS -> Color(0xFFFFB627)
        MacScreen.OFF -> if (dark) Color(0xFF39444A) else Color(0xFF59666A)
    }
    val mark = when (screen) { MacScreen.ON -> Color.White.copy(alpha = .85f); MacScreen.ASKS -> ink; MacScreen.OFF, MacScreen.CHECKS -> null }
    val frame = frame(kind)
    scale(size.height / frame.height, Offset.Zero) {
        when (kind) {
            null -> {
                box(74f, 108f, 32f, 20f, 0f, metal); box(50f, 124f, 80f, 8f, 4f, body)
                box(0f, 0f, 180f, 112f, 10f, ink); box(8f, 8f, 164f, 96f, 4f, state); command(90f, 56f, 3f, mark)
            }
            MacKind.LAPTOP -> {
                box(12f, 0f, 152f, 104f, 10f, ink); box(21f, 9f, 134f, 84f, 4f, state); command(88f, 51f, 3f, mark)
                box(0f, 102f, 176f, 14f, 6f, body); box(70f, 102f, 36f, 5f, 2.5f, metal)
            }
            MacKind.IMAC -> {
                box(76f, 138f, 44f, 34f, 0f, metal); box(56f, 168f, 84f, 8f, 4f, body)
                box(0f, 0f, 196f, 144f, 12f, body); box(8f, 8f, 180f, 108f, 6f, ink); box(15f, 15f, 166f, 94f, 3f, state); command(98f, 62f, 3.4f, mark)
            }
            // These have no screen. Their light has the color of the state.
            MacKind.MINI -> { box(12f, 40f, 84f, 10f, 4f, ink); box(0f, 0f, 108f, 46f, 12f, body); drawCircle(state, 6f, Offset(88f, 29f)) }
            MacKind.STUDIO -> {
                box(12f, 66f, 106f, 12f, 5f, metal); box(0f, 0f, 130f, 72f, 12f, body)
                box(16f, 48f, 6f, 12f, 3f, ink); box(28f, 48f, 6f, 12f, 3f, ink); box(42f, 51f, 24f, 6f, 3f, ink); drawCircle(state, 6f, Offset(110f, 54f))
            }
            MacKind.PRO -> {
                for (x in listOf(12f, 130f)) { box(x, 0f, 10f, 30f, 5f, metal); box(x, 190f, 10f, 28f, 0f, metal); box(x - 6, 214f, 22f, 6f, 3f, ink) }
                box(0f, 20f, 152f, 180f, 12f, body)
                for (row in 0..4) for (column in 0..3) drawCircle(ink, 6.5f, Offset(37f + column * 26, 62f + row * 25))
                drawCircle(state, 6f, Offset(136f, 36f))
            }
        }
    }
}

private fun DrawScope.box(x: Float, y: Float, width: Float, height: Float, radius: Float, color: Color) =
    drawRoundRect(color, Offset(x, y), Size(width, height), CornerRadius(radius))

private fun DrawScope.command(x: Float, y: Float, unit: Float, color: Color?) {
    if (color == null) return
    box(x - 9 * unit, y - 7 * unit, 18 * unit, 1.6f * unit, unit, color)
    box(x - 7 * unit, y - 2.6f * unit, 14 * unit, 5.2f * unit, unit, color)
    box(x - 9 * unit, y + 5.4f * unit, 18 * unit, 1.6f * unit, unit, color)
}
