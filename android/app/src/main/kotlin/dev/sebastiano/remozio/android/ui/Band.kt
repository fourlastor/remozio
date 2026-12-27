package dev.sebastiano.remozio.android.ui

import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsTopHeight
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.core.view.WindowCompat
import dev.sebastiano.remozio.android.R

/** The band is solid when the phone knows what waits, and hollow when it does not. It is never red and never moves. */
internal class BandColors(val solid: Color, val onSolid: Color, val quietOnSolid: Color, val hollow: Color, val dark: Boolean)

internal val LightBand = BandColors(solid = Color(0xFF0F4A50), onSolid = Color.White, quietOnSolid = Color(0xFFB9D6D6),
    hollow = Color(0xFFD5E5E4), dark = false)
internal val DarkBand = BandColors(solid = Color(0xFF143E42), onSolid = Color(0xFFE8ECEC), quietOnSolid = Color(0xFFA9CFCE),
    hollow = Color(0xFF1A1F21), dark = true)
internal val LocalBandColors = staticCompositionLocalOf { LightBand }

/** Keeps the color of the band behind the status bar, also after the band itself scrolled away. */
@Composable
internal fun BandScreen(solid: Boolean = true, content: @Composable ColumnScope.() -> Unit) {
    val colors = LocalBandColors.current
    val window = LocalActivity.current?.window
    SideEffect {
        if (window != null) WindowCompat.getInsetsController(window, window.decorView).isAppearanceLightStatusBars = !solid && !colors.dark
    }
    Column(Modifier.fillMaxSize()) {
        Spacer(Modifier.fillMaxWidth().windowInsetsTopHeight(WindowInsets.statusBars).background(if (solid) colors.solid else colors.hollow))
        content()
    }
}

/** One sentence that is true now, and at most one more. */
@Composable
internal fun Band(title: String, support: String? = null, solid: Boolean = true, side: Dp = Side, onBack: (() -> Unit)? = null) {
    val colors = LocalBandColors.current
    Column(Modifier.fillMaxWidth().background(if (solid) colors.solid else colors.hollow)) {
        if (onBack != null) TextButton(onBack, Modifier.padding(start = side).alignLabelToStart(),
            ring = if (solid) colors.onSolid else MaterialTheme.colorScheme.onSurface) {
            Text(stringResource(R.string.commands_back), color = if (solid) colors.onSolid else MaterialTheme.colorScheme.primary)
        }
        Column(Modifier.padding(start = side, end = side, top = if (onBack != null) 0.dp else 12.dp, bottom = 16.dp).semantics(mergeDescendants = true) { heading(); liveRegion = LiveRegionMode.Polite },
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.headlineLarge,
                color = if (solid) colors.onSolid else MaterialTheme.colorScheme.onSurface)
            if (support != null) Text(support, style = MaterialTheme.typography.bodySmall,
                color = if (solid) colors.quietOnSolid else MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (!solid) BandLine(3.dp)
    }
}

/** One subject of a tab, on its own page. Its band scrolls with it. */
@Composable
internal fun SubPage(title: String, support: String? = null, solid: Boolean = true, onBack: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    BackHandler(onBack = onBack)
    BandScreen(solid) {
        Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState())) {
            Band(title, support, solid, onBack = onBack)
            Column(Modifier.widthIn(max = 720.dp).fillMaxWidth().padding(horizontal = Side, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                content()
            }
        }
    }
}

/** Closes the opening of a band. */
@Composable
internal fun BandLine(thickness: Dp) = Spacer(Modifier.fillMaxWidth().height(thickness).background(MaterialTheme.colorScheme.primary))

/** One subject: a mark, its name, one line about it, and a value or an action at the end. [bright] is for what waits. */
@Composable
internal fun ListRow(title: String, modifier: Modifier = Modifier, support: String? = null, minHeight: Dp = 64.dp, bright: Boolean = false,
    divider: Boolean = true, titleColor: Color = Color.Unspecified, supportColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    large: Boolean = false, top: Boolean = false, onClick: (() -> Unit)? = null, clickLabel: String? = null, mark: (@Composable () -> Unit)? = null,
    below: (@Composable ColumnScope.() -> Unit)? = null, end: (@Composable RowScope.() -> Unit)? = null) {
    val colors = MaterialTheme.colorScheme
    Column(modifier.fillMaxWidth().background(if (bright) colors.surfaceContainerLow else colors.background)
        .then(if (onClick != null) Modifier.focusRing(gap = (-4).dp).clickable(onClickLabel = clickLabel, role = Role.Button, onClick = onClick) else Modifier)) {
        Row(Modifier.fillMaxWidth().heightIn(min = minHeight).padding(horizontal = Side, vertical = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = if (top) Alignment.Top else Alignment.CenterVertically) {
            mark?.invoke()
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(title, style = if (large) MaterialTheme.typography.titleMedium else MaterialTheme.typography.titleSmall, color = titleColor)
                if (support != null) Text(support, style = MaterialTheme.typography.bodySmall, color = supportColor)
                below?.invoke(this)
            }
            end?.invoke(this)
        }
        if (divider) HorizontalDivider()
    }
}

/** The quiet name of a group of rows. */
@Composable
internal fun RowsHeading(text: String) = Text(text, Modifier.padding(start = Side, end = Side, top = 24.dp, bottom = 8.dp).semantics { heading() },
    style = MaterialTheme.typography.bodySmall.copy(fontWeight = androidx.compose.ui.text.font.FontWeight.SemiBold),
    color = MaterialTheme.colorScheme.onSurfaceVariant)

/** Each state has its own shape. A word always stands beside it, so the mark itself is not read aloud. */
internal enum class Mark { CHECK, CROSS, CLOCK, DASH, QUESTION, REACHABLE, UNREACHABLE }

@Composable
internal fun StateMark(mark: Mark, color: Color = MaterialTheme.colorScheme.onSurface, size: Dp = 20.dp) = Canvas(Modifier.size(size)) { draw(mark, color) }

private fun DrawScope.draw(mark: Mark, color: Color) {
    val unit = size.width / 20f
    val stroke = Stroke(2 * unit, cap = StrokeCap.Round, join = StrokeJoin.Round)
    fun lines(vararg points: Pair<Float, Float>) = drawPath(Path().apply {
        points.forEachIndexed { index, (x, y) -> if (index == 0) moveTo(x * unit, y * unit) else lineTo(x * unit, y * unit) }
    }, color, style = stroke)
    fun bars(filled: Boolean) {
        lines(4f to 3f, 16f to 3f)
        lines(4f to 17f, 16f to 17f)
        val top = Offset(5 * unit, 7 * unit)
        val box = androidx.compose.ui.geometry.Size(10 * unit, 6 * unit)
        if (filled) drawRect(color, top, box) else drawRect(color, top, box, style = Stroke(1.5f * unit))
    }
    when (mark) {
        Mark.CHECK -> lines(3.5f to 10.5f, 8f to 15f, 16.5f to 5.5f)
        Mark.CROSS -> { lines(5f to 5f, 15f to 15f); lines(15f to 5f, 5f to 15f) }
        Mark.CLOCK -> { drawCircle(color, 7.5f * unit, style = stroke); lines(10f to 6f, 10f to 10.5f, 13f to 12f) }
        Mark.DASH -> lines(4f to 10f, 16f to 10f)
        Mark.QUESTION -> {
            drawPath(Path().apply {
                moveTo(6.5f * unit, 7f * unit)
                cubicTo(6.5f * unit, 2.2f * unit, 13.5f * unit, 2.2f * unit, 13.5f * unit, 7f * unit)
                cubicTo(13.5f * unit, 9.5f * unit, 10f * unit, 9.5f * unit, 10f * unit, 12.5f * unit)
            }, color, style = stroke)
            drawCircle(color, 1.3f * unit, Offset(10 * unit, 16.5f * unit))
        }
        Mark.REACHABLE -> bars(filled = true)
        Mark.UNREACHABLE -> bars(filled = false)
    }
}
