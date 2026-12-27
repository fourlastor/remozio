package dev.sebastiano.remozio.android.ui

import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.runtime.remember
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.foundation.focusGroup
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MediumFlexibleTopAppBar
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.sebastiano.remozio.android.R

/** The distance between a group of rows and the edge of the screen. The text in a row starts at twice this. */
internal val Edge = 16.dp

/** One tab. [action] floats above the content, so scrolling never hides it. The [content] must scroll and use the padding that it gets. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun TabPage(title: String, action: @Composable () -> Unit = {}, content: @Composable (PaddingValues) -> Unit) {
    val scroll = TopAppBarDefaults.pinnedScrollBehavior()
    Scaffold(Modifier.nestedScroll(scroll.nestedScrollConnection), contentWindowInsets = WindowInsets(0), floatingActionButton = action, topBar = {
        TopAppBar({ Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineLarge) }, scrollBehavior = scroll, colors = barColors())
    }, content = content)
}

/** A window of 840 dp has this space beside the navigation rail. */
internal fun fitsPanes(width: Dp) = width >= 760.dp

/**
 * A list and the subject that is open. The [detail] has its own pane when both fit, and otherwise shows itself over the list.
 * In a pane it uses [DetailPane], and its row in the list is an open [ListRow].
 */
@Composable
internal fun Panes(insets: PaddingValues, list: @Composable () -> Unit, detail: @Composable (pane: Boolean) -> Unit) = BoxWithConstraints(Modifier.padding(insets).fillMaxSize()) {
    val listWidth = (maxWidth * .4f).coerceIn(360.dp, 420.dp)
    if (fitsPanes(maxWidth)) CompositionLocalProvider(LocalOpenRow provides remember { FocusRequester() }) {
        Row {
            Box(Modifier.width(listWidth).fillMaxHeight()) { list() }
            Box(Modifier.weight(1f).fillMaxHeight()) { detail(true) }
        }
    } else {
        list()
        detail(false)
    }
}

/** The focus of the row whose subject is in the pane. */
private val LocalOpenRow = compositionLocalOf<FocusRequester?> { null }

/**
 * The open subject beside its list. It is in the window of the list, so it does here what a dialog does by itself:
 * a screen reader says its [title], the keyboard goes into it, and Close, Back and Escape give the focus back to its row.
 * The keyboard goes into it again for another [page] of the subject, but not for a new title: that can change by itself.
 */
@Composable
internal fun DetailPane(title: String, onClose: () -> Unit, page: Any? = null, content: @Composable (close: () -> Unit) -> Unit) {
    val focus = remember { FocusRequester() }
    val row = LocalOpenRow.current
    val close = { row?.requestFocus(); onClose() }
    BackHandler(onBack = close)
    // Compose uses Escape to leave a group, so the pane takes the key first.
    val escape = Modifier.onKeyEvent { event -> (event.key == Key.Escape).also { if (it && event.type == KeyEventType.KeyUp) close() } }
    Box(escape.semantics { paneTitle = title }.focusRequester(focus).focusGroup()) { content(close) }
    // Touch gives nothing the focus.
    LaunchedEffect(page) { focus.requestFocus() }
}

/** One subject of a tab, on its own page. */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
internal fun SubPage(title: String, support: String? = null, onBack: () -> Unit, maxWidth: Dp = 720.dp, content: @Composable ColumnScope.() -> Unit) {
    BackHandler(onBack = onBack)
    val scroll = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()
    Scaffold(Modifier.nestedScroll(scroll.nestedScrollConnection), contentWindowInsets = WindowInsets(0), topBar = {
        MediumFlexibleTopAppBar({ Text(title, Modifier.semantics { heading() }) }, scrollBehavior = scroll, colors = barColors(),
            subtitle = support?.let { { Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.bodyMedium) } },
            navigationIcon = { IconButton(onBack, Modifier.focusRing(gap = (-4).dp)) { Icon(painterResource(R.drawable.ic_back), stringResource(R.string.commands_back)) } })
    }) { insets ->
        Column(Modifier.padding(insets).fillMaxSize().verticalScroll(rememberScrollState())) {
            Column(Modifier.widthIn(max = maxWidth).fillMaxWidth().padding(start = Edge, end = Edge, top = 8.dp, bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun barColors() = MaterialTheme.colorScheme.let { colors ->
    TopAppBarDefaults.topAppBarColors(containerColor = colors.surface, scrolledContainerColor = colors.surfaceContainer, subtitleContentColor = colors.onSurfaceVariant)
}

/**
 * What is true now, in one sentence and at most one more. The computers stand on the line below it.
 * [asks]: the card is warm, because something waits for an answer. Nothing else in the app has this color.
 */
@Composable
internal fun StateCard(title: String?, support: String? = null, asks: Boolean = false, drawing: @Composable RowScope.() -> Unit,
    detail: (@Composable () -> Unit)? = null, below: (@Composable ColumnScope.() -> Unit)? = null) {
    val colors = MaterialTheme.colorScheme
    Surface(Modifier.widthIn(max = 720.dp).fillMaxWidth(), shape = RoundedCornerShape(28.dp),
        color = if (asks) colors.tertiaryContainer else colors.surfaceVariant, contentColor = if (asks) colors.onTertiaryContainer else colors.onSurface) {
        Column(Modifier.padding(20.dp)) {
            Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Column(Modifier.weight(1f).heightIn(min = 60.dp).padding(bottom = 14.dp), verticalArrangement = Arrangement.spacedBy(2.dp, Alignment.CenterVertically)) {
                    if (title != null) Column(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }, verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineMedium)
                        if (support != null) Text(support, style = MaterialTheme.typography.bodySmall, color = if (asks) colors.onTertiaryContainer else colors.onSurfaceVariant)
                    }
                    // The time left is outside, so a screen reader does not speak it each second.
                    detail?.invoke()
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.Bottom, content = drawing)
            }
            Rule(4.dp, if (asks) colors.onTertiaryContainer else colors.primary)
            if (below != null) Column(Modifier.padding(top = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = below)
        }
    }
}

/** The line that the computers stand on, and the lines around a command. */
@Composable
internal fun Rule(thickness: Dp, color: Color = MaterialTheme.colorScheme.primary) = Spacer(Modifier.fillMaxWidth().height(thickness).background(color))

/** Where a row is in its group. The outer corners of a group are rounder. */
internal class Place(val index: Int, val count: Int) {
    companion object { val Alone = Place(0, 1) }
}

/** One subject: a mark, its name, one line about it, and a value or an action at the end. [open]: its details are in the pane beside the list. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
internal fun ListRow(title: String, modifier: Modifier = Modifier, place: Place = Place.Alone, support: String? = null, minHeight: Dp = 64.dp, enabled: Boolean = true, open: Boolean = false,
    titleColor: Color = Color.Unspecified, supportColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    onClick: (() -> Unit)? = null, clickLabel: String? = null, mark: (@Composable () -> Unit)? = null,
    below: (@Composable ColumnScope.() -> Unit)? = null, end: (@Composable () -> Unit)? = null) {
    val shapes = ListItemDefaults.segmentedShapes(place.index, place.count)
    val colors = ListItemDefaults.segmentedColors(containerColor = MaterialTheme.colorScheme.run { if (open) primaryContainer else surfaceBright })
    val frame = Modifier.padding(bottom = if (place.index < place.count - 1) ListItemDefaults.SegmentedGap else 0.dp)
        .widthIn(max = 720.dp).fillMaxWidth().heightIn(min = minHeight).then(modifier)
        .then(LocalOpenRow.current?.takeIf { open }?.let { Modifier.focusRequester(it) } ?: Modifier)
    val supporting: (@Composable () -> Unit)? = if (support == null && below == null) null else { {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            if (support != null) Text(support, style = MaterialTheme.typography.bodySmall, color = supportColor)
            below?.invoke(this)
        }
    } }
    val headline: @Composable () -> Unit = {
        Text(title, style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Medium), color = titleColor)
    }
    if (onClick == null) SegmentedListItem(shapes, frame, leadingContent = mark, trailingContent = end, supportingContent = supporting,
        verticalAlignment = Alignment.CenterVertically, colors = colors, content = headline)
    else SegmentedListItem(onClick, shapes, frame.focusRing(gap = (-4).dp).semantics {
        if (clickLabel != null) onClick(clickLabel, null)
        if (open) selected = true
    }, enabled = enabled,
        leadingContent = mark, trailingContent = end, supportingContent = supporting,
        verticalAlignment = Alignment.CenterVertically, colors = colors, content = headline)
}

/** Free content on the same surface as a group of rows. */
@Composable
internal fun Panel(content: @Composable ColumnScope.() -> Unit) = Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.surfaceBright) {
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
}

/** The quiet name of a group of rows. */
@Composable
internal fun RowsHeading(text: String, modifier: Modifier = Modifier) = Text(text, modifier.padding(start = Edge, end = Edge, top = 20.dp, bottom = 8.dp).semantics { heading() },
    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold), color = MaterialTheme.colorScheme.primary)

/** Each state has its own shape. A word always stands beside it, so the mark itself is not read aloud. */
internal enum class Mark { CHECK, CROSS, CLOCK, DASH, QUESTION, DOTS }

/** A result at the start of a row. */
@Composable
internal fun MarkDisc(mark: Mark) {
    val colors = MaterialTheme.colorScheme
    val good = mark == Mark.CHECK
    Box(Modifier.size(40.dp).background(if (good) colors.secondaryContainer else colors.surfaceVariant, CircleShape), Alignment.Center) {
        StateMark(mark, if (good) colors.onSecondaryContainer else colors.onSurface)
    }
}

@Composable
internal fun StateMark(mark: Mark, color: Color = MaterialTheme.colorScheme.onSurface, size: Dp = 20.dp) = Canvas(Modifier.size(size)) { draw(mark, color) }

private fun DrawScope.draw(mark: Mark, color: Color) {
    val unit = size.width / 20f
    val stroke = Stroke(2 * unit, cap = StrokeCap.Round, join = StrokeJoin.Round)
    fun lines(vararg points: Pair<Float, Float>) = drawPath(Path().apply {
        points.forEachIndexed { index, (x, y) -> if (index == 0) moveTo(x * unit, y * unit) else lineTo(x * unit, y * unit) }
    }, color, style = stroke)
    when (mark) {
        Mark.CHECK -> lines(3.5f to 10.5f, 8f to 15f, 16.5f to 5.5f)
        Mark.CROSS -> { lines(5f to 5f, 15f to 15f); lines(15f to 5f, 5f to 15f) }
        Mark.CLOCK -> { drawCircle(color, 7.5f * unit, style = stroke); lines(10f to 6f, 10f to 10.5f, 13f to 12f) }
        Mark.DASH -> lines(4f to 10f, 16f to 10f)
        Mark.DOTS -> for (x in listOf(4f, 10f, 16f)) drawCircle(color, 1.5f * unit, Offset(x * unit, 10 * unit))
        Mark.QUESTION -> {
            drawPath(Path().apply {
                moveTo(6.5f * unit, 7f * unit)
                cubicTo(6.5f * unit, 2.2f * unit, 13.5f * unit, 2.2f * unit, 13.5f * unit, 7f * unit)
                cubicTo(13.5f * unit, 9.5f * unit, 10f * unit, 9.5f * unit, 10f * unit, 12.5f * unit)
            }, color, style = stroke)
            drawCircle(color, 1.3f * unit, Offset(10 * unit, 16.5f * unit))
        }
    }
}
