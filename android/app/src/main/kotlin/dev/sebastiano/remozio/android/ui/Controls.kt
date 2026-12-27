package dev.sebastiano.remozio.android.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.layout.offset
import androidx.compose.ui.platform.LocalView
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.DisposableEffect
import android.view.View
import android.view.KeyEvent
import androidx.compose.material3.HorizontalDivider
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.isTraversalGroup
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.traversalIndex
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.constrainWidth
import androidx.compose.ui.unit.dp

/**
 * One line around the control that has the keyboard focus. Touch never shows it. [gap] is the space between the control and the line.
 * A negative gap draws inside, for rows that reach the edge of the screen.
 */
@Composable
internal fun Modifier.focusRing(gap: Dp = 2.dp, color: Color = MaterialTheme.colorScheme.onSurface): Modifier {
    var focused by remember { mutableStateOf(false) }
    return onFocusChanged { focused = it.isFocused }.drawWithContent {
        drawContent()
        if (focused) {
            val line = 2.dp.toPx()
            val out = gap.toPx() + line / 2
            drawRoundRect(color, Offset(-out, -out), Size(size.width + out * 2, size.height + out * 2),
                CornerRadius((8.dp + gap).toPx().coerceAtLeast(0f)), Stroke(line))
        }
    }
}

private val ButtonPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp)

/** Material's button in the shape of this app. */
@Composable
internal fun Button(onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, looksEnabled: Boolean = enabled,
    content: @Composable RowScope.() -> Unit) =
    androidx.compose.material3.Button(onClick, modifier.focusRing().heightIn(min = 48.dp), enabled, shape = MaterialTheme.shapes.medium,
        colors = if (looksEnabled && !enabled) ButtonDefaults.buttonColors(disabledContainerColor = MaterialTheme.colorScheme.primary,
            disabledContentColor = MaterialTheme.colorScheme.onPrimary) else ButtonDefaults.buttonColors(),
        contentPadding = ButtonPadding, content = content)

/** The same weight of text and border as [Button], so the second choice is not a smaller one. */
@Composable
internal fun OutlinedButton(onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, content: @Composable RowScope.() -> Unit) =
    androidx.compose.material3.OutlinedButton(onClick, modifier.focusRing().heightIn(min = 48.dp), enabled, shape = MaterialTheme.shapes.medium,
        colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.primary),
        border = BorderStroke(1.5.dp, if (enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant),
        contentPadding = ButtonPadding, content = content)

@Composable
internal fun TextButton(onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, ring: Color = MaterialTheme.colorScheme.onSurface,
    content: @Composable RowScope.() -> Unit) =
    androidx.compose.material3.TextButton(onClick, modifier.focusRing(gap = (-2).dp, color = ring).heightIn(min = 48.dp), enabled, shape = MaterialTheme.shapes.medium,
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp), content = content)

/** Puts the label of a [TextButton] on the edge that the text around it uses. The touch area keeps its size. */
internal fun Modifier.alignLabelToStart() = offset(x = (-12).dp)
internal fun Modifier.alignLabelToEnd() = offset(x = 12.dp)

/** One of two [Answers]. [state] says why it is off. [opening]: it is off only until its sheet is open, so it does not look off. */
internal class Answer(val label: String, val enabled: Boolean, val state: String? = null, val opening: Boolean = false, val onClick: () -> Unit)

/**
 * Two answers of the same size in fixed places: [no] on the left and [yes] on the right.
 * When a label does not fit in half of the width, they stack and [no] is nearer to the thumb. TalkBack always reads [no] first.
 */
@Composable
internal fun Answers(no: Answer?, yes: Answer?) {
    val measurer = rememberTextMeasurer()
    val style = MaterialTheme.typography.labelLarge
    val density = LocalDensity.current
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val room = with(density) { ((maxWidth - 12.dp) / 2 - 32.dp).roundToPx() }
        val stack = listOfNotNull(no, yes).any { measurer.measure(it.label, style, softWrap = false).size.width > room }
        val first: @Composable (Modifier) -> Unit = { modifier ->
            if (no != null) OutlinedButton(no.onClick, modifier.heightIn(min = 52.dp).answer(no, 0f), no.enabled) { Text(no.label) }
        }
        val second: @Composable (Modifier) -> Unit = { modifier ->
            if (yes != null) Button(yes.onClick, modifier.heightIn(min = 52.dp).answer(yes, 1f), yes.enabled, looksEnabled = yes.enabled || yes.opening) { Text(yes.label) }
        }
        val group = Modifier.semantics { isTraversalGroup = true }
        if (stack) Column(group, verticalArrangement = Arrangement.spacedBy(12.dp)) {
            second(Modifier.fillMaxWidth())
            first(Modifier.fillMaxWidth())
        } else Row(group, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            first(Modifier.weight(1f))
            second(Modifier.weight(1f))
        }
    }
}

private fun Modifier.answer(answer: Answer, index: Float) = semantics {
    traversalIndex = index
    if (answer.state != null) stateDescription = answer.state
}

/** Draws over the horizontal padding of the parent, so that a line reaches both edges of a sheet. */
internal fun Modifier.bleed(side: Dp) = layout { measurable, constraints ->
    val extra = side.roundToPx() * 2
    val placeable = measurable.measure(constraints.copy(minWidth = constraints.minWidth + extra, maxWidth = constraints.maxWidth + extra))
    layout(constraints.constrainWidth(placeable.width - extra), placeable.height) { placeable.place(-extra / 2, 0) }
}

/** A line and a margin separate one subject from the next. There is no box around it. */
@Composable
internal fun Section(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.widthIn(max = 720.dp).fillMaxWidth()) {
        HorizontalDivider()
        Column(Modifier.fillMaxWidth().padding(vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
    }
}

/** Material's bottom sheet closes with Back but not with Escape. Text fields and buttons still get the key first. */
@Composable
internal fun EscapeCloses(enabled: Boolean = true, onClose: () -> Unit) {
    val view = LocalView.current
    val close by rememberUpdatedState(onClose)
    DisposableEffect(view, enabled) {
        val listener = View.OnUnhandledKeyEventListener { _, event ->
            val escape = enabled && event.keyCode == KeyEvent.KEYCODE_ESCAPE
            if (escape && event.action == KeyEvent.ACTION_UP && !event.isCanceled) close()
            escape
        }
        view.addOnUnhandledKeyEventListener(listener)
        onDispose { view.removeOnUnhandledKeyEventListener(listener) }
    }
}

internal tailrec fun Context.activity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.activity()
    else -> null
}
