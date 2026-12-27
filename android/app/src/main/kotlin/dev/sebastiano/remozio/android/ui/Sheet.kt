package dev.sebastiano.remozio.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Surface
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

/** Moves the sheet away and then runs the action. A button that closes a sheet uses this, so it looks the same as a swipe. */
internal val LocalSheetClose = compositionLocalOf<(() -> Unit) -> Unit> { { it() } }

/** The margins of everything in a sheet, except lines that go to both edges. */
internal val SheetTop = 18.dp
internal val SheetBottom = 14.dp
internal fun Modifier.sheetMargins() = padding(start = Side, end = Side, top = SheetTop, bottom = SheetBottom)

/**
 * The one frame of all sheets. A wide window shows a dialog instead.
 * [held]: a swipe or a touch outside does not close it. [backHeld]: Back and Escape do not close it either.
 * [returns]: a sheet that moved away and is still here comes back, because its owner still has something to show.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun Sheet(onDismiss: () -> Unit, secure: SecureFlagPolicy = SecureFlagPolicy.Inherit, held: Boolean = false, backHeld: Boolean = false,
    returns: Boolean = false, content: @Composable (wide: Boolean) -> Unit) {
    val bounds = LocalWindowInfo.current.containerSize
    val (width, height) = with(LocalDensity.current) { bounds.width.toDp() to bounds.height.toDp() * .9f }
    if (width >= 600.dp) {
        Dialog(onDismissRequest = onDismiss, properties = DialogProperties(securePolicy = secure, usePlatformDefaultWidth = false,
            dismissOnBackPress = !backHeld, dismissOnClickOutside = !held)) {
            Surface(Modifier.padding(24.dp).widthIn(max = 560.dp).fillMaxWidth(), shape = MaterialTheme.shapes.extraLarge) {
                Box(Modifier.heightIn(max = height)) { content(true) }
            }
        }
        return
    }
    // A sheet that moved away does not rise again, so a new one takes its place.
    var generation by remember { mutableIntStateOf(0) }
    key(generation) { BottomSheet(onDismiss, secure, held, backHeld, returns, onReturn = { generation++ }, height) { content(false) } }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BottomSheet(onDismiss: () -> Unit, secure: SecureFlagPolicy, held: Boolean, backHeld: Boolean, returns: Boolean, onReturn: () -> Unit,
    height: Dp, content: @Composable () -> Unit) {
    val state = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))
    val scope = rememberCoroutineScope()
    val close = remember(state, scope) {
        var closing = false
        { action: () -> Unit ->
            if (!closing) {
                closing = true
                // The action also runs when the sheet goes away before the movement ends.
                scope.launch { try { state.hide() } finally { closing = false; action() } }
            }
        }
    }
    var opened by remember { mutableStateOf(false) }
    LaunchedEffect(state, returns) {
        snapshotFlow { state.currentValue }.collectLatest { value ->
            if (value == SheetValue.Expanded) opened = true
            // The owner needs a moment to remove the sheet or to start its work.
            else if (opened && returns) { delay(300); onReturn() }
        }
    }
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = state, sheetGesturesEnabled = !held, dragHandle = null,
        // The dimmed screen above the sheet is dark in both themes.
        properties = ModalBottomSheetProperties(isAppearanceLightStatusBars = false,
            isAppearanceLightNavigationBars = !LocalBandColors.current.dark, securePolicy = secure,
            shouldDismissOnBackPress = !backHeld, shouldDismissOnClickOutside = !held)) {
        EscapeCloses(enabled = !backHeld) { close(onDismiss) }
        CompositionLocalProvider(LocalSheetClose provides close) { Box(Modifier.heightIn(max = height)) { content() } }
    }
}
