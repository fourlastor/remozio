package dev.sebastiano.remozio.android.ui

import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp

/** Shows [content] in a window of [width] dp, with room for 800 dp of height, on any device. */
internal class TestWindow(private val rule: AndroidComposeTestRule<*, out ComponentActivity>, initialWidth: Float, content: @Composable () -> Unit) {
    private var width by mutableStateOf(initialWidth)
    private var shown by mutableStateOf(true)

    init {
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme {
            val holder = rememberSaveableStateHolder()
            CompositionLocalProvider(LocalDensity provides rule.activity.resources.displayMetrics.run { Density(minOf(widthPixels / width, heightPixels / 800f)) }) {
                if (shown) Box(Modifier.width(width.dp)) { holder.SaveableStateProvider("window") { content() } }
            }
        } } }
    }

    /** A new size also starts the activity again, so only saved state is left. */
    fun resize(width: Float) {
        shown = false
        rule.waitForIdle()
        this.width = width
        shown = true
        rule.waitForIdle()
    }
}
