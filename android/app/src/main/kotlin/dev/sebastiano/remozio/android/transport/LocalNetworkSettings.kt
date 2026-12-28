package dev.sebastiano.remozio.android.transport

import android.content.Context
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.core.content.edit
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.Section
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.math.roundToInt

internal class LocalNetworkSettings(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences("local-network", Context.MODE_PRIVATE)
    fun timeoutSeconds(): Int = try { preferences.getInt("direct-timeout-seconds", 3).coerceIn(1, 10) } catch (_: ClassCastException) { 3 }
    fun setTimeoutSeconds(value: Int) { require(value in 1..10); preferences.edit { putInt("direct-timeout-seconds", value) } }
}

@Composable
internal fun LocalNetworkTimeoutCard() {
    val context = LocalContext.current
    val slider = rememberSliderState(value = 3f, steps = 8, trackRange = 1f..10f)
    val seconds = slider.value.roundToInt()
    var preferences by remember { mutableStateOf<LocalNetworkSettings?>(null) }
    LaunchedEffect(context) {
        val loaded = withContext(Dispatchers.IO) { LocalNetworkSettings(context).let { it to it.timeoutSeconds() } }
        slider.value = loaded.second.toFloat()
        preferences = loaded.first
    }
    Section {
        Text(stringResource(R.string.lan_title), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
        Text(stringResource(R.string.lan_explanation))
        Text(pluralStringResource(R.plurals.lan_timeout, seconds, seconds))
        val sliderLabel = stringResource(R.string.lan_timeout_label)
        val spokenValue = pluralStringResource(R.plurals.lan_timeout_seconds, seconds, seconds)
        Slider(modifier = Modifier.semantics { contentDescription = sliderLabel; stateDescription = spokenValue },
            state = slider, onValueChange = { slider.value = it },
            enabled = preferences != null, onValueChangeFinished = { preferences?.setTimeoutSeconds(slider.value.roundToInt()) })
        Text(stringResource(R.string.lan_timeout_next_connection))
    }
}
