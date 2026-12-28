package dev.sebastiano.remozio.android.push

import android.os.Bundle
import android.content.pm.ApplicationInfo
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.RemozioTheme

/** Renders the actual card. It creates no enrollment or provider configuration. */
class RegistrationStatusPreviewActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        check(applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0)
        enableEdgeToEdge()
        setContent { RemozioTheme {
            Surface(Modifier.fillMaxSize()) {
                val scroll = rememberScrollState()
                Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(scroll).padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Text(stringResource(R.string.nav_settings), style = MaterialTheme.typography.headlineLarge,
                        modifier = Modifier.semantics { heading() })
                    PushRegistrationStatusCard()
                }
            }
        } }
    }
}
