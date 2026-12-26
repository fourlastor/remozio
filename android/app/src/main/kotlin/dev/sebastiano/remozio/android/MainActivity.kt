package dev.sebastiano.remozio.android

import android.os.Bundle
import android.view.KeyEvent
import android.content.Intent
import dev.sebastiano.remozio.android.requests.*
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.LaunchedEffect
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.ViewModelProvider
import dev.sebastiano.remozio.android.enrollment.PairingViewModel
import dev.sebastiano.remozio.android.enrollment.PairingSetupSheet
import dev.sebastiano.remozio.android.enrollment.PairingPhase
import dev.sebastiano.remozio.android.audit.AuditScreen
import dev.sebastiano.remozio.android.push.NotificationSettingsScreen
import dev.sebastiano.remozio.android.enrollment.StoredMacList
import dev.sebastiano.remozio.android.enrollment.StoredMac
import dev.sebastiano.remozio.android.requests.CombinedCommandInboxScreen
import dev.sebastiano.remozio.android.requests.CommandInboxScreen
import androidx.activity.compose.BackHandler
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import dev.sebastiano.remozio.android.updates.UpdateStatusCard
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.ScaffoldDefaults
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.exclude
import androidx.compose.foundation.layout.statusBars
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.sebastiano.remozio.android.ui.Button
import dev.sebastiano.remozio.android.ui.RemozioTheme

class MainActivity : ComponentActivity() {
    private lateinit var requestNavigation: CommandNavigationViewModel
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        CommandNotificationIntents.receive(intent, requestNavigation.navigation)
    }
    /** Escape works like Back inside the app, but it never closes the app. */
    override fun onKeyUp(keyCode: Int, event: KeyEvent): Boolean {
        if (keyCode != KeyEvent.KEYCODE_ESCAPE || !onBackPressedDispatcher.hasEnabledCallbacks()) return super.onKeyUp(keyCode, event)
        onBackPressedDispatcher.onBackPressed()
        return true
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val pairing = ViewModelProvider(this, PairingViewModel.Factory(application as RemozioApplication))[PairingViewModel::class.java]
        requestNavigation = ViewModelProvider(this)[CommandNavigationViewModel::class.java]
        if (!requestNavigation.initialIntentHandled) {
            requestNavigation.initialIntentHandled = true
            CommandNotificationIntents.receive(intent, requestNavigation.navigation)
        }
        setContent { RemozioTheme { RemozioScreen(pairing, this, requestNavigation.navigation) } }
    }
}

@Composable
private fun RemozioScreen(pairing: PairingViewModel, activity: ComponentActivity, navigation: CommandInboxNavigation) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val routing = (LocalContext.current.applicationContext as RemozioApplication).foregroundRouting
    LaunchedEffect(routing, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { routing.runForeground() }
    }
    var destination by rememberSaveable { mutableIntStateOf(0) }
    val route by navigation.state.collectAsStateWithLifecycle()
    val setup by pairing.state.collectAsStateWithLifecycle()
    val pairingOpen = setup.phase != PairingPhase.CLOSED
    LaunchedEffect(route.inboxRequested, pairingOpen) {
        if (route.inboxRequested && !pairingOpen) {
            destination = 0
            navigation.inboxShown()
        }
    }
    LaunchedEffect(route.selected, pairingOpen) {
        val request = route.selected
        if (request != null && !pairingOpen) {
            navigation.dismiss()
            activity.startActivity(CommandNotificationIntents.request(activity, CommandNotificationTarget.from(request)))
        }
    }
    // Back goes to the requests first. A screen inside a tab handles Back before this one.
    BackHandler(enabled = destination != 0) { destination = 0 }
    RemozioNavigation(destination, { destination = it }) {
        when (destination) {
            1 -> MacsScreen(pairing, navigation)
            2 -> AuditScreen()
            3 -> NotificationSettingsScreen()
            else -> CombinedCommandInboxScreen(pairing::open, navigation, pairing::openRecovery, onHistory = { destination = 2 })
        }
    }
    PairingSetupSheet(pairing, activity, onOpenMacs = { pairing.close(); destination = 1 })
}

/** The same adaptive navigation shell is used by the app and its debug display fixtures. */
@Composable
internal fun RemozioNavigation(destination: Int, onDestination: (Int) -> Unit, content: @Composable () -> Unit) {
    val labels = listOf(R.string.nav_requests, R.string.nav_macs, R.string.nav_audit, R.string.nav_settings)
    val icons = listOf(R.drawable.ic_requests, R.drawable.ic_macs, R.drawable.ic_audit, R.drawable.ic_settings)
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val expanded = maxWidth >= 600.dp
        val texts = labels.map { stringResource(it) }
        val weights = navigationItemWeights(texts, maxWidth)
        // The band draws behind the status bar.
        Scaffold(contentWindowInsets = ScaffoldDefaults.contentWindowInsets.exclude(WindowInsets.statusBars), bottomBar = {
            if (!expanded) NavigationBar {
                labels.indices.forEach { index -> NavigationBarItem(
                    selected = destination == index, onClick = { onDestination(index) },
                    icon = { Icon(painterResource(icons[index]), contentDescription = null) },
                    label = { Text(texts[index]) },
                    modifier = Modifier.weight(weights[index]),
                ) }
            }
        }) { insets ->
            Row(Modifier.fillMaxSize().padding(insets)) {
                if (expanded) NavigationRail(Modifier.verticalScroll(rememberScrollState())) {
                    labels.indices.forEach { index -> NavigationRailItem(
                        selected = destination == index, onClick = { onDestination(index) },
                        icon = { Icon(painterResource(icons[index]), contentDescription = null) },
                        label = { Text(stringResource(labels[index])) },
                    ) }
                }
                Box(Modifier.weight(1f)) {
                    content()
                }
            }
        }
    }

}

/** The space Material's NavigationBar leaves between its items. */
private val NavigationBarItemSpacing = 8.dp

/**
 * Material's equal item widths, unless an equal share would break a label inside a word at the current font scale.
 * Then each item is weighted by its label's single-line width, or by its longest word when single lines do not fit.
 * The caller's weight replaces the item's own equal weight. Labels keep their text and the user's font scale.
 */
@Composable
private fun navigationItemWeights(texts: List<String>, width: Dp): List<Float> {
    val measurer = rememberTextMeasurer()
    val style = MaterialTheme.typography.labelMedium
    val density = LocalDensity.current
    return remember(texts, style, density, width) {
        fun measure(text: String) = measurer.measure(text, style, softWrap = false).size.width.toFloat()
        val lines = texts.map(::measure)
        val words = texts.map { text -> text.split(' ').maxOf(::measure) }
        val room = with(density) { (width - NavigationBarItemSpacing * (texts.size - 1)).toPx() }
        when {
            words.all { it <= room / texts.size } -> List(texts.size) { 1f }
            lines.sum() <= room -> lines
            else -> words
        }.map { it.coerceAtLeast(1f) }
    }
}

@Composable
private fun MacsScreen(pairing: PairingViewModel, navigation: CommandInboxNavigation) {
    var selected by remember { mutableStateOf<StoredMac?>(null) }
    selected?.let { mac ->
        BackHandler { selected = null }
        CommandInboxScreen(mac, onBack = { selected = null }, navigation = navigation, onRepair = pairing::openRecovery)
        return
    }
    MacsSurface(pairing::open) {
        val setup by pairing.state.collectAsState()
        androidx.compose.runtime.key(setup.phase == PairingPhase.CLOSED) {
            StoredMacList(onOpen = { selected = it })
        }
        UpdateStatusCard()
        DevelopmentTools()
    }
}

@Composable
internal fun MacsSurface(onPair: () -> Unit, content: @Composable () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(Modifier.widthIn(max = 720.dp).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(stringResource(R.string.your_macs), style = MaterialTheme.typography.headlineLarge,
                modifier = Modifier.semantics { heading() })
            Button(onClick = onPair) { Text(stringResource(R.string.pairing_setup_title)) }
            content()
        }
    }
}
