package dev.sebastiano.remozio.android

import dev.sebastiano.remozio.android.requests.LocalMacProblems
import androidx.compose.runtime.CompositionLocalProvider
import dev.sebastiano.remozio.android.routing.MacModels
import dev.sebastiano.remozio.android.ui.LocalMacKinds
import dev.sebastiano.remozio.android.ui.macKind
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.consumeWindowInsets
import android.os.Bundle
import android.view.KeyEvent
import android.content.Intent
import dev.sebastiano.remozio.android.requests.*
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.LaunchedEffect
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.ViewModelProvider
import dev.sebastiano.remozio.android.enrollment.PairingViewModel
import dev.sebastiano.remozio.android.enrollment.rememberPairingCheck
import dev.sebastiano.remozio.android.enrollment.PairingSetupSheet
import dev.sebastiano.remozio.android.enrollment.PairingPhase
import dev.sebastiano.remozio.android.audit.AuditScreen
import dev.sebastiano.remozio.android.enrollment.StoredMacList
import androidx.activity.compose.BackHandler
import androidx.compose.runtime.remember
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.sebastiano.remozio.android.ui.RemozioTheme
import dev.sebastiano.remozio.android.ui.focusRing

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
    // An update check follows its own interval, whichever tab is open.
    val updates = (LocalContext.current.applicationContext as RemozioApplication).updates
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { updates.onForeground() }
    LaunchedEffect(routing, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { routing.runForeground() }
    }
    var destination by rememberSaveable { mutableIntStateOf(0) }
    val route by navigation.state.collectAsStateWithLifecycle()
    val setup by pairing.state.collectAsStateWithLifecycle()
    val hidden by pairing.hidden.collectAsStateWithLifecycle()
    val pairingOpen = setup.phase != PairingPhase.CLOSED && !hidden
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
    val app = LocalContext.current.applicationContext as RemozioApplication
    val commands by app.foregroundCommands.state.collectAsStateWithLifecycle()
    val denying by app.denials.pending.collectAsStateWithLifecycle()
    var waiting by remember { mutableIntStateOf(0) }
    WaitingCount(commands, denying) { waiting = it }
    val manualRetry by app.foregroundCommands.manualRetry.collectAsStateWithLifecycle()
    val reached by app.foregroundCommands.reached.collectAsStateWithLifecycle()
    var troubled by remember { mutableIntStateOf(0) }
    TroubledCount(commands, manualRetry, reached) { troubled = it }
    val models by app.macModels.state.collectAsStateWithLifecycle()
    val problems by app.relayRoutes.problems.collectAsStateWithLifecycle()
    CompositionLocalProvider(LocalMacKinds provides { macKind(models[MacModels.key(it)]) }, LocalMacProblems provides problems) { RemozioNavigation(destination, { destination = it }, waiting, troubled) {
        when (destination) {
            1 -> MacsScreen(pairing)
            2 -> AuditScreen()
            3 -> SettingsScreen()
            else -> CombinedCommandInboxScreen(pairing::open, navigation, pairing::openRecovery,
                onCheck = rememberPairingCheck(pairing::checkAgain), pairingOpen = pairingOpen, pairLabel = pairLabel(hidden))
        }
    } }
    PairingSetupSheet(pairing, activity, onOpenMacs = { pairing.close(); destination = 1 }, onHide = pairing::hide)
}

private fun pairLabel(hidden: Boolean) = if (hidden) R.string.pairing_continue else R.string.pairing_setup_title

/** The same adaptive navigation shell is used by the app and its debug display fixtures. [waiting]: requests that need an answer. [troubled]: Macs with a real problem. */
@Composable
internal fun RemozioNavigation(destination: Int, onDestination: (Int) -> Unit, waiting: Int = 0, troubled: Int = 0, content: @Composable () -> Unit) {
    val labels = listOf(R.string.nav_requests, R.string.nav_macs, R.string.nav_audit, R.string.nav_settings)
    val icons = listOf(R.drawable.ic_requests, R.drawable.ic_macs, R.drawable.ic_audit, R.drawable.ic_settings)
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val expanded = maxWidth >= 600.dp
        val texts = labels.map { stringResource(it) }
        val weights = navigationItemWeights(texts, maxWidth)
        val waits = if (waiting > 0) pluralStringResource(R.plurals.commands_waiting, waiting, waiting) else null
        val attention = if (troubled > 0) pluralStringResource(R.plurals.macs_attention, troubled, troubled) else null
        // Material hides the semantics of an icon that has a label, so the item itself says the count.
        fun Modifier.count(index: Int): Modifier {
            val state = when (index) { 0 -> waits; 1 -> attention; else -> null } ?: return this
            return semantics { stateDescription = state }
        }
        val icon: @Composable (Int) -> Unit = { index ->
            BadgedBox(badge = {
                if (index == 0 && waiting > 0) Badge(containerColor = MaterialTheme.colorScheme.tertiary, contentColor = MaterialTheme.colorScheme.onTertiary) { Text("$waiting") }
                // A dot is enough. The Macs page names the Mac.
                if (index == 1 && troubled > 0) Badge()
            }) { Icon(painterResource(icons[index]), contentDescription = null) }
        }
        // The top app bar of each page draws behind the status bar.
        Scaffold(contentWindowInsets = ScaffoldDefaults.contentWindowInsets.exclude(WindowInsets.statusBars), bottomBar = {
            if (!expanded) NavigationBar {
                labels.indices.forEach { index -> NavigationBarItem(
                    selected = destination == index, onClick = { onDestination(index) },
                    icon = { icon(index) },
                    label = { Text(texts[index]) },
                    modifier = Modifier.weight(weights[index]).focusRing(gap = (-4).dp).count(index),
                ) }
            }
        }) { insets ->
            // The rail reaches the edges of the screen, so it takes care of its own insets.
            val system = ScaffoldDefaults.contentWindowInsets
            Row(if (expanded) Modifier.fillMaxSize() else Modifier.fillMaxSize().padding(insets).consumeWindowInsets(insets)) {
                if (expanded) NavigationRail(Modifier.fillMaxHeight().background(MaterialTheme.colorScheme.surfaceContainer).verticalScroll(rememberScrollState()),
                    containerColor = MaterialTheme.colorScheme.surfaceContainer,
                    windowInsets = system.only(WindowInsetsSides.Start + WindowInsetsSides.Vertical)) {
                    labels.indices.forEach { index -> NavigationRailItem(
                        selected = destination == index, onClick = { onDestination(index) },
                        icon = { icon(index) },
                        label = { Text(stringResource(labels[index])) },
                        modifier = Modifier.focusRing(gap = (-4).dp).count(index),
                    ) }
                }
                Box(if (expanded) Modifier.weight(1f).consumeWindowInsets(system.only(WindowInsetsSides.Start))
                    .windowInsetsPadding(system.only(WindowInsetsSides.End + WindowInsetsSides.Bottom)) else Modifier.weight(1f)) {
                    content()
                    // On Requests the card announces it.
                    if (destination != 0) Spacer(Modifier.size(1.dp).semantics {
                        liveRegion = LiveRegionMode.Polite
                        contentDescription = waits.orEmpty()
                    })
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
            // The free space is shared equally, so no label touches the edge.
            lines.sum() <= room -> lines.map { it + (room - lines.sum()) / lines.size }
            else -> words
        }.map { it.coerceAtLeast(1f) }
    }
}

@Composable
private fun MacsScreen(pairing: PairingViewModel) {
    val setup by pairing.state.collectAsState()
    val hidden by pairing.hidden.collectAsState()
    StoredMacList(onPair = pairing::open, onRepair = pairing::openRecovery, onCheck = rememberPairingCheck(pairing::checkAgain), revision = setup.phase == PairingPhase.CLOSED,
        pairLabel = pairLabel(hidden), checking = setup.phase == PairingPhase.CHECKING)
}
