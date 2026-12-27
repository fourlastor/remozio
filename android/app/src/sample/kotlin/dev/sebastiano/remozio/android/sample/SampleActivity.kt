package dev.sebastiano.remozio.android.sample

import androidx.compose.runtime.CompositionLocalProvider
import dev.sebastiano.remozio.android.ui.LocalMacKinds
import dev.sebastiano.remozio.android.ui.MacKind
import androidx.activity.compose.BackHandler
import android.app.Application
import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.CommandRequestSnapshot
import dev.remozio.protocol.RoutingStatusDestination
import dev.remozio.protocol.RoutingStatusMode
import dev.remozio.protocol.RoutingStatusReason
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioNavigation
import dev.sebastiano.remozio.android.enrollment.*
import dev.sebastiano.remozio.android.requests.*
import dev.sebastiano.remozio.android.routing.MacRoutingAction
import dev.sebastiano.remozio.android.routing.MacRoutingAvailability
import dev.sebastiano.remozio.android.routing.MacRoutingControls
import dev.sebastiano.remozio.android.routing.MacRoutingDisplay
import kotlinx.coroutines.delay
import dev.sebastiano.remozio.android.ui.RemozioTheme
import dev.sebastiano.remozio.android.updates.MacUpdateDisplay
import dev.sebastiano.remozio.android.updates.MacUpdateStatusBody

/** Replaces the app's own class, which starts its services and connections. */
class SampleApplication : Application()

/** Extras: `scenario` (a [SampleSituation] id) and `dark`. Without extras it shows a phone that was never paired. */
class SampleActivity : ComponentActivity() {
    private lateinit var model: SampleModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(null)
        val template = resources.openRawResource(R.raw.sample_command).use { it.readBytes() }
        model = SampleModel(lifecycleScope, template, SampleSituation.named(intent.getStringExtra("scenario")))
        val forcedDark = if (intent.hasExtra("dark")) intent.getBooleanExtra("dark", false) else null
        if (forcedDark == true) enableEdgeToEdge(SystemBarStyle.dark(Color.TRANSPARENT), SystemBarStyle.dark(Color.TRANSPARENT))
        else enableEdgeToEdge()
        setContent { RemozioTheme(darkTheme = forcedDark ?: isSystemInDarkTheme()) {
            SampleScreen(model, intent.getBooleanExtra("controls", true), intent.getIntExtra("tab", 0))
        } }
    }

    override fun onDestroy() {
        model.close()
        super.onDestroy()
    }
}

@Composable
private fun SampleScreen(model: SampleModel, controls: Boolean, tab: Int) {
    var destination by remember(model.navigation) { mutableIntStateOf(tab) }
    // The same rule as in the real app.
    BackHandler(enabled = destination != 0) { destination = 0 }
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        if (controls) SampleControls(model, Modifier.statusBarsPadding().padding(horizontal = 12.dp, vertical = 4.dp))
        Box(Modifier.weight(1f).then(if (controls) Modifier.consumeWindowInsets(WindowInsets.statusBars) else Modifier)) {
            val owners = remember(model.mac, model.silentMac) { listOfNotNull(model.mac?.owner, model.silentMac?.owner) }
            val state = remember(owners) { ForegroundCommandState.Ready(owners) }
            var waiting by remember { mutableIntStateOf(0) }
            WaitingCount(state, emptySet()) { waiting = it }
            // The sample's silent Macs count as failed at once, like on its Macs page.
            var troubled by remember { mutableIntStateOf(0) }
            TroubledCount(state, owners.associate { it.recordID to 0L }, emptySet()) { troubled = it }
            // Invented models: the first Mac is a Mac Studio, the other a laptop.
            CompositionLocalProvider(LocalMacKinds provides { if (it == model.silentMac?.owner?.recordID) MacKind.LAPTOP else MacKind.STUDIO }) { RemozioNavigation(destination, { destination = it }, waiting, troubled) {
                when (destination) {
                    1 -> SampleMacs(model)
                    2 -> SampleHistory(unreachable = when (model.situation) {
                        SampleSituation.OFFLINE -> SampleMac.NAME
                        SampleSituation.MIXED, SampleSituation.MIXED_WAITING -> "MacBook Pro"
                        else -> null
                    })
                    3 -> SampleSettings(alertsOff = model.situation == SampleSituation.OFFLINE)
                    else -> SampleInbox(model, state)
                }
            } }
        }
    }
    SamplePairing(model) { model.closePairing(); destination = 1 }
    SampleApproval(model)
    model.prompt?.let { SampleSystemDialog(it, model::answerPrompt) }
}

@Composable
private fun SampleInbox(model: SampleModel, state: ForegroundCommandState.Ready) {
    // The real app also stays silent about a new attempt, until it gives up again.
    var attempt by remember(model.mac) { mutableIntStateOf(0) }
    var gaveUp by remember(model.mac) { mutableStateOf(false) }
    LaunchedEffect(model.mac, attempt) { gaveUp = false; delay(2_000); gaveUp = true }
    CombinedCommandInboxSurface(state, model::openPairing, model::reconnect, model.navigation,
        unfinished = model.macs.firstOrNull { it.setupIncomplete }, onCheck = { model.checkPairingAgain() },
        onReconnect = { attempt++; model.reconnect() }, onRepair = { model.openPairing() },
        manualRetry = if (gaveUp) state.owners.associate { it.recordID to System.currentTimeMillis() } else emptyMap(),
        routing = { id -> sampleRouting(model, id.copyBytes()[0] - 1) })
}

@Composable
private fun SampleMacs(model: SampleModel) = StoredMacSurface(MacInventoryState.Ready(model.macs), onChanged = {}, onPair = model::openPairing, onRemove = { model.remove() },
    status = { mac -> sampleStatus(model, mac) },
    routing = { mac -> MacRoutingControls(sampleRouting(model, mac.recordID.copyBytes()[0] - 1)) }, update = {
        MacUpdateStatusBody(MacUpdateDisplay(null, null, null, null, emptyList(), null, tooLate = false, canInstall = false, canDefer = false, canCancelDrain = false),
            working = false, incomplete = false, onSchedule = {})
    }, onCheck = { model.checkPairingAgain() })

/** A Mac that has no sample connection stays out of reach. */
@Composable
private fun sampleStatus(model: SampleModel, mac: StoredMac): MacStatus {
    val owner = listOfNotNull(model.mac?.owner, model.silentMac?.owner).find { it.recordID == mac.recordID }
    val link = if (owner == null) MacLink.UNREACHABLE else macLink(owner, offerRetry = true)
    return MacStatus(link, macRepair(link, owner?.connection, model::reconnect, { model.reconnect() }, { model.openPairing() }, System.currentTimeMillis()))
}

private fun sampleRouting(model: SampleModel, index: Int): MacRoutingDisplay {
    val offline = model.situation == SampleSituation.OFFLINE || model.situation == SampleSituation.REPLACED || index > 0
    return if (offline) MacRoutingDisplay(MacRoutingAvailability.OFFLINE, null, RoutingStatusMode.AUTOMATIC, null, null, false, 240_000, MacRoutingAction.IDLE, false)
    else MacRoutingDisplay(MacRoutingAvailability.ONLINE, RoutingStatusMode.AUTOMATIC, null, RoutingStatusDestination.PHONES, RoutingStatusReason.IDLE,
        false, 3000, MacRoutingAction.IDLE, true)
}

@Composable
private fun SamplePairing(model: SampleModel, onOpenMacs: () -> Unit) {
    if (model.pairing.phase == PairingPhase.CLOSED) return
    val situation = model.situation
    val standIns = remember(model, situation) {
        PairingStandIns(
            biometrics = if (situation == SampleSituation.FAIL_FINGERPRINT) PairingBiometricReadiness.NOT_ENROLLED else PairingBiometricReadiness.READY,
            scan = { result ->
                model.ask(SampleSystemPrompt.CAMERA) { found ->
                    result(SampleModel.INVITATION.takeIf { found && situation != SampleSituation.FAIL_CAMERA })
                }
            },
            requestLocalNetwork = { result ->
                model.ask(SampleSystemPrompt.LOCAL_NETWORK) { result(it && situation != SampleSituation.FAIL_NETWORK) }
            },
            note = { SamplePairingMac(model) },
        )
    }
    PairingSetupSurface(model.pairing, onConnect = { model.connect() }, onCompare = model::codesMatch, onExpire = model::expirePairing,
        onClose = model::closePairing, preview = true, onConnectV2 = { false }, standIns = standIns, onOpenMacs = onOpenMacs,
        onStartAgain = model::startPairingAgain, onCheckAgain = { model.checkPairingAgain() })
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SampleApproval(model: SampleModel) {
    val route by model.navigation.state.collectAsStateWithLifecycle()
    val request = route.selected ?: return
    val snapshot = rememberSnapshot(request.session)
    var shown by remember(request) { mutableStateOf(false) }
    val height = with(LocalDensity.current) { LocalWindowInfo.current.containerSize.height.toDp() } * .9f
    // The real window blocks screenshots. This one shows only invented commands, so it does not.
    ModalBottomSheet(onDismissRequest = model::closeRequest, dragHandle = null,
        properties = ModalBottomSheetProperties(isAppearanceLightStatusBars = false,
            isAppearanceLightNavigationBars = !dev.sebastiano.remozio.android.ui.LocalBandColors.current.dark), sheetState = rememberBottomSheetState(
        initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))) {
        dev.sebastiano.remozio.android.ui.EscapeCloses(onClose = model::closeRequest)
        Column(Modifier.fillMaxWidth().heightIn(max = height).padding(bottom = 14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            val status = snapshot?.status
            val capture = snapshot?.capture
            // The same rule as the real sheet: the command stays until the Mac answers, and a finished request shows its result.
            val outcome = model.outcome ?: status?.let {
                approvalResult(it, request.connection.record.enrollment.phoneID.copyBytes())
            }?.takeUnless { it == ApprovalResult.PENDING }
            if (outcome != null || status == null || capture == null) ApprovalMargins(Modifier.padding(top = 18.dp)) {
                ApprovalMacName(SampleMac.NAME)
                if (outcome != null) ApprovalOutcome(outcome, model::closeRequest) else ApprovalLoadingContent()
            } else {
                val command = remember(request) { ApprovalCommandText(capture.executable.path, capture.arguments) }
                ApprovalReview(capture, status, SampleMac.NAME, command, "", shown, { shown = true }) { body ->
                    body {
                        if (model.sending) Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            LinearProgressIndicator(Modifier.fillMaxWidth())
                            ApprovalAnnouncement(model.sendingText)
                        } else ApprovalDecisionButtons(showDeny = true, denyEnabled = true,
                            approveLabel = R.string.command_action_approve, approveReady = true,
                            onDeny = model::deny, onApprove = model::approve, approveNeedsReading = !shown)
                    }
                }
            }
        }
    }
}

@Composable
private fun rememberSnapshot(session: CommandRequestSession): CommandRequestSnapshot? {
    val snapshot by produceState<CommandRequestSnapshot?>(null, session) {
        while (true) { value = session.snapshot(RequestElapsedClock::now); delay(500) }
    }
    return snapshot
}

@Composable
private fun SampleStrip(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(modifier.fillMaxWidth(), shape = CutCornerShape(0.dp), color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 4.dp)) {
            Text("SAMPLE CONTROLS · NOT PART OF REMOZIO", style = MaterialTheme.typography.labelSmall)
            content()
        }
    }
}

/** Chooses the situation, and does what a person does on the Mac after pairing. */
@Composable
private fun SampleControls(model: SampleModel, modifier: Modifier) {
    var choosing by remember { mutableStateOf(false) }
    SampleStrip(modifier) {
        Box {
            TextButton(onClick = { choosing = true }) { Text("Situation: ${model.situation.label}") }
            DropdownMenu(choosing, onDismissRequest = { choosing = false }) {
                SampleSituation.entries.forEach { situation ->
                    DropdownMenuItem(text = { Text(situation.label) }, onClick = { choosing = false; model.start(situation) })
                }
            }
        }
        if (model.mac != null && model.situation != SampleSituation.OFFLINE && model.situation != SampleSituation.REPLACED) {
            TextButton(onClick = model::runOwnCommand) { Text("On your Mac: run “remozio sudo install …”") }
        }
    }
}

/** What the Mac shows during pairing, and the action that it waits for. */
@Composable
private fun SamplePairingMac(model: SampleModel) {
    when (model.pairing.phase) {
        PairingPhase.INPUT -> SampleStrip { Text("Your Mac shows a QR code.") }
        PairingPhase.CONNECTING -> SampleStrip {
            Text("Your Mac lists this phone as “Pixel ${SampleModel.PHONE_SUFFIX}”.")
            TextButton(onClick = model::selectedOnMac) { Text("On your Mac: choose this phone") }
        }
        PairingPhase.COMPARING -> SampleStrip { Text("Your Mac shows ${SampleModel.MAC_CODE} and asks for the last five characters.") }
        PairingPhase.SUBMITTING -> SampleStrip {
            Text("Your Mac shows ${SampleModel.MAC_CODE} and asks for the last five characters.")
            TextButton(onClick = model::typedOnMac) { Text("On your Mac: type ${SampleModel.TYPED_CODE} and confirm") }
        }
        PairingPhase.COMPLETE -> SampleStrip { Text("Your Mac says that the phone is paired.") }
        else -> Unit
    }
}

@Composable
private fun SampleSystemDialog(prompt: SampleSystemPrompt, onAnswer: (Boolean) -> Unit) {
    val (title, yes, no) = when (prompt) {
        SampleSystemPrompt.CAMERA -> Triple("The camera opens here", "Point it at the code on the Mac", "Close the camera")
        SampleSystemPrompt.LOCAL_NETWORK -> Triple("Allow Remozio to find devices on your local network?", "Allow", "Don’t allow")
        SampleSystemPrompt.FINGERPRINT -> Triple("Android asks for your fingerprint here", "Touch the sensor", "Cancel")
    }
    AlertDialog(onDismissRequest = { onAnswer(false) }, title = { Text(title) },
        text = { Text("Sample of a system screen. Not part of Remozio.") },
        confirmButton = { TextButton(onClick = { onAnswer(true) }) { Text(yes) } },
        dismissButton = { TextButton(onClick = { onAnswer(false) }) { Text(no) } })
}
