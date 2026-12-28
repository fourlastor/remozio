package dev.sebastiano.remozio.android.enrollment

import dev.sebastiano.remozio.android.ui.sheetMargins
import dev.sebastiano.remozio.android.ui.Sheet
import dev.sebastiano.remozio.android.ui.alignLabelToStart
import android.Manifest
import android.os.SystemClock
import android.content.pm.PackageManager
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.compose.currentStateAsState
import java.util.concurrent.atomic.AtomicBoolean
import com.google.mlkit.common.MlKitException
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.PairingInvitation
import dev.remozio.protocol.PairingInvitationV2
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.biometrics.AndroidPairingBiometrics
import dev.sebastiano.remozio.android.biometrics.PairingBiometricPrompt
import dev.sebastiano.remozio.android.biometrics.PairingBiometricResult
import kotlinx.coroutines.delay
import dev.sebastiano.remozio.android.requests.spokenDuration
import dev.sebastiano.remozio.android.ui.Answer
import dev.sebastiano.remozio.android.ui.Answers
import dev.sebastiano.remozio.android.ui.MacDrawing
import dev.sebastiano.remozio.android.ui.MacScreen
import dev.sebastiano.remozio.android.ui.Rule
import dev.sebastiano.remozio.android.ui.Side
import dev.sebastiano.remozio.android.ui.bleed
import dev.sebastiano.remozio.android.ui.commandStyle
import dev.sebastiano.remozio.android.ui.Button
import dev.sebastiano.remozio.android.ui.OutlinedButton
import dev.sebastiano.remozio.android.ui.TextButton

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun PairingSetupSheet(model: PairingViewModel, activity: ComponentActivity, testV2: Boolean = false,
    onOpenMacs: (() -> Unit)? = null, onHide: (() -> Unit)? = null) {
    val state by model.state.collectAsState()
    val hidden by model.hidden.collectAsState()
    if (state.phase == PairingPhase.CLOSED || hidden) return
    val lifecycle = activity.lifecycle
    DisposableEffect(lifecycle, model) {
        val observer = object : DefaultLifecycleObserver {
            override fun onResume(owner: LifecycleOwner) = model.foreground(true)
            override fun onPause(owner: LifecycleOwner) = model.foreground(false)
        }
        lifecycle.addObserver(observer)
        model.foreground(lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED))
        onDispose { lifecycle.removeObserver(observer); model.foreground(false) }
    }
    PairingSetupSurface(state, model::connect, model::confirmComparison, model::expire, model::close,
        inspectRePair = model::inspectRePair, onConnectV2 = { model.connectV2(it, offerDecisionProof = !testV2) },
        inspectRePairV2 = model::inspectRePairV2, legacyInputEnabled = !testV2,
        biometrics = PairingBiometricHost(activity, model::biometricResult),
        isAlreadyPaired = model::isAlreadyPaired, onOpenMacs = onOpenMacs, onStartAgain = model::startAgain,
        onCheckAgain = rememberPairingCheck(model::checkAgain), onHide = onHide)
}

/** The check looks for the Mac on the local network first. Without the permission it can still use another way. */
@Composable
internal fun rememberPairingCheck(check: (CborValue.Bytes) -> Unit): (CborValue.Bytes) -> Unit {
    val context = LocalContext.current
    var asked by remember { mutableStateOf<CborValue.Bytes?>(null) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { _ ->
        asked?.let(check)
        asked = null
    }
    return { recordID ->
        if (context.checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED) check(recordID)
        else { asked = recordID; permission.launch(Manifest.permission.ACCESS_LOCAL_NETWORK) }
    }
}

internal class PairingBiometricHost(
    val activity: ComponentActivity,
    val onResult: (AndroidPairingBiometrics, PairingBiometricResult) -> Unit,
)

/** Invented answers from the system, for a [PairingSetupSurface] that is a preview. The app never passes one. */
internal class PairingStandIns(
    val biometrics: PairingBiometricReadiness = PairingBiometricReadiness.READY,
    val scan: (onResult: (String?) -> Unit) -> Unit,
    val requestLocalNetwork: (onResult: (Boolean) -> Unit) -> Unit,
    val note: @Composable () -> Unit = {},
)

/** The retained setup host owns the attempt. The active comparison window owns its prompt. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun PairingSetupSurface(state: PairingScreenState, onConnect: (String) -> Boolean, onCompare: () -> Unit,
    onExpire: () -> Unit, onClose: () -> Unit, preview: Boolean = false,
    inspectRePair: (suspend (String) -> RePairAvailability)? = null,
    onConnectV2: ((PairingInvitationV2) -> Boolean)? = null,
    inspectRePairV2: (suspend (PairingInvitationV2) -> RePairAvailability)? = null,
    legacyInputEnabled: Boolean = true,
    biometrics: PairingBiometricHost? = null,
    standIns: PairingStandIns? = null,
    isAlreadyPaired: (suspend (PairingInvitation) -> Boolean)? = null,
    onOpenMacs: (() -> Unit)? = null,
    onStartAgain: (() -> Unit)? = null,
    onCheckAgain: ((CborValue.Bytes) -> Unit)? = null,
    onHide: (() -> Unit)? = null,
) {
    require(standIns == null || preview) { "Only a preview can use stand-ins" }
    var seconds by remember(state.transcript) { mutableLongStateOf(0) }
    val expire by rememberUpdatedState(onExpire)
    LaunchedEffect(state.expiresElapsedMillis, state.phase) {
        val deadline = state.expiresElapsedMillis ?: return@LaunchedEffect
        while (true) {
            val remaining = (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0)
            seconds = (remaining + 999) / 1000
            if (seconds == 0L) { expire(); break }
            delay(1000)
        }
    }
    val onDismiss = onHide.takeIf { state.phase.canWaitHidden } ?: onClose
    // The cleanup keeps the window that it started in, so the sheet does not go away and come back.
    val protectedBefore = remember { booleanArrayOf(false) }
    val needsProtection = if (state.phase == PairingPhase.CLOSING) protectedBefore[0] else requiresPairingWindowProtection(state.phase, preview)
    SideEffect { protectedBefore[0] = needsProtection }
    val capturePolicy = if (needsProtection) SecureFlagPolicy.SecureOn else SecureFlagPolicy.Inherit
    val timedContent: @Composable (Modifier, Boolean) -> Unit = { modifier, wide ->
        PairingComparisonWindow(needsProtection) { protection ->
            val hasCode = !state.comparisonCode.isNullOrEmpty()
            when (protection?.state) {
                PairingWindowProtection.State.CHECKING -> Unit
                PairingWindowProtection.State.UNAVAILABLE -> {
                    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                        Text(stringResource(R.string.pairing_setup_protection_unavailable))
                        TextButton(onClick = onClose) { Text(stringResource(R.string.pairing_biometric_cancel)) }
                    }
                    val signer = state.signer
                    if (state.phase == PairingPhase.BIOMETRIC && signer != null && biometrics != null) {
                        LaunchedEffect(protection, signer) { biometrics.onResult(signer, PairingBiometricResult.Unavailable) }
                    }
                }
                PairingWindowProtection.State.READY, null -> {
                    val canMatch = hasCode && (preview || protection?.canMatch(state.phase, hasCode) == true)
                    PairingSetupContent(state, onConnect, onCompare = {
                        if (preview || protection?.canMatch(state.phase, hasCode) == true) onCompare()
                    }, canMatch = canMatch, seconds = seconds, onClose = onClose, preview = preview, modifier = modifier, wide = wide,
                        inspectRePair = inspectRePair, onConnectV2 = onConnectV2, inspectRePairV2 = inspectRePairV2,
                        legacyInputEnabled = legacyInputEnabled, standIns = standIns, isAlreadyPaired = isAlreadyPaired, onOpenMacs = onOpenMacs,
                        onStartAgain = onStartAgain, onCheckAgain = onCheckAgain)
                    if (protection != null && biometrics != null && state.phase == PairingPhase.BIOMETRIC) {
                        PairingBiometricEffect(state, protection, biometrics)
                    }
                }
            }
        }
    }
    // Keep capture protection on the old window until Compose removes it and its content.
    key(needsProtection) {
        // A cleanup that fails has a message, also after a swipe. A button leaves the sheet in place until the cleanup ends.
        Sheet(onDismiss, capturePolicy, held = state.phase.keepsSheetOpen, returns = state.phase != PairingPhase.CLOSING) { wide -> timedContent(Modifier.sheetMargins(), wide) }
    }
}

@Composable
private fun PairingComparisonWindow(required: Boolean, content: @Composable (PairingWindowProtection?) -> Unit) {
    if (!required) {
        content(null)
        return
    }
    val window = generateSequence(LocalView.current.parent) { it.parent }
        .filterIsInstance<DialogWindowProvider>().firstOrNull()?.window
    key(window) {
        val protection = remember { PairingWindowProtection() }
        DisposableEffect(protection) {
            val secure = window != null && (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
            protection.protect(secure) { checkNotNull(window).setHideOverlayWindows(true) }
            onDispose { protection.revoke() }
        }
        content(protection)
    }
}

@Composable
private fun PairingBiometricEffect(state: PairingScreenState, protection: PairingWindowProtection, host: PairingBiometricHost) {
    val signer = state.signer ?: return
    val onResult by rememberUpdatedState(host.onResult)
    val hasCode = !state.comparisonCode.isNullOrEmpty()
    DisposableEffect(protection, host.activity, signer, hasCode) {
        val prompt = protection.startBiometrics(state.phase, hasCode, signer) { current ->
            PairingBiometricPrompt(host.activity, current).apply {
                authenticate { result ->
                    val checked = if (result is PairingBiometricResult.Signed && protection.state != PairingWindowProtection.State.READY) {
                        PairingBiometricResult.Unavailable
                    } else result
                    onResult(current, checked)
                }
            }
        }
        onDispose { prompt?.close() }
    }
}

@Composable
private fun PairingSetupContent(state: PairingScreenState, onConnect: (String) -> Boolean, onCompare: () -> Unit,
    canMatch: Boolean, seconds: Long, onClose: () -> Unit, preview: Boolean, modifier: Modifier,
    inspectRePair: (suspend (String) -> RePairAvailability)?,
    onConnectV2: ((PairingInvitationV2) -> Boolean)?,
    inspectRePairV2: (suspend (PairingInvitationV2) -> RePairAvailability)?,
    legacyInputEnabled: Boolean,
    wide: Boolean,
    standIns: PairingStandIns?,
    isAlreadyPaired: (suspend (PairingInvitation) -> Boolean)?,
    onOpenMacs: (() -> Unit)?,
    onStartAgain: (() -> Unit)?,
    onCheckAgain: ((CborValue.Bytes) -> Unit)?,
) {
    val context = LocalContext.current
    var invitation by remember { mutableStateOf("") }
    var invitationV2 by remember { mutableStateOf<PairingInvitationV2?>(null) }
    LaunchedEffect(invitationV2) {
        val parsed = invitationV2 ?: return@LaunchedEffect
        delay(parsed.lifetimeMilliseconds.toLong())
        if (invitationV2 === parsed) invitationV2 = null
    }
    val input = invitation.trim()
    val isV1RePair = input.startsWith("remozio-repair:")
    val isV2RePair = invitationV2?.replacement != null
    val usesV2 = invitationV2 != null && onConnectV2 != null
    val rePairInput = if (usesV2) isV2RePair else isV1RePair
    var v1Availability by remember(input) { mutableStateOf<RePairAvailability?>(null) }
    var v2Availability by remember(invitationV2) { mutableStateOf<RePairAvailability?>(null) }
    val availability = if (usesV2) v2Availability else v1Availability
    // Only an ordinary invitation. The checks above cover the invitations that replace a pairing.
    val ordinary = remember(input, invitationV2, usesV2, rePairInput) {
        if (rePairInput) null else if (usesV2) invitationV2?.invitation else runCatching { PairingInvitation.importText(input) }.getOrNull()
    }
    /** Null while the phone still checks. */
    var alreadyPaired by remember(ordinary) { mutableStateOf<Boolean?>(null) }
    LaunchedEffect(ordinary, state.phase, preview, isAlreadyPaired) {
        if (ordinary != null && state.phase == PairingPhase.INPUT && !preview && isAlreadyPaired != null) {
            alreadyPaired = isAlreadyPaired(ordinary)
        }
    }
    val pairingChecked = ordinary == null || isAlreadyPaired == null || alreadyPaired == false
    val hasInvitation = usesV2 || (legacyInputEnabled && input.isNotBlank())
    val recovery = state.recoveryRecordID != null
    val lifecycleOwner = androidx.lifecycle.compose.LocalLifecycleOwner.current
    var biometric by remember(standIns) { mutableStateOf(standIns?.biometrics ?: context.pairingBiometricReadiness()) }
    DisposableEffect(lifecycleOwner, standIns) {
        val observer = object : DefaultLifecycleObserver {
            override fun onResume(owner: LifecycleOwner) { biometric = standIns?.biometrics ?: context.pairingBiometricReadiness() }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    val canConnect = hasInvitation && (!recovery || rePairInput) &&
        (!rePairInput || availability == RePairAvailability.ELIGIBLE) && pairingChecked &&
        biometric != PairingBiometricReadiness.NOT_ENROLLED

    fun connect() {
        if (!canConnect) return
        val parsed = invitationV2
        if (parsed != null && onConnectV2 != null) {
            if (onConnectV2(parsed)) invitationV2 = null
        } else if (legacyInputEnabled && onConnect(invitation)) {
            invitation = ""
        }
    }
    LaunchedEffect(input, state.phase, preview, inspectRePair) {
        if (isV1RePair && state.phase == PairingPhase.INPUT && !preview && inspectRePair != null) {
            delay(250)
            v1Availability = inspectRePair(input)
        }
    }
    LaunchedEffect(invitationV2, state.phase, preview, inspectRePairV2) {
        val parsed = invitationV2 ?: return@LaunchedEffect
        if (parsed.replacement != null && state.phase == PairingPhase.INPUT && !preview && inspectRePairV2 != null) {
            v2Availability = inspectRePairV2(parsed)
        }
    }
    var denied by remember { mutableStateOf(false) }
    /** The invitation came from the scanner, and the phone did not act on it yet. */
    var scanned by remember { mutableStateOf(false) }
    var scannerBusy by remember { mutableStateOf(false) }
    var scannerFailed by remember { mutableStateOf(false) }
    var wrongInvitationVersion by remember { mutableStateOf(false) }
    var unreadable by remember { mutableStateOf(false) }
    var pasting by rememberSaveable { mutableStateOf(false) }
    val scannerLive = remember { AtomicBoolean(true) }
    DisposableEffect(Unit) { onDispose { scannerLive.set(false) } }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        denied = !granted
        if (granted && canConnect) connect()
    }
    fun requestConnection() {
        if (standIns != null) standIns.requestLocalNetwork { granted -> denied = !granted; if (granted) connect() }
        else if (context.checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED) connect()
        else permission.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
    }
    val lifecycleState by lifecycleOwner.lifecycle.currentStateAsState()
    // The scanner covers this window. Its return also reads the biometric enrollment again.
    val checking = !lifecycleState.isAtLeast(Lifecycle.State.RESUMED) ||
        (if (rePairInput) availability == null else ordinary != null && isAlreadyPaired != null && alreadyPaired == null)
    val scanStep = scannedCodeStep(checking, canConnect && (!preview || standIns != null) && state.phase == PairingPhase.INPUT)
    LaunchedEffect(scanned, scanStep) {
        if (!scanned || scanStep == ScannedCodeStep.WAIT) return@LaunchedEffect
        scanned = false
        if (scanStep == ScannedCodeStep.CONNECT) requestConnection()
    }
    LaunchedEffect(lifecycleState, denied) {
        // The user can come back from the settings with the access allowed. The invitation then connects without another press.
        if (denied && standIns == null && lifecycleState.isAtLeast(Lifecycle.State.RESUMED) &&
            context.checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED) {
            denied = false
            scanned = hasInvitation
        }
    }
    Column(modifier.fillMaxWidth().verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        if (preview && standIns == null) Text(stringResource(R.string.pairing_setup_preview), color = MaterialTheme.colorScheme.error)
        // The readiness is read again on every resume, so the guidance changes once the user enrolls a biometric.
        val needsBiometric = state.biometricNotEnrolled && biometric == PairingBiometricReadiness.NOT_ENROLLED
        val status = when (state.phase) {
            // The hints for these states have their own text.
            PairingPhase.INPUT -> (if (recovery) R.string.pairing_certificate_recovery_intro else R.string.pairing_setup_intro)
                .takeUnless { denied || biometric == PairingBiometricReadiness.NOT_ENROLLED }
            PairingPhase.ALREADY_PAIRED -> null
            else -> if (needsBiometric) null else if (state.biometricNotEnrolled) R.string.pairing_setup_biometric_ready else pairingStatus(state)
        }
        PairingHeader(stringResource(pairingTitle(state)), status?.let { stringResource(it) }, pairingScreen(state.phase),
            busy = state.phase in setOf(PairingPhase.CONNECTING, PairingPhase.PREPARING, PairingPhase.BIOMETRIC, PairingPhase.SUBMITTING, PairingPhase.CHECKING, PairingPhase.CLOSING))
        if (state.phase == PairingPhase.INPUT && biometric == PairingBiometricReadiness.NOT_ENROLLED) {
            BiometricEnrollmentHint()
        } else if (state.phase == PairingPhase.INPUT && denied) {
            NetworkAccessHint()
        } else if (state.phase == PairingPhase.INPUT) {
            val scan = {
                scannerBusy = true; scannerFailed = false; scanned = false; wrongInvitationVersion = false
                if (standIns != null) standIns.scan { text ->
                    scannerBusy = false
                    invitation = text.orEmpty()
                    scannerFailed = text == null
                    scanned = text != null
                } else try {
                    val options = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).enableAutoZoom().build()
                    GmsBarcodeScanning.getClient(context, options).startScan()
                        .addOnSuccessListener { barcode ->
                            if (scannerLive.get()) {
                                val text = barcode.rawValue
                                invitation = ""
                                invitationV2 = null
                                if (text?.trimStart()?.startsWith("remozio-pairing:v2:") == true) {
                                    if (onConnectV2 == null) wrongInvitationVersion = true
                                    else {
                                        invitationV2 = runCatching { PairingInvitationV2.importText(text.trim()) }.getOrNull()
                                        scannerFailed = invitationV2 == null
                                    }
                                } else if (legacyInputEnabled && text != null && isLegacyPairingInvitation(text.trim())) {
                                    invitation = text.trim()
                                } else scannerFailed = true
                                scanned = invitationV2 != null || invitation.isNotEmpty()
                            }
                        }
                        .addOnFailureListener { failure ->
                            if (scannerLive.get()) scannerFailed = !isCancelledScan((failure as? MlKitException)?.errorCode)
                        }
                        .addOnCompleteListener { if (scannerLive.get()) scannerBusy = false }
                } catch (_: RuntimeException) { scannerBusy = false; scannerFailed = true }
            }
            // One filled button at a time. Connect takes that place when there is an invitation.
            val showsInput = pasting || hasInvitation || invitation.isNotEmpty() || wrongInvitationVersion
            // A scanned invitation has nothing to type or to read.
            val showsEditor = pasting || wrongInvitationVersion
            val canScan = (!preview || standIns != null) && !scannerBusy
            if (showsInput) OutlinedButton(onClick = { scan() }, enabled = canScan, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.pairing_setup_scan)) }
            else Button(onClick = { scan() }, enabled = canScan, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.pairing_setup_scan)) }
            if (scannerBusy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (scannerFailed) Text(stringResource(R.string.pairing_setup_scan_failed), color = MaterialTheme.colorScheme.error)
            if (wrongInvitationVersion) {
                Text(stringResource(R.string.pairing_setup_v2_wrong_field), color = MaterialTheme.colorScheme.error)
            }
            if (!showsInput) {
                TextButton(onClick = { pasting = true }, modifier = Modifier.alignLabelToStart()) { Text(stringResource(R.string.pairing_setup_paste)) }
            } else if (!showsEditor) {
                if (alreadyPaired != true) Text(stringResource(R.string.pairing_setup_invitation_ready))
            } else if (onConnectV2 != null) {
                val textColor = MaterialTheme.colorScheme.onSurface.toArgb()
                val hintColor = invitationHintColor(MaterialTheme.colorScheme).toArgb()
                // The hint inside the field goes away with the first character.
                Text(stringResource(R.string.pairing_setup_invitation), style = MaterialTheme.typography.labelLarge)
                AndroidView(factory = { viewContext ->
                    val acceptLegacy: ((String) -> Unit)? = if (legacyInputEnabled) {
                        { text -> scanned = false; invitationV2 = null; invitation = text }
                    } else null
                    PairingInvitationV2Editor(viewContext, onLegacyInvitation = acceptLegacy, onUnreadable = { unreadable = it }) { parsed ->
                        scanned = false
                        invitation = ""
                        invitationV2 = parsed
                    }
                }, update = { editor ->
                    editor.setTextColor(textColor)
                    editor.setHintTextColor(hintColor)
                }, modifier = Modifier.fillMaxWidth())
                if (unreadable) Text(stringResource(R.string.pairing_setup_unreadable), Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    color = MaterialTheme.colorScheme.error)
                if (hasInvitation && alreadyPaired != true) Text(stringResource(R.string.pairing_setup_invitation_ready))
            } else {
                OutlinedTextField(value = invitation, onValueChange = { text ->
                    val v2 = text.trimStart().startsWith("remozio-pairing:v2:")
                    wrongInvitationVersion = v2
                    scannerFailed = false
                    scanned = false
                    if (v2) invitation = ""
                    else if (text.length <= 16_384) invitation = text
                }, label = { Text(stringResource(R.string.pairing_setup_invitation)) },
                    modifier = Modifier.fillMaxWidth(), maxLines = 5)
            }
            when (availability) {
                RePairAvailability.PENDING -> Text(stringResource(R.string.pairing_repair_pending))
                RePairAvailability.UNAVAILABLE -> Text(stringResource(R.string.pairing_repair_unavailable))
                else -> Unit
            }
            if (alreadyPaired == true) AlreadyPairedHint(onOpenMacs)
            else if (showsInput && (!rePairInput || availability == RePairAvailability.ELIGIBLE)) Button(onClick = ::requestConnection,
                enabled = (!preview || standIns != null) && canConnect, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(if (rePairInput) R.string.pairing_repair_connect else R.string.pairing_setup_connect))
            }
        } else if (state.phase == PairingPhase.ALREADY_PAIRED) {
            AlreadyPairedHint(onOpenMacs)
        } else {
            if (needsBiometric) BiometricEnrollmentHint()
            val unconfirmed = state.unconfirmedRecordID.takeIf { state.phase == PairingPhase.FAILED }
            if (unconfirmed != null && onCheckAgain != null) {
                Button(onClick = { onCheckAgain(unconfirmed) }, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.pairing_check_again)) }
            } else if ((pairingStatus(state) == R.string.pairing_setup_incomplete || state.phase == PairingPhase.RECOVERY_PENDING) && onOpenMacs != null) {
                Button(onClick = onOpenMacs, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.pairing_setup_open_macs)) }
            }
            if (state.phase == PairingPhase.COMPLETE && !preview) PairingNotificationPrompt()
            if (state.phase == PairingPhase.RE_PAIR_FAILED && !state.mayHaveSavedSetup) {
                Text(stringResource(R.string.pairing_repair_new_pairing_guidance))
            }
            if (state.canStartAgain && !needsBiometric && onStartAgain != null) Button(onClick = onStartAgain, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.pairing_setup_start_again))
            }
            if (state.phase == PairingPhase.CONNECTING) PhoneID(state.phoneSuffix, bleed = if (wide) 24.dp else Side)
            state.comparisonCode?.let { code ->
                if (state.phase.displaysComparison) {
                    if (state.clockSkewAdvisory) Text(stringResource(R.string.pairing_setup_clock_advisory))
                    PairingCode(code, bleed = if (wide) 24.dp else Side, onlyLastGroup = state.phase == PairingPhase.SUBMITTING)
                    // The time can end while the phone waits for the Mac. The attempt then ends soon, and "0:00 left" would say nothing.
                    if (seconds > 0) {
                        val left = stringResource(R.string.approval_time_left, spokenDuration(seconds))
                        Text(stringResource(R.string.approval_time_left, "%d:%02d".format(java.util.Locale.ROOT, seconds / 60, seconds % 60)),
                            Modifier.semantics { contentDescription = left })
                    }
                }
            }
            if (state.phase == PairingPhase.COMPARING) {
                Answers(no = Answer(stringResource(R.string.pairing_setup_mismatch), enabled = true, onClick = onClose),
                    yes = Answer(stringResource(R.string.pairing_setup_match), enabled = canMatch, onClick = onCompare))
            }
        }
        if (state.phase == PairingPhase.COMPLETE) Button(onClick = onClose, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.pairing_setup_done)) }
        else if (state.phase != PairingPhase.COMPARING) TextButton(onClick = onClose, modifier = Modifier.alignLabelToStart(),
            enabled = state.phase != PairingPhase.CLOSING) {
            Text(stringResource(when (state.phase) {
                // Nothing is left to cancel. An unfinished pairing stays on the phone.
                PairingPhase.CHECKING, PairingPhase.FAILED, PairingPhase.EXPIRED -> R.string.approval_close
                else -> R.string.pairing_biometric_cancel
            }))
        }
        standIns?.note()
    }
}

internal fun pairingTitle(state: PairingScreenState) = when (state.phase) {
    PairingPhase.CONNECTING -> R.string.pairing_setup_choose_title
    PairingPhase.COMPARING -> R.string.pairing_setup_question
    PairingPhase.PREPARING, PairingPhase.BIOMETRIC -> R.string.pairing_setup_confirm_title
    PairingPhase.SUBMITTING -> R.string.pairing_setup_type_title
    PairingPhase.CHECKING -> R.string.pairing_setup_checking_title
    PairingPhase.COMPLETE -> R.string.pairing_setup_complete_title
    PairingPhase.RECOVERY_PENDING -> R.string.macs_setup_incomplete
    PairingPhase.ALREADY_PAIRED -> R.string.pairing_setup_already_title
    PairingPhase.EXPIRED -> R.string.status_time_ran_out
    PairingPhase.FAILED, PairingPhase.RE_PAIR_FAILED -> when {
        state.biometricNotEnrolled -> R.string.pairing_setup_title
        state.mayHaveSavedSetup -> R.string.macs_setup_incomplete
        else -> R.string.pairing_setup_failed_title
    }
    PairingPhase.CLOSED, PairingPhase.INPUT, PairingPhase.CLOSING -> R.string.pairing_setup_title
}

private fun pairingStatus(state: PairingScreenState) = when (state.phase) {
    PairingPhase.CONNECTING -> R.string.pairing_setup_waiting
    PairingPhase.COMPARING -> R.string.pairing_setup_compare
    PairingPhase.PREPARING, PairingPhase.BIOMETRIC -> R.string.pairing_setup_preparing
    PairingPhase.SUBMITTING -> R.string.pairing_setup_submitting
    PairingPhase.CHECKING -> R.string.pairing_setup_checking
    PairingPhase.COMPLETE -> R.string.pairing_setup_complete
    PairingPhase.RECOVERY_PENDING -> R.string.pairing_repair_pending
    PairingPhase.EXPIRED -> R.string.pairing_setup_expired
    PairingPhase.CLOSING -> R.string.pairing_setup_closing
    else -> when {
        state.mayHaveSavedSetup -> R.string.pairing_setup_incomplete
        state.macDidNotConfirm -> R.string.pairing_setup_not_confirmed
        else -> R.string.pairing_setup_failed
    }
}

/** The Mac has the app sign only when the pairing is done. */
internal fun pairingScreen(phase: PairingPhase) = when (phase) {
    PairingPhase.COMPLETE, PairingPhase.ALREADY_PAIRED -> MacScreen.ON
    PairingPhase.FAILED, PairingPhase.RE_PAIR_FAILED, PairingPhase.EXPIRED -> MacScreen.OFF
    else -> MacScreen.CHECKS
}

/** What is true now, with the Mac on its line, like the card on Requests. Large text needs the full width. [busy]: the line itself moves. */
@Composable
private fun PairingHeader(title: String, status: String?, screen: MacScreen, busy: Boolean) = Column {
    Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(Modifier.weight(1f).padding(bottom = 14.dp).semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineMedium)
            if (status != null) Text(status, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (LocalDensity.current.fontScale <= 1.5f) MacDrawing(null, screen, 56.dp)
    }
    if (busy) LinearProgressIndicator(Modifier.fillMaxWidth()) else Rule(4.dp)
}

/** The Mac lists the phones that it finds by this ID, so it looks like a code. */
@Composable
private fun PhoneID(id: String, bleed: Dp) = Column(Modifier.bleed(bleed)) {
    HorizontalDivider()
    FlowRow(Modifier.fillMaxWidth().padding(horizontal = bleed, vertical = 14.dp), horizontalArrangement = Arrangement.SpaceBetween,
        itemVerticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(R.string.pairing_setup_phone))
        SelectionContainer { Text(id, Modifier.semantics { contentDescription = id.toList().joinToString(" ") }, style = commandStyle(20, FontWeight.Bold)) }
    }
    HorizontalDivider()
}

/**
 * The Mac shows the first three groups. The last group is only on the phone, so it stands apart.
 * [onlyLastGroup]: the comparison is done, and the Mac waits for the last group.
 */
@Composable
private fun PairingCode(code: String, bleed: Dp, onlyLastGroup: Boolean) {
    val groups = code.split(' ')
    val style = commandStyle(25, FontWeight.Bold)
    // TalkBack reads each character, because the user compares them one by one.
    fun spelled(group: String) = Modifier.semantics { contentDescription = group.toList().joinToString(" ") }
    Column(Modifier.bleed(bleed)) {
        HorizontalDivider()
        if (!onlyLastGroup) {
            FlowRow(Modifier.padding(horizontal = bleed, vertical = 14.dp),
                horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                groups.dropLast(1).forEach { Text(it, spelled(it), style = style) }
            }
            HorizontalDivider()
        }
        FlowRow(Modifier.fillMaxWidth().padding(horizontal = bleed, vertical = 14.dp), horizontalArrangement = Arrangement.SpaceBetween,
            itemVerticalAlignment = Alignment.CenterVertically) {
            if (!onlyLastGroup) Text(stringResource(R.string.pairing_setup_last_group))
            Text(groups.last(), spelled(groups.last()), style = style, color = MaterialTheme.colorScheme.primary)
        }
        HorizontalDivider()
    }
}

/** Says why this invitation cannot work, and how to pair again. */
@Composable
private fun AlreadyPairedHint(onOpenMacs: (() -> Unit)?) {
    Text(stringResource(R.string.pairing_setup_already_paired), modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    if (onOpenMacs != null) OutlinedButton(onClick = onOpenMacs, modifier = Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.pairing_setup_open_macs))
    }
}

@Composable
private fun BiometricEnrollmentHint() {
    val context = LocalContext.current
    Text(stringResource(R.string.pairing_setup_biometric_missing), modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    Button(onClick = {
        try { context.startActivity(biometricEnrollmentIntent()) }
        catch (_: android.content.ActivityNotFoundException) {
            try { context.startActivity(android.content.Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS)) }
            catch (_: android.content.ActivityNotFoundException) { }
        }
    }, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.pairing_setup_biometric_settings)) }
}

/** Android asks only a limited number of times. After that, only its settings can allow this. */
@Composable
private fun NetworkAccessHint() {
    val context = LocalContext.current
    Text(stringResource(R.string.pairing_setup_lan_denied), modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    Button(onClick = { context.startActivity(android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
        android.net.Uri.fromParts("package", context.packageName, null))) }, modifier = Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.lan_system_settings))
    }
}

/** The last pairing step asks for the notification permission in context, once, while it is missing. */
@Composable
private fun PairingNotificationPrompt() {
    var refresh by remember { mutableIntStateOf(0) }
    val access = dev.sebastiano.remozio.android.push.rememberNotificationAccess(refresh)
    val request = dev.sebastiano.remozio.android.push.rememberNotificationPermissionRequest { refresh++ }
    // The automatic request never opens a settings page by itself when Android will not show the dialog.
    val automatic = dev.sebastiano.remozio.android.push.rememberNotificationPermissionRequest(openSettingsWhenBlocked = false) { refresh++ }
    var asked by rememberSaveable { mutableStateOf(false) }
    val missing = access == dev.sebastiano.remozio.android.push.NotificationAccess.PERMISSION_REQUIRED
    LaunchedEffect(missing) { if (missing && !asked) { asked = true; automatic() } }
    if (missing) {
        Text(stringResource(R.string.pairing_setup_notifications))
        OutlinedButton(onClick = request, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.notification_warning_turn_on))
        }
    }
}
