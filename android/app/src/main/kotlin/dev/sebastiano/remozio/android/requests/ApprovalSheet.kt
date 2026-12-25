package dev.sebastiano.remozio.android.requests

import android.view.HapticFeedbackConstants
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.SaveableStateHolder
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.isTraversalGroup
import androidx.compose.ui.semantics.traversalIndex
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.CommandRequestSnapshot
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.CommandCapturePayload
import dev.remozio.protocol.RequestPhase
import dev.sebastiano.remozio.android.R
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

internal const val APPROVAL_COMMAND_LINES = 8

internal fun approvalNeedsFullCommand(commandLines: Int, nameLines: Int = 0) = commandLines + nameLines > APPROVAL_COMMAND_LINES

internal fun approvalCapture(snapshot: CommandRequestSnapshot, outcome: ApprovalResult?) =
    snapshot.capture.takeIf { !snapshot.closed && outcome == ApprovalResult.PENDING }

/**
 * The outcome comes from signed status for the bound session. A completed write is insufficient.
 * [TIME_RAN_OUT] comes from the phone's own clock. The phone may have missed an answer that the Mac already accepted.
 */
internal enum class ApprovalResult {
    PENDING, APPROVED, DENIED, EXPIRED, TIME_RAN_OUT, UNCONFIRMED, CANCELLED, OTHER_PHONE, UNAVAILABLE,
}

internal fun approvalResult(
    status: TrackedRequestStatus,
    phoneID: ByteArray,
    decisionMayHaveReachedMac: Boolean = false,
): ApprovalResult {
    val signed = status.status
    val decidingPhone = signed.decisionPhoneID
    if (decidingPhone != null && !decidingPhone.contentEquals(phoneID)) return ApprovalResult.OTHER_PHONE
    return when (signed.phase) {
        RequestPhase.QUEUED, RequestPhase.PRESENTED -> when {
            status.timing.authorizationRemainingUpperBoundMs != 0uL -> ApprovalResult.PENDING
            decisionMayHaveReachedMac -> ApprovalResult.UNCONFIRMED
            else -> ApprovalResult.TIME_RAN_OUT
        }
        RequestPhase.AUTHORIZED, RequestPhase.EXECUTING, RequestPhase.SUCCEEDED, RequestPhase.FAILED ->
            if (decidingPhone == null) ApprovalResult.UNAVAILABLE else ApprovalResult.APPROVED
        RequestPhase.DECLINED -> if (decidingPhone == null) ApprovalResult.UNAVAILABLE else ApprovalResult.DENIED
        RequestPhase.CANCELLED -> ApprovalResult.CANCELLED
        RequestPhase.EXPIRED -> ApprovalResult.EXPIRED
        RequestPhase.UNKNOWN -> ApprovalResult.UNAVAILABLE
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ApprovalWindow(
    onClose: () -> Unit,
    sending: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) {
    val bounds = LocalWindowInfo.current.containerSize
    val density = LocalDensity.current
    val width = with(density) { bounds.width.toDp() }
    val height = with(density) { bounds.height.toDp() } * .9f
    val dismiss = { if (!sending) onClose() }
    val body: @Composable () -> Unit = {
        val window = generateSequence(LocalView.current.parent) { it.parent }
            .filterIsInstance<DialogWindowProvider>().firstOrNull()?.window
        key(window) {
            val protected by produceState<Boolean?>(null) {
                value = window?.let(::protectApprovalWindow) == true
            }
            Column(Modifier.fillMaxWidth().heightIn(max = height).padding(horizontal = 24.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                when (protected) {
                    true -> content()
                    false -> ApprovalMessageContent(R.string.approval_unprotected, onClose)
                    null -> Unit
                }
            }
        }
    }
    if (width < 600.dp) {
        ModalBottomSheet(onDismissRequest = dismiss,
            sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden,
                enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded)),
            sheetGesturesEnabled = !sending,
            properties = ModalBottomSheetProperties(
                securePolicy = SecureFlagPolicy.SecureOn, shouldDismissOnBackPress = !sending,
                shouldDismissOnClickOutside = !sending,
            )) { body() }
    } else {
        Dialog(onDismissRequest = dismiss,
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn, usePlatformDefaultWidth = false,
                dismissOnBackPress = !sending, dismissOnClickOutside = !sending)) {
            Surface(Modifier.padding(24.dp).widthIn(max = 720.dp).fillMaxWidth(),
                shape = MaterialTheme.shapes.extraLarge) { body() }
        }
    }
}

@Composable
internal fun CommandRequestApproval(
    session: CommandRequestSession,
    macName: String,
    approval: CommandApprovalContext,
    model: ApprovalActivityModel,
    reviewState: SaveableStateHolder,
    onClose: () -> Unit,
) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val snapshot by produceState<CommandRequestSnapshot?>(null, session, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            try {
                launch {
                    combine(session.revisions, session.closed) { _, _ -> session.snapshot(RequestElapsedClock::now) }
                        .collect { value = it }
                }
                while (isActive) {
                    value = session.snapshot(RequestElapsedClock::now)
                    delay(1_000)
                }
            } finally { value = null }
        }
    }
    val active = snapshot
    val status = active?.status
    val actions = model.actions
    val outcome = status?.let {
        approvalResult(it, approval.record.enrollment.phoneID.copyBytes(), actions.decisionMayHaveReachedMac)
    }
    val sending = actions.stage == CommandActionStage.SENDING
    val view = LocalView.current
    LaunchedEffect(actions.stage) {
        if (actions.enterActionStage() && outcome == ApprovalResult.PENDING) {
            view.performHapticFeedback(HapticFeedbackConstants.REJECT)
        }
        val waiting = actions.stage
        if (waiting == CommandActionStage.SENDING || waiting == CommandActionStage.AWAITING) {
            delay(5_000)
            if (actions.stage == waiting) actions.stage = CommandActionStage.UNCERTAIN
        }
    }
    ApprovalWindow(onClose, sending) {
        ApprovalMacName(macName)
        val capture = active?.let { approvalCapture(it, outcome) }
        when {
            outcome == ApprovalResult.PENDING && status != null && capture != null -> {
                reviewState.SaveableStateProvider("review") {
                    ApprovalPending(session, capture, status, macName, approval, model, onClose)
                }
            }
            outcome != null && outcome != ApprovalResult.PENDING -> ApprovalOutcome(outcome, onClose, sending)
            active?.closed == true && !sending -> ApprovalMessageContent(
                if (actions.decisionMayHaveReachedMac) R.string.approval_send_unknown else R.string.approval_load_failed, onClose,
            )
            active == null || sending -> ApprovalLoadingContent()
            else -> {
                var attempt by remember { mutableIntStateOf(0) }
                val timedOut by produceState(false, attempt) {
                    value = false
                    delay(5_000)
                    value = true
                }
                if (timedOut) ApprovalMessageContent(R.string.approval_load_failed, onClose, onRetry = {
                    approval.reconnect()
                    attempt++
                }) else ApprovalLoadingContent()
            }
        }
        if (model.waiting != null) {
            ApprovalAnnouncement(R.string.approval_another_waiting)
            TextButton(onClick = onClose, enabled = actions.stage !in setOf(CommandActionStage.PREPARING,
                CommandActionStage.BIOMETRIC, CommandActionStage.SENDING)) {
                Text(stringResource(R.string.approval_open_other))
            }
        }
    }
}

@Composable
internal fun ApprovalMacName(label: String) {
    val macName = remember(label) { ByteText.quoted(label.encodeToByteArray()).removeSurrounding("\"") }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Icon(painterResource(R.drawable.ic_macs), contentDescription = null, modifier = Modifier.size(20.dp))
        Text(macName, style = MaterialTheme.typography.titleSmall)
    }
}

@Composable
private fun ColumnScope.ApprovalPending(
    session: CommandRequestSession,
    capture: CommandCapturePayload,
    status: TrackedRequestStatus,
    macName: String,
    approval: CommandApprovalContext,
    model: ApprovalActivityModel,
    onClose: () -> Unit,
) {
    val command = remember(capture) { ApprovalCommandText(capture.executable.path, capture.arguments) }
    val prompt = remember(session, macName, command) { CommandPromptContext.create(session.issuedRequestDigest, macName, command) }
    val commandWasWhole = remember(capture, macName) { CommandNotificationText.create(capture, macName).showsWholeCommand }
    LaunchedEffect(model.choice, commandWasWhole) {
        // The notification showed the whole command, so the sheet shows it too and does not ask for a second review.
        if (model.choice == NotificationChoice.APPROVE && commandWasWhole) model.openFullCommand()
    }
    ApprovalReview(capture, status, command, prompt.reference, model.fullCommandOpened, model::openFullCommand) { needsReview, body ->
        CommandApprovalControls(session, approval, status, model.actions, prompt,
            requiresReview = needsReview, onReview = model::openFullCommand, choice = model.choice,
            commandWasWhole = commandWasWhole, takeChoice = model::takeChoice,
            onClose = onClose, content = body)
    }
}

internal class ApprovalCommandText(executable: CborValue.Bytes, arguments: List<CborValue.Bytes>) {
    private val display = CommandDisplayArguments(executable, arguments)
    val alternateName = display.alternateName?.let { ByteText.quoted(it.copyBytes()) }
    val argumentCount = display.count
    val lines = (listOf(executable) + display.parameters).map { commandArgumentText(it.copyBytes()) }
    val command = lines.joinToString("\n")
    val commandEscapes = approvalEscapes(command)
    val hasUnusualCharacters = commandEscapes.isNotEmpty() || alternateName?.let { approvalEscapes(it).isNotEmpty() } == true
}

private val APPROVAL_ESCAPE = Regex("""\\(?:x[0-9a-f]{2}|u\{[0-9a-f]+\}|[nrt"\\])""")

private fun approvalEscapes(text: String): List<IntRange> = APPROVAL_ESCAPE.findAll(text)
    .filter { it.value.last() != '\\' && it.value.last() != '"' }
    .map { it.range }.toList()

@Composable
internal fun ApprovalReview(
    capture: CommandCapturePayload,
    status: TrackedRequestStatus,
    command: ApprovalCommandText,
    reference: String,
    fullCommand: Boolean,
    openFull: () -> Unit,
    presentControls: @Composable (needsReview: Boolean, body: @Composable (controls: @Composable () -> Unit) -> Unit) -> Unit,
) {
    var details by rememberSaveable { mutableStateOf(false) }
    var technical by rememberSaveable { mutableStateOf(false) }
    var raw by rememberSaveable { mutableStateOf(false) }
    val initialAge = rememberSaveable { status.timing.ageLowerBoundMs.coerceAtMost(Long.MAX_VALUE.toULong()).toLong() }
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val font = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace, textDirection = TextDirection.Ltr)
        val nameStyle = MaterialTheme.typography.bodyLarge
        val measurer = rememberTextMeasurer()
        val density = LocalDensity.current
        val commandWidth = (constraints.maxWidth - with(density) { 2 * 12.dp.roundToPx() }).coerceAtLeast(1)
        val nameWidth = constraints.maxWidth.coerceAtLeast(1)
        val alternateLabel = command.alternateName?.let { stringResource(R.string.approval_alternate_program_name, "\u2068$it\u2069") }
        val commandLayout = remember(command, font, commandWidth, measurer) {
            measurer.measure(command.command, style = font, maxLines = APPROVAL_COMMAND_LINES + 1,
                constraints = Constraints(maxWidth = commandWidth))
        }
        val nameLines = remember(alternateLabel, nameStyle, nameWidth, measurer) {
            alternateLabel?.let {
                measurer.measure(it, style = nameStyle, maxLines = APPROVAL_COMMAND_LINES + 1,
                    constraints = Constraints(maxWidth = nameWidth)).lineCount
            } ?: 0
        }
        val needsReview = !fullCommand && approvalNeedsFullCommand(commandLayout.lineCount, nameLines)
        val excerpt = if (!fullCommand && approvalNeedsFullCommand(commandLayout.lineCount)) {
            command.command.take(commandLayout.getLineEnd(APPROVAL_COMMAND_LINES - 1, visibleEnd = true))
        } else command.command
        val nameDescription = alternateLabel?.let {
            if (needsReview) stringResource(R.string.approval_different_program_name) else it
        }
        val commandDescription = pluralStringResource(R.plurals.approval_command_description,
            command.argumentCount, command.argumentCount, if (nameDescription == null) excerpt else "$excerpt\n$nameDescription")
        val height = with(density) { LocalWindowInfo.current.containerSize.height.toDp() }
        val controlsScroll = density.fontScale >= 2 && height < 360.dp
        presentControls(needsReview) { controls ->
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                LazyColumn(Modifier.weight(1f, fill = false), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    item {
                        val name = capture.target.observedName?.takeIf { it.isNotBlank() }
                            ?.let { ByteText.quoted(it.encodeToByteArray()).removeSurrounding("\"") }
                            ?: if (capture.target.uid == 0u) "root" else stringResource(R.string.approval_target_uid, capture.target.uid.toString())
                        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text(stringResource(R.string.approval_question, name), style = MaterialTheme.typography.headlineSmall,
                                modifier = Modifier.semantics { heading() })
                            val errorColor = MaterialTheme.colorScheme.error
                            if (command.hasUnusualCharacters) {
                                Text(stringResource(R.string.approval_unusual_command), color = errorColor)
                            }
                            ApprovalCommand(excerpt, command, font, commandDescription)
                            if (nameDescription != null) {
                                val markedName = remember(nameDescription, errorColor) {
                                    buildAnnotatedString {
                                        append(nameDescription)
                                        markApprovalEscapes(approvalEscapes(nameDescription), errorColor)
                                    }
                                }
                                Text(markedName, style = nameStyle, modifier = Modifier.fillMaxWidth().clearAndSetSemantics {})
                            }
                            if (needsReview) {
                                TextButton(onClick = openFull) {
                                    Text(pluralStringResource(R.plurals.approval_show_full, command.argumentCount, command.argumentCount))
                                }
                            }
                            Text(stringResource(R.string.approval_folder, commandArgumentText(capture.directory.path.copyBytes())))
                            ApprovalTiming(status, initialAge)
                            OutlinedButton(onClick = { details = !details }) {
                                Text(stringResource(if (details) R.string.approval_hide_details else R.string.approval_details))
                            }
                        }
                    }
                    if (details) approvalDetails(capture, status, reference, technical, raw,
                        onTechnical = { technical = !technical; if (!technical) raw = false },
                        onRaw = { raw = !raw })
                    if (controlsScroll) item { controls() }
                }
                if (!controlsScroll) controls()
            }
        }
    }
}

@Composable
private fun ApprovalCommand(excerpt: String, command: ApprovalCommandText, style: TextStyle, description: String) {
    val error = MaterialTheme.colorScheme.error
    val directoryColor = MaterialTheme.colorScheme.onSurfaceVariant
    val escaped = remember(excerpt, command, error, directoryColor) {
        buildAnnotatedString {
            append(excerpt)
            val directoryEnd = (command.lines.first().lastIndexOf('/') + 1).coerceAtMost(excerpt.length)
            if (directoryEnd > 0) addStyle(SpanStyle(color = directoryColor), 0, directoryEnd)
            markApprovalEscapes(command.commandEscapes.filter { it.last < excerpt.length }, error)
        }
    }
    Surface(color = MaterialTheme.colorScheme.surfaceContainerHighest, shape = MaterialTheme.shapes.medium) {
        Text(escaped, style = style, color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.fillMaxWidth().padding(12.dp)
            .clearAndSetSemantics { contentDescription = description })
    }
}

private fun AnnotatedString.Builder.markApprovalEscapes(ranges: List<IntRange>, color: Color) {
    val style = SpanStyle(color = color, textDecoration = TextDecoration.Underline)
    ranges.forEach { addStyle(style, it.first, it.last + 1) }
}

@Composable
private fun ApprovalTiming(status: TrackedRequestStatus, initialAgeMs: Long) {
    val timing = status.timing
    val remaining = timing.authorizationRemainingUpperBoundMs?.let { (it / 1000uL).toLong() }
    val first = rememberSaveable { timing.authorizationRemainingUpperBoundMs?.coerceAtMost(Long.MAX_VALUE.toULong())?.toLong() ?: 0L }
    if (remaining != null && !timing.clockUncertain) {
        val digits = "%d:%02d".format(java.util.Locale.ROOT, remaining / 60, remaining % 60)
        val seconds = stringResource(R.string.approval_time_left, digits)
        var last by rememberSaveable { mutableStateOf<Long?>(null) }
        var notice by rememberSaveable { mutableStateOf("") }
        LaunchedEffect(remaining, seconds) {
            val previous = last
            if (previous != null && (previous > 30 && remaining <= 30 || previous > 10 && remaining <= 10)) notice = seconds
            last = remaining
        }
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(seconds, fontWeight = if (remaining <= 10) FontWeight.Bold else FontWeight.Normal)
            LinearProgressIndicator(progress = { if (first == 0L) 0f
                else (checkNotNull(timing.authorizationRemainingUpperBoundMs).toDouble() / first.toDouble()).toFloat().coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth().height(2.dp))
            Spacer(Modifier.size(1.dp).semantics {
                liveRegion = LiveRegionMode.Polite
                contentDescription = notice
            })
        }
    }
    when {
        timing.clockUncertain -> ApprovalAnnouncement(R.string.approval_check_time)
        status.status.lateObservation -> ApprovalAnnouncement(R.string.approval_observed_late)
        initialAgeMs >= 20_000 -> Text(stringResource(R.string.approval_age_warning, initialAgeMs / 1000))
    }
}

/** The vibration for a new result. The Mac's signed expiry only confirms what the phone's own clock already announced. */
internal fun approvalFeedback(previous: ApprovalResult?, outcome: ApprovalResult): Int? = when (outcome) {
    ApprovalResult.APPROVED -> HapticFeedbackConstants.CONFIRM
    ApprovalResult.EXPIRED -> if (previous == ApprovalResult.TIME_RAN_OUT) null else HapticFeedbackConstants.REJECT
    ApprovalResult.TIME_RAN_OUT, ApprovalResult.UNCONFIRMED, ApprovalResult.UNAVAILABLE -> HapticFeedbackConstants.REJECT
    else -> null
}

@Composable
internal fun ApprovalOutcome(outcome: ApprovalResult, onClose: () -> Unit, sending: Boolean = false) {
    val view = LocalView.current
    val confirmed = outcome == ApprovalResult.APPROVED || outcome == ApprovalResult.DENIED
    var announced by rememberSaveable { mutableStateOf<ApprovalResult?>(null) }
    LaunchedEffect(outcome) {
        if (announced != outcome) {
            approvalFeedback(announced, outcome)?.let(view::performHapticFeedback)
            announced = outcome
        }
        if (confirmed) { delay(1_500); onClose() }
    }
    val label = when (outcome) {
        ApprovalResult.APPROVED -> R.string.approval_approved
        ApprovalResult.DENIED -> R.string.approval_denied
        ApprovalResult.EXPIRED -> R.string.approval_expired
        ApprovalResult.TIME_RAN_OUT -> R.string.approval_time_ran_out
        ApprovalResult.UNCONFIRMED -> R.string.approval_send_unknown
        ApprovalResult.CANCELLED -> R.string.approval_cancelled
        ApprovalResult.OTHER_PHONE -> R.string.approval_other_phone
        ApprovalResult.PENDING, ApprovalResult.UNAVAILABLE -> R.string.approval_load_failed
    }
    if (outcome == ApprovalResult.APPROVED) Row(
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Icon(painterResource(R.drawable.ic_approval_confirmed), contentDescription = null)
        ApprovalAnnouncement(label)
    } else ApprovalAnnouncement(label)
    if (outcome == ApprovalResult.EXPIRED) Text(stringResource(R.string.approval_expired_detail))
    if (!confirmed && !sending) ApprovalCloseButton(onClose)
}

@Composable
internal fun ApprovalAnnouncement(label: Int) {
    Text(stringResource(label), modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
}

@Composable
internal fun ApprovalCloseButton(onClose: () -> Unit) {
    OutlinedButton(onClick = onClose, modifier = Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.approval_close))
    }
}

@Composable
internal fun ApprovalLoadingContent() {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        listOf(.32f, .72f, 1f, .46f).forEach { width ->
            Surface(color = MaterialTheme.colorScheme.surfaceContainerHighest, shape = MaterialTheme.shapes.small,
                modifier = Modifier.fillMaxWidth(width).height(if (width == 1f) 48.dp else 16.dp)) {}
        }
        ApprovalAnnouncement(R.string.approval_loading)
    }
}

@Composable
internal fun ApprovalMessageContent(label: Int, onClose: () -> Unit, onRetry: (() -> Unit)? = null) {
    ApprovalAnnouncement(label)
    if (onRetry != null) Button(onClick = onRetry, modifier = Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.approval_try_again))
    }
    ApprovalCloseButton(onClose)
}

@Composable
internal fun ApprovalDecisionButtons(
    showDeny: Boolean, denyEnabled: Boolean, approveLabel: Int?, approveEnabled: Boolean,
    onDeny: () -> Unit, onApprove: () -> Unit,
) {
    val denyText = stringResource(R.string.approval_deny)
    val approveText = approveLabel?.let { stringResource(it) }
    val textMeasurer = rememberTextMeasurer()
    val style = MaterialTheme.typography.labelLarge
    val density = LocalDensity.current
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val buttonWidth = with(density) { ((maxWidth - 12.dp) / 2 - 48.dp).roundToPx() }
        val stack = density.fontScale >= 2 || listOfNotNull(denyText, approveText).any {
            textMeasurer.measure(it, style = style, softWrap = false).size.width > buttonWidth
        }
        val deny: @Composable (Modifier) -> Unit = { modifier ->
            if (showDeny) OutlinedButton(onClick = onDeny, enabled = denyEnabled,
                modifier = modifier.heightIn(min = 56.dp).semantics { traversalIndex = 0f }) {
                Text(denyText)
            }
        }
        val approve: @Composable (Modifier) -> Unit = { modifier ->
            if (approveText != null) Button(onClick = onApprove, enabled = approveEnabled,
                modifier = modifier.heightIn(min = 56.dp).semantics { traversalIndex = 1f }) {
                if (approveLabel == R.string.command_action_approve) {
                    Icon(painterResource(R.drawable.ic_approval_fingerprint), contentDescription = null,
                        modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                }
                Text(approveText)
            }
        }
        val group = Modifier.semantics { isTraversalGroup = true }
        if (stack) Column(group, verticalArrangement = Arrangement.spacedBy(12.dp)) {
            approve(Modifier.fillMaxWidth())
            deny(Modifier.fillMaxWidth())
        } else Row(group, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            deny(Modifier.weight(1f))
            approve(Modifier.weight(1f))
        }
    }
}
