package dev.sebastiano.remozio.android.requests

import dev.sebastiano.remozio.android.ui.LocalSheetClose
import dev.sebastiano.remozio.android.ui.SheetBottom
import dev.sebastiano.remozio.android.ui.SheetTop
import dev.sebastiano.remozio.android.ui.Sheet
import dev.sebastiano.remozio.android.ui.alignLabelToEnd
import android.view.HapticFeedbackConstants
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.animateScrollBy
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.SaveableStateHolder
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.layout.LayoutCoordinates
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInWindow
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextIndent
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.sp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.CommandRequestSnapshot
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.AncestryCompleteness
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.CommandCapturePayload
import dev.remozio.protocol.RequestPhase
import dev.remozio.protocol.RequestStatusReason
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.Answer
import dev.sebastiano.remozio.android.ui.Answers
import dev.sebastiano.remozio.android.ui.Rule
import dev.sebastiano.remozio.android.ui.LocalBandColors
import dev.sebastiano.remozio.android.ui.Mark
import dev.sebastiano.remozio.android.ui.Side
import dev.sebastiano.remozio.android.ui.StateMark
import dev.sebastiano.remozio.android.ui.bleed
import dev.sebastiano.remozio.android.ui.CommandFont
import dev.sebastiano.remozio.android.ui.commandStyle
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import dev.sebastiano.remozio.android.ui.Button
import dev.sebastiano.remozio.android.ui.OutlinedButton
import dev.sebastiano.remozio.android.ui.TextButton

internal fun approvalCapture(snapshot: CommandRequestSnapshot, outcome: ApprovalResult?) =
    snapshot.capture.takeIf { !snapshot.closed && outcome == ApprovalResult.PENDING }

/**
 * The outcome comes from signed status for the bound session. A completed write is insufficient.
 * [TIME_RAN_OUT] comes from the phone's own clock. The phone may have missed an answer that the Mac already accepted.
 */
internal enum class ApprovalResult {
    PENDING, APPROVED, DENIED, EXPIRED, TIME_RAN_OUT, UNCONFIRMED, CANCELLED, REQUESTER_EXITED, OTHER_PHONE, UNAVAILABLE,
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
        RequestPhase.CANCELLED ->
            if (signed.reason == RequestStatusReason.REQUESTER_EXITED) ApprovalResult.REQUESTER_EXITED else ApprovalResult.CANCELLED
        RequestPhase.EXPIRED -> ApprovalResult.EXPIRED
        RequestPhase.UNKNOWN -> ApprovalResult.UNAVAILABLE
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ApprovalWindow(
    onClose: () -> Unit,
    sending: Boolean = false,
    /** False for content that draws lines to both edges of the sheet. */
    padded: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    val dismiss = { if (!sending) onClose() }
    val body: @Composable () -> Unit = {
        val window = generateSequence(LocalView.current.parent) { it.parent }
            .filterIsInstance<DialogWindowProvider>().firstOrNull()?.window
        key(window) {
            val protected by produceState<Boolean?>(null) {
                value = window?.let(::protectApprovalWindow) == true
            }
            Column(Modifier.fillMaxWidth().padding(bottom = SheetBottom),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                when (protected) {
                    true -> if (padded) ApprovalMargins(Modifier.padding(top = SheetTop), content) else content()
                    false -> ApprovalMargins(Modifier.padding(top = SheetTop)) { ApprovalMessageContent(R.string.approval_unprotected, onClose) }
                    null -> Unit
                }
            }
        }
    }
    Sheet(dismiss, SecureFlagPolicy.SecureOn, held = sending, backHeld = sending) { body() }
}

@Composable
internal fun ApprovalMargins(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) =
    Column(modifier.fillMaxWidth().padding(horizontal = Side), verticalArrangement = Arrangement.spacedBy(12.dp), content = content)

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
    ApprovalWindow(onClose, sending, padded = false) {
        val capture = active?.let { approvalCapture(it, outcome) }
        if (outcome == ApprovalResult.PENDING && status != null && capture != null) {
            reviewState.SaveableStateProvider("review") {
                ApprovalPending(session, capture, status, macName, approval, model, onClose)
            }
        } else ApprovalMargins(Modifier.padding(top = SheetTop)) {
            ApprovalMacName(macName)
            when {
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
        }
        if (model.waiting != null) ApprovalMargins {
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
    Text(macName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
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
        // The notification showed the whole command, so the sheet does not ask the user to read it again.
        if (model.choice == NotificationChoice.APPROVE && commandWasWhole) model.commandShown()
    }
    // Another request must start with new layout nodes, so the position of the old command cannot count for it.
    key(session) {
        ApprovalReview(capture, status, macName, command, prompt.reference, model.commandWasShown, model::commandShown) { body ->
            CommandApprovalControls(session, approval, status, model.actions, prompt,
                requiresReview = !model.commandWasShown, choice = model.choice,
                commandWasWhole = commandWasWhole, takeChoice = model::takeChoice,
                onClose = onClose, content = body)
        }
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

/**
 * Who asks, the command, the folder and the time come first. Details opens the rest, one step at a time.
 * The user can approve only after the end of the command was on the screen. [onCommandShown] reports that.
 */
@Composable
internal fun ApprovalReview(
    capture: CommandCapturePayload,
    status: TrackedRequestStatus,
    macName: String,
    command: ApprovalCommandText,
    reference: String,
    commandWasShown: Boolean,
    onCommandShown: () -> Unit,
    presentControls: @Composable (body: @Composable (controls: @Composable () -> Unit) -> Unit) -> Unit,
) {
    var details by rememberSaveable { mutableStateOf(false) }
    var technical by rememberSaveable { mutableStateOf(false) }
    var raw by rememberSaveable { mutableStateOf(false) }
    val initialAge = rememberSaveable { status.timing.ageLowerBoundMs.coerceAtMost(Long.MAX_VALUE.toULong()).toLong() }
    val requester = remember(capture) { approvalRequester(capture) }
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val density = LocalDensity.current
    val height = with(density) { LocalWindowInfo.current.containerSize.height.toDp() }
    // The caller controls the names, so a long one must not take the room of the answers.
    val headerScrolls = height < 480.dp || approvalHeaderScrolls(density.fontScale, requester.name, capture.target.observedName, macName)
    val controlsScroll = approvalAnswersScroll(height.value, density.fontScale)
    val timing = approvalTimingNotice(status, initialAge)
    // The command reports its end only when the sheet has risen. A command that fits needs no other step, so Approve does not change its look then.
    var opening by remember { mutableStateOf(true) }
    LaunchedEffect(Unit) { delay(700); opening = false }
    val fits by remember { derivedStateOf { list.layoutInfo.totalItemsCount > 0 && !list.canScrollForward } }
    presentControls { controls ->
        CompositionLocalProvider(LocalApprovalOpening provides (opening && fits)) { Column {
            if (!headerScrolls) ApprovalHeader(capture, requester, status, macName)
            val unread = !commandWasShown && list.canScrollForward
            val offersMore = approvalOffersMore(height.value, density.fontScale)
            val arrow = with(density) { 48.dp.toPx() }
            val showMore: () -> Unit = {
                val page = list.layoutInfo.viewportSize.height.toFloat()
                scope.launch { list.animateScrollBy(approvalMoreStep(page, covered = if (offersMore) 0f else arrow)) }
            }
            val arrowFits by remember(arrow) { derivedStateOf { approvalArrowFits(list.layoutInfo.viewportSize.height.toFloat(), arrow) } }
            Box(Modifier.weight(1f, fill = false)) { LazyColumn(state = list, contentPadding = PaddingValues(horizontal = Side),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item {
                    Column(Modifier.onGloballyPositioned { if (it.showsItsEnd()) onCommandShown() },
                        verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        // Nothing separates the notice from the header above it.
                        Column {
                            if (headerScrolls) ApprovalHeader(capture, requester, status, macName, Modifier.bleed(Side))
                            if (timing != null) ApprovalTimingNotice(timing, Modifier.bleed(Side))
                        }
                        ApprovalRequesterWarnings(requester)
                        if (command.hasUnusualCharacters) {
                            Text(stringResource(R.string.approval_unusual_command), color = MaterialTheme.colorScheme.error)
                        }
                        ApprovalCommand(command, Modifier.bleed(Side))
                    }
                }
                item {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            val quiet = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.ContentOrLtr)
                            StartedBy(requester.chain, capture.ancestry.completeness == AncestryCompleteness.COMPLETE, quiet)
                            val folder = commandArgumentText(capture.directory.path.copyBytes())
                            val line = stringResource(R.string.approval_folder, folder)
                            Text(remember(line, folder) { buildAnnotatedString {
                                append(line)
                                val at = line.indexOf(folder)
                                addStyle(SpanStyle(fontFamily = CommandFont, fontWeight = FontWeight.Medium), at, at + folder.length)
                            } }, color = MaterialTheme.colorScheme.onSurfaceVariant, style = quiet)
                        }
                        TextButton(onClick = { details = !details; if (!details) { technical = false; raw = false } }, modifier = Modifier.alignLabelToEnd()) {
                            Text(stringResource(if (details) R.string.approval_hide_details else R.string.approval_details))
                        }
                    }
                }
                if (details) approvalDetails(capture, requester, status, reference, technical, raw,
                    onTechnical = { technical = !technical; if (!technical) raw = false },
                    onRaw = { raw = !raw })
                if (controlsScroll) item { controls() }
            }
                if (unread && !offersMore && arrowFits) MoreArrow(showMore, Modifier.align(Alignment.BottomEnd).padding(end = 8.dp))
            }
            if (unread && offersMore) {
                TextButton(onClick = showMore, modifier = Modifier.fillMaxWidth().padding(start = Side, end = Side, top = 8.dp)) {
                    Text(stringResource(R.string.approval_show_more), textAlign = TextAlign.Center)
                }
            }
            if (!controlsScroll) Box(Modifier.padding(start = Side, end = Side, top = 8.dp)) { controls() }
        } }
    }
}

/** A small stand-in for the wide button. It lies over the corner of the command, so it takes no room. In a very low list it would cover too much. */
@Composable
private fun MoreArrow(onClick: () -> Unit, modifier: Modifier) {
    val label = stringResource(R.string.approval_show_more)
    val color = MaterialTheme.colorScheme.onPrimaryContainer
    FilledIconButton(onClick, modifier.semantics { contentDescription = label }, colors = IconButtonDefaults.filledIconButtonColors(
        containerColor = MaterialTheme.colorScheme.primaryContainer, contentColor = color)) {
        Canvas(Modifier.size(20.dp)) {
            val head = size.width * .3f
            val arrow = Path().apply {
                moveTo(center.x, size.height * .15f)
                lineTo(center.x, size.height * .85f)
                moveTo(center.x - head, size.height * .85f - head)
                lineTo(center.x, size.height * .85f)
                lineTo(center.x + head, size.height * .85f - head)
            }
            drawPath(arrow, color, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}

/** True while the sheet opens with a command that is whole on it. Approve looks as it will look, but it still waits for the command. */
internal val LocalApprovalOpening = compositionLocalOf { false }

/** The outermost program comes first. Details has all of them. */
@Composable
internal fun StartedBy(chain: List<String>, complete: Boolean, style: TextStyle) {
    val more = stringResource(R.string.approval_started_by_more, chain.size - 2)
    val names = (if (chain.size > 3) listOf(chain.first(), more, chain.last()) else chain).joinToString(" › ")
    // Without the first programs, the first name here is only the first one that the Mac could see.
    val spoken = if (complete || chain.isEmpty()) null else stringResource(R.string.approval_started_by_partly, names)
    Text(if (chain.isEmpty()) stringResource(R.string.approval_started_by_unknown)
        else stringResource(R.string.approval_started_by_line, if (spoken == null) names else "… › $names"),
        if (spoken == null) Modifier else Modifier.semantics { contentDescription = spoken },
        color = MaterialTheme.colorScheme.onSurfaceVariant, style = style)
}

/** The answers stay in place, so that Deny is always one touch away. They scroll only when no room for the command would be left. */
internal fun approvalAnswersScroll(heightDp: Float, fontScale: Float) = heightDp / fontScale < 180f

/** In a low window with large text, the command needs the room of the wide button. [MoreArrow] then does the same. */
internal fun approvalOffersMore(heightDp: Float, fontScale: Float) = heightDp / fontScale >= 240f

/** Part of the last page stays visible, so the user does not lose the place. All that the arrow [covered] stays too, and is then above it. */
internal fun approvalMoreStep(page: Float, covered: Float) = minOf(page * .8f, page - covered)

/** In a list that is hardly higher than the arrow, the arrow would cover too much and one step would be too short. */
internal fun approvalArrowFits(page: Float, arrow: Float) = page >= arrow * 2

/** Names have no useful limit, and an escaped character is up to ten characters long. Long names scroll with the command, in full. */
internal fun approvalHeaderScrolls(fontScale: Float, vararg names: String?) =
    names.sumOf { name -> name?.let { ByteText.quoted(it.encodeToByteArray()).length } ?: 0 } * fontScale > 80

/**
 * Android can break a line after a slash. Then "rm -r /private/tmp" can look like "rm -r /" at the end of a line.
 * A word joiner after each slash prevents that. A word that is longer than a line of [columns] characters still has to break:
 * before a slash, "?", "&" or "=", else before a dot. Only a part of more than half a line breaks off, so "/a" never stands alone.
 * The marks have no width, and the Mac's own text never contains one unescaped. [CommandText] shows where a word continues.
 */
internal fun commandLines(text: String, columns: Int): String = buildString(text.length + text.length / 8) {
    var start = 0
    while (start < text.length) {
        val end = text.indexOfAny(charArrayOf(' ', '\n'), start).let { if (it < 0) text.length else it }
        val long = end - start > columns
        var piece = start
        var next = if (long) commandBreak(text, piece, end, columns) else end
        for (index in start until end) {
            if (index == next && index > piece) {
                append(BREAK)
                piece = index
                next = commandBreak(text, piece, end, columns)
            }
            append(text[index])
            if (text[index] == '/' || long && text[index] in "?&=") append(JOIN)
        }
        if (end < text.length) append(text[end])
        start = end + 1
    }
}

/** Where the line that starts at [from] ends, or [end] when nothing in it is a good place. */
private fun commandBreak(text: String, from: Int, end: Int, columns: Int): Int {
    if (end - from <= columns) return end
    val places = from + columns downTo from + columns / 2 + 1
    return places.firstOrNull { text[it] in "/?&=" } ?: places.firstOrNull { text[it] == '.' } ?: end
}

private const val BREAK = '\u200B'
private const val JOIN = '\u2060'

@Composable
private fun ApprovalHeader(capture: CommandCapturePayload, requester: ApprovalRequester, status: TrackedRequestStatus, macName: String,
    modifier: Modifier = Modifier) {
    val user = capture.target.observedName?.takeIf { it.isNotBlank() }
        ?.let { ByteText.quoted(it.encodeToByteArray()).removeSurrounding("\"") }
        ?: if (capture.target.uid == 0u) "root" else stringResource(R.string.approval_target_uid, capture.target.uid.toString())
    val mac = remember(macName) { ByteText.quoted(macName.encodeToByteArray()).removeSurrounding("\"") }
    val name = requester.name ?: stringResource(R.string.approval_unknown_program)
    val band = LocalBandColors.current
    val template = stringResource(R.string.approval_wants, USER_PLACE, MAC_PLACE)
    val wants = remember(template, user, mac, band) {
        buildAnnotatedString {
            template.forEach { character ->
                when (character) {
                    USER_PLACE[0] -> withStyle(SpanStyle(color = band.onSolid, fontWeight = FontWeight.SemiBold)) { append(user) }
                    MAC_PLACE[0] -> withStyle(SpanStyle(color = band.onSolid, fontWeight = FontWeight.SemiBold)) { append(mac) }
                    else -> append(character)
                }
            }
        }
    }
    Row(modifier.fillMaxWidth().background(band.solid).padding(horizontal = Side, vertical = 13.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        RequesterMark(requester)
        Column(Modifier.weight(1f).semantics(mergeDescendants = true) { heading() }) {
            Text(name, style = MaterialTheme.typography.titleMedium, color = band.onSolid)
            Text(wants, style = MaterialTheme.typography.bodySmall, color = band.quietOnSolid)
        }
        ApprovalTimeLeft(status, Modifier.padding(top = 2.dp))
    }
}

/** Private-use characters that mark the two places in the translated sentence. */
private const val USER_PLACE = "\uE000"
private const val MAC_PLACE = "\uE001"

/** These scroll with the command. The caller controls the folder, so it can be very long. */
@Composable
private fun ApprovalRequesterWarnings(requester: ApprovalRequester) {
    val style = MaterialTheme.typography.bodySmall
    val color = MaterialTheme.colorScheme.error
    if (requester.folder != null) Text(stringResource(R.string.approval_requester_folder, requester.folder.ifEmpty { "/" }), style = style, color = color)
    if (requester.developerUnknown) Text(stringResource(R.string.approval_developer_unknown), style = style, color = color)
}

/** The first letter of the program. The Mac does not send an icon. */
@Composable
private fun RequesterMark(requester: ApprovalRequester) {
    val colors = MaterialTheme.colorScheme
    val odd = requester.name == null || requester.folder != null || requester.developerUnknown
    val shape = MaterialTheme.shapes.medium
    val box = Modifier.size(40.dp).clearAndSetSemantics {}
    Box(box.background(if (odd || !LocalBandColors.current.dark) colors.surfaceContainerLow else colors.primary, shape), contentAlignment = Alignment.Center) {
        val letter = if (odd) "?" else checkNotNull(requester.name).let { it.substring(0, it.offsetByCodePoints(0, 1)) }.uppercase()
        // The box does not grow with the text size, so its letter does not either.
        Text(letter, style = MaterialTheme.typography.titleMedium.copy(fontSize = with(LocalDensity.current) { 18.dp.toSp() }, lineHeight = TextUnit.Unspecified),
            color = if (odd) colors.error else if (LocalBandColors.current.dark) colors.onPrimary else colors.primary)
    }
}

/** The bottom edge is on the screen: no list or window cuts it off. */
private fun LayoutCoordinates.showsItsEnd(): Boolean {
    val visible = boundsInWindow()
    return !visible.isEmpty && visible.bottom >= positionInWindow().y + size.height - 1f
}

/**
 * One argument on each line. A line that wraps continues further in, so it cannot look like the next argument.
 * There is one text for all arguments, because a command can have thousands.
 */
@Composable
internal fun ApprovalCommand(command: ApprovalCommandText, modifier: Modifier) {
    val colors = MaterialTheme.colorScheme
    val alternateLabel = command.alternateName?.let { stringResource(R.string.approval_alternate_program_name, "\u2068$it\u2069") }
    val description = pluralStringResource(R.plurals.approval_command_description, command.argumentCount,
        command.argumentCount, if (alternateLabel == null) command.command else "${command.command}\n$alternateLabel")
    // Every character of this typeface has the same width.
    var width by remember { mutableIntStateOf(0) }
    val measurer = rememberTextMeasurer()
    val density = LocalDensity.current
    fun columns(style: TextStyle, indent: TextUnit = 0.sp) = with(density) {
        ((width - indent.toPx()) / measurer.measure("0", style).size.width).toInt().coerceAtLeast(1)
    }
    val program = remember(command, colors, width, density) {
        val path = commandLines(command.lines.first(), columns(commandStyle(21)))
        buildAnnotatedString {
            append(path)
            addStyle(SpanStyle(fontWeight = FontWeight.Bold), path.lastIndexOf('/') + 1, path.length)
            markApprovalEscapes(path, colors)
        }
    }
    val arguments = remember(command, colors, width, density) {
        val text = commandLines(command.lines.drop(1).joinToString("\n"), columns(commandStyle(16), WRAP_INDENT))
        buildAnnotatedString { append(text); markApprovalEscapes(text, colors) }
    }
    Column(modifier.fillMaxWidth().clearAndSetSemantics { contentDescription = description }) {
        Column(Modifier.padding(start = Side, end = Side, top = 4.dp, bottom = 12.dp).fillMaxWidth().onSizeChanged { width = it.width }, verticalArrangement = Arrangement.spacedBy(4.dp)) {
            CommandText(program, commandStyle(21))
            if (command.lines.size > 1) CommandText(arguments, commandStyle(16).copy(textIndent = TextIndent(firstLine = 16.sp, restLine = WRAP_INDENT)))
            if (alternateLabel != null) Text(remember(alternateLabel, colors) {
                buildAnnotatedString { append(alternateLabel); markApprovalEscapes(alternateLabel, colors) }
            }, modifier = Modifier.padding(top = 4.dp))
        }
        Rule(3.dp)
    }
}

/**
 * A line that continues a word gets a hook before it. Without it, "rm -r /a/b" and "rm -r /a /b" could give the same lines.
 * The hook is drawn from the final layout, not written in the text, so a command cannot contain one and no break goes without it.
 */
@Composable
private fun CommandText(text: AnnotatedString, style: TextStyle) {
    var layout by remember { mutableStateOf<TextLayoutResult?>(null) }
    val color = MaterialTheme.colorScheme.primary
    Text(text, style = style, onTextLayout = { layout = it }, modifier = Modifier.drawWithContent {
        drawContent()
        val result = layout ?: return@drawWithContent
        // The space before the text has room for the hook at every text size.
        val size = (style.fontSize.toPx() * .5f).coerceAtMost(12.dp.toPx())
        for (line in 0 until result.lineCount - 1) {
            if (!endsInsideWord(result.layoutInput.text.text, result.getLineEnd(line))) continue
            val right = result.getHorizontalPosition(result.getLineStart(line + 1), usePrimaryDirection = true) - 4.dp.toPx()
            val bottom = result.getLineBaseline(line + 1)
            val middle = bottom - size * .35f
            val hook = Path().apply {
                moveTo(right - size, bottom - size)
                lineTo(right - size, middle)
                lineTo(right, middle)
                moveTo(right - size * .35f, middle - size * .35f)
                lineTo(right, middle)
                lineTo(right - size * .35f, middle + size * .35f)
            }
            drawPath(hook, color, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    })
}

/** [end] is where the next line starts. Only a space or the end of an argument separates words. */
internal fun endsInsideWord(text: String, end: Int) = end in 1 until text.length && text[end - 1] != ' ' && text[end - 1] != '\n'

/** How far a line moves in when it continues the argument above it. */
private val WRAP_INDENT = 40.sp

/** The escape text itself also marks the place, so the color is not the only sign. */
private fun AnnotatedString.Builder.markApprovalEscapes(text: String, colors: ColorScheme) {
    val style = SpanStyle(color = colors.onError, background = colors.error, fontWeight = FontWeight.Bold)
    approvalEscapes(text).forEach { addStyle(style, it.first, it.last + 1) }
}

/** The countdown itself is not announced. TalkBack hears it at 30 and at 10 seconds. */
@Composable
private fun ApprovalTimeLeft(status: TrackedRequestStatus, modifier: Modifier) {
    val remaining = secondsLeft(status) ?: return
    val left = stringResource(R.string.approval_time_left, spokenDuration(remaining))
    var last by rememberSaveable { mutableStateOf<Long?>(null) }
    var notice by rememberSaveable { mutableStateOf("") }
    LaunchedEffect(remaining, left) {
        val previous = last
        if (previous != null && (previous > 30 && remaining <= 30 || previous > 10 && remaining <= 10)) notice = left
        last = remaining
    }
    Box(modifier) {
        RequestTimeLeft(status, inBand = true)
        Spacer(Modifier.size(1.dp).semantics {
            liveRegion = LiveRegionMode.Polite
            contentDescription = notice
        })
    }
}

private fun secondsLeft(status: TrackedRequestStatus): Long? =
    status.timing.takeUnless { it.clockUncertain }?.authorizationRemainingUpperBoundMs?.let { (it / 1000uL).toLong() }

/** The Mac owns the deadline. The phone only counts down from the time that the Mac signed. */
@Composable
internal fun RequestTimeLeft(status: TrackedRequestStatus, words: Boolean = false, inBand: Boolean = false) {
    val remaining = secondsLeft(status) ?: return
    val left = stringResource(R.string.approval_time_left, spokenDuration(remaining))
    val soon = remaining <= 30
    val clock = "%d:%02d".format(java.util.Locale.ROOT, remaining / 60, remaining % 60)
    Text(if (words) stringResource(R.string.approval_time_left, clock) else clock,
        style = if (inBand) MaterialTheme.typography.titleSmall else MaterialTheme.typography.bodySmall,
        fontWeight = if (soon) FontWeight.Bold else if (inBand) FontWeight.SemiBold else FontWeight.Normal,
        color = if (inBand) LocalBandColors.current.onSolid else if (words) androidx.compose.material3.LocalContentColor.current else if (soon) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.semantics { contentDescription = left })
}

internal fun spokenDuration(seconds: Long): String {
    val parts = listOfNotNull(
        android.icu.util.Measure(seconds / 60, android.icu.util.MeasureUnit.MINUTE).takeIf { seconds >= 60 },
        android.icu.util.Measure(seconds % 60, android.icu.util.MeasureUnit.SECOND).takeIf { seconds < 60 || seconds % 60 != 0L })
    return android.icu.text.MeasureFormat.getInstance(java.util.Locale.getDefault(), android.icu.text.MeasureFormat.FormatWidth.WIDE)
        .formatMeasures(*parts.toTypedArray())
}

/**
 * The age counts when the sheet opens. A notice that came later would move the command under the reader.
 * An unusable phone clock is the exception: its notice also comes when the sheet is already open.
 */
internal fun approvalTimingNotice(status: TrackedRequestStatus, initialAgeMs: Long): Int? = when {
    status.timing.clockUncertain -> R.string.approval_check_time
    status.status.lateObservation -> R.string.approval_observed_late
    initialAgeMs >= 20_000 -> R.string.approval_age_warning
    else -> null
}

/** Its own strip, so nobody takes it for a part of the command. It is not red, because nothing is known to be wrong. */
@Composable
private fun ApprovalTimingNotice(label: Int, modifier: Modifier) = Column(modifier.fillMaxWidth().background(MaterialTheme.colorScheme.primaryContainer)) {
    Text(stringResource(label), Modifier.padding(horizontal = Side, vertical = 10.dp).semantics { liveRegion = LiveRegionMode.Polite },
        color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium))
    Rule(1.dp)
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
    val closeSheet = LocalSheetClose.current
    val confirmed = outcome == ApprovalResult.APPROVED || outcome == ApprovalResult.DENIED
    var announced by rememberSaveable { mutableStateOf<ApprovalResult?>(null) }
    LaunchedEffect(outcome) {
        if (announced != outcome) {
            approvalFeedback(announced, outcome)?.let(view::performHapticFeedback)
            announced = outcome
        }
        if (confirmed) { delay(1_500); closeSheet(onClose) }
    }
    val label = when (outcome) {
        ApprovalResult.APPROVED -> R.string.approval_approved
        ApprovalResult.DENIED -> R.string.approval_denied
        ApprovalResult.EXPIRED -> R.string.approval_expired
        ApprovalResult.TIME_RAN_OUT -> R.string.approval_time_ran_out
        ApprovalResult.UNCONFIRMED -> R.string.approval_send_unknown
        ApprovalResult.CANCELLED -> R.string.approval_cancelled
        ApprovalResult.REQUESTER_EXITED -> R.string.approval_requester_exited
        ApprovalResult.OTHER_PHONE -> R.string.approval_other_phone
        ApprovalResult.PENDING, ApprovalResult.UNAVAILABLE -> R.string.approval_load_failed
    }
    val mark = when (outcome) {
        ApprovalResult.APPROVED -> Mark.CHECK
        ApprovalResult.DENIED -> Mark.CROSS
        ApprovalResult.EXPIRED, ApprovalResult.TIME_RAN_OUT -> Mark.CLOCK
        ApprovalResult.CANCELLED, ApprovalResult.REQUESTER_EXITED, ApprovalResult.OTHER_PHONE -> Mark.DASH
        ApprovalResult.UNCONFIRMED, ApprovalResult.PENDING, ApprovalResult.UNAVAILABLE -> Mark.QUESTION
    }
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.padding(top = 1.dp)) { StateMark(mark, size = 24.dp) }
        ApprovalAnnouncement(label, if (confirmed || outcome == ApprovalResult.EXPIRED) MaterialTheme.typography.titleLarge else LocalTextStyle.current)
    }
    if (outcome == ApprovalResult.EXPIRED) Text(stringResource(R.string.approval_expired_detail))
    if (!confirmed && !sending) ApprovalCloseButton(onClose)
}

@Composable
internal fun ApprovalAnnouncement(label: Int, style: TextStyle = LocalTextStyle.current) {
    Text(stringResource(label), style = style, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
}

@Composable
internal fun ApprovalCloseButton(onClose: () -> Unit) {
    val closeSheet = LocalSheetClose.current
    OutlinedButton(onClick = { closeSheet(onClose) }, modifier = Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.approval_close))
    }
}

@Composable
internal fun ApprovalLoadingContent() {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        listOf(.32f, .72f, 1f, .46f).forEach { width ->
            Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.small,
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

/** [approveReady]: nothing stops Approve, except perhaps [approveNeedsReading]. */
@Composable
internal fun ApprovalDecisionButtons(
    showDeny: Boolean, denyEnabled: Boolean, approveLabel: Int?, approveReady: Boolean,
    onDeny: () -> Unit, onApprove: () -> Unit, approveNeedsReading: Boolean = false,
) {
    Answers(
        no = if (showDeny) Answer(stringResource(R.string.approval_deny), denyEnabled, onClick = onDeny) else null,
        yes = approveLabel?.let {
            Answer(stringResource(it), approveReady && !approveNeedsReading, if (approveNeedsReading) stringResource(R.string.approval_read_first) else null,
                opening = approveReady && approveNeedsReading && LocalApprovalOpening.current, onClick = onApprove)
        },
    )
}
