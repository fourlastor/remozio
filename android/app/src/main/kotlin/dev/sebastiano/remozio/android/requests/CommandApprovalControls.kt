package dev.sebastiano.remozio.android.requests

import android.app.KeyguardManager
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.biometrics.*
import dev.remozio.phone.enrollment.*
import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.ElapsedInstant
import dev.remozio.phone.requests.RequestLimits
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.sebastiano.remozio.android.ui.OutlinedButton
import dev.sebastiano.remozio.android.ui.TextButton

/** Approve needs the connection. A wait shorter than this shows nothing. */
private const val APPROVAL_SLOW_AFTER_MILLIS = 1_000L

/** Someone looks at this screen and wants to answer, so a failure shows earlier than on the other screens. */
private const val APPROVAL_UNREACHABLE_AFTER_MILLIS = 10_000L

/** The host supplies a sender bound to this trusted enrollment. Returning means write completion, not Mac acceptance. */
internal class CommandApprovalContext(
    val record: StoredPhoneEnrollment,
    val limits: RequestLimits,
    val connectionState: StateFlow<CommandConnectionState>,
    val reconnect: () -> Unit,
    val onRepair: (() -> Unit)?,
    val reportRepair: suspend (BiometricRecoveryReason) -> Unit,
    /** The application delivers a denial. Without it, the sheet offers no Deny. */
    val denials: DenialQueue? = null,
    /** With `again`, an earlier send of this message may be lost, so its connection is replaced first. */
    val sendWithRefusal: suspend (ApprovalMessage, again: Boolean, ((DecisionRefusalFrame.Reason, () -> Boolean) -> Unit)?) -> Unit,
) {
    suspend fun send(message: ApprovalMessage) = sendWithRefusal(message, false, null)
}

internal data class CommandActionAvailability(val execute: Boolean, val decline: Boolean)
internal fun commandActionAvailability(session: CommandRequestSession, record: StoredPhoneEnrollment, now: () -> ElapsedInstant): CommandActionAvailability {
    val enrollment = record.enrollment
    if (record.phase != EnrollmentPhase.ACTIVE || !session.isBoundToAuthority(enrollment.macID.copyBytes(),
            enrollment.accountID.copyBytes(), enrollment.authorityPublicKey.copyBytes())) return CommandActionAvailability(false, false)
    fun allowed(choice: ActionChoice, key: EnrollmentKeyReference) = try {
        session.withPendingDecision(now, enrollment.phoneID.copyBytes(), key.keyID.copyBytes(),
            CapturedAction(choice, ActionScope.CurrentRequest)) { true }
    } catch (_: Exception) { false }
    return CommandActionAvailability(allowed(ActionChoice.EXECUTE, enrollment.biometricKey),
        allowed(ActionChoice.DECLINE, enrollment.decisionKey))
}

internal fun biometricRecoveryMessage(reason: BiometricRecoveryReason): Int = when (reason) {
    BiometricRecoveryReason.LEGACY_POLICY -> R.string.command_biometric_legacy_recovery
    BiometricRecoveryReason.BIOMETRIC_CHANGED -> R.string.approval_biometric_changed
}

internal enum class CommandActionStage { IDLE, PREPARING, BIOMETRIC, SENDING, AWAITING, UNAVAILABLE, UNCERTAIN, REFUSED }

internal enum class ChoiceStep { WAIT, RUN, STOP_PROMPT, DROP }

/** What to do now with an action that the user tapped on the notification. */
internal fun notificationChoiceStep(
    choice: NotificationChoice,
    stage: CommandActionStage,
    answered: Boolean,
    /** The user can answer on this sheet now. */
    mayChoose: Boolean,
    /** Only an approval waits for the connection. */
    connected: Boolean,
    availability: CommandActionAvailability,
    requiresReview: Boolean,
    /** The notification had room for the whole command. Otherwise its user approved something that they did not see. */
    commandWasWhole: Boolean,
): ChoiceStep = when {
    // An answer already exists. A second one could contradict it.
    answered -> ChoiceStep.DROP
    choice == NotificationChoice.APPROVE && !commandWasWhole -> ChoiceStep.DROP
    stage == CommandActionStage.PREPARING || stage == CommandActionStage.BIOMETRIC ->
        if (choice == NotificationChoice.DENY) ChoiceStep.STOP_PROMPT else ChoiceStep.DROP
    !mayChoose -> ChoiceStep.WAIT
    choice == NotificationChoice.DENY -> if (availability.decline) ChoiceStep.RUN else ChoiceStep.WAIT
    connected && availability.execute && !requiresReview -> ChoiceStep.RUN
    else -> ChoiceStep.WAIT
}

/** All state is in memory. Tickets reject work and callbacks from replaced or stopped views. */
internal class CommandActionAttempt {
    private var ticket: Any? = null
    fun begin(): Any = Any().also { ticket = it }
    fun owns(value: Any) = ticket === value
    fun invalidate() { ticket = null }
}

internal class CommandApprovalViewState {
    val attempts = CommandActionAttempt()
    var stage by mutableStateOf(CommandActionStage.IDLE)
    private var announcedStage = CommandActionStage.IDLE
    var retained by mutableStateOf<ApprovalMessage?>(null)
    private var openSend: Job? = null

    /** At most one send is open, so [cancelSend] always ends every send. */
    fun launchSend(scope: CoroutineScope, send: suspend CoroutineScope.() -> Unit) {
        cancelSend()
        openSend = scope.launch(block = send)
    }

    fun cancelSend() {
        openSend?.cancel()
        openSend = null
    }

    val decisionMayHaveReachedMac: Boolean
        get() = retained != null && when (stage) {
            CommandActionStage.SENDING, CommandActionStage.AWAITING, CommandActionStage.UNCERTAIN -> true
            else -> false
        }
    var biometricRecovery by mutableStateOf<BiometricRecoveryReason?>(null)
        private set

    var biometricFailure by mutableStateOf<CommandBiometricFailure?>(null)
    var lockedOutUntil by mutableLongStateOf(0L)

    fun biometricFailed(failure: CommandBiometricFailure) {
        biometricFailure = failure
        if (failure == CommandBiometricFailure.LOCKOUT) lockedOutUntil = android.os.SystemClock.elapsedRealtime() + 30_000L
        stage = CommandActionStage.IDLE
    }

    var refusal by mutableStateOf<DecisionRefusalFrame.Reason?>(null)
        private set

    fun requireBiometricRecovery(ticket: Any, reason: BiometricRecoveryReason) {
        if (!attempts.owns(ticket)) return
        biometricRecovery = reason
        stage = CommandActionStage.IDLE
    }

    fun clear() {
        attempts.invalidate()
        cancelSend()
        retained = null
        refusal = null
        biometricRecovery = null
        biometricFailure = null
        lockedOutUntil = 0L
        stage = CommandActionStage.IDLE
        announcedStage = CommandActionStage.IDLE
    }

    fun enterActionStage(): Boolean {
        val next = stage
        if (next == announcedStage) return false
        announcedStage = next
        return next == CommandActionStage.REFUSED || next == CommandActionStage.UNAVAILABLE ||
            next == CommandActionStage.UNCERTAIN
    }

    fun refuse(ticket: Any, message: ApprovalMessage, reason: DecisionRefusalFrame.Reason) {
        if (!attempts.owns(ticket) || retained !== message) return
        retained = null
        refusal = reason
        stage = CommandActionStage.REFUSED
    }

    fun retry(foreground: Boolean, connected: () -> Boolean, deliver: (Any, ApprovalMessage) -> Unit) {
        if (!foreground || stage !in setOf(CommandActionStage.UNCERTAIN, CommandActionStage.UNAVAILABLE) || !connected()) return
        val message = retained ?: return
        deliver(attempts.begin(), message)
    }

    suspend fun deliver(ticket: Any, message: ApprovalMessage, send: suspend (ApprovalMessage, again: Boolean) -> Unit) {
        if (!attempts.owns(ticket)) return
        val previouslyUncertain = stage == CommandActionStage.UNCERTAIN
        retained = message
        refusal = null
        stage = CommandActionStage.SENDING
        try {
            send(message, previouslyUncertain)
            if (attempts.owns(ticket) && retained === message) stage = CommandActionStage.AWAITING
        } catch (_: CommandDecisionNotSent) {
            if (!attempts.owns(ticket) || retained !== message) return
            if (previouslyUncertain) {
                stage = CommandActionStage.UNCERTAIN
            } else {
                stage = CommandActionStage.UNAVAILABLE
            }
        } catch (cancelled: CancellationException) {
            if (attempts.owns(ticket) && retained === message) stage = CommandActionStage.UNCERTAIN
            throw cancelled
        } catch (_: Exception) {
            if (attempts.owns(ticket) && retained === message) stage = CommandActionStage.UNCERTAIN
        }
    }
}

@Composable
internal fun CommandApprovalControls(
    session: CommandRequestSession,
    context: CommandApprovalContext,
    status: TrackedRequestStatus?,
    state: CommandApprovalViewState,
    promptContext: CommandPromptContext,
    /** The end of the command was not on the screen yet. */
    requiresReview: Boolean = false,
    choice: NotificationChoice? = null,
    /** Without this, an Approve from the notification never runs. */
    commandWasWhole: Boolean = false,
    takeChoice: (checked: NotificationChoice) -> Boolean = { false },
    onClose: () -> Unit,
    content: @Composable (controls: @Composable () -> Unit) -> Unit,
) {
    if (status?.status?.phase !in setOf(RequestPhase.QUEUED, RequestPhase.PRESENTED)) return
    val target = remember(session, context.record) { CommandNotificationTarget.from(context.record, session) }
    if (context.denials != null) {
        val denied by context.denials.denied.collectAsStateWithLifecycle()
        val pending by context.denials.pending.collectAsStateWithLifecycle()
        if (target.encode() in denied) {
            // Leaving the controls below closes an open biometric prompt.
            if (choice != null) LaunchedEffect(choice) { takeChoice(choice) }
            content {
                Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    ApprovalAnnouncement(if (target.encode() in pending) R.string.approval_denying else R.string.approval_denial_unconfirmed)
                    ApprovalCloseButton(onClose)
                }
            }
            return
        }
    }
    val activity = LocalActivity.current as? ComponentActivity
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val scope = rememberCoroutineScope()
    key(session, context.record, context.limits, lifecycle) {
        val sender by rememberUpdatedState(context.sendWithRefusal)
        val repairReporter by rememberUpdatedState(context.reportRepair)
        val connectionState by context.connectionState.collectAsStateWithLifecycle()
        val connected = connectionState == CommandConnectionState.CONNECTED
        val attempts = state.attempts
        var prompt by remember { mutableStateOf<CommandBiometricPrompt?>(null) }
        var job by remember { mutableStateOf<Job?>(null) }
        var repairJob by remember { mutableStateOf<Job?>(null) }
        var foreground by remember { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
        val availability = commandActionAvailability(session, context.record, RequestElapsedClock::now)

        fun biometricsMissing() = activity?.getSystemService(BiometricManager::class.java)
            ?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED

        fun stop() {
            attempts.invalidate()
            state.cancelSend()
            job?.cancel(); job = null
            repairJob?.cancel(); repairJob = null
            prompt?.close(); prompt = null
            state.stage = when (state.stage) {
                CommandActionStage.SENDING, CommandActionStage.AWAITING -> CommandActionStage.UNCERTAIN
                CommandActionStage.PREPARING, CommandActionStage.BIOMETRIC -> CommandActionStage.IDLE
                else -> state.stage
            }
        }
        DisposableEffect(session, context.record, context.limits, lifecycle) {
            val observer = LifecycleEventObserver { _, event ->
                foreground = lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
                if (event == Lifecycle.Event.ON_STOP) stop()
                if (event == Lifecycle.Event.ON_RESUME && state.biometricFailure == CommandBiometricFailure.NOT_ENROLLED &&
                    !biometricsMissing()) state.biometricFailure = null
            }
            lifecycle.addObserver(observer)
            onDispose { lifecycle.removeObserver(observer); stop() }
        }

        fun deliver(ticket: Any, message: ApprovalMessage) {
            if (!attempts.owns(ticket)) return
            state.launchSend(scope) {
                state.deliver(ticket, message) { decision, again ->
                    sender(decision, again) { reason, isCurrent ->
                        scope.launch {
                            if (foreground && isCurrent()) state.refuse(ticket, decision, reason)
                        }
                    }
                }
            }
        }

        fun requireRecovery(ticket: Any, reason: BiometricRecoveryReason) {
            if (!attempts.owns(ticket)) return
            state.requireBiometricRecovery(ticket, reason)
            if (foreground) {
                repairJob?.cancel()
                repairJob = scope.launch {
                    if (foreground && attempts.owns(ticket)) repairReporter(reason)
                }
            }
        }

        fun unlocked() = activity?.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false

        fun mayDecide() = foreground && activity != null && unlocked() && state.retained == null &&
            state.stage in setOf(CommandActionStage.IDLE, CommandActionStage.UNAVAILABLE, CommandActionStage.REFUSED)

        /** The application sends it. The sheet has nothing more to show. */
        fun deny() {
            val denials = context.denials ?: return
            if (!mayDecide() || !commandActionAvailability(session, context.record, RequestElapsedClock::now).decline) return
            denials.deny(target)
            onClose()
        }

        fun approve() {
            if (!mayDecide() || activity == null || state.biometricRecovery != null || requiresReview ||
                state.lockedOutUntil > android.os.SystemClock.elapsedRealtime() ||
                context.denials?.denied?.value?.contains(target.encode()) == true ||
                context.connectionState.value != CommandConnectionState.CONNECTED) return
            if (biometricsMissing()) {
                state.biometricFailed(CommandBiometricFailure.NOT_ENROLLED)
                return
            }
            state.biometricFailure = null
            val ticket = attempts.begin()
            state.stage = CommandActionStage.PREPARING
            job = scope.launch {
                try {
                    var loaded: AndroidCommandBiometrics? = null
                    try {
                        withContext(Dispatchers.IO) {
                            loaded = AndroidCommandBiometrics.load(context.record, session, context.limits, RequestElapsedClock::now)
                        }
                        if (!attempts.owns(ticket)) return@launch
                        if (context.connectionState.value != CommandConnectionState.CONNECTED) {
                            state.stage = CommandActionStage.UNAVAILABLE
                            return@launch
                        }
                        val native = CommandBiometricPrompt(activity, checkNotNull(loaded), promptContext)
                        loaded = null
                        prompt = native
                        state.stage = CommandActionStage.BIOMETRIC
                        native.authenticate { result ->
                            native.close()
                            if (!attempts.owns(ticket)) return@authenticate
                            prompt = null
                            when (result) {
                                is CommandBiometricResult.Signed -> deliver(ticket, result.message)
                                CommandBiometricResult.Cancelled -> state.stage = CommandActionStage.IDLE
                                CommandBiometricResult.Unavailable -> state.biometricFailed(CommandBiometricFailure.UNAVAILABLE)
                                is CommandBiometricResult.Failed -> state.biometricFailed(result.failure)
                                is CommandBiometricResult.RecoveryRequired -> requireRecovery(ticket, result.reason)
                            }
                        }
                    } finally { loaded?.close() }
                } catch (cancelled: CancellationException) {
                    if (attempts.owns(ticket)) state.stage = CommandActionStage.UNAVAILABLE
                    throw cancelled
                } catch (failure: BiometricRecoveryRequired) {
                    requireRecovery(ticket, failure.reason)
                } catch (_: Exception) {
                    if (attempts.owns(ticket)) state.biometricFailed(CommandBiometricFailure.UNAVAILABLE)
                }
            }
        }

        val busy = state.stage in setOf(CommandActionStage.PREPARING, CommandActionStage.BIOMETRIC,
            CommandActionStage.SENDING, CommandActionStage.AWAITING)
        val mayChoose = !busy && state.retained == null && foreground && unlocked()
        val step = choice?.let {
            notificationChoiceStep(it, state.stage, state.retained != null, mayChoose, connected, availability, requiresReview, commandWasWhole)
        }
        // A newer choice restarts this effect with its own step.
        if (choice != null && step != null) LaunchedEffect(choice, step) {
            when (step) {
                // The prompt closes first. The next step then runs the Deny.
                ChoiceStep.STOP_PROMPT -> stop()
                ChoiceStep.DROP -> takeChoice(choice)
                ChoiceStep.RUN -> if (takeChoice(choice)) { if (choice == NotificationChoice.APPROVE) approve() else deny() }
                ChoiceStep.WAIT -> Unit
            }
        }
        val lockout by produceState(state.lockedOutUntil > android.os.SystemClock.elapsedRealtime(), state.lockedOutUntil) {
            val remaining = state.lockedOutUntil - android.os.SystemClock.elapsedRealtime()
            value = remaining > 0
            if (remaining > 0) { delay(remaining); value = false }
        }
        // The automatic attempts change the state all the time. Only a connection, or a new try by the user, starts this again.
        var tries by remember { mutableIntStateOf(0) }
        var slow by remember(connected, tries) { mutableStateOf(false) }
        var offerReconnect by remember(connected, tries) { mutableStateOf(false) }
        LaunchedEffect(connected, tries) {
            if (!connected) {
                delay(APPROVAL_SLOW_AFTER_MILLIS); slow = true
                delay(APPROVAL_UNREACHABLE_AFTER_MILLIS - APPROVAL_SLOW_AFTER_MILLIS); offerReconnect = true
            }
        }
        content {
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val stage = state.stage
                val failure = state.biometricFailure
                when {
                    stage == CommandActionStage.REFUSED -> {
                        ApprovalAnnouncement(R.string.approval_refused)
                        ApprovalCloseButton(onClose)
                    }
                    busy -> {
                        val signing = stage == CommandActionStage.PREPARING || stage == CommandActionStage.BIOMETRIC
                        val text = if (signing) R.string.command_action_preparing
                            else R.string.approval_approving
                        if (stage == CommandActionStage.SENDING || stage == CommandActionStage.AWAITING) {
                            androidx.compose.material3.LinearProgressIndicator(Modifier.fillMaxWidth())
                        }
                        ApprovalAnnouncement(text)
                    }
                    state.retained != null || stage == CommandActionStage.UNAVAILABLE -> {
                        val uncertain = stage == CommandActionStage.UNCERTAIN
                        ApprovalAnnouncement(if (uncertain) R.string.approval_send_unknown else R.string.approval_not_sent)
                        OutlinedButton(onClick = {
                            if (state.retained == null) state.stage = CommandActionStage.IDLE
                            else state.retry(foreground && unlocked(), {
                                context.connectionState.value == CommandConnectionState.CONNECTED &&
                                    (availability.execute || availability.decline)
                            }, ::deliver)
                        }, enabled = foreground && connected && unlocked(), modifier = Modifier.fillMaxWidth()) {
                            Text(stringResource(if (uncertain) R.string.approval_send_again else R.string.approval_try_again))
                        }
                        ApprovalCloseButton(onClose)
                    }
                    else -> {
                        if (!connected && offerReconnect) {
                            val problem = LocalMacProblems.current[context.record.enrollment.recordID]
                            Text(if (problem != null) stringResource(R.string.approval_connection_problem, promptContext.host, problemDetail(problem))
                                else stringResource(R.string.approval_connection_failed, promptContext.host),
                                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                            TextButton(onClick = { tries++; context.reconnect() }) { Text(stringResource(R.string.approval_try_again)) }
                        } else if (!connected && slow) {
                            // Approve waits for the connection, so a longer wait must be visible. It is not a problem yet.
                            val label = stringResource(R.string.approval_getting_ready)
                            androidx.compose.material3.LinearProgressIndicator(Modifier.fillMaxWidth().semantics { contentDescription = label })
                        }
                        state.biometricRecovery?.let {
                            ApprovalAnnouncement(biometricRecoveryMessage(it))
                            context.onRepair?.let { repair ->
                                TextButton(onClick = repair, enabled = foreground) { Text(stringResource(R.string.commands_pair_again)) }
                            }
                        }
                        when (failure) {
                            CommandBiometricFailure.NOT_ENROLLED -> {
                                ApprovalAnnouncement(R.string.approval_biometric_not_enrolled)
                                TextButton(onClick = { activity?.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) },
                                    enabled = foreground) { Text(stringResource(R.string.approval_open_settings)) }
                            }
                            CommandBiometricFailure.LOCKOUT -> if (lockout) ApprovalAnnouncement(R.string.approval_biometric_lockout)
                            CommandBiometricFailure.PERMANENT_LOCKOUT -> ApprovalAnnouncement(R.string.approval_biometric_permanent_lockout)
                            CommandBiometricFailure.UNAVAILABLE -> ApprovalAnnouncement(R.string.approval_biometric_unavailable)
                            null -> Unit
                        }
                        val approve = when {
                            state.biometricRecovery != null || failure == CommandBiometricFailure.NOT_ENROLLED -> null
                            failure == CommandBiometricFailure.PERMANENT_LOCKOUT || failure == CommandBiometricFailure.UNAVAILABLE -> R.string.approval_try_again
                            else -> R.string.command_action_approve
                        }
                        val offersDeny = context.denials != null && availability.decline
                        ApprovalDecisionButtons(offersDeny, mayChoose && offersDeny,
                            approve, mayChoose && connected && !lockout && availability.execute,
                            onDeny = ::deny,
                            onApprove = ::approve, approveNeedsReading = requiresReview)
                    }
                }
            }
        }
    }
}
