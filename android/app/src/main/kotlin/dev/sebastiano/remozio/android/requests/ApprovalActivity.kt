package dev.sebastiano.remozio.android.requests

import android.app.KeyguardManager
import android.content.Intent
import android.os.Bundle
import android.view.Window
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.lifecycle.withResumed
import dev.remozio.phone.requests.ElapsedInstant
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.enrollment.PairingPhase
import dev.sebastiano.remozio.android.enrollment.PairingSetupSheet
import dev.sebastiano.remozio.android.enrollment.PairingViewModel
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull
import dev.sebastiano.remozio.android.ui.RemozioTheme

/** The launch intent is a lookup hint. Only the matching live session supplies command data. */
class ApprovalActivity : ComponentActivity() {
    private val model by lazy { ViewModelProvider(this, viewModelFactory {
        initializer { ApprovalActivityModel((application as RemozioApplication).missedRequests::settle) }
    })[ApprovalActivityModel::class.java] }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as RemozioApplication
        val target = model.target ?: CommandNotificationTarget.decode(savedInstanceState?.getString(STATE_TARGET))
            ?: CommandNotificationIntents.approvalTarget(intent)
        if (target == null) {
            finish()
            return
        }
        // A restored activity already used its choice, or lost it with the process.
        val choice = if (savedInstanceState == null) CommandNotificationIntents.approvalChoice(intent) else null
        if (model.target == null) model.open(target, choice)
        enableEdgeToEdge()
        val protected = protectApprovalWindow(window)
        val pairing = ViewModelProvider(this, PairingViewModel.Factory(app))[PairingViewModel::class.java]
        setContent {
            // After an unlock from the notification, Android opens this activity before it reports the phone as unlocked.
            val unlocked by produceState(!isDeviceLocked()) {
                value = withTimeoutOrNull(UNLOCK_WAIT_MILLIS) {
                    while (isDeviceLocked()) delay(50)
                    true
                } == true
                if (!value) finish()
            }
            if (unlocked) RemozioTheme {
                if (protected) {
                    val repair by pairing.state.collectAsStateWithLifecycle()
                    val selected = model.target
                    if (repair.phase == PairingPhase.CLOSED && selected != null) {
                        val problems by app.relayRoutes.problems.collectAsStateWithLifecycle()
                        CompositionLocalProvider(LocalMacProblems provides problems) { key(selected) {
                            ApprovalRequest(app.foregroundCommands, app.denials, selected, model, {
                                if (model.target === selected && !model.openWaiting()) finish()
                            }) { request ->
                                if (model.target === selected) {
                                    model.endReview()
                                    pairing.openRecovery(request.owner.recordID)
                                }
                            }
                        } }
                    } else PairingSetupSheet(pairing, this)
                } else ApprovalWindow(onClose = ::finish) {
                    ApprovalMessageContent(R.string.approval_unprotected, ::finish)
                }
            }
        }
    }

    private fun isDeviceLocked() = getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false

    override fun onNewIntent(intent: Intent) {
        val target = CommandNotificationIntents.approvalTarget(intent)
        if (target != null && model.open(target, CommandNotificationIntents.approvalChoice(intent))) setIntent(intent)
        super.onNewIntent(intent)
    }

    override fun onStop() {
        super.onStop()
        // The user left. A choice must not act when they come back later.
        if (!isChangingConfigurations) model.dropChoice()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        model.target?.let { outState.putString(STATE_TARGET, it.encode()) }
    }

    private companion object {
        const val STATE_TARGET = "approval.target"
        const val UNLOCK_WAIT_MILLIS = 10_000L
    }
}

internal fun protectApprovalWindow(window: Window): Boolean = try {
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    window.setHideOverlayWindows(true)
    true
} catch (_: SecurityException) {
    false
}

internal class ApprovalActivityModel(
    /** The user sees this request, so it cannot become a missed one. */
    private val onOpened: (CommandNotificationTarget) -> Unit,
) : ViewModel() {
    var target by mutableStateOf<CommandNotificationTarget?>(null)
        private set
    var request by mutableStateOf<ScopedCommandRequest?>(null)
        private set
    var ended by mutableStateOf(false)
        private set
    /** The user chose this request while another one was open. It opens when the user leaves that one. */
    var waiting by mutableStateOf<CommandNotificationTarget?>(null)
        private set
    private var waitingChoice: NotificationChoice? = null
    /** The notification action for [target] that has not run yet. It runs at most once. */
    var choice by mutableStateOf<NotificationChoice?>(null)
        private set

    var actions = CommandApprovalViewState()
        private set
    /** The end of the command was on the screen, or the notification showed the whole command. */
    var commandWasShown by mutableStateOf(false)
        private set

    fun open(candidate: CommandNotificationTarget, choice: NotificationChoice? = null,
             clock: () -> ElapsedInstant = RequestElapsedClock::now): Boolean {
        if (ended) return false
        if (target?.encode() == candidate.encode()) {
            waiting = null
            waitingChoice = null
            if (choice != null) this.choice = choice
            return false
        }
        if (mustKeepRequest(clock)) {
            if (choice != null || waiting?.encode() != candidate.encode()) waitingChoice = choice
            waiting = candidate
            return false
        }
        show(candidate, choice)
        return true
    }

    fun dropChoice() {
        choice = null
        waitingChoice = null
    }

    /**
     * Uses up [checked], also when its decision cannot start. The sheet then explains why.
     * Returns false and keeps a newer choice, because nobody checked that one yet.
     */
    fun takeChoice(checked: NotificationChoice): Boolean {
        if (choice != checked) return false
        choice = null
        return true
    }

    /** Call only when the user leaves the current request, or when its result was shown. */
    fun openWaiting(): Boolean {
        val next = waiting ?: return false
        if (ended) return false
        show(next, waitingChoice)
        return true
    }

    /** Lets a new session for the same target replace one that cannot recover. An uncertain answer stays visible. */
    fun reload() {
        if (actions.stage != CommandActionStage.SENDING && !actions.decisionMayHaveReachedMac) resetRequest()
    }

    private fun mustKeepRequest(clock: () -> ElapsedInstant): Boolean {
        when (actions.stage) {
            CommandActionStage.PREPARING, CommandActionStage.BIOMETRIC, CommandActionStage.SENDING -> return true
            else -> Unit
        }
        request?.let { current ->
            val snapshot = current.session.snapshot(clock)
            val outcome = snapshot.status?.let {
                approvalResult(it, current.connection.record.enrollment.phoneID.copyBytes(), actions.decisionMayHaveReachedMac)
            }
            if (outcome == ApprovalResult.PENDING || outcome == ApprovalResult.UNCONFIRMED ||
                (outcome == null && (!snapshot.closed || actions.decisionMayHaveReachedMac))) return true
        }
        return false
    }

    private fun show(next: CommandNotificationTarget, nextChoice: NotificationChoice?) {
        resetRequest()
        actions = CommandApprovalViewState()
        waiting = null
        waitingChoice = null
        choice = nextChoice
        target = next
    }

    fun bind(target: CommandNotificationTarget, candidate: ScopedCommandRequest) {
        if (!ended && this.target === target && request == null && target.matches(candidate)) {
            request = candidate
            onOpened(target)
        }
    }

    fun commandShown() {
        if (request != null && !ended) commandWasShown = true
    }

    fun endReview() {
        ended = true
        waiting = null
        dropChoice()
        resetRequest()
    }

    private fun resetRequest() {
        request = null
        commandWasShown = false
        actions.clear()
    }

    override fun onCleared() = endReview()
}

@Composable
private fun ApprovalRequest(
    runtime: ForegroundCommandConnections,
    denials: DenialQueue,
    target: CommandNotificationTarget,
    model: ApprovalActivityModel,
    onClose: () -> Unit,
    onRepair: (ScopedCommandRequest) -> Unit,
) {
    if (model.ended) {
        LaunchedEffect(Unit) { onClose() }
        return
    }
    val foreground by runtime.state.collectAsStateWithLifecycle()
    val owners = (foreground as? ForegroundCommandState.Ready)?.owners.orEmpty()
    val inbox = remember(owners) { observeCommandInbox(owners) }
    val requests by inbox.collectAsStateWithLifecycle(initialValue = emptyList())
    LaunchedEffect(target, requests, owners) {
        requests.singleOrNull { it.isCurrent(owners) && target.matches(it) }?.let { model.bind(target, it) }
    }

    val request = model.request
    val reviewState = rememberSaveableStateHolder()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val denyNow = request == null && model.choice == NotificationChoice.DENY
    if (denyNow) {
        // The user read the request in the notification. The denial needs nothing that this sheet could still load.
        LaunchedEffect(lifecycle) {
            lifecycle.withResumed {
                if (model.takeChoice(NotificationChoice.DENY)) {
                    denials.deny(target)
                    onClose()
                }
            }
        }
    } else if (request == null) {
        var attempt by remember { mutableIntStateOf(0) }
        var loading by remember { mutableStateOf(false) }
        var timedOut by remember { mutableStateOf(false) }
        LaunchedEffect(attempt) {
            loading = false
            timedOut = false
            delay(300)
            loading = true
            delay(4_700)
            timedOut = true
        }
        ApprovalWindow(onClose = onClose) {
            if (timedOut) ApprovalMessageContent(R.string.approval_load_failed, onClose, onRetry = {
                runtime.refresh()
                attempt++
            }) else if (loading) {
                ApprovalLoadingContent()
            }
        }
    } else {
        val current = request.isCurrent(owners)
        val approval = remember(request, runtime, onRepair) {
            request.connection.approval(request.session, onRepair = { onRepair(request) }, denials = denials) {
                runtime.reconnect(request.connection)
            }
        }
        if (current) {
            val accountSuffix = commandReviewAccountSuffix(request.owner, owners)
            val macName = commandMacLabel(request.owner, owners) +
                accountSuffix?.let { " · " + stringResource(R.string.commands_account_suffix, it) }.orEmpty()
            CommandRequestApproval(request.session, macName, approval, model, reviewState, onClose)
        } else {
            val sending = model.actions.stage == CommandActionStage.SENDING
            ApprovalWindow(onClose = onClose, sending = sending) {
                when {
                    sending || foreground == ForegroundCommandState.Stopped || foreground == ForegroundCommandState.Loading ->
                        ApprovalLoadingContent()
                    model.actions.decisionMayHaveReachedMac ->
                        ApprovalMessageContent(R.string.approval_send_unknown, onClose)
                    else -> ApprovalMessageContent(R.string.approval_load_failed, onClose, onRetry = {
                        model.reload()
                        runtime.refresh()
                    })
                }
            }
        }
    }
}
