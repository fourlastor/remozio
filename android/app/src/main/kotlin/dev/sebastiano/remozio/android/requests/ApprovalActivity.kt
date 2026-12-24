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
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.RemozioTheme
import dev.sebastiano.remozio.android.enrollment.PairingPhase
import dev.sebastiano.remozio.android.enrollment.PairingSetupSheet
import dev.sebastiano.remozio.android.enrollment.PairingViewModel
import kotlinx.coroutines.delay

/** The launch intent is a lookup hint. Only the matching live session supplies command data. */
class ApprovalActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as RemozioApplication
        if (getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false) {
            finish()
            return
        }
        val model = ViewModelProvider(this)[ApprovalActivityModel::class.java]
        val target = CommandNotificationIntents.approvalTarget(intent)
        if (target == null) {
            finish()
            return
        }
        enableEdgeToEdge()
        val protected = protectApprovalWindow(window)
        val pairing = ViewModelProvider(this, PairingViewModel.Factory(app))[PairingViewModel::class.java]
        setContent {
            RemozioTheme {
                if (protected) {
                    val repair by pairing.state.collectAsStateWithLifecycle()
                    if (repair.phase == PairingPhase.CLOSED) {
                        ApprovalRequest(app.foregroundCommands, target, model, ::finish) { request ->
                            model.endReview()
                            pairing.openRecovery(request.owner.recordID)
                        }
                    } else PairingSetupSheet(pairing, this)
                } else ApprovalWindow(onClose = ::finish) {
                    ApprovalMessageContent(R.string.approval_unprotected, ::finish)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        // A new tap can foreground this task. The original intent still identifies this request.
        super.onNewIntent(intent)
    }
}

internal fun protectApprovalWindow(window: Window): Boolean = try {
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    window.setHideOverlayWindows(true)
    true
} catch (_: SecurityException) {
    false
}

internal class ApprovalActivityModel : ViewModel() {
    var request by mutableStateOf<ScopedCommandRequest?>(null)
        private set
    var ended by mutableStateOf(false)
        private set

    val actions = CommandApprovalViewState()
    var fullCommandOpened by mutableStateOf(false)
        private set

    fun bind(target: CommandNotificationTarget, candidate: ScopedCommandRequest) {
        if (!ended && request == null && target.matches(candidate)) request = candidate
    }

    fun openFullCommand() {
        if (request != null && !ended) fullCommandOpened = true
    }

    fun endReview() {
        ended = true
        request = null
        fullCommandOpened = false
        actions.clear()
    }

    override fun onCleared() = endReview()
}

@Composable
private fun ApprovalRequest(
    runtime: ForegroundCommandConnections,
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
    if (request == null) {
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
            request.connection.approval(request.session, onRepair = { onRepair(request) }) {
                runtime.reconnect(request.connection)
            }
        }
        if (current) CommandRequestApproval(request.session, request.owner.label, approval, model, onClose)
        else ApprovalWindow(onClose = onClose) {
            ApprovalMessageContent(R.string.approval_load_failed, onClose)
        }
    }
}
