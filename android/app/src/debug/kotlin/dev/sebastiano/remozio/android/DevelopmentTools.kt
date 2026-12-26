package dev.sebastiano.remozio.android

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.ui.platform.LocalContext
import dev.remozio.phone.requests.RequestTiming
import dev.remozio.phone.requests.TrackedRequestStatus

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import dev.sebastiano.remozio.android.requests.ApprovalDecisionButtons
import dev.sebastiano.remozio.android.requests.ApprovalCommandText
import dev.sebastiano.remozio.android.requests.ApprovalMacName
import dev.sebastiano.remozio.android.requests.ApprovalMargins
import dev.sebastiano.remozio.android.requests.ApprovalOutcome
import dev.sebastiano.remozio.android.requests.ApprovalResult
import dev.sebastiano.remozio.android.requests.ApprovalReview
import dev.sebastiano.remozio.android.requests.ApprovalWindow
import dev.sebastiano.remozio.android.requests.RequestStatusCard
import dev.sebastiano.remozio.android.requests.approvalDetails
import dev.sebastiano.remozio.android.requests.approvalRequester
import dev.remozio.protocol.CborLimits
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.CommandCapture
import dev.remozio.protocol.DeterministicCbor
import dev.remozio.protocol.RequestPhase
import dev.remozio.protocol.RequestStatusPayload
import dev.remozio.protocol.RequestStatusReason
import dev.sebastiano.remozio.android.ui.RemozioTheme

private enum class SampleScene(val label: Int) {
    PENDING(R.string.open_sample_command),
    STREAMS(R.string.open_sample_streams),
    PIPES(R.string.open_sample_pipes),
    FLAGS(R.string.open_sample_flags),
    ESTIMATE_PASSED(R.string.open_sample_estimate),
    EXPIRED(R.string.open_sample_expired),
    DISAPPEARED(R.string.open_sample_disappeared),
    UNKNOWN(R.string.open_sample_unknown),
    CLOCK_UNCERTAIN(R.string.open_sample_clock),
}

/** The screenshot activity displays only bundled sample data. */
open class ApprovalSheetPreviewActivity : ComponentActivity() {
    protected enum class Scene { SHORT, LONG, EXPIRED, DARK, LARGE_FONT, UNUSUAL }
    protected open val scene = Scene.SHORT

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val expired = scene == Scene.EXPIRED
        val status = sampleStatus(if (expired) SampleScene.EXPIRED else SampleScene.PENDING,
            ageMs = if (scene == Scene.SHORT) 5_000uL else 24_000uL)
        val bounds = CborLimits(8192, 16, 1024)
        val sample = resources.openRawResource(R.raw.sample_command).use { it.readBytes() }
        val capture = CommandCapture(previewSample(sample, bounds), bounds)
        val command = ApprovalCommandText(capture.executable.path, capture.arguments)
        setContent {
            RemozioTheme(darkTheme = scene == Scene.DARK) {
                val height = with(LocalDensity.current) { LocalWindowInfo.current.containerSize.height.toDp() } * .9f
                var shown by remember { mutableStateOf(false) }
                ModalBottomSheet(onDismissRequest = ::finish, dragHandle = null,
                    sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden,
                        enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))) {
                    val density = LocalDensity.current
                    val fontScale = if (scene == Scene.LARGE_FONT) 2f else density.fontScale
                    CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                        Column(Modifier.fillMaxWidth().heightIn(max = height).padding(top = 18.dp, bottom = 14.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            if (expired) ApprovalMargins {
                                ApprovalMacName(stringResource(R.string.sample_mac))
                                ApprovalOutcome(ApprovalResult.EXPIRED, ::finish)
                            } else ApprovalReview(capture, status, stringResource(R.string.sample_mac), command, "", shown, { shown = true }) { body ->
                                body {
                                    ApprovalDecisionButtons(
                                        showDeny = true, denyEnabled = false,
                                        approveLabel = R.string.command_action_approve,
                                        approveEnabled = shown, onDeny = {}, onApprove = {}, approveNeedsReading = !shown,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun previewSample(sample: ByteArray, limits: CborLimits): ByteArray {
        if (scene != Scene.SHORT && scene != Scene.LONG && scene != Scene.UNUSUAL) return sample
        fun bytes(value: String) = CborValue.Bytes(value.encodeToByteArray())
        val fields = (DeterministicCbor.decode(sample, limits) as CborValue.Fields).values
        val updated = when (scene) {
            Scene.SHORT -> {
                val executable = (fields.getValue(1u) as CborValue.Fields).values
                fields + mapOf(
                    1uL to CborValue.Fields(executable + (0uL to bytes("/usr/bin/id"))),
                    2uL to CborValue.ArrayValue(listOf(bytes("id"), bytes("-u"))),
                )
            }
            Scene.LONG -> {
                val alternate = ("sample program name " + "alternate ".repeat(48)).trimEnd()
                fields + (2uL to CborValue.ArrayValue(listOf(bytes(alternate), bytes("sample"))))
            }
            else -> fields + (2uL to CborValue.ArrayValue(listOf(bytes("sample\u202Ename"), bytes("sample"))))
        }
        return DeterministicCbor.encode(CborValue.Fields(updated), limits)
    }
}

class ApprovalSheetLongPreviewActivity : ApprovalSheetPreviewActivity() { override val scene = Scene.LONG }
class ApprovalSheetExpiredPreviewActivity : ApprovalSheetPreviewActivity() { override val scene = Scene.EXPIRED }
class ApprovalSheetDarkPreviewActivity : ApprovalSheetPreviewActivity() { override val scene = Scene.DARK }
class ApprovalSheetLargeFontPreviewActivity : ApprovalSheetPreviewActivity() { override val scene = Scene.LARGE_FONT }
class ApprovalSheetUnusualPreviewActivity : ApprovalSheetPreviewActivity() { override val scene = Scene.UNUSUAL }

@Composable
internal fun DevelopmentTools() {
    var scene by remember { mutableStateOf<SampleScene?>(null) }
    val context = LocalContext.current
    Column {
        OutlinedButton(onClick = { context.startActivity(Intent(context, AdbEndpointProbeActivity::class.java)) }) {
            Text(stringResource(R.string.adb_probe_title))
        }
        OutlinedButton(onClick = { context.startActivity(Intent(context, BiometricProbeActivity::class.java)) }) {
            Text(stringResource(R.string.probe_title))
        }
        SampleScene.entries.forEach { sample ->
            OutlinedButton(onClick = { scene = sample }) { Text(stringResource(sample.label)) }
        }
    }
    val current = scene ?: return
    val resources = LocalResources.current
    val status = remember(current) { sampleStatus(current) }
    val capture = remember(current, resources) {
        val (resource, schema) = when (current) {
            SampleScene.PENDING, SampleScene.CLOCK_UNCERTAIN -> R.raw.sample_command to 1uL
            SampleScene.STREAMS -> R.raw.sample_command_streams to 3uL
            SampleScene.PIPES -> R.raw.sample_command_pipes to 3uL
            SampleScene.FLAGS -> R.raw.sample_command_flags to 3uL
            else -> return@remember null
        }
        val bytes = resources.openRawResource(resource).use { it.readBytes() }
        CommandCapture(bytes, CborLimits(8192, 16, 1024), expectedSchemaVersion = schema)
    }
    ApprovalWindow(onClose = { scene = null }) {
        androidx.compose.foundation.lazy.LazyColumn {
            item { Text(stringResource(R.string.sample_command_notice)) }
            if (capture != null) approvalDetails(capture, approvalRequester(capture), status, "", technical = true, raw = false,
                onTechnical = {}, onRaw = {})
            else item { RequestStatusCard(status) }
        }
    }
}

/** Static display fixtures. They never enter the verifier, tracker, or a transport. */
private fun sampleStatus(scene: SampleScene, ageMs: ULong = 24_000uL): TrackedRequestStatus {
    val phase = when (scene) {
        SampleScene.EXPIRED -> RequestPhase.EXPIRED
        SampleScene.DISAPPEARED -> RequestPhase.CANCELLED
        SampleScene.UNKNOWN -> RequestPhase.UNKNOWN
        else -> RequestPhase.PRESENTED
    }
    val reason = when (scene) {
        SampleScene.EXPIRED -> RequestStatusReason.AUTHORIZATION_EXPIRED
        SampleScene.DISAPPEARED -> RequestStatusReason.TARGET_DISAPPEARED
        SampleScene.UNKNOWN -> RequestStatusReason.OUTCOME_UNAVAILABLE
        else -> RequestStatusReason.NONE
    }
    val age = if (scene == SampleScene.ESTIMATE_PASSED) 70_000uL else ageMs
    val remaining = if (phase.isTerminal) null else 36_000uL
    val estimate = if (scene == SampleScene.ESTIMATE_PASSED) 60_000uL else null
    val id = ByteArray(16) { 1 }
    val status = RequestStatusPayload(id, id, id, ByteArray(32) { 2 }, ByteArray(32) { 3 }, 1u,
        phase, reason, id, age, remaining, estimate, false, if (phase.isTerminal) age else null,
        if (scene == SampleScene.UNKNOWN) ByteArray(16) { 4 } else null)
    return TrackedRequestStatus(status, RequestTiming(age, remaining,
        if (estimate == null) null else 0u, scene == SampleScene.CLOCK_UNCERTAIN))
}
