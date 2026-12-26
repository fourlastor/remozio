package dev.sebastiano.remozio.android.requests

import android.hardware.biometrics.BiometricManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.platform.app.InstrumentationRegistry
import dev.remozio.phone.enrollment.*
import dev.remozio.phone.requests.*
import dev.remozio.protocol.*
import dev.sebastiano.remozio.android.MainActivity
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.biometrics.CommandBiometricFailure
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.After
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import dev.sebastiano.remozio.android.ui.RemozioTheme

/**
 * The real sheet with a signed synthetic request. The answer goes to a list, not to a Mac.
 * The denial goes to a list too, because the application delivers it without the sheet.
 */
class NotificationChoiceFlowTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    private val bounds = CborLimits(32768, 32, 4096)
    private val limits = RequestLimits(bounds, bounds, bounds, bounds)
    private val mac = id(20); private val account = id(100)
    private val authority = pair()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val sent = CopyOnWriteArrayList<ApprovalMessage>()
    private val state = MutableStateFlow(CommandConnectionState.CONNECTED)
    private val denied = CopyOnWriteArrayList<CommandNotificationTarget>()
    private val denials = object : DenialQueue {
        override val denied = MutableStateFlow<Set<String>>(emptySet())
        override val pending = MutableStateFlow<Set<String>>(emptySet())
        override fun deny(target: CommandNotificationTarget) {
            this@NotificationChoiceFlowTest.denied += target
            pending.value += target.encode(); denied.value += target.encode()
        }
    }
    @Volatile private var closes = 0
    private var connection: CommandConnection? = null

    @After fun clear() {
        connection?.close(); scope.cancel()
    }

    @Test fun denyFromTheNotificationNeedsNoConnectionAndClosesTheSheet() {
        state.value = CommandConnectionState.CONNECTING
        val model = show(NotificationChoice.DENY)
        ui.waitUntil(10_000) { closes == 1 }
        assertEquals(1, denied.size)
        assertNull(model.choice)
        assertTrue(sent.isEmpty())
        ui.onNodeWithText(ui.activity.getString(R.string.approval_denying)).assertExists()
        ui.onNodeWithText(ui.activity.getString(R.string.approval_deny)).assertDoesNotExist()
    }

    @Test fun theDenyButtonNeedsNoConnectionAndRemovesApprove() {
        state.value = CommandConnectionState.DISCONNECTED
        show(null)
        ui.onNodeWithText(ui.activity.getString(R.string.approval_deny)).performClick()
        ui.waitUntil(10_000) { closes == 1 }
        assertEquals(1, denied.size)
        assertTrue(sent.isEmpty())
        ui.onNodeWithText(ui.activity.getString(R.string.command_action_approve)).assertDoesNotExist()
    }

    @Test fun approveStartsTheBiometricStepWithoutAnotherTapAndSendsNothingByItself() {
        assumeTrue("Needs a phone without an enrolled fingerprint or face", ui.activity.getSystemService(BiometricManager::class.java)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED)
        // The notification shows this command whole, so the user does not have to read it again on the sheet.
        val model = show(NotificationChoice.APPROVE, listOf("id") + List(12) { "a" })
        ui.waitUntil(10_000) { model.actions.biometricFailure == CommandBiometricFailure.NOT_ENROLLED }
        ui.onNodeWithText(ui.activity.getString(R.string.approval_biometric_not_enrolled)).assertExists()
        assertTrue(model.commandWasShown)
        assertNull(model.choice)
        assertTrue(sent.isEmpty())
    }

    @Test fun approveNeverRunsForACommandThatTheNotificationCouldNotShow() {
        val model = show(NotificationChoice.APPROVE, arguments = null)
        ui.waitUntil(10_000) { model.choice == null }
        Thread.sleep(1_000); ui.waitForIdle()
        assertEquals(CommandActionStage.IDLE, model.actions.stage)
        assertNull(model.actions.biometricFailure)
        assertTrue(sent.isEmpty())
    }

    @Test fun approveWaitsUntilTheEndOfALongCommandWasOnTheScreen() {
        val model = show(null, listOf("id") + List(100) { "argument-$it" })
        val approve = ui.onNodeWithText(ui.activity.getString(R.string.command_action_approve))
        val more = ui.onNodeWithText(ui.activity.getString(R.string.approval_show_more))
        more.assertIsDisplayed()
        approve.assertIsNotEnabled()
        ui.onNodeWithText(ui.activity.getString(R.string.approval_deny)).assertIsEnabled()
        more.performClick(); ui.waitForIdle()
        assertFalse(model.commandWasShown)
        approve.assertIsNotEnabled()

        var pages = 1
        while (!model.commandWasShown && pages++ < 50) { more.performClick(); ui.waitForIdle() }
        assertTrue(model.commandWasShown)
        approve.assertIsEnabled()
        more.assertDoesNotExist()
        assertTrue(sent.isEmpty())
    }

    @Test fun approveNeedsNoScrollingWhenTheWholeCommandFits() {
        val model = show(null)
        ui.waitUntil(10_000) { model.commandWasShown }
        ui.onNodeWithText(ui.activity.getString(R.string.command_action_approve)).assertIsEnabled()
        ui.onNodeWithText(ui.activity.getString(R.string.approval_show_more)).assertDoesNotExist()
    }

    @Test fun aVeryLongFolderOrNameLeavesRoomForDeny() = longRequesters()

    @Test fun aVeryLongFolderOrNameLeavesRoomForDenyAtTwiceTheTextSize() = withFontScale(2f) { longRequesters() }

    private fun longRequesters() {
        val folder = "/private/tmp/" + (1..40).joinToString("/") { "folder-with-a-long-name-$it" }
        assertTrue(folder.length > 1_000)
        val name = "\u202e".repeat(80)
        for (path in listOf("$folder/Terminal.app/Contents/MacOS/Terminal", "/Applications/$name.app/Contents/MacOS/a")) {
            connection?.close()
            val model = show(null, listOf("id") + List(100) { "argument-$it" }, requester = path)
            ui.onNodeWithText(ui.activity.getString(R.string.approval_deny)).assertIsDisplayed().assertIsEnabled()
            ui.onNodeWithText(ui.activity.getString(R.string.command_action_approve)).assertIsNotEnabled()
            // Nothing is shortened: the whole text is in the list above the command.
            val shown = if (folder in path) folder else ByteText.quoted(name.encodeToByteArray()).removeSurrounding("\"")
            ui.onNodeWithText(shown, substring = true).assertExists()
            assertFalse(model.commandWasShown)
        }
    }

    private fun withFontScale(scale: Float, test: () -> Unit) {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        fun set(value: Float) {
            automation.executeShellCommand("settings put system font_scale $value").close()
            ui.waitUntil(10_000) { ui.activity.resources.configuration.fontScale == value }
            ui.waitForIdle()
        }
        val before = ui.activity.resources.configuration.fontScale
        set(scale)
        try { test() } finally { set(before) }
    }

    @Test fun aTapOnTheNotificationBodyDecidesNothing() {
        val model = show(null)
        ui.onNodeWithText(ui.activity.getString(R.string.approval_deny)).assertExists()
        Thread.sleep(1_500); ui.waitForIdle()
        assertEquals(CommandActionStage.IDLE, model.actions.stage)
        assertNull(model.actions.biometricFailure)
        assertTrue(sent.isEmpty())
    }

    /** Without [arguments], the request is the sample command, which holds hidden characters. */
    private fun show(choice: NotificationChoice?, arguments: List<String>? = listOf("id", "-u"),
        requester: String? = null): ApprovalActivityModel {
        val record = record()
        val session = issue(record, arguments, requester)
        val request = ScopedCommandRequest(StoredCommandOwner(record.enrollment.recordID, record.enrollment.macID,
            record.enrollment.accountID, record.enrollment.label, connection), session)
        val target = CommandNotificationTarget.from(request)
        val model = ApprovalActivityModel {}
        val approval = CommandApprovalContext(record, limits, state, {}, null, {}, denials) { message, _, _ -> sent += message }
        ui.runOnUiThread {
            assertTrue(model.open(target, choice))
            model.bind(target, request)
            ui.activity.setContent {
                RemozioTheme { CommandRequestApproval(session, "Studio", approval, model, rememberSaveableStateHolder()) { closes++ } }
            }
        }
        return model
    }

    private fun id(n: Int, size: Int = 16) = ByteArray(size) { n.toByte() }
    private fun pair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private fun point(key: java.security.PublicKey) = key.encoded.takeLast(65).toByteArray()
    private fun reference(role: EnrollmentKeyRole) = pair().public.let { key ->
        EnrollmentKeyReference(role, id(10 + role.ordinal), "remozio.${role.aliasPart}.v1.${"%032x".format(10 + role.ordinal)}",
            if (role == EnrollmentKeyRole.TRANSPORT) key.encoded else point(key))
    }
    private fun record(): StoredPhoneEnrollment {
        return StoredPhoneEnrollment(PhoneEnrollment(id(1), mac, account, id(101), id(102), "Studio", point(authority.public),
            pair().public.encoded, reference(EnrollmentKeyRole.TRANSPORT), reference(EnrollmentKeyRole.DECISION), reference(EnrollmentKeyRole.BIOMETRIC), id(6, 32), null),
            EnrollmentPhase.ACTIVE)
    }

    private fun sign(type: ApprovalMessageType, purpose: SigningPurpose, body: ByteArray) =
        P256SignatureEncoding.fromDer(Signature.getInstance("SHA256withECDSA").run {
            initSign(authority.private); update(SigningInput.make(1u, type, purpose, body, bounds, bounds)); sign()
        })

    private fun issue(record: StoredPhoneEnrollment, arguments: List<String>?, requester: String?): CommandRequestSession {
        val opened = CompletableDeferred<CommandRequestEnrollment>()
        val link = CommandConnection(record, limits, { _, enrollment ->
            opened.complete(enrollment)
            object : CommandConnectionWire {
                override suspend fun receive() { awaitCancellation() }
                override suspend fun send(bytes: ByteArray) = Unit
                override fun close() = Unit
            }
        }, RequestElapsedClock::now, dispatcher = Dispatchers.Default)
        connection = link
        scope.launch { link.run() }
        val sample = ui.activity.resources.openRawResource(R.raw.sample_command).use { it.readBytes() }
        val capture = if (arguments == null) sample else {
            fun bytes(value: String) = CborValue.Bytes(value.encodeToByteArray())
            val fields = (DeterministicCbor.decode(sample, bounds) as CborValue.Fields).values
            val executable = (fields.getValue(1u) as CborValue.Fields).values
            val ancestry = (fields.getValue(10u) as CborValue.Fields).values
            val parent = ((ancestry.getValue(1u) as CborValue.ArrayValue).values.first() as CborValue.Fields).values
            val parents = if (requester == null) ancestry else
                ancestry + (1uL to CborValue.ArrayValue(listOf(CborValue.Fields(parent + (2uL to bytes(requester))))))
            DeterministicCbor.encode(CborValue.Fields(fields + mapOf(
                10uL to CborValue.Fields(parents),
                1uL to CborValue.Fields(executable + (0uL to bytes("/usr/bin/id"))),
                2uL to CborValue.ArrayValue(arguments.map(::bytes)))), bounds)
        }
        val body = IssuedRequestPayload(RequestContract(RequestKind.COMMAND, 1u, 1u), mac, account, id(7), id(8, 32), emptySet(), 1u, 60001u,
            capture, listOf(CapturedAction(ActionChoice.DECLINE, ActionScope.CurrentRequest),
                CapturedAction(ActionChoice.EXECUTE, ActionScope.CurrentRequest)), bounds, bounds).encode(bounds)
        val session = runBlocking { withTimeout(5_000) { opened.await() } }
            .accept(body, sign(ApprovalMessageType.REQUEST, SigningPurpose.ISSUED_REQUEST, body))
        val status = RequestStatusPayload(mac, account, session.identity.requestID.copyBytes(), session.issuedRequestDigest.copyBytes(),
            id(8, 32), 1u, RequestPhase.PRESENTED, RequestStatusReason.NONE, id(20), 1000u, 59_000u, null, false, null, null).encode(bounds)
        session.observe(status, sign(ApprovalMessageType.STATUS, SigningPurpose.STATUS, status), RequestElapsedClock.now(), RequestElapsedClock::now)
        return session
    }
}
