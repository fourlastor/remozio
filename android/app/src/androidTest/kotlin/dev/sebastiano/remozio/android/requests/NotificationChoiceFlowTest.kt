package dev.sebastiano.remozio.android.requests

import android.hardware.biometrics.BiometricManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import dev.remozio.phone.enrollment.*
import dev.remozio.phone.requests.*
import dev.remozio.protocol.*
import dev.sebastiano.remozio.android.MainActivity
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioTheme
import dev.sebastiano.remozio.android.biometrics.CommandBiometricFailure
import dev.sebastiano.remozio.android.decisions.AndroidDecisionKeyCreation
import dev.sebastiano.remozio.android.decisions.DecisionIdentityUnavailable
import java.security.KeyPairGenerator
import java.security.KeyStore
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

/**
 * The real sheet with a signed synthetic request. The answer goes to a list, not to a Mac.
 * An emulator has no secure hardware, so the app accepts no decision key there. The decline then starts but cannot be signed.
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
    private var decision: EnrollmentKeyReference? = null
    private var connection: CommandConnection? = null

    @After fun clear() {
        connection?.close(); scope.cancel()
        decision?.let { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(it.alias) }
    }

    @Test fun denyWaitsForTheConnectionThenRunsOnceWithoutAnotherTap() {
        state.value = CommandConnectionState.CONNECTING
        val model = show(NotificationChoice.DENY)
        ui.waitForIdle(); Thread.sleep(500); ui.waitForIdle()
        assertTrue(sent.isEmpty())
        assertEquals(NotificationChoice.DENY, model.choice)
        state.value = CommandConnectionState.CONNECTED
        ui.waitUntil(10_000) { if (decision != null) sent.isNotEmpty() else model.actions.stage == CommandActionStage.UNAVAILABLE }
        Thread.sleep(1_500); ui.waitForIdle()
        if (decision != null) assertEquals(listOf(SigningPurpose.CANCELLATION), sent.map { it.purpose })
        else {
            assertTrue(sent.isEmpty())
            ui.onNodeWithText(ui.activity.getString(R.string.approval_not_sent)).assertExists()
        }
        assertNull(model.choice)
    }

    @Test fun approveStartsTheBiometricStepWithoutAnotherTapAndSendsNothingByItself() {
        assumeTrue("Needs a phone without an enrolled fingerprint or face", ui.activity.getSystemService(BiometricManager::class.java)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED)
        // The notification shows this command whole, but on the sheet it is longer than the lines that need no review.
        val model = show(NotificationChoice.APPROVE, listOf("id") + List(12) { "a" })
        ui.waitUntil(10_000) { model.actions.biometricFailure == CommandBiometricFailure.NOT_ENROLLED }
        ui.onNodeWithText(ui.activity.getString(R.string.approval_biometric_not_enrolled)).assertExists()
        assertTrue(model.fullCommandOpened)
        assertNull(model.choice)
        assertTrue(sent.isEmpty())
    }

    @Test fun approveNeverRunsForACommandThatTheNotificationCouldNotShow() {
        val model = show(NotificationChoice.APPROVE, arguments = null)
        ui.waitUntil(10_000) { model.choice == null }
        Thread.sleep(1_000); ui.waitForIdle()
        assertEquals(CommandActionStage.IDLE, model.actions.stage)
        assertNull(model.actions.biometricFailure)
        assertFalse(model.fullCommandOpened)
        assertTrue(sent.isEmpty())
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
    private fun show(choice: NotificationChoice?, arguments: List<String>? = listOf("id", "-u")): ApprovalActivityModel {
        val record = record()
        val session = issue(record, arguments)
        val request = ScopedCommandRequest(StoredCommandOwner(record.enrollment.recordID, record.enrollment.macID,
            record.enrollment.accountID, record.enrollment.label, connection), session)
        val target = CommandNotificationTarget.from(request)
        val model = ApprovalActivityModel {}
        val approval = CommandApprovalContext(record, limits, state, {}, null, {}) { message, _, _ -> sent += message }
        ui.runOnUiThread {
            assertTrue(model.open(target, choice))
            model.bind(target, request)
            ui.activity.setContent {
                RemozioTheme { CommandRequestApproval(session, "Studio", approval, model, rememberSaveableStateHolder()) {} }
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
        val key = try { AndroidDecisionKeyCreation.create(ui.activity).also { decision = it } }
            catch (_: DecisionIdentityUnavailable) { reference(EnrollmentKeyRole.DECISION) }
        return StoredPhoneEnrollment(PhoneEnrollment(id(1), mac, account, id(101), id(102), "Studio", point(authority.public),
            pair().public.encoded, reference(EnrollmentKeyRole.TRANSPORT), key, reference(EnrollmentKeyRole.BIOMETRIC), id(6, 32), null),
            EnrollmentPhase.ACTIVE)
    }

    private fun sign(type: ApprovalMessageType, purpose: SigningPurpose, body: ByteArray) =
        P256SignatureEncoding.fromDer(Signature.getInstance("SHA256withECDSA").run {
            initSign(authority.private); update(SigningInput.make(1u, type, purpose, body, bounds, bounds)); sign()
        })

    private fun issue(record: StoredPhoneEnrollment, arguments: List<String>?): CommandRequestSession {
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
            DeterministicCbor.encode(CborValue.Fields(fields + mapOf(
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
