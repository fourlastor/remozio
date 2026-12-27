package dev.sebastiano.remozio.android.sample

import dev.remozio.phone.enrollment.*
import dev.remozio.phone.requests.*
import dev.remozio.protocol.*
import dev.sebastiano.remozio.android.requests.CommandConnection
import dev.sebastiano.remozio.android.requests.CommandConnectionWire
import dev.sebastiano.remozio.android.requests.RequestElapsedClock
import dev.sebastiano.remozio.android.requests.StoredCommandOwner
import dev.sebastiano.remozio.android.transport.TransportCertificateRecoveryRequired
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch

internal class SampleCommand(val executable: String, val arguments: List<String>,
    /** The programs that started the command. The nearest one comes first. */
    val startedBy: List<String> = listOf("/bin/zsh", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"))

/** An invented Mac in this process. It signs with a key that it creates at launch and forgets. */
internal class SampleMac(private val template: ByteArray, private val link: Link, name: String = NAME, number: Int = 1) : AutoCloseable {
    enum class Link { CONNECTED, OFFLINE, REPLACED }

    private val bounds = CborLimits(32768, 32, 4096)
    private val authority = keyPair()
    private val deliveries = Channel<(CommandRequestEnrollment) -> Unit>(Channel.UNLIMITED)
    private val enrollment = PhoneEnrollment(id(number), id(19 + number), id(100), PHONE_ID, id(102), name,
        authority.public.encoded.takeLast(65).toByteArray(), keyPair().public.encoded, key(EnrollmentKeyRole.TRANSPORT),
        key(EnrollmentKeyRole.DECISION), key(EnrollmentKeyRole.BIOMETRIC), id(6, 32), null)
    private val connection = CommandConnection(StoredPhoneEnrollment(enrollment, EnrollmentPhase.ACTIVE),
        RequestLimits(bounds, bounds, bounds, bounds), { _, requests ->
            when (link) {
                Link.OFFLINE -> throw IOException("The sample Mac is asleep")
                Link.REPLACED -> throw TransportCertificateRecoveryRequired()
                Link.CONNECTED -> object : CommandConnectionWire {
                    override suspend fun receive() { for (delivery in deliveries) delivery(requests) }
                    override suspend fun send(bytes: ByteArray) = error("The sample sends nothing")
                    override fun close() = Unit
                }
            }
        }, RequestElapsedClock::now)
    val owner = StoredCommandOwner(enrollment.recordID, enrollment.macID, enrollment.accountID, name, connection)
    private var lastRequest = 40

    fun connect(scope: CoroutineScope) = scope.launch {
        try { connection.run() } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { }
    }

    /** The result controls the request, as the Mac would. */
    fun request(command: SampleCommand, ageMillis: ULong = 0uL,
        first: SampleRequest.() -> Unit = { report(RequestPhase.PRESENTED, RequestStatusReason.NONE) }): SampleRequest {
        val number = ++lastRequest
        val request = IssuedRequestPayload(RequestContract(RequestKind.COMMAND, 1u, 1u), id(20), id(100), id(number), id(number, 32),
            emptySet(), 1u, LIFETIME + 1u, capture(command),
            listOf(CapturedAction(ActionChoice.DECLINE, ActionScope.CurrentRequest), CapturedAction(ActionChoice.EXECUTE, ActionScope.CurrentRequest)),
            bounds, bounds)
        val body = request.encode(bounds)
        val sample = SampleRequest(id(number), request.requestDigest(bounds, bounds), request.challenge, ageMillis)
        deliveries.trySend { requests ->
            sample.session = requests.accept(body, sign(body, ApprovalMessageType.REQUEST, SigningPurpose.ISSUED_REQUEST))
            sample.first()
        }
        return sample
    }

    inner class SampleRequest(private val requestID: ByteArray, private val digest: ByteArray, private val challenge: ByteArray,
        private val initialAge: ULong) {
        private val created = RequestElapsedClock.now().milliseconds
        private var revision = 0uL
        @Volatile var session: CommandRequestSession? = null

        fun report(phase: RequestPhase, reason: RequestStatusReason, endedAgo: ULong = 0uL) {
            val current = session ?: return
            val now = RequestElapsedClock.now()
            val age = initialAge + now.milliseconds - created
            val decided = phase == RequestPhase.SUCCEEDED || phase == RequestPhase.DECLINED
            val status = RequestStatusPayload(id(20), id(100), requestID, digest, challenge, ++revision, phase, reason,
                id(70), age, if (phase.isTerminal) null else LIFETIME - age.coerceAtMost(LIFETIME), null, false,
                if (phase.isTerminal) age - endedAgo else null, if (decided) PHONE_ID else null).encode(bounds)
            current.observe(status, sign(status, ApprovalMessageType.STATUS, SigningPurpose.STATUS), now, RequestElapsedClock::now)
        }
    }

    override fun close() = connection.close()

    private fun capture(command: SampleCommand): ByteArray {
        fun bytes(value: String) = CborValue.Bytes(value.encodeToByteArray())
        fun number(value: ULong) = CborValue.Unsigned(value)
        val limits = CborLimits(8192, 16, 1024)
        val fields = (DeterministicCbor.decode(template, limits) as CborValue.Fields).values
        val executable = (fields.getValue(1u) as CborValue.Fields).values
        return DeterministicCbor.encode(CborValue.Fields(fields + mapOf(
            1uL to CborValue.Fields(executable + (0uL to bytes(command.executable))),
            2uL to CborValue.ArrayValue((listOf(command.executable.substringAfterLast('/')) + command.arguments).map(::bytes)),
            10uL to CborValue.Fields(mapOf(0uL to number(AncestryCompleteness.COMPLETE.wireValue),
                1uL to CborValue.ArrayValue(command.startedBy.mapIndexed { index, path -> CborValue.Fields(mapOf(0uL to number(900uL + index.toULong()),
                    1uL to number(1uL), 2uL to bytes(path), 3uL to number(501uL))) }),
                2uL to number(AncestryReason.NONE.wireValue))),
        )), limits)
    }

    private fun sign(bytes: ByteArray, type: ApprovalMessageType, purpose: SigningPurpose) = P256SignatureEncoding.fromDer(
        Signature.getInstance("SHA256withECDSA").run {
            initSign(authority.private); update(SigningInput.make(1u, type, purpose, bytes, bounds, bounds)); sign()
        })

    private fun key(role: EnrollmentKeyRole): EnrollmentKeyReference {
        val public = keyPair().public.encoded
        return EnrollmentKeyReference(role, id(10 + role.ordinal), "remozio.${role.aliasPart}.v1.${"%032x".format(10 + role.ordinal)}",
            if (role == EnrollmentKeyRole.TRANSPORT) public else public.takeLast(65).toByteArray())
    }

    companion object {
        const val NAME = "Studio Mac"
        /** The same limit as the real Mac: five minutes. */
        private const val LIFETIME = 300_000uL
        private val PHONE_ID = id(101)
        private fun id(value: Int, length: Int = 16) = ByteArray(length) { value.toByte() }
        private fun keyPair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    }
}
