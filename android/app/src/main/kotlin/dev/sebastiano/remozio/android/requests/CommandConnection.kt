package dev.sebastiano.remozio.android.requests

import dev.remozio.phone.enrollment.EnrollmentPhase
import dev.remozio.phone.enrollment.StoredPhoneEnrollment
import dev.remozio.phone.requests.*
import dev.remozio.protocol.*
import dev.sebastiano.remozio.android.biometrics.BiometricRecoveryReason
import dev.sebastiano.remozio.android.transport.TransportCertificateRecoveryRequired
import java.io.IOException
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

internal enum class CommandConnectionState { DISCONNECTED, CONNECTING, CONNECTED, RECOVERY_REQUIRED, CLOSED }

/** This attempt failed before it called the decision writer. */
internal class CommandDecisionNotSent : IOException("Command decision was not sent")

internal interface CommandConnectionWire : AutoCloseable {
    suspend fun receive()
    suspend fun send(bytes: ByteArray)
    suspend fun sendWithRefusal(bytes: ByteArray, onRefusal: (DecisionRefusalFrame.Reason) -> Unit) = send(bytes)
    suspend fun queryStatus(query: CommandStatusQuery) { throw IOException("Status queries are unsupported") }
    val supportsPhoneRepairNotices: Boolean get() = false
    suspend fun sendPhoneRepairNotice(notice: PhoneRepairNoticeFrame) {
        throw IOException("Phone repair notices are unsupported")
    }
}

/** What the Mac says about a request. [UNKNOWN]: it answered, but it no longer knows the request. */
internal enum class RequestAnswer { EXPIRED, ENDED, PENDING, UNKNOWN, BUSY }

private fun requestAnswer(phase: RequestPhase) = when (phase) {
    RequestPhase.EXPIRED -> RequestAnswer.EXPIRED
    RequestPhase.QUEUED, RequestPhase.PRESENTED -> RequestAnswer.PENDING
    else -> RequestAnswer.ENDED
}

/** One trusted enrollment incarnation. The setup owner must close it before changing or removing trust. */
internal class CommandConnection(
    val record: StoredPhoneEnrollment,
    val limits: RequestLimits,
    private val open: suspend (CoroutineScope, CommandRequestEnrollment) -> CommandConnectionWire,
    private val clock: () -> ElapsedInstant,
    maximumRequests: Int = 128,
    retired: RetiredCommandRequests? = null,
    memoryBudget: CommandMemoryBudget? = null,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val openSnapshot: (suspend (CoroutineScope, CommandRequestEnrollment) -> CommandConnectionWire)? = null,
    private val signRepairNotice: ((PhoneRepairNoticeFrame.Reason) -> PhoneRepairNoticeFrame)? = null,
    /** The user decided on this phone. The Mac may still never receive or accept the decision. */
    private val onDecision: (CommandRequestSession) -> Unit = {},
    /** The user denied this request on this phone, so this phone must not approve it any more. */
    private val isDenied: (CommandRequestSession) -> Boolean = { false },
    /** For diagnostics only. The flag tells whether the connection was open before it failed. */
    private val onFailure: (Boolean, Exception) -> Unit = { _, _ -> },
    private val settleMillis: Long = 2_000,
) : AutoCloseable {
    private val inbox = CommandRequestInbox(1, maximumRequests, memoryBudget)
    private val enrollment: CommandRequestEnrollment
    private val monitor = Any()
    private val running = Mutex()
    private val sending = Mutex()
    private var closed = false
    private class Attempt(val foreground: Boolean, val job: Job) {
        var wire: CommandConnectionWire? = null
        var repairNoticeSent = false
        /** A lost network can accept a write and never deliver it. */
        var writeStarted = false
    }
    private var attempt: Attempt? = null
    /** The foreground attempt that can send. Each attempt is a new object, so a waiter cannot miss a quick replacement. */
    private val live = MutableStateFlow<Attempt?>(null)
    private var foregroundWaiters = 0
    private val state = MutableStateFlow(CommandConnectionState.DISCONNECTED)
    val connectionState = state.asStateFlow()
    private val settling = MutableStateFlow(false)
    /**
     * The connection is open long enough for the first requests to arrive. The protocol does not mark the end of the
     * waiting requests, so this is a good sign and not a proof that nothing else waits.
     */
    val settled = settling.asStateFlow()
    val requests get() = enrollment.requestSessions
    val capacityLimited get() = enrollment.capacityLimited
    val unreadableRequests get() = enrollment.unreadableRequests

    init {
        require(record.phase == EnrollmentPhase.ACTIVE)
        val e = record.enrollment
        enrollment = inbox.add(e.macID.copyBytes(), e.accountID.copyBytes(), e.authorityPublicKey.copyBytes(), limits, retired)
    }

    /** Foreground demand cancels an active snapshot before waiting for its transport cleanup. */
    suspend fun run() {
        val preempt = synchronized(monitor) {
            check(!closed)
            foregroundWaiters++
            attempt?.takeIf { !it.foreground }?.let { it.job to it.wire }
        }
        try {
            preempt?.first?.cancel()
            try { preempt?.second?.close() } catch (_: Exception) { }
            running.withLock { runAttempt(foreground = true, open) }
        } finally { synchronized(monitor) { foregroundWaiters-- } }
    }

    /** Returns false when foreground work owns or awaits the connection. No decision wire is published. */
    suspend fun fetchSnapshot(timeoutMillis: Long = 30_000): Boolean = fetchSnapshot(timeoutMillis, null)

    /** Reads what the Mac signed about one request, also after a restart of this process. Throws when the Mac is not reachable. */
    suspend fun askStatus(requestID: CborValue.Bytes, digest: CborValue.Bytes, timeoutMillis: Long): RequestAnswer =
        ask(requestID, digest, timeoutMillis).let { (answered, phase) ->
            if (!answered) RequestAnswer.BUSY else phase?.let(::requestAnswer) ?: RequestAnswer.UNKNOWN
        }

    /**
     * Like [askStatus], with the signed phase. A live connection stays open and carries the question itself.
     * Null when the Mac did not say anything about the request. Throws when the Mac is not reachable.
     */
    suspend fun askPhase(requestID: CborValue.Bytes, digest: CborValue.Bytes, timeoutMillis: Long): RequestPhase? {
        knownResult(requestID, digest)?.let { return it }
        if (live.value == null) {
            val (answered, phase) = ask(requestID, digest, timeoutMillis)
            if (answered) return phase
        }
        val query = CommandStatusQuery(requestID.copyBytes(), digest.copyBytes())
        var asked = false
        val status = withTimeoutOrNull(timeoutMillis) {
            val owner = checkNotNull(live.first { it != null })
            writeQuery(owner, query)
            asked = true
            combine(query.statuses, live) { status, current -> status to (current === owner) }
                .first { (status, connected) -> status != null || !connected }.first
                ?: throw IOException("Command connection ended before an answer")
        }
        if (!asked) throw IOException("Command connection unavailable")
        return status?.phase
    }

    /**
     * Asks once on each live connection, [graceMillis] after it opened, and reports every signed phase until the caller cancels.
     * It neither opens nor closes a connection.
     */
    suspend fun watchPhase(requestID: CborValue.Bytes, digest: CborValue.Bytes, graceMillis: Long, onPhase: (RequestPhase) -> Unit) {
        live.collectLatest { owner ->
            if (owner == null) return@collectLatest
            delay(graceMillis)
            val query = CommandStatusQuery(requestID.copyBytes(), digest.copyBytes())
            writeQuery(owner, query)
            query.statuses.collect { status -> status?.let { onPhase(it.phase) } }
        }
    }

    /** The connection owns this write. A caller that stops waiting must not cut a frame, because that would close the connection. */
    private fun writeQuery(owner: Attempt, query: CommandStatusQuery) {
        CoroutineScope(dispatcher + owner.job).launch {
            try { synchronized(monitor) { owner.wire }?.queryStatus(query) }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { /* The receiver reports a lost connection. */ }
        }
    }

    /** A signed result that this process already holds. */
    private fun knownResult(requestID: CborValue.Bytes, digest: CborValue.Bytes): RequestPhase? =
        enrollment.sessions().singleOrNull { it.identity.requestID == requestID && it.issuedRequestDigest == digest }
            ?.snapshot(clock)?.status?.status?.phase?.takeIf { requestAnswer(it) != RequestAnswer.PENDING }

    private suspend fun ask(requestID: CborValue.Bytes, digest: CborValue.Bytes, timeoutMillis: Long): Pair<Boolean, RequestPhase?> {
        knownResult(requestID, digest)?.let { return true to it }
        val query = CommandStatusQuery(requestID.copyBytes(), digest.copyBytes())
        try { if (!fetchSnapshot(timeoutMillis, query)) return false to null }
        catch (failure: IOException) {
            // Another request can spoil the snapshot after the Mac signed this answer.
            if (query.status == null) throw failure
        }
        return true to query.status?.phase
    }

    private suspend fun fetchSnapshot(timeoutMillis: Long, query: CommandStatusQuery?): Boolean {
        require(timeoutMillis in 1..60_000)
        currentCoroutineContext().ensureActive()
        val opener = checkNotNull(openSnapshot) { "Snapshot transport unavailable" }
        val acquired = synchronized(monitor) {
            check(!closed)
            foregroundWaiters == 0 && running.tryLock()
        }
        if (!acquired) return false
        try {
            query?.let(enrollment::beginStatusQuery)
            withTimeout(timeoutMillis) { runAttempt(foreground = false, opener) }
            currentCoroutineContext().ensureActive()
            synchronized(monitor) { check(!closed) }
            return true
        } finally {
            query?.let(enrollment::endStatusQuery)
            running.unlock()
        }
    }

    private suspend fun runAttempt(foreground: Boolean,
                                   opener: suspend (CoroutineScope, CommandRequestEnrollment) -> CommandConnectionWire) = withContext(dispatcher) {
        coroutineScope {
            val owner = Attempt(foreground, checkNotNull(coroutineContext[Job]))
            var candidate: CommandConnectionWire? = null
            var needsRecovery = false
            var settle: Job? = null
            try {
                synchronized(monitor) {
                    check(!closed && (foreground || foregroundWaiters == 0))
                    check(attempt == null)
                    attempt = owner
                    if (foreground) state.value = CommandConnectionState.CONNECTING
                }
                candidate = opener(this, enrollment)
                ensureActive()
                synchronized(monitor) {
                    check(!closed && attempt === owner)
                    owner.wire = checkNotNull(candidate)
                    if (foreground) {
                        state.value = CommandConnectionState.CONNECTED
                        live.value = owner
                    }
                }
                if (foreground) settle = launch {
                    delay(settleMillis)
                    synchronized(monitor) { if (attempt === owner) settling.value = true }
                }
                checkNotNull(candidate).receive()
                ensureActive()
                synchronized(monitor) { check(!closed && attempt === owner) }
            } catch (failure: TransportCertificateRecoveryRequired) {
                needsRecovery = true
                onFailure(candidate != null, failure)
                throw failure
            } catch (failure: Exception) {
                // A handshake timeout is also a CancellationException. When nobody cancelled this attempt, it only failed.
                if (failure is CancellationException) ensureActive()
                onFailure(candidate != null, failure)
                throw IOException("Command connection unavailable")
            }
            finally {
                settle?.cancel()
                try { candidate?.close() }
                finally {
                    synchronized(monitor) {
                        if (attempt === owner) {
                            attempt = null
                            settling.value = false
                            live.value = null
                            if (!closed && foreground) {
                                state.value = if (needsRecovery) CommandConnectionState.RECOVERY_REQUIRED
                                    else CommandConnectionState.DISCONNECTED
                            }
                        }
                    }
                }
            }
        }
    }

    fun approval(session: CommandRequestSession, onRepair: (() -> Unit)? = null, denials: DenialQueue? = null, reconnect: () -> Unit = {}) =
        CommandApprovalContext(record, limits, connectionState, reconnect, onRepair,
            reportRepair = { reportPhoneRepair(session, it) }, denials = denials) { message, again, onRefusal ->
            if (again) sendAgain(session, message, reconnect, onRefusal = onRefusal)
            else send(session, message, onRefusal)
        }

    /**
     * Sends a retained message whose earlier send may be lost. A connection that already carried a write can be dead
     * without a visible failure, so it is replaced first. The Mac accepts a decision once, so a second copy is safe.
     */
    internal suspend fun sendAgain(session: CommandRequestSession, message: ApprovalMessage, reconnect: () -> Unit,
                                   timeoutMillis: Long = 15_000,
                                   onRefusal: ((DecisionRefusalFrame.Reason, () -> Boolean) -> Unit)? = null) {
        val suspect = synchronized(monitor) { attempt?.takeIf { it.foreground && it.writeStarted } }
        if (suspect != null) reconnect()
        withTimeoutOrNull(timeoutMillis) { live.first { it != null && it !== suspect } } ?: throw CommandDecisionNotSent()
        send(session, message, onRefusal)
    }

    /** Reports only on the current foreground wire. A local recovery prompt does not depend on delivery. */
    internal suspend fun reportPhoneRepair(session: CommandRequestSession, reason: BiometricRecoveryReason) {
        withContext(dispatcher) {
            sending.withLock {
                val signer = signRepairNotice ?: return@withLock
                val owner = synchronized(monitor) { attempt?.takeIf { !closed && it.foreground } } ?: return@withLock
                val wire = synchronized(monitor) { owner.wire?.takeIf { !closed && attempt === owner } } ?: return@withLock
                try {
                    if (owner.repairNoticeSent || !wire.supportsPhoneRepairNotices ||
                        enrollment.sessions().none { it === session }) return@withLock
                    val claim = when (reason) {
                        BiometricRecoveryReason.LEGACY_POLICY -> PhoneRepairNoticeFrame.Reason.LEGACY_POLICY
                        BiometricRecoveryReason.BIOMETRIC_CHANGED -> PhoneRepairNoticeFrame.Reason.BIOMETRIC_CHANGED
                    }
                    val notice = signer(claim)
                    val e = record.enrollment
                    val scope = ChannelScope(e.macID.copyBytes(), e.accountID.copyBytes(), e.phoneID.copyBytes(), e.epoch.copyBytes())
                    check(notice.scope == scope && notice.reason == claim && notice.verify(e.decisionKey.publicKey.copyBytes()))
                    ensureActive()
                    synchronized(monitor) { check(!closed && attempt === owner && owner.wire === wire) }
                    synchronized(monitor) { owner.writeStarted = true }
                    wire.sendPhoneRepairNotice(notice)
                    owner.repairNoticeSent = true
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { /* Keep the recovery prompt and normal pairing flow available. */ }
            }
        }
    }

    /** Rechecks the retained request and enrolled signing role before writing on this incarnation. */
    internal suspend fun send(session: CommandRequestSession, message: ApprovalMessage,
                              onRefusal: ((DecisionRefusalFrame.Reason, () -> Boolean) -> Unit)? = null) = withContext(dispatcher) {
        sending.withLock {
            var writeStarted = false
            try {
                if (enrollment.sessions().any { it === session }) {
                    // A local notification must not stop a decision.
                    try { onDecision(session) } catch (_: Exception) { }
                }
                val owner = synchronized(monitor) { check(!closed); checkNotNull(attempt?.takeIf { it.foreground }) }
                val active = synchronized(monitor) { check(!closed && attempt === owner); checkNotNull(owner.wire) }
                check(enrollment.sessions().any { it === session })
                val e = record.enrollment
                check(message.wireVersion == 1uL && message.type == ApprovalMessageType.DECISION)
                val body = message.body.copyBytes()
                val claim = DecisionPayload.decode(body, limits.body)
                val key = when (claim.action.choice) {
                    ActionChoice.EXECUTE -> e.biometricKey.also {
                        check(it.hasBiometricEnrollmentInvalidationPolicy && message.purpose == SigningPurpose.BIOMETRIC_AUTHORIZATION)
                        check(!isDenied(session))
                    }
                    ActionChoice.DECLINE -> e.decisionKey.also { check(message.purpose == SigningPurpose.CANCELLATION) }
                    else -> throw IOException("Unsupported command decision")
                }
                session.withPendingDecision(clock, e.phoneID.copyBytes(), key.keyID.copyBytes(), claim.action) {
                    check(it.encode(limits.body).contentEquals(body))
                    check(ApprovalSignature.verify(message.signature.copyBytes(), key.publicKey.copyBytes(), 1u,
                        message.type, message.purpose, body, limits.body, limits.signing))
                }
                val bytes = message.encode(limits.body.maxBytes)
                ensureActive()
                synchronized(monitor) {
                    check(!closed && attempt === owner && owner.wire === active)
                    owner.writeStarted = true
                }
                writeStarted = true
                fun isCurrent() = synchronized(monitor) { !closed && attempt === owner && owner.wire === active }
                if (onRefusal == null) active.send(bytes)
                else active.sendWithRefusal(bytes) { reason ->
                    if (isCurrent()) onRefusal(reason, ::isCurrent)
                }
                ensureActive()
                synchronized(monitor) { check(!closed && attempt === owner && owner.wire === active) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                if (!writeStarted) throw CommandDecisionNotSent()
                throw IOException("Command decision delivery is uncertain", failure)
            }
        }
    }

    override fun close() {
        val resources = synchronized(monitor) {
            if (closed) return
            closed = true
            state.value = CommandConnectionState.CLOSED
            live.value = null
            attempt.also { attempt = null }
        }
        resources?.job?.cancel()
        try { resources?.wire?.close() } finally { inbox.close() }
    }
}
