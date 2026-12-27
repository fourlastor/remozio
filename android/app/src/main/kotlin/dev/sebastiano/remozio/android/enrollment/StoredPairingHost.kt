package dev.sebastiano.remozio.android.enrollment

import dev.remozio.phone.enrollment.EncryptedEnrollmentStore
import dev.remozio.phone.enrollment.EnrollmentSnapshot
import dev.remozio.phone.enrollment.PhoneEnrollment
import dev.remozio.phone.enrollment.StoredPhoneEnrollment
import dev.remozio.phone.enrollment.EnrollmentPhase
import dev.remozio.phone.enrollment.EnrollmentKeyReference
import dev.remozio.phone.enrollment.EnrollmentKeyRole
import dev.remozio.phone.enrollment.RePairProposalMaterial
import dev.remozio.phone.enrollment.RePairReservation
import dev.remozio.phone.enrollment.canAbandonAmbiguousRePair
import dev.remozio.phone.enrollment.rePairPredecessor
import dev.remozio.phone.transport.PairingRecoveryRelayLease
import java.util.concurrent.atomic.AtomicBoolean
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.PairingExpiryReceipt
import dev.remozio.protocol.PairingInvitation
import dev.remozio.protocol.PairingProofPurpose
import dev.remozio.protocol.PairingTranscript
import dev.remozio.protocol.RePairInvitation
import java.security.KeyStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** An ordinary invitation never replaces a pairing that works. The user revokes it on the Mac and pairs again from there. */
internal class MacAlreadyPaired : IllegalStateException("This phone is already paired with this Mac")

/** The working pairing with the Mac and account of an ordinary [invitation], if there is one. */
internal fun EnrollmentSnapshot.activePairing(invitation: PairingInvitation): StoredPhoneEnrollment? = entries.firstOrNull {
    it.phase == EnrollmentPhase.ACTIVE && it.enrollment.macID == invitation.macID && it.enrollment.accountID == invitation.accountID
}

/** Trusted setup entry point. The caller authenticates the Mac and verifies the human code before preparation. */
internal class StoredPairingHost(
    private val openForSetup: () -> EncryptedEnrollmentStore,
    private val openExisting: () -> EncryptedEnrollmentStore?,
    private val enrollmentAccess: Mutex,
    private val invalidateConnectionsLocked: suspend (Set<CborValue.Bytes>) -> Unit,
    private val validateKeys: (PhoneEnrollment) -> Unit,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val rePairKeys: RePairKeyCleanup = AndroidRePairKeyCleanup(),
    private val onChanged: () -> Unit = {},
) {
    private val liveRePairs = mutableSetOf<CborValue.Bytes>()
    private val preparedLeases = mutableMapOf<CborValue.Bytes, MutableSet<PreparedPairingLease>>()
    private val recoveryRelays = mutableMapOf<PreparedPairingLease, RecoveryRelayAccess>()

    /** Explicit setup reads can initialize storage. Ordinary inventory reads keep using openExisting. */
    suspend fun setupSnapshot(): EnrollmentSnapshot = withContext(dispatcher) {
        enrollmentAccess.withLock { openForSetup().use { it.snapshot() } }
    }

    /** Lets the user know before the connection starts. It changes nothing. */
    suspend fun isAlreadyPaired(invitation: PairingInvitation): Boolean = withContext(dispatcher) {
        enrollmentAccess.withLock { openExisting()?.use { it.snapshot().activePairing(invitation) } != null }
    }

    suspend fun inspectRePair(invitation: RePairInvitation, recoveryRecordID: CborValue.Bytes? = null): StoredPhoneEnrollment =
        withContext(dispatcher) {
            enrollmentAccess.withLock {
                checkNotNull(openExisting()).use { store ->
                    reconcileRePairLocked(store)
                    val snapshot = store.snapshot()
                    val previous = rePairPredecessor(snapshot, invitation)
                    require(recoveryRecordID == null || previous.enrollment.recordID == recoveryRecordID)
                    checkRePairSlot(snapshot, invitation)
                    previous
                }
            }
        }

    suspend fun reserveRePair(invitation: RePairInvitation, recordID: ByteArray, epoch: ByteArray,
        keyIDs: List<CborValue.Bytes>, recoveryRecordID: CborValue.Bytes? = null): RePairReservation = withContext(dispatcher) {
        enrollmentAccess.withLock {
            checkNotNull(openExisting()).use { store ->
                reconcileRePairLocked(store)
                val snapshot = store.snapshot()
                val previous = rePairPredecessor(snapshot, invitation)
                require(recoveryRecordID == null || previous.enrollment.recordID == recoveryRecordID)
                checkRePairSlot(snapshot, invitation)
                val reservation = RePairReservation(recordID, previous.enrollment.recordID.copyBytes(), epoch, invitation, keyIDs)
                require(EnrollmentKeyRole.entries.none { rePairKeys.contains(reservation.alias(it)) })
                store.reserveRePair(reservation, snapshot.revision)
                liveRePairs.add(reservation.recordID)
                reservation
            }
        }
    }

    private fun checkRePairSlot(snapshot: EnrollmentSnapshot, invitation: RePairInvitation) {
        val mac = invitation.invitation.macID
        if (snapshot.rePairReservations.any { it.macID == mac } ||
            snapshot.entries.any { it.phase == EnrollmentPhase.PREPARED && it.enrollment.macID == mac }) {
            throw RePairAlreadyPending()
        }
    }

    suspend fun prepareRePairProposal(recordID: CborValue.Bytes, material: RePairProposalMaterial) = withContext(dispatcher) {
        enrollmentAccess.withLock {
            require(recordID in liveRePairs)
            checkNotNull(openExisting()).use { store ->
                store.prepareRePairProposal(recordID, material, store.snapshot().revision)
            }
        }
    }

    suspend fun checkpointRePair(recordID: CborValue.Bytes, transcript: PairingTranscript): StoredPhoneEnrollment =
        withContext(dispatcher) {
            enrollmentAccess.withLock {
                require(recordID in liveRePairs)
                checkNotNull(openExisting()).use { store ->
                    store.checkpointRePair(recordID, transcript, store.snapshot().revision)
                        .entries.single { it.enrollment.recordID == recordID }
                }
            }
        }.also { notifyChange() }

    suspend fun markRePairProof(expected: PreparedPairingAccess): PreparedPairingAccess = withContext(dispatcher) {
        enrollmentAccess.withLock {
            val recordID = expected.record.enrollment.recordID
            require(recordID in liveRePairs && expected.lease.isCurrent())
            checkNotNull(openExisting()).use { store ->
                val snapshot = store.snapshot()
                val current = snapshot.entries.single { it.enrollment.recordID == recordID }
                require(current.sameConnectionAs(expected.record))
                val marked = store.markRePairProof(recordID, snapshot.revision)
                    .entries.single { it.enrollment.recordID == recordID }
                PreparedPairingAccess(marked, expected.lease)
            }
        }
    }

    /** Call only after a live setup owner drains, or on startup with no owner for the record. */
    suspend fun finishRePair(recordID: CborValue.Bytes) = withContext(dispatcher) {
        enrollmentAccess.withLock {
            liveRePairs.remove(recordID)
            val leases = preparedLeases[recordID]
            leases?.removeAll { !it.isCurrent() }
            if (leases.isNullOrEmpty()) preparedLeases.remove(recordID)
            bestEffortEnrollmentCleanup { checkNotNull(openExisting()).use { reconcileRePairLocked(it) } }
        }
    }.also { notifyChange() }

    suspend fun reconcileRePairOnStartup() = withContext(dispatcher) {
        enrollmentAccess.withLock {
            bestEffortEnrollmentCleanup {
                openExisting()?.use { store ->
                    bestEffortEnrollmentCleanup { reconcileRePairLocked(store, cleanRemoved = false) }
                    sweepRemovedKeysLocked(store.snapshot())
                }
            }
        }
    }

    private inline fun bestEffortEnrollmentCleanup(cleanup: () -> Unit) {
        try {
            cleanup()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // A cleanup failure cannot undo a committed enrollment change.
        }
    }

    private fun reconcileRePairLocked(store: EncryptedEnrollmentStore, cleanRemoved: Boolean = true) {
        val initial = store.snapshot()
        val reservations = initial.rePairReservations.filter { it.recordID !in liveRePairs }
        for (reservation in reservations) {
            for (role in EnrollmentKeyRole.entries) {
                rePairKeys.retire(reservation.alias(role), reservation.material?.keys?.get(role.ordinal)?.publicKey)
            }
            store.abandonRePair(reservation.recordID, store.snapshot().revision)
        }
        val unsubmitted = initial.entries.filter {
            it.phase == EnrollmentPhase.PREPARED && it.rePair?.proofMayHaveBeenSent == false &&
                it.enrollment.recordID !in liveRePairs && preparedLeases[it.enrollment.recordID].isNullOrEmpty()
        }
        for (row in unsubmitted) {
            retireUnreferenced(initial, row)
            store.abandonRePair(row.enrollment.recordID, store.snapshot().revision)
        }
        if (!cleanRemoved) return
        for (row in initial.entries.filter {
            it.phase == EnrollmentPhase.REMOVED && (it.successorRecordID != null || it.rePair != null) &&
                it.enrollment.recordID !in liveRePairs && preparedLeases[it.enrollment.recordID].isNullOrEmpty()
        }) {
            retireUnreferenced(initial, row)
        }
    }

    private fun sweepRemovedKeysLocked(snapshot: EnrollmentSnapshot) {
        val protected = protectedAliases(snapshot)
        val visited = mutableSetOf<String>()
        for (row in snapshot.entries) {
            if (row.phase != EnrollmentPhase.REMOVED) continue
            for (key in references(row.enrollment)) {
                if (key.alias in protected || !visited.add(key.alias)) continue
                bestEffortEnrollmentCleanup {
                    if (rePairKeys.contains(key.alias)) rePairKeys.retire(key.alias, key.publicKey)
                }
            }
        }
    }

    private fun protectedAliases(
        snapshot: EnrollmentSnapshot, ignored: StoredPhoneEnrollment? = null,
    ): Set<String> {
        val protected = mutableSetOf<String>()
        for (row in snapshot.entries) {
            val id = row.enrollment.recordID
            if ((row !== ignored && row.phase != EnrollmentPhase.REMOVED) ||
                id in liveRePairs || !preparedLeases[id].isNullOrEmpty()
            ) {
                references(row.enrollment).mapTo(protected) { it.alias }
            }
        }
        for (reservation in snapshot.rePairReservations) {
            EnrollmentKeyRole.entries.mapTo(protected) { reservation.alias(it) }
        }
        return protected
    }

    private fun retireUnreferenced(
        snapshot: EnrollmentSnapshot, row: StoredPhoneEnrollment, retireMissingAliases: Boolean = false,
    ) {
        val retained = protectedAliases(snapshot, ignored = row)
        for (key in references(row.enrollment)) {
            if (key.alias !in retained && (retireMissingAliases || rePairKeys.contains(key.alias))) {
                rePairKeys.retire(key.alias, key.publicKey)
            }
        }
    }

    /** Only the exact retained PREPARED transcript can authorize a local biometric operation. */
    suspend fun prepared(recordID: CborValue.Bytes, transcript: PairingTranscript): PreparedPairingAccess = withContext(dispatcher) {
        enrollmentAccess.withLock {
            checkNotNull(openExisting()).use { store ->
                val record = store.snapshot().entries.single { it.enrollment.recordID == recordID }
                require(record.phase == EnrollmentPhase.PREPARED)
                require(checkNotNull(record.pairing).transcript.encode().contentEquals(transcript.encode()))
                borrowPreparedLocked(record)
            }
        }
    }

    suspend fun hasActivatedRePair(recordID: CborValue.Bytes): Boolean = withContext(dispatcher) {
        enrollmentAccess.withLock {
            openExisting()?.use { store -> store.snapshot().entries.any {
                it.enrollment.recordID == recordID && it.phase == EnrollmentPhase.ACTIVE && it.rePair != null
            } } == true
        }
    }

    /** Reconstruct and borrow the exact row under one enrollment lock. */
    suspend fun recoverable(recordID: CborValue.Bytes): PreparedPairingAccess = withContext(dispatcher) {
        enrollmentAccess.withLock {
            checkNotNull(openExisting()).use { store ->
                if (recordID in liveRePairs) throw PairingRecoveryInProgress()
                val row = store.snapshot().entries.single { it.enrollment.recordID == recordID }
                require(row.phase == EnrollmentPhase.PREPARED && row.rePair?.proofMayHaveBeenSent != false)
                store.recoverPairing(recordID.copyBytes())
                borrowPreparedLocked(row)
            }
        }
    }

    private fun borrowPreparedLocked(record: StoredPhoneEnrollment): PreparedPairingAccess {
        val id = record.enrollment.recordID
        if (record.rePair != null && !preparedLeases[id].isNullOrEmpty()) throw PairingRecoveryInProgress()
        validateKeys(record.enrollment)
        require(preparedLeases.values.sumOf { it.size } < 32)
        val lease = PreparedPairingLease()
        preparedLeases.getOrPut(id) { mutableSetOf() }.add(lease)
        return PreparedPairingAccess(record, lease)
    }

    suspend fun borrowRecoveryRelay(expected: PreparedPairingAccess): RecoveryRelayAccess? = withContext(dispatcher) {
        enrollmentAccess.withLock {
            check(expected.lease !in recoveryRelays)
            val predecessor = recoveryRelayPredecessorLocked(expected) ?: return@withLock null
            RecoveryRelayAccess(expected.record.enrollment.recordID, predecessor, PairingRecoveryRelayLease())
                .also { recoveryRelays[expected.lease] = it }
        }
    }

    suspend fun releaseRecoveryRelay(expected: PreparedPairingAccess, relay: RecoveryRelayAccess) = withContext(dispatcher) {
        relay.lease.close()
        enrollmentAccess.withLock { recoveryRelays.remove(expected.lease, relay) }
    }

    /** A missing or changed predecessor disables the relay without changing the candidate's direct route. */
    suspend fun recoveryRelayPredecessor(expected: PreparedPairingAccess): StoredPhoneEnrollment? = withContext(dispatcher) {
        enrollmentAccess.withLock { recoveryRelayPredecessorLocked(expected) }
    }

    private fun recoveryRelayPredecessorLocked(expected: PreparedPairingAccess): StoredPhoneEnrollment? {
        val recordID = expected.record.enrollment.recordID
        if (!expected.lease.isCurrent() || preparedLeases[recordID]?.singleOrNull() !== expected.lease) return null
        return checkNotNull(openExisting()).use { store ->
            val snapshot = store.snapshot()
            val current = snapshot.entries.singleOrNull { it.enrollment.recordID == recordID } ?: return@use null
            if (!current.sameConnectionAs(expected.record)) return@use null
            val rePair = current.rePair ?: return@use null
            val predecessor = runCatching { rePairPredecessor(snapshot, rePair.invitation) }.getOrNull()
            predecessor?.takeIf {
                it.phase == EnrollmentPhase.ACTIVE && it.enrollment.recordID == current.pairing?.replacingRecordID &&
                    it.enrollment.relayCredential != null
            }
        }
    }

    private fun closeRecoveryRelaysLocked(ids: Set<CborValue.Bytes>) {
        val affected = recoveryRelays.filterValues { it.candidate in ids || it.predecessor.enrollment.recordID in ids }
        for ((borrow, relay) in affected) {
            recoveryRelays.remove(borrow)
            relay.lease.close()
        }
    }

    private suspend fun invalidateLocked(ids: Set<CborValue.Bytes>) {
        closeRecoveryRelaysLocked(ids)
        invalidateConnectionsLocked(ids)
    }

    /** The recovery owner calls this only after joining its I/O. */
    suspend fun retireExpiredRePair(expected: PreparedPairingAccess, expiry: PairingExpiryReceipt,
        beforeCommit: () -> Unit,
    ) = withContext(dispatcher) {
        enrollmentAccess.withLock {
            val recordID = expected.record.enrollment.recordID
            require(expected.lease.isCurrent() && preparedLeases[recordID]?.singleOrNull() === expected.lease)
            require(recordID !in liveRePairs)
            checkNotNull(openExisting()).use { store ->
                val snapshot = store.snapshot()
                beforeCommit()
                val next = store.retireExpiredRePair(expected.record, expiry, snapshot.revision)
                val removed = next.entries.single { it.enrollment.recordID == recordID }
                invalidatePreparedLocked(setOf(recordID))
                invalidateLocked(setOf(recordID))
                bestEffortEnrollmentCleanup { retireUnreferenced(next, removed) }
            }
        }
    }.also { notifyChange() }

    suspend fun release(recordID: CborValue.Bytes, lease: PreparedPairingLease) = withContext(dispatcher) {
        lease.close()
        enrollmentAccess.withLock {
            recoveryRelays.remove(lease)?.lease?.close()
            preparedLeases[recordID]?.let { values ->
                values.remove(lease)
                if (values.isEmpty()) preparedLeases.remove(recordID)
            }
        }
    }

    private fun invalidatePreparedLocked(ids: Set<CborValue.Bytes>) {
        ids.forEach { id -> preparedLeases.remove(id)?.forEach(PreparedPairingLease::close) }
    }

    suspend fun prepare(enrollment: PhoneEnrollment, transcript: PairingTranscript, expectedRevision: ULong,
        minimumEnvelopeVersion: ULong, replacingRecordID: CborValue.Bytes? = null): EnrollmentSnapshot =
        withContext(dispatcher) {
            enrollmentAccess.withLock {
                validateKeys(enrollment)
                openForSetup().use { it.preparePairing(enrollment, transcript, expectedRevision, minimumEnvelopeVersion, replacingRecordID?.copyBytes()) }
            }
        }

    /** Reconstructs the pending attempt from storage; network input cannot supply a replacement transcript. */
    suspend fun activate(recordID: CborValue.Bytes, receipt: CborValue.Bytes,
        expected: PreparedPairingAccess? = null): EnrollmentSnapshot = withContext(dispatcher) {
        enrollmentAccess.withLock {
            checkNotNull(openExisting()).use { store ->
                val attempt = store.recoverPairing(recordID.copyBytes())
                val row = store.snapshot().entries.single { it.enrollment.recordID == recordID }
                if (expected != null) {
                    require(expected.lease.isCurrent() && expected.record.enrollment.recordID == recordID)
                    require(row.sameConnectionAs(expected.record))
                }
                require(attempt.transcript.verify(receipt.copyBytes(), row.enrollment.authorityPublicKey.copyBytes(), PairingProofPurpose.MAC_COMMIT))
                validateKeys(row.enrollment)
                val affected = setOfNotNull(recordID, row.pairing?.replacingRecordID)
                if (row.rePair == null) {
                    invalidatePreparedLocked(affected)
                    invalidateLocked(affected)
                    return@use attempt.activate(store, receipt.copyBytes())
                }
                val previous = store.snapshot()
                closeRecoveryRelaysLocked(affected)
                val committed = attempt.activate(store, receipt.copyBytes())
                val retired = committed.entries.filter { entry ->
                    entry.phase == EnrollmentPhase.REMOVED && previous.entries.any {
                        it.enrollment.recordID == entry.enrollment.recordID && it.phase != EnrollmentPhase.REMOVED
                    }
                }.map { it.enrollment.recordID }.toSet()
                invalidatePreparedLocked(affected + retired)
                invalidateLocked(affected + retired)
                bestEffortEnrollmentCleanup { reconcileRePairLocked(store) }
                committed
            }
        }
    }.also { notifyChange() }

    /** Only a joined fresh setup owner that never submitted its proof may call this operation. */
    suspend fun abandonUnsubmitted(expected: StoredPhoneEnrollment, retireKeys: () -> Unit) = withContext(dispatcher) {
        require(expected.phase == EnrollmentPhase.PREPARED)
        val pairing = requireNotNull(expected.pairing)
        require(pairing.replacingRecordID == null && expected.enrollment.relayCredential == null)
        enrollmentAccess.withLock {
            checkNotNull(openExisting()).use { store ->
                require(preparedLeases[expected.enrollment.recordID].isNullOrEmpty())
                val snapshot = store.snapshot()
                val current = snapshot.entries.singleOrNull { it.enrollment.recordID == expected.enrollment.recordID }
                if (current != null) {
                    require(current.phase != EnrollmentPhase.ACTIVE)
                    require(current.sameConnectionAs(StoredPhoneEnrollment(expected.enrollment, current.phase, expected.pairing)))
                }
                val keys = references(expected.enrollment)
                require(snapshot.entries.none { row ->
                    row.enrollment.recordID != expected.enrollment.recordID && references(row.enrollment).any { retained ->
                        keys.any { owned -> retained.alias == owned.alias || retained.keyID == owned.keyID || retained.publicKey == owned.publicKey }
                    }
                })
                val ids = setOf(expected.enrollment.recordID)
                invalidatePreparedLocked(ids)
                invalidateLocked(ids)
                if (current?.phase == EnrollmentPhase.PREPARED) store.remove(current.enrollment.recordID.copyBytes(), snapshot.revision)
                // Keep reference checks, durable removal and native retirement under the same enrollment lock.
                retireKeys()
            }
        }
    }

    /** Work admission can be retried from the committed archive after a callback or process failure. */
    private fun notifyChange() { try { onChanged() } catch (_: Exception) { } }

    private fun references(enrollment: PhoneEnrollment): List<EnrollmentKeyReference> =
        listOf(enrollment.transportKey, enrollment.decisionKey, enrollment.biometricKey)

    suspend fun abandonAmbiguousRePair(recordID: CborValue.Bytes, expectedRevision: ULong): EnrollmentSnapshot =
        withContext(dispatcher) {
            enrollmentAccess.withLock {
                checkNotNull(openExisting()).use { store ->
                    val snapshot = store.snapshot()
                    require(snapshot.revision == expectedRevision && recordID !in liveRePairs)
                    val row = snapshot.entries.single { it.enrollment.recordID == recordID }
                    require(row.canAbandonAmbiguousRePair)
                    if (!preparedLeases[recordID].isNullOrEmpty()) throw PairingRecoveryInProgress()
                    invalidateLocked(setOf(recordID))
                    val next = store.abandonAmbiguousRePair(recordID, expectedRevision)
                    val removed = next.entries.single { it.enrollment.recordID == recordID }
                    retireUnreferenced(next, removed)
                    next
                }
            }
        }.also { notifyChange() }

    /** Discard one ordinary preparation after its setup and recovery owners release it. */
    suspend fun discardOrdinarySetup(recordID: CborValue.Bytes, expectedRevision: ULong): EnrollmentSnapshot =
        withContext(dispatcher) {
            enrollmentAccess.withLock {
                checkNotNull(openExisting()).use { store ->
                    val snapshot = store.snapshot()
                    require(snapshot.revision == expectedRevision)
                    val row = snapshot.entries.single { it.enrollment.recordID == recordID }
                    require(row.phase == EnrollmentPhase.PREPARED && row.rePair == null)
                    if (!preparedLeases[recordID].isNullOrEmpty()) throw PairingRecoveryInProgress()
                    invalidateLocked(setOf(recordID))
                    val removed = store.remove(recordID.copyBytes(), expectedRevision)
                    bestEffortEnrollmentCleanup { retireUnreferenced(removed, row, retireMissingAliases = true) }
                    removed
                }
            }
        }.also { notifyChange() }

    /** Local removal does not claim that the Mac has revoked the phone. */
    suspend fun remove(recordID: CborValue.Bytes, expectedRevision: ULong): EnrollmentSnapshot = withContext(dispatcher) {
        enrollmentAccess.withLock {
            checkNotNull(openExisting()).use { store ->
                val snapshot = store.snapshot()
                require(snapshot.revision == expectedRevision)
                val row = snapshot.entries.single { it.enrollment.recordID == recordID }
                if (row.phase == EnrollmentPhase.ACTIVE && snapshot.entries.any {
                        it.phase == EnrollmentPhase.PREPARED && it.rePair == null && it.pairing?.replacingRecordID == recordID
                    }) {
                    throw OrdinaryPairingReplacementPending()
                }
                invalidatePreparedLocked(setOf(recordID))
                invalidateLocked(setOf(recordID))
                val removed = store.remove(recordID.copyBytes(), expectedRevision)
                if (row.phase == EnrollmentPhase.ACTIVE) {
                    bestEffortEnrollmentCleanup { retireUnreferenced(removed, row) }
                }
                removed
            }
        }
    }.also { notifyChange() }
}


/** Local liveness only. Removal or activation retires this lease before changing the retained record. */
internal class PreparedPairingLease : AutoCloseable {
    private val active = AtomicBoolean(true)
    fun isCurrent() = active.get()
    override fun close() { active.set(false) }
}
internal class PreparedPairingAccess(val record: StoredPhoneEnrollment, val lease: PreparedPairingLease)
internal class RecoveryRelayAccess(
    val candidate: CborValue.Bytes, val predecessor: StoredPhoneEnrollment, val lease: PairingRecoveryRelayLease,
)
internal class PairingRecoveryInProgress : IllegalStateException("Pairing check already in progress")

internal class OrdinaryPairingReplacementPending : IllegalStateException("This pairing has a pending replacement")

internal class RePairAlreadyPending : IllegalStateException("This Mac has a pending re-pair attempt")

internal interface RePairKeyCleanup {
    fun contains(alias: String): Boolean
    fun retire(alias: String, expectedPublicKey: CborValue.Bytes?)
}

internal class AndroidRePairKeyCleanup(
    private val hasRetainedLeaf: (String) -> Boolean = { false },
    private val onRetired: (String) -> Unit = {},
) : RePairKeyCleanup {
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun contains(alias: String): Boolean = keyStore().containsAlias(alias) || hasRetainedLeaf(alias)

    override fun retire(alias: String, expectedPublicKey: CborValue.Bytes?) {
        val store = keyStore()
        if (expectedPublicKey == null) {
            if (store.containsAlias(alias)) store.deleteEntry(alias)
        } else {
            val point = store.getCertificate(alias)?.publicKey?.encoded?.takeLast(65)?.toByteArray()
            if (point != null && expectedPublicKey.copyBytes().takeLast(65).toByteArray().contentEquals(point)) {
                store.deleteEntry(alias)
            }
        }
        if (!store.containsAlias(alias)) onRetired(alias)
    }
}
