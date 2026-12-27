package dev.remozio.phone.enrollment

import dev.remozio.protocol.*
import kotlinx.serialization.json.*
import kotlin.test.*

/** Runs on every target and pins the enrollment archive layout. */
class EnrollmentArchiveGoldenTest {
    private val vector = archiveVector()
    private fun hex(name: String) = vector.hex(name)
    private val maximumRecords = vector.getValue("maximumRecords").jsonPrimitive.int
    private val maximumBytes = vector.getValue("maximumPlaintextBytes").jsonPrimitive.int

    private val cipher = EnrollmentCipher(PlainAead, maximumBytes)
    private val limits = CborLimits(maximumBytes, 8, maximumRecords * 100 + 16)
    private fun open(disk: Disk) = EncryptedEnrollmentStore.open(disk, cipher, maximumRecords)
    private fun disk() = Disk(cipher.encrypt(currentArchiveFixture(vector, limits)))

    @Test fun schema3DecodesAndEncodesToTheSameBytes() {
        val snapshot = open(disk()).snapshot()
        assertEquals(vector.getValue("schema2Revision").jsonPrimitive.long.toULong(), snapshot.revision)
        assertEquals(vector.getValue("schema2Phases").jsonArray.map { it.jsonPrimitive.content }, snapshot.entries.map { it.phase.name })
        val encoded = DeterministicCbor.encode(CborValue.Fields(mapOf(0uL to CborValue.Unsigned(3u),
            1uL to CborValue.Unsigned(snapshot.revision),
            2uL to CborValue.ArrayValue(snapshot.entries.map(EnrollmentEncoding::encode)),
            3uL to CborValue.ArrayValue(emptyList()))), limits)
        assertContentEquals(currentArchiveFixture(vector, limits), encoded)
    }

    @Test fun biometricPolicyMarkerRoundTripsWithoutReclassifyingLegacyKeys() {
        val row = open(disk()).snapshot().entries.first()
        val reference = row.enrollment.biometricKey
        assertFalse(reference.hasBiometricEnrollmentInvalidationPolicy)
        val alias = EnrollmentKeyReference.biometricEnrollmentAlias(reference.keyID.copyBytes())
        val fields = (EnrollmentEncoding.encode(row) as CborValue.Fields).values
        val keyFields = (fields.getValue(10uL) as CborValue.Fields).values
        val updated = CborValue.Fields(fields + (10uL to CborValue.Fields(keyFields + (1uL to CborValue.Text(alias)))))
        val decoded = EnrollmentEncoding.decode(updated)
        assertTrue(decoded.enrollment.biometricKey.hasBiometricEnrollmentInvalidationPolicy)
        assertEquals(reference.publicKey, decoded.enrollment.biometricKey.publicKey)
        assertEquals(updated, EnrollmentEncoding.encode(decoded))
        val otherID = reference.keyID.copyBytes().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFails { EnrollmentKeyReference(EnrollmentKeyRole.BIOMETRIC, otherID, alias, reference.publicKey.copyBytes()) }
    }

    @Test fun earlierSchemasAreRejectedWithoutRewritingTheArchive() {
        for (fixture in listOf("plaintextSchema1", "plaintextSchema2")) {
            val sealed = cipher.encrypt(hex(fixture))
            val disk = Disk(sealed.copyOf())
            assertFailsWith<EnrollmentStoreUnavailable> { open(disk) }
            assertEquals(0, disk.writes)
            assertContentEquals(sealed, disk.bytes)
        }
    }

    @Test fun recoveredPairingActivatesOnlyWithTheComputerReceipt() {
        val disk = disk()
        val store = open(disk)
        val attempt = store.recoverPairing(hex("preparedRecordId"))
        assertFails { attempt.activate(store, ByteArray(64)) }
        assertEquals(listOf(EnrollmentPhase.ACTIVE, EnrollmentPhase.PREPARED, EnrollmentPhase.REMOVED), store.snapshot().entries.map { it.phase })
        attempt.activate(store, hex("macCommitSignature"))
        store.close()
        assertEquals(listOf(EnrollmentPhase.ACTIVE, EnrollmentPhase.ACTIVE, EnrollmentPhase.REMOVED), open(disk).snapshot().entries.map { it.phase })
    }

    @Test fun envelopeHasTheMagicAndRejectsAnythingElse() {
        val plaintext = hex("plaintextSchema1")
        val sealed = cipher.encrypt(plaintext)
        assertEquals(plaintext.size + 36, sealed.size)
        assertContentEquals("RMZENR01".encodeToByteArray(), sealed.copyOfRange(0, 8))
        assertContentEquals(plaintext, cipher.decrypt(sealed))
        assertFails { cipher.decrypt(sealed.copyOf().also { it[0] = 0 }) }
        assertFails { cipher.decrypt(sealed.copyOfRange(0, 35)) }
        assertFails { cipher.encrypt(ByteArray(maximumBytes + 1)) }
    }

    @Test fun wrongSealedSizeNeverReachesTheArchive() {
        val short = object : EnrollmentAead {
            override fun seal(plaintext: ByteArray, associatedData: ByteArray) = ByteArray(12) + plaintext
            override fun open(sealed: ByteArray, associatedData: ByteArray) = sealed
        }
        assertFails { EnrollmentCipher(short, maximumBytes).encrypt(ByteArray(8)) }
    }

    @Test fun anUnreadableArchiveIsNeverReset() {
        val damaged = disk().also { it.bytes = it.bytes!!.copyOfRange(0, 20) }
        assertFailsWith<EnrollmentStoreUnavailable> { open(damaged) }
        assertEquals(20, damaged.bytes!!.size)
        assertFailsWith<EnrollmentStoreUnavailable> { open(Disk(null)) }
    }
}
