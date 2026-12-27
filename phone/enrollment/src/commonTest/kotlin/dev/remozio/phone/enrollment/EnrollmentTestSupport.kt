package dev.remozio.phone.enrollment

import dev.remozio.protocol.*
import kotlinx.serialization.json.*

internal fun archiveVector(): JsonObject = Json.parseToJsonElement(TestVectors.enrollmentArchive).jsonObject
internal fun JsonObject.hex(name: String): ByteArray =
    getValue(name).jsonPrimitive.content.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

/** Use the existing synthetic rows with the two schema 3 row fields and an empty reservation list. */
internal fun currentArchiveFixture(vector: JsonObject, limits: CborLimits): ByteArray {
    val fixture = (DeterministicCbor.decode(vector.hex("plaintextSchema2"), limits) as CborValue.Fields).values
    val rows = (fixture.getValue(2u) as CborValue.ArrayValue).values.map { value ->
        val row = (value as CborValue.Fields).values
        CborValue.Fields(row + mapOf(15uL to CborValue.Null, 16uL to CborValue.Null))
    }
    return DeterministicCbor.encode(CborValue.Fields(mapOf(
        0uL to CborValue.Unsigned(3u), 1uL to fixture.getValue(1u),
        2uL to CborValue.ArrayValue(rows), 3uL to CborValue.ArrayValue(emptyList()),
    )), limits)
}

/** Keeps the envelope layout. Real AES-GCM belongs to the platform, and the JVM test covers it. */
internal object PlainAead : EnrollmentAead {
    override fun seal(plaintext: ByteArray, associatedData: ByteArray) = ByteArray(12) + plaintext + ByteArray(16)
    override fun open(sealed: ByteArray, associatedData: ByteArray) = sealed.copyOfRange(12, sealed.size - 16)
}

internal class Disk(var bytes: ByteArray?) : EnrollmentStorage {
    var writes = 0
    override fun read(maximumBytes: Int) = bytes?.copyOf()
    override fun replace(ciphertext: ByteArray) { writes++; bytes = ciphertext.copyOf() }
    override fun close() { }
}
