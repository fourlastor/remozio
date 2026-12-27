package dev.sebastiano.remozio.android.audit

import dev.remozio.phone.audit.*
import dev.remozio.protocol.*
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Events with the same [request] belong to one request. Without it, each event has its own. */
internal class PreviewEvent(val kind: AuditEventKind, val outcome: AuditOutcome, val timeMillis: ULong, val reason: AuditReason = AuditReason.NONE,
    val request: Int? = null, val answeredHere: Boolean = false)

/** Newest event last, as in the journal of a Mac. */
/** [missing] is how many newer events the Mac still holds. */
internal class PreviewArchive(val events: List<PreviewEvent>, val retired: Boolean = false, val missing: Int = 2,
    val content: (AuditEvidenceSnapshot, AuditHistoryGroup) -> CachedAuditContent = { snapshot, history -> CachedAuditContent.Loaded(snapshot, history, null) })

/** Signed history in memory, with keys that it forgets. No enrollment, files, Android Keystore or network operation. */
internal fun previewAuditScope(label: String, archives: List<PreviewArchive>, mac: Int = 1): CachedAuditScope {
    fun id(n: Int) = ByteArray(16) { n.toByte() }
    val bound = CborLimits(65536, 8, 2048)
    return CachedAuditScope(AuditHistoryScope(CborValue.Bytes(id(mac)), CborValue.Bytes(id(2))), label, archives.map { archive ->
        val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val publicKey = key.public.encoded.takeLast(65).toByteArray()
        val events = archive.events.mapIndexed { index, event -> AuditEventMetadata(id(index + 31), id(mac), id(2), id(3), (index + 1).toULong(),
            id(60 + (event.request ?: index)), event.timeMillis, null, event.kind, AuditCategory.COMMAND, null, id(90).takeIf { event.answeredHere }, AuditAuthentication.SYSTEM, event.outcome,
            event.reason, null, null).encode(bound) }
        val body = DeterministicCbor.encode(CborValue.Fields(mapOf(
            0uL to CborValue.Unsigned(1u), 1uL to CborValue.Bytes(id(mac)), 2uL to CborValue.Bytes(id(2)),
            3uL to CborValue.Bytes(id(3)), 4uL to CborValue.Unsigned(7u), 5uL to CborValue.Unsigned(0u),
            6uL to CborValue.Unsigned(0u), 7uL to CborValue.Unsigned((events.size + archive.missing).toULong()), 8uL to CborValue.Bytes(ByteArray(32)),
            9uL to CborValue.ArrayValue(events.map(CborValue::Bytes)),
        )), bound)
        val signature = P256SignatureEncoding.fromDer(Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private); update(AuditBatchSigningInput.make(1u, body, bound, bound)); sign()
        })
        val store = AuditEvidenceStore(id(mac), id(2), publicKey, AuditPageLimits(bound, bound, bound, 8, bound, bound),
            AuditEvidenceLimits(20, 100_000, 20, 10))
        store.importEvidence(AuditEvidenceKind.PAGE, body, signature)
        val snapshot = store.snapshot()
        CachedAuditArchive(CborValue.Bytes(publicKey), archive.retired, archive.content(snapshot, AuditHistory.list(listOf(snapshot)).single()), setOf(CborValue.Bytes(id(90))))
    })
}
