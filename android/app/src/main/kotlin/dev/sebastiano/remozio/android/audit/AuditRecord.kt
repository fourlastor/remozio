package dev.sebastiano.remozio.android.audit

import dev.remozio.protocol.AuditCategory
import dev.remozio.protocol.AuditEventKind
import dev.remozio.protocol.AuditEventMetadata
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.requests.RequestRecord
import dev.sebastiano.remozio.android.requests.answeredBy
import dev.sebastiano.remozio.android.requests.commandRan
import dev.sebastiano.remozio.android.requests.finishedResult

/** [events] are those of one request, oldest first. [phoneIDs] are the names that the Mac had for this phone. Null while the request has no result. */
internal fun auditRecord(events: List<AuditEventMetadata>, phoneIDs: Set<CborValue.Bytes>): RequestRecord? {
    val last = events.lastOrNull() ?: return null
    val headline = auditHeadline(last) ?: return null
    val answer = events.firstOrNull { it.kind == AuditEventKind.CONSUMED }
    return RequestRecord(finishedResult(headline), commandRan(headline).takeIf { last.category == AuditCategory.COMMAND },
        // The result repeats the phone, so a gap in the history does not hide it.
        answeredBy(events.firstNotNullOfOrNull { it.decisionPhoneID }?.let { CborValue.Bytes(it) in phoneIDs }),
        asked = events.firstOrNull { it.kind == AuditEventKind.REQUEST_CREATED }?.let(::recordedAt),
        answered = answer?.let(::recordedAt), ended = last.takeIf { it !== answer }?.let(::recordedAt))
}

/** The Mac gives its requests only the time when it received them. Null for a time that the phone cannot show. */
private fun recordedAt(event: AuditEventMetadata): Long? =
    (event.eventTimeMs ?: event.authorityReceiptTimeMs)?.takeIf { auditTime(it) != null }?.toLong()
