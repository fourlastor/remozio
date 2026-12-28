package dev.sebastiano.remozio.android.audit

import dev.sebastiano.remozio.android.ui.DetailPane
import androidx.annotation.StringRes
import dev.sebastiano.remozio.android.ui.LocalSheetClose
import dev.sebastiano.remozio.android.ui.sheetMargins
import dev.sebastiano.remozio.android.ui.Sheet
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication
import dev.remozio.phone.audit.*
import dev.remozio.phone.requests.ElapsedInstant
import android.os.SystemClock
import dev.remozio.protocol.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import dev.sebastiano.remozio.android.requests.RequestRecord
import dev.sebastiano.remozio.android.requests.RequestRecordContent
import dev.sebastiano.remozio.android.requests.RowTime
import dev.sebastiano.remozio.android.requests.requestTimeText
import dev.sebastiano.remozio.android.ui.Edge
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.Mark
import dev.sebastiano.remozio.android.ui.Panes
import dev.sebastiano.remozio.android.ui.RowsHeading
import dev.sebastiano.remozio.android.ui.MarkDisc
import dev.sebastiano.remozio.android.ui.Place
import dev.sebastiano.remozio.android.ui.TabPage
import dev.sebastiano.remozio.android.ui.TextButton
import dev.sebastiano.remozio.android.ui.alignLabelToStart
import dev.sebastiano.remozio.android.ui.commandStyle
import dev.sebastiano.remozio.android.ui.focusRing

internal class AuditSelection(val scope: CachedAuditScope, val archive: CachedAuditArchive,
                             val loaded: CachedAuditContent.Loaded, val event: AuditEventMetadata) {
    /** Null for an event that is not the end of a request. */
    fun record(): RequestRecord? {
        val chain = AuditHistory.timeline(loaded.snapshot, event.requestID ?: return null).chains
            .firstOrNull { chain -> chain.epochs.any { epoch -> epoch.records.any { it.eventID.contentEquals(event.eventID) } } } ?: return null
        return auditRecord(chain.epochs.flatMap { it.records }, archive.phoneIDs)
    }
}

/** Names an open event in the saved state of the window. */
private fun eventKey(archive: CachedAuditArchive, event: AuditEventMetadata) = archive.authorityPublicKey.copyBytes() + event.eventID

/** The history can have newer events now, so the open one comes from the evidence and not from the list. */
private fun StoredAuditState.selection(key: ByteArray?): AuditSelection? {
    if (key == null || this !is StoredAuditState.Ready) return null
    for (scope in scopes) for (archive in scope.archives) {
        val loaded = archive.content as? CachedAuditContent.Loaded ?: continue
        val event = loaded.snapshot.epochs.firstNotNullOfOrNull { epoch -> epoch.records.firstOrNull { eventKey(archive, it).contentEquals(key) } }
        if (event != null) return AuditSelection(scope, archive, loaded, event)
    }
    return null
}

@Composable
internal fun AuditScreen() {
    val app = LocalContext.current.applicationContext as RemozioApplication
    val reader = app.audits
    val foreground = app.foregroundAudits
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    // Saved, because a new window size starts the activity again.
    var macID by rememberSaveable { mutableStateOf<ByteArray?>(null) }
    val mac = remember(macID) { macID?.let { CborValue.Bytes(it) } }
    var macLabel by rememberSaveable { mutableStateOf<String?>(null) }
    var category by rememberSaveable { mutableStateOf<AuditCategory?>(null) }
    var outcome by rememberSaveable { mutableStateOf<Int?>(null) }
    var retry by remember { mutableIntStateOf(0) }
    var options by remember { mutableStateOf(emptyList<AuditMacOption>()) }
    var categories by remember { mutableStateOf(emptyList<AuditCategory>()) }
    var sync by remember { mutableStateOf<AuditSyncDisplays>(AuditSyncDisplays.Loading) }
    val displays = remember(foreground) { foreground.displays() }
    LaunchedEffect(foreground, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { foreground.runForeground() }
    }
    val moment by produceState<ElapsedInstant?>(null, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            try {
                while (isActive) { value = ElapsedInstant(1, SystemClock.elapsedRealtime().toULong()); delay(1000) }
            } finally { value = null }
        }
    }
    val state by produceState<StoredAuditState>(StoredAuditState.Loading, reader, lifecycle, mac, category, outcome, retry) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            value = StoredAuditState.Loading
            try {
                displays.collect { current ->
                    sync = current
                    val result = reader.read(mac, category, outcome)
                    if (result is StoredAuditState.Ready) { options = result.macs; categories = result.categories }
                    value = result
                }
            } finally { value = StoredAuditState.Loading; sync = AuditSyncDisplays.Loading }
        }
    }
    AuditContent(state, options, mac, macLabel, outcome,
        onMac = { macID = it?.copyBytes(); macLabel = options.firstOrNull { option -> option.macID == it }?.label },
        onOutcome = { outcome = it }, onRetry = { retry++; foreground.enrollmentsChanged() }, sync = sync, moment = moment,
        category = category, categories = categories, onCategory = { category = it })
}

/** Display-only content also used by disposable debug previews. The host owns reads and filter changes. */
@Composable
internal fun AuditContent(state: StoredAuditState, options: List<AuditMacOption>, mac: CborValue.Bytes? = null,
                          macLabel: String? = null, @StringRes outcome: Int? = null,
                          onMac: (CborValue.Bytes?) -> Unit = {}, onOutcome: (Int?) -> Unit = {}, onRetry: () -> Unit = {},
                          listState: LazyListState = rememberLazyListState(), sync: AuditSyncDisplays? = null,
                          moment: ElapsedInstant? = null, category: AuditCategory? = null,
                          categories: List<AuditCategory> = (state as? StoredAuditState.Ready)?.categories.orEmpty(),
                          onCategory: (AuditCategory?) -> Unit = {}) {
    var selectedKey by rememberSaveable(mac, category, outcome) { mutableStateOf<ByteArray?>(null) }
    // It is here and not in the record, because the record has another place in each window size.
    var technical by rememberSaveable(selectedKey) { mutableStateOf(false) }
    val selection = remember(state, selectedKey) { state.selection(selectedKey) }
    TabPage(stringResource(R.string.nav_audit)) { insets -> Panes(insets, list = {
        LazyColumn(Modifier.fillMaxSize(), state = listState, contentPadding = PaddingValues(bottom = 24.dp)) {
            item {
                Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = Edge, vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    // Only Macs with the same name need their ID to tell them apart.
                    AuditFilter(macLabel ?: stringResource(R.string.audit_all_macs), active = mac != null,
                        listOf<Pair<CborValue.Bytes?, String>>(null to stringResource(R.string.audit_all_macs)) + options.map { option ->
                            option.macID to if (options.count { it.label == option.label } == 1) option.label
                            else stringResource(R.string.audit_mac_choice, option.label, checkNotNull(auditID(option.macID.copyBytes())))
                        },
                        onMac)
                    AuditFilter(stringResource(category?.let { auditLabel(it) } ?: R.string.audit_all_categories), active = category != null,
                        listOf<Pair<AuditCategory?, String>>(null to stringResource(R.string.audit_all_categories)) + categories.map { it to stringResource(auditLabel(it)) }, onCategory)
                    AuditFilter(stringResource(outcome ?: R.string.audit_all_outcomes), active = outcome != null,
                        listOf<Pair<Int?, String>>(null to stringResource(R.string.audit_all_outcomes)) + auditOutcomes.map { it to stringResource(it) }, onOutcome)
                }
            }
            when (val current = state) {
                StoredAuditState.Loading -> item {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    AuditNotice(R.string.audit_loading)
                }
                StoredAuditState.Unavailable -> item { AuditNotice(R.string.audit_unavailable_description, onRetry) }
                is StoredAuditState.Ready -> {
                    if (current.macs.isEmpty()) item { AuditNotice(R.string.audit_no_macs) }
                    else if (mac != null && current.macs.none { it.macID == mac }) item { AuditNotice(R.string.audit_selected_mac_missing) }
                    current.scopes.forEach { scope -> scope.archives.forEach { archive ->
                        item {
                            RowsHeading(if (archive.retired) stringResource(R.string.audit_previous_pairing, scope.label) else scope.label, Modifier.padding(horizontal = Edge))
                            Column(Modifier.padding(start = Edge * 2, end = Edge * 2, bottom = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                if (scope.archives.size > 1) Quiet(stringResource(R.string.audit_archive_key) + " " + archive.shortFingerprint)
                                if (sync != null) AuditSyncStatus(scope, archive, sync, moment, onRetry)
                                else (archive.content as? CachedAuditContent.Loaded)?.localTimes?.let { AuditSyncTimes(moment, null, null, it) }
                            }
                        }
                        when (val content = archive.content) {
                            CachedAuditContent.Missing -> item { AuditNotice(R.string.audit_missing) }
                            CachedAuditContent.Unavailable -> item { AuditNotice(R.string.audit_scope_unavailable, onRetry) }
                            is CachedAuditContent.Loaded -> auditGroup(content.history, filtered = category != null || outcome != null, open = selection?.takeIf { it.archive === archive }?.event) { selectedKey = eventKey(archive, it) }
                        }
                    } }
                }
            }
        }
    }, detail = { pane ->
        if (selection != null) key(selectedKey.contentHashCode()) { AuditOpened(selection, pane, technical, onTechnical = { technical = true }) { selectedKey = null } }
        else if (pane && state is StoredAuditState.Ready) Quiet(stringResource(R.string.audit_select), Modifier.padding(Edge * 2))
    }) }
}

/** The record of a request, or the details of an event that has none. */
@Composable
private fun AuditOpened(selected: AuditSelection, pane: Boolean, technical: Boolean, onTechnical: () -> Unit, onClose: () -> Unit) {
    // The outer null means that the phone still reads the events.
    val read by produceState<Result<RequestRecord?>?>(null, selected) { value = Result.success(withContext(Dispatchers.Default) { selected.record() }) }
    val record = (read ?: return).getOrNull()
    val content: @Composable (close: () -> Unit) -> Unit = { close ->
        if (technical || record == null) AuditDetailsContent(selected, close)
        else RequestRecordContent(record, selected.scope.label, close, onTechnical)
    }
    if (!pane) Sheet(onClose) { content(onClose) }
    else DetailPane(stringResource(if (technical || record == null) R.string.audit_details else record.result.word), onClose, page = technical) { close ->
        Surface(Modifier.padding(start = Edge, end = Edge, bottom = 24.dp).widthIn(max = 560.dp), shape = MaterialTheme.shapes.extraLarge, color = MaterialTheme.colorScheme.surfaceBright) { content(close) }
    }
}

@Composable
private fun AuditSyncStatus(scope: CachedAuditScope, archive: CachedAuditArchive, displays: AuditSyncDisplays,
                            moment: ElapsedInstant?, onRetry: () -> Unit) {
    val entry = (displays as? AuditSyncDisplays.Ready)?.entries?.singleOrNull {
        it.scope == AuditSyncScope(scope.scope.macID, scope.scope.accountID, archive.authorityPublicKey)
    }
    val observed = if (archive.retired) null else entry?.progress as? AuditSyncProgress.Observed
    when {
        archive.retired -> Quiet(stringResource(R.string.audit_sync_retired))
        displays is AuditSyncDisplays.Loading || entry?.progress is AuditSyncProgress.Loading -> Unit
        displays is AuditSyncDisplays.Unavailable || entry?.progress is AuditSyncProgress.Unavailable -> {
            AuditSyncProblem(auditSyncProblem(AuditSyncProgress.Unavailable), scope.label)
            TextButton(onClick = onRetry, modifier = Modifier.alignLabelToStart()) { Text(stringResource(R.string.audit_retry)) }
        }
        observed != null -> {
            // The round that still runs can end well.
            AuditSyncProblem(auditSyncProblem(observed).takeUnless { entry?.working == true }, scope.label)
            AuditSyncTimes(moment, observed.completedAt, observed.responseAt, observed.localTimes)
            // A round can start by itself, so only the button shows it: nothing above the rows moves.
            TextButton(enabled = entry != null && !entry.working && observed.phase != AuditSyncPhase.CLOSED, modifier = Modifier.alignLabelToStart(),
                onClick = { entry?.request?.invoke(observed.phase == AuditSyncPhase.PAUSED) }) {
                Text(stringResource(if (observed.phase == AuditSyncPhase.PAUSED) R.string.audit_sync_continue else R.string.audit_sync_refresh))
            }
        }
        else -> Quiet(stringResource(R.string.audit_sync_no_active))
    }
    if (observed == null) (archive.content as? CachedAuditContent.Loaded)?.localTimes?.let {
        AuditSyncTimes(moment, null, null, it)
    }
}

@Composable
private fun AuditSyncProblem(problem: Int?, mac: String) {
    if (problem != null) Text(stringResource(problem, mac), Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.bodySmall)
}

@Composable
private fun AuditSyncTimes(now: ElapsedInstant?, completed: ElapsedInstant?, response: ElapsedInstant?, saved: AuditLocalSyncTimes?) {
    val completion = auditSyncTimestamp(now, completed, saved?.lastCompleted)
    val received = auditSyncTimestamp(now, response, saved?.lastResponse)
    AuditSyncMoment(R.string.audit_sync_last_complete, completion)
    if (received != completion) AuditSyncMoment(R.string.audit_sync_last_response, received)
}

@Composable
private fun AuditSyncMoment(label: Int, moment: AuditSyncTimestamp) {
    val text = when (moment) {
        AuditSyncTimestamp.Unknown -> null
        is AuditSyncTimestamp.PhoneTime -> auditTime(moment.value.unixMilliseconds.toULong())?.let {
            stringResource(R.string.audit_sync_saved_phone_time, it)
        }
        is AuditSyncTimestamp.ElapsedAge -> {
            val seconds = moment.milliseconds / 1000u
            val (resource, amount) = when {
                seconds >= 86400u -> R.plurals.audit_sync_days to seconds / 86400u
                seconds >= 3600u -> R.plurals.audit_sync_hours to seconds / 3600u
                seconds >= 60u -> R.plurals.audit_sync_minutes to seconds / 60u
                else -> R.plurals.audit_sync_seconds to seconds
            }
            pluralStringResource(resource, minOf(amount, Int.MAX_VALUE.toULong()).toInt(), amount.toLong())
        }
    }
    Quiet(if (text == null) stringResource(R.string.audit_sync_age_unknown) else stringResource(label, text))
}

/** Shows the choice that is active now. The menu names the others. */
@Composable
private fun <T> AuditFilter(selected: String, active: Boolean, choices: List<Pair<T, String>>, onSelect: (T) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Box {
        FilterChip(active, onClick = { expanded = true }, label = { Text(selected) }, modifier = Modifier.focusRing())
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }, shape = MaterialTheme.shapes.medium,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)) {
            choices.forEach { (value, label) -> DropdownMenuItem(text = { ChoiceLabel(label) }, onClick = { expanded = false; onSelect(value) }, modifier = Modifier.focusRing(gap = (-4).dp)) }
        }
    }
}

/** A second line holds an ID. */
@Composable
private fun ChoiceLabel(label: String) = Column {
    Text(label.substringBefore('\n'))
    if ('\n' in label) Text(label.substringAfter('\n'), style = commandStyle(12))
}

private fun LazyListScope.auditGroup(group: AuditHistoryGroup, filtered: Boolean, open: AuditEventMetadata?, onEvent: (AuditEventMetadata) -> Unit) {
    if (group.conflictingProofCount > 0) item { AuditNotice(R.string.audit_conflict) }
    if (group.reports.any { it.status.disposition == AuditHistoryDisposition.UNAVAILABLE || it.status.disposition == AuditHistoryDisposition.CURSOR_AHEAD }) {
        item { AuditNotice(R.string.audit_report_discontinuity) }
    }
    if (group.chains.isEmpty()) item { AuditNotice(R.string.audit_no_segments) }
    val segments = group.chains.sumOf { it.epochs.size }
    group.chains.forEach { chain ->
        if (group.chains.size > 1) item { AuditNotice(R.string.audit_independent_chain) }
        chain.epochs.forEach { epoch ->
            // One unbroken segment needs no name. The details of each event name its segment.
            if (segments > 1) item {
                Quiet(stringResource(R.string.audit_segment_started, stringResource(epoch.descriptor?.cause?.let { auditLabel(it) } ?: R.string.audit_unknown)),
                    Modifier.padding(horizontal = Edge * 2, vertical = 8.dp))
            }
            // Without a filter, retained events and no rows mean that every request continues in a newer segment.
            if (epoch.records.isEmpty() && (filtered || epoch.retainedRecordCount == 0)) item {
                AuditNotice(if (epoch.retainedRecordCount > 0) R.string.audit_no_matching else R.string.audit_no_events)
            }
            val rows = auditRows(epoch.records, epoch.gaps, newestFirst = true)
            itemsIndexed(rows) { index, row ->
                Box(Modifier.padding(horizontal = Edge)) { when (row) {
                    is AuditRow.Gap -> ListRow(stringResource(R.string.audit_gap, row.value.after.toString(), row.value.through.toString()), place = Place(index, rows.size),
                        support = if (row.value.belowRetentionBoundary) stringResource(R.string.audit_retention_gap) else null, mark = { MarkDisc(Mark.QUESTION) })
                    is AuditRow.Event -> AuditEventRow(row.value, Place(index, rows.size), open = open != null && row.value.sameSubject(open)) { onEvent(row.value) }
                } }
            }
        }
    }
}

/** The row of a request shows its latest event, which can be newer than the one that opened the record. */
private fun AuditEventMetadata.sameSubject(other: AuditEventMetadata) =
    eventID.contentEquals(other.eventID) || requestID != null && requestID.contentEquals(other.requestID)

@Composable
private fun AuditEventRow(event: AuditEventMetadata, place: Place, open: Boolean, onOpen: () -> Unit) {
    val context = LocalContext.current
    // The Mac gives its requests only the time when it received them.
    val time = remember(event, context) { auditRowTime(event.eventTimeMs ?: event.authorityReceiptTimeMs, context) }
    val result = auditResult(event)
    ListRow(stringResource(result?.word ?: auditLabel(event.kind)), place = place, open = open,
        support = (if (result != null) listOf(result.detail ?: auditLabel(event.category)) else listOf(auditLabel(event.category), auditLabel(event.outcome)))
            .map { stringResource(it) }.joinToString(" · "),
        onClick = onOpen, clickLabel = stringResource(if (result != null) R.string.record_open else R.string.audit_event_details),
        mark = { MarkDisc(result?.mark ?: auditMark(event.outcome)) }, end = time?.let { { RowTime(it) } })
}

internal fun auditMark(outcome: AuditOutcome): Mark = when (outcome) {
    AuditOutcome.ACCEPTED, AuditOutcome.VERIFIED_SUCCESS -> Mark.CHECK
    AuditOutcome.REJECTED, AuditOutcome.VERIFIED_FAILURE -> Mark.CROSS
    AuditOutcome.EXPIRED -> Mark.CLOCK
    AuditOutcome.CANCELLED, AuditOutcome.NO_DISPATCH -> Mark.DASH
    AuditOutcome.UNRESOLVED, AuditOutcome.UNKNOWN -> Mark.QUESTION
    AuditOutcome.PENDING, AuditOutcome.ATTEMPTED -> Mark.DOTS
}

/** The same short time as on Requests. A time that the phone cannot show is left out here and named in the details. */
private fun auditRowTime(milliseconds: ULong?, context: android.content.Context): String? {
    if (auditTime(milliseconds) == null) return null
    return requestTimeText(checkNotNull(milliseconds).toLong(), context)
}

@Composable
private fun Quiet(text: String, modifier: Modifier = Modifier) =
    Text(text, modifier, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
private fun AuditEpochCauseField(cause: AuditEpochCause?) {
    if (cause == null) Text(stringResource(R.string.audit_segment_unknown))
    else AuditField(R.string.audit_epoch_cause, stringResource(auditLabel(cause)))
}

@Composable
private fun AuditGapNotice(gap: AuditHistoryGap) {
    Column {
        Text(stringResource(R.string.audit_gap, gap.after.toString(), gap.through.toString()))
        if (gap.belowRetentionBoundary) Text(stringResource(R.string.audit_retention_gap))
    }
}

@Composable
private fun AuditNotice(resource: Int, onRetry: (() -> Unit)? = null) {
    Column(Modifier.padding(horizontal = Edge * 2, vertical = 12.dp)) {
        Text(stringResource(resource), modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        if (onRetry != null) TextButton(onClick = onRetry, modifier = Modifier.alignLabelToStart()) { Text(stringResource(R.string.audit_retry)) }
    }
}

@Composable
private fun AuditField(label: Int, value: String?, exact: Boolean = false) {
    Column {
        Text(stringResource(label), style = MaterialTheme.typography.labelMedium)
        Text(value ?: stringResource(R.string.audit_not_available), style = if (exact && value != null) commandStyle(14) else MaterialTheme.typography.bodyMedium)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun AuditDetails(selection: AuditSelection, onDismiss: () -> Unit) = Sheet(onDismiss) { AuditDetailsContent(selection, onDismiss) }

@Composable
private fun AuditDetailsContent(selection: AuditSelection, onDismiss: () -> Unit) {
    val timeline by produceState<AuditHistoryGroup?>(null, selection) {
        selection.event.requestID?.let { request -> value = withContext(Dispatchers.Default) { AuditHistory.timeline(selection.loaded.snapshot, request) } }
    }
    val closeSheet = LocalSheetClose.current
    Column(Modifier.fillMaxWidth().sheetMargins()) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(stringResource(R.string.audit_details), style = MaterialTheme.typography.headlineSmall,
                modifier = Modifier.weight(1f).semantics { heading() })
            TextButton(onClick = { closeSheet(onDismiss) }) { Text(stringResource(R.string.audit_close)) }
        }
        LazyColumn(Modifier.weight(1f, fill = false), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item {
                Text(selection.scope.label, style = MaterialTheme.typography.titleMedium)
                Text(stringResource(if (selection.archive.retired) R.string.audit_archive_previous else R.string.audit_archive_current))
                AuditField(R.string.audit_archive_key, selection.archive.fingerprint, exact = true)
            }
            item { Text(stringResource(R.string.audit_not_retained)) }
            item { Text(stringResource(R.string.audit_time_notice)) }
            item { Text(stringResource(R.string.audit_order_notice)) }
            item {
                val epoch = selection.loaded.snapshot.epochs.firstOrNull { selection.event in it.records }
                AuditEventDetails(selection.event) { AuditEpochCauseField(epoch?.descriptor?.cause) }
            }
            timeline?.let { group ->
                item {
                    Text(stringResource(R.string.audit_timeline), style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.semantics { heading() })
                    Text(stringResource(R.string.audit_timeline_order))
                }
                if (group.conflictingProofCount > 0) item { AuditNotice(R.string.audit_conflict) }
                group.chains.forEach { chain ->
                    if (group.chains.size > 1) item { AuditNotice(R.string.audit_independent_chain) }
                    chain.epochs.forEach { epoch ->
                        item {
                            HorizontalDivider()
                            AuditField(R.string.audit_epoch_id, auditID(epoch.epoch.copyBytes()), exact = true)
                            AuditEpochCauseField(epoch.descriptor?.cause)
                        }
                        items(auditRows(epoch.records, epoch.gaps, newestFirst = false)) { row ->
                            when (row) {
                                is AuditRow.Gap -> AuditGapNotice(row.value)
                                is AuditRow.Event -> AuditEventDetails(row.value)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AuditEventDetails(event: AuditEventMetadata, epochCause: (@Composable () -> Unit)? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(auditLabel(event.kind)), style = MaterialTheme.typography.titleMedium)
        AuditField(R.string.audit_outcome, stringResource(auditLabel(event.outcome)))
        AuditField(R.string.audit_reason, stringResource(auditLabel(event.reason)))
        AuditField(R.string.audit_category, stringResource(auditLabel(event.category)))
        AuditField(R.string.audit_action, event.action?.let { stringResource(auditLabel(it.kind)) })
        AuditField(R.string.audit_lifetime, event.action?.let { stringResource(auditLabel(it.lifetime)) })
        AuditField(R.string.audit_target_scope, event.action?.target?.let { stringResource(auditLabel(it)) })
        AuditField(R.string.audit_authentication, stringResource(auditLabel(event.authentication)))
        AuditField(R.string.audit_event_time, auditTime(event.eventTimeMs))
        AuditField(R.string.audit_receipt_time, auditTime(event.authorityReceiptTimeMs))
        AuditField(R.string.audit_mac_id, auditID(event.macID), exact = true)
        AuditField(R.string.audit_account_id, auditID(event.accountID), exact = true)
        AuditField(R.string.audit_request_id, auditID(event.requestID), exact = true)
        AuditField(R.string.audit_event_id, auditID(event.eventID), exact = true)
        AuditField(R.string.audit_epoch_id, auditID(event.journalEpoch), exact = true)
        epochCause?.invoke()
        AuditField(R.string.audit_sequence, event.sequence.toString())
        AuditField(R.string.audit_deciding_phone, auditID(event.decisionPhoneID), exact = true)
        AuditField(R.string.audit_peer, auditID(event.peerDeviceID), exact = true)
        AuditField(R.string.audit_dropped_events, event.droppedEventCount?.toString())
    }
}
