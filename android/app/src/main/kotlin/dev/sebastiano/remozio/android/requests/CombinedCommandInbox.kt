package dev.sebastiano.remozio.android.requests

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.remozio.phone.requests.CommandRequestSession
import dev.remozio.phone.requests.ElapsedInstant
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.CborValue
import dev.remozio.protocol.RequestPhase
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.isActive

internal fun commandIdentityText(id: CborValue.Bytes) = id.copyBytes().joinToString("") { "%02x".format(it) }

/** Selection retains the authenticated session and its exact connection, independently of list filters. */
internal class ScopedCommandRequest(val owner: StoredCommandOwner, val session: CommandRequestSession) {
    val connection = checkNotNull(owner.connection)
    init {
        val e = connection.record.enrollment
        require(e.recordID == owner.recordID && e.macID == owner.macID && e.accountID == owner.accountID)
        require(session.isBoundToAuthority(owner.macID.copyBytes(), owner.accountID.copyBytes(), e.authorityPublicKey.copyBytes()))
    }
    val key = listOf(owner.recordID, owner.macID, owner.accountID, session.identity.requestID)
        .joinToString(":", transform = ::commandIdentityText)

    fun isCurrent(owners: List<StoredCommandOwner>) = !session.closed.value && connection.requests.value.any { it === session } && owners.any {
        it.recordID == owner.recordID && it.macID == owner.macID && it.accountID == owner.accountID && it.connection === connection
    }
    override fun toString() = "ScopedCommandRequest(redacted)"
}

/** What [observeCommandInbox] reports first, without waiting for it. */
internal fun currentCommandInbox(owners: List<StoredCommandOwner>): List<ScopedCommandRequest> =
    owners.flatMap { owner -> owner.connection?.requests?.value.orEmpty().map { ScopedCommandRequest(owner, it) } }

/** This projection only observes authenticated owners. It never opens, closes or retries a connection. */
@OptIn(ExperimentalCoroutinesApi::class)
internal fun observeCommandInbox(owners: List<StoredCommandOwner>): Flow<List<ScopedCommandRequest>> {
    val connected = owners.filter { it.connection != null }
    if (connected.isEmpty()) return flowOf(emptyList())
    return combine(connected.map { owner -> checkNotNull(owner.connection).requests.flatMapLatest { sessions ->
        if (sessions.isEmpty()) flowOf(emptyList()) else combine(sessions.map { session ->
            combine(session.revisions, session.closed) { _, _ -> ScopedCommandRequest(owner, session) }
        }) { it.toList() }
    } }) { it.flatMap { requests -> requests } }
}

/**
 * Names the enrollment of a Mac each time a request appears there or reaches a state that the Mac writes to its journal.
 * The Mac commits that event before it sends the state. A repeated status and a request that was only shown change nothing.
 * A request that leaves the list needs no report: an ended one leaves only when a new one of the same Mac takes its place.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal fun recordedRequestChanges(owners: Flow<List<StoredCommandOwner>>, clock: () -> ElapsedInstant): Flow<CborValue.Bytes> = flow {
    var known: Map<String, RequestPhase?>? = null
    owners.flatMapLatest(::observeCommandInbox).collect { rows ->
        val before = known
        val current = rows.filterNot { it.session.closed.value }.associateWith { row ->
            row.session.snapshot(clock).status?.status?.phase?.takeUnless { it == RequestPhase.QUEUED || it == RequestPhase.PRESENTED }
        }
        known = current.mapKeys { it.key.key }
        if (before != null) current.filter { (row, phase) -> row.key !in before || before[row.key] != phase }
            .keys.map { it.owner.recordID }.distinct().forEach { emit(it) }
    }
}

/** Equal labels gain identity suffixes. Prefix collisions expand until the distinct IDs are visible. */
internal fun commandMacLabel(owner: StoredCommandOwner, owners: List<StoredCommandOwner>): String {
    val peers = owners.filter { it.label == owner.label }.map { it.macID }.distinct()
    return if (peers.size <= 1) owner.label else "${owner.label} · ${commandIdentitySuffix(owner.macID, peers)}"
}

internal fun commandAccountSuffix(owner: StoredCommandOwner, owners: List<StoredCommandOwner>): String =
    commandIdentitySuffix(owner.accountID, owners.filter { it.macID == owner.macID }.map { it.accountID }.distinct())

/** Names the account only when the Mac name alone does not identify the request. */
internal fun commandReviewAccountSuffix(owner: StoredCommandOwner, owners: List<StoredCommandOwner>): String? =
    if (owners.filter { it.macID == owner.macID }.map { it.accountID }.distinct().size > 1) commandAccountSuffix(owner, owners) else null

private fun commandIdentitySuffix(id: CborValue.Bytes, peers: List<CborValue.Bytes>): String {
    val full = commandIdentityText(id)
    val others = peers.filter { it != id }.map(::commandIdentityText)
    val length = (8..full.length).first { length -> others.none { it.take(length) == full.take(length) } }
    return full.take(length)
}

internal data class CommandInboxSections<T>(val waiting: List<T>, val finished: List<T>)

/** The order also changes when only time passes, because a Mac that is away sends no result. */
@Composable
internal fun <T> rememberInboxSections(requests: List<T>, status: (T) -> TrackedRequestStatus?): CommandInboxSections<T> {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val latest by produceState<CommandInboxSections<T>?>(null, requests, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (isActive) { value = orderedInbox(requests, status); delay(1_000) }
        }
    }
    return remember(requests, latest) { orderedInbox(requests, status) }
}

/**
 * What waits comes first, and the shortest time left is on top. A request whose time ran out needs no answer, so it follows them.
 * Finished requests are last, with the newest first.
 */
internal fun <T> orderedInbox(requests: List<T>, status: (T) -> TrackedRequestStatus?): CommandInboxSections<T> {
    val (finished, waiting) = requests.map { it to status(it) }.partition { it.second?.status?.phase?.isTerminal == true }
    return CommandInboxSections(
        waiting.sortedWith(compareBy({ (_, value) -> value != null && timeRanOut(value) },
            { it.second?.timing?.authorizationRemainingUpperBoundMs ?: ULong.MAX_VALUE })).map { it.first },
        finished.sortedBy { (_, value) ->
            val age = checkNotNull(value).timing.ageLowerBoundMs
            age - minOf(age, value.status.terminalAgeMs ?: 0u)
        }.map { it.first })
}
