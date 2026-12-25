package dev.sebastiano.remozio.android.push

/**
 * Counts pending requests from every Mac, because each connection publishes only its own.
 * Android removes every request of the group together with its summary. So a summary that exists stays
 * until the last request is gone; next to a single request, Android shows only the request.
 */
internal class RequestNotificationGroup(
    private val show: (count: Int, lifetimeMillis: Long) -> Unit,
    private val hide: () -> Unit,
    /** A summary can outlive the process that posted it. */
    private val exists: () -> Boolean,
) {
    private val deadlines = mutableMapOf<String, Long>()
    private var shown = 0
    private var summary = false

    @Synchronized
    fun add(tag: String, now: Long, lifetimeMillis: Long) {
        deadlines[tag] = if (Long.MAX_VALUE - now < lifetimeMillis) Long.MAX_VALUE else now + lifetimeMillis
        update(now)
    }

    @Synchronized
    fun remove(now: Long, matches: (String) -> Boolean) {
        if (deadlines.keys.removeAll(matches)) update(now)
    }

    private fun update(now: Long) {
        val count = deadlines.size
        if (count == shown) return
        shown = count
        if (count == 0) { summary = false; hide() }
        else if (count >= 2 || summary || exists()) {
            summary = true
            show(count, (deadlines.values.max() - now).coerceAtLeast(1))
        }
    }
}
