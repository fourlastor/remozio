package dev.sebastiano.remozio.android.push

import kotlin.test.*
import org.junit.Test

class RequestNotificationGroupTest {
    private var old = false
    private val events = mutableListOf<String>()
    private val group = RequestNotificationGroup({ count, lifetime -> events += "$count for $lifetime" }, { events += "hide" }, { old })

    @Test fun aSummaryAppearsOnlyFromTwoRequestsAndLivesAsLongAsTheLast() {
        group.add("a", 0, 60_000); assertTrue(events.isEmpty())
        group.add("b", 10_000, 60_000)
        assertEquals("2 for 60000", events.last())
        group.add("b", 11_000, 20_000); assertEquals(1, events.count { it.startsWith("2 ") })
        group.add("c", 20_000, 10_000); assertEquals("3 for 40000", events.last())
        group.remove(20_000) { it == "missing" }; assertEquals("3 for 40000", events.last())
        group.remove(20_000) { it == "a" }; assertTrue(events.last().startsWith("2 "))
        group.remove(20_000) { it == "b" }; assertEquals("1 for 10000", events.last())
        group.remove(20_000) { it == "c" }; assertEquals("hide", events.last())
        group.add("d", 30_000, 60_000); assertEquals("hide", events.last())
    }

    @Test fun aSummaryFromAnEarlierProcessIsRefreshedSoItCannotEndBeforeTheNewRequest() {
        old = true; group.add("a", 0, 60_000)
        assertEquals(listOf("1 for 60000"), events)
    }
}
