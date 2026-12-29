package dev.sebastiano.remozio.android.relay

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.*
import org.junit.Test
import kotlin.test.assertEquals

@OptIn(ExperimentalCoroutinesApi::class)
class RelayAccessRefreshTest {
    @Test fun repeatsWithGrowingPausesAndThenWaitsForTheNextRequest() = runTest {
        val times = mutableListOf<Long>()
        val refresh = RelayAccessRefresh({ times += currentTime / 1000; false }) {}
        backgroundScope.launch { refresh.run() }
        advanceTimeBy(60_000); assertEquals(emptyList(), times)
        refresh.request()
        advanceTimeBy(100_000_000)
        assertEquals(listOf<Long>(60, 65, 75, 95, 135, 215, 375, 695), times)
        times.clear(); val start = currentTime / 1000
        refresh.request(); advanceTimeBy(6_000)
        assertEquals(listOf(start, start + 5), times)
        // A request during a pause does not wait.
        refresh.request(); runCurrent()
        assertEquals(3, times.size)
    }

    @Test fun stopsWhenEveryMacAnsweredAndSurvivesAFailure() = runTest {
        var calls = 0; var failures = 0
        val refresh = RelayAccessRefresh({ if (++calls == 1) error("storage"); true }) { failures++ }
        backgroundScope.launch { refresh.run() }
        refresh.request(); advanceTimeBy(100_000_000)
        assertEquals(2, calls); assertEquals(1, failures)
    }
}
