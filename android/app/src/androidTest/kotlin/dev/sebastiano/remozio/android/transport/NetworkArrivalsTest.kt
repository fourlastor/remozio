package dev.sebastiano.remozio.android.transport

import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Changes the airplane mode and turns it off again, so it runs only on an emulator. */
@RunWith(AndroidJUnit4::class)
class NetworkArrivalsTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    private fun airplaneMode(enabled: Boolean) {
        val command = "cmd connectivity airplane-mode ${if (enabled) "enable" else "disable"}"
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command)).use { it.readBytes() }
    }

    @Test fun reportsTheCurrentNetworkAndOneThatReturns() = runBlocking<Unit> {
        assumeTrue("needs an emulator", Build.HARDWARE == "ranchu")
        val arrivals = AtomicInteger()
        val collecting = launch(Dispatchers.Default) {
            networkArrivals(instrumentation.targetContext).collect { arrivals.incrementAndGet() }
        }
        suspend fun waitFor(count: Int) = withTimeout(30_000) { while (arrivals.get() < count) delay(50) }
        try {
            waitFor(1)
            airplaneMode(true)
            delay(3_000)
            val before = arrivals.get()
            airplaneMode(false)
            waitFor(before + 1)
        } finally {
            airplaneMode(false)
            collecting.cancelAndJoin()
        }
    }
}
